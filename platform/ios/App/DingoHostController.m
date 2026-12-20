#import "DingoHostController.h"

#import "DingoHostCodec.h"
#import "DingoHostLog.h"
#import "DingoHostProviderIPC.h"
#import "DingoHostProviderReply.h"
#import "DingoHostRequest.h"
#import "DingoHostTunnelCoordinator.h"

#import <NetworkExtension/NetworkExtension.h>
#import <TargetConditionals.h>
#import <dispatch/dispatch.h>

@implementation DingoHostController {
    dispatch_queue_t _mutationQueue;

    BOOL _userInitiatedDisconnect;
    BOOL _sawActiveSession;
    BOOL _connectAttemptActive;
    uint64_t _sessionEpoch;
    NSString *_lastError;
    int64_t _pendingRevision;
    int64_t _lastRevision;
    int64_t _lastUploaded;
    int64_t _lastDownloaded;
    int64_t _lastConnectedAtMs;
}

+ (instancetype)sharedController {
    static DingoHostController *instance = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        instance = [[DingoHostController alloc] init];
    });
    return instance;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        dispatch_queue_attr_t attr =
            dispatch_queue_attr_make_with_qos_class(DISPATCH_QUEUE_SERIAL,
                                                    QOS_CLASS_USER_INITIATED,
                                                    0);
        _mutationQueue = dispatch_queue_create("net.xvv.dingo.ios.host.mutation", attr);
    }
    return self;
}

#pragma mark - Request Router

- (NSString *)handleRequestJSON:(NSString *)jsonString {
    if ([NSThread isMainThread]) {
        os_log_error(DingoHostLog(), "dingo_host_request invoked on main thread; refusing to block UI");
        return DingoHostSerializeErrorSnapshot(@"Host bridge must not be called on the main thread.", NO);
    }

    NSString *errorResponse = nil;
    DingoHostRequest *request = [DingoHostRequest requestFromJSONString:jsonString
                                                           errorResponse:&errorResponse];
    if (!request) {
        return errorResponse;
    }

    switch (request.action) {
        case DingoHostActionStatus:
            return [self handleStatusWithRevision:request.revision expiresAt:request.expiresAt];
        case DingoHostActionConnect:
        case DingoHostActionReload: {
            __block NSString *result = nil;
            dispatch_sync(_mutationQueue, ^{
                if (request.action == DingoHostActionConnect) {
                    result = [self handleConnectLockedWithYAML:request.yaml
                                                      revision:request.revision
                                                     expiresAt:request.expiresAt];
                } else {
                    result = [self handleReloadLockedWithYAML:request.yaml
                                                     revision:request.revision
                                                    expiresAt:request.expiresAt];
                }
            });
            return result;
        }
        case DingoHostActionDisconnect: {
            __block NSString *result = nil;
            dispatch_sync(_mutationQueue, ^{
                result = [self handleDisconnectLocked];
            });
            return result;
        }
    }
    return DingoHostSerializeErrorSnapshot(@"Unsupported host action", NO);
}

#pragma mark - State helpers

/// Forgets the last observed counters/revision (tunnel is down).
- (void)clearObservedCounters {
    @synchronized (self) {
        _lastUploaded = 0;
        _lastDownloaded = 0;
        _lastConnectedAtMs = 0;
        _lastRevision = 0;
    }
}

/// Idle (not connected) status snapshot: the recorded error if any, else disconnected.
- (NSString *)idleStatusSnapshotWithRecordedError:(nullable NSString *)recordedError {
    if (recordedError.length > 0) {
        return DingoHostSerializeErrorSnapshot(recordedError, YES);
    }
    return DingoHostSerializeSimpleSnapshot(DingoStateDisconnected, 0, 0, 0, nil, 0, YES);
}

#pragma mark - Live Connected Session Snapshot

- (NSString *)snapshotFromConnectedSession:(NETunnelProviderSession *)session
                                  revision:(int64_t)reqRevision
                                 expiresAt:(int64_t)expiresAt
                       includeStatusFields:(BOOL)includeStatusFields {
    NSDictionary *cmd = [DingoHostProviderIPC statusCommandWithRevision:reqRevision
                                                              expiresAt:expiresAt
                                                    includeStatusFields:includeStatusFields];

    NSError *ipcErr = nil;
    NSDictionary *replyDict = [DingoHostProviderIPC sendJSON:cmd
                                                   toSession:session
                                                     timeout:kProviderStatusTimeoutSec
                                                       error:&ipcErr];

    int64_t uploaded = 0;
    int64_t downloaded = 0;
    int64_t connectedAtMs = DingoHostUnixMsFromDate(session.connectedDate);
    int64_t revision = 0;
    int64_t activeTcp = 0;
    NSString *state = DingoStateConnected;
    NSString *errorMsg = nil;
    NSArray *flows = includeStatusFields ? @[] : nil;
    BOOL partial = NO;

    if (replyDict) {
        DingoHostProviderReply *reply = [DingoHostProviderReply statusReplyFromDictionary:replyDict
                                                                    fallbackConnectedAtMs:connectedAtMs
                                                                      includeStatusFields:includeStatusFields];
        uploaded = reply.uploaded;
        downloaded = reply.downloaded;
        connectedAtMs = reply.connectedAtMs;
        revision = reply.revision;
        state = reply.state;
        errorMsg = reply.errorMessage;
        activeTcp = reply.activeTcp;
        flows = reply.flows;
        partial = reply.partial;

        @synchronized (self) {
            _lastUploaded = uploaded;
            _lastDownloaded = downloaded;
            _lastConnectedAtMs = connectedAtMs;
            if (revision > 0) {
                _lastRevision = revision;
            }
            if (!errorMsg) {
                _lastError = nil;
            }
            _sawActiveSession = YES;
        }
    } else {
        os_log_error(DingoHostLog(), "Status IPC query failed while connected: %{public}@", ipcErr);
        partial = includeStatusFields;
        @synchronized (self) {
            uploaded = _lastUploaded;
            downloaded = _lastDownloaded;
            if (connectedAtMs == 0) {
                connectedAtMs = _lastConnectedAtMs;
            }
            revision = _lastRevision > 0 ? _lastRevision : _pendingRevision;
            _sawActiveSession = YES;
            _lastError = nil;
        }
    }

    return DingoHostSerializeStatusSnapshot(state,
                                            uploaded,
                                            downloaded,
                                            connectedAtMs,
                                            errorMsg,
                                            revision,
                                            includeStatusFields,
                                            activeTcp,
                                            flows,
                                            partial);
}

#pragma mark - VPN Action Handlers

- (NSString *)handleStatusWithRevision:(int64_t)reqRevision
                             expiresAt:(int64_t)expiresAt {
    NSString *recordedError = nil;
    @synchronized (self) {
        recordedError = _lastError;
    }

#if TARGET_OS_SIMULATOR
    // NetworkExtension Packet Tunnel providers cannot establish tunnels on iOS Simulator.
    // Return truthful disconnected state (or any recorded error) cleanly without failing status polling.
    (void)reqRevision;
    (void)expiresAt;
    return [self idleStatusSnapshotWithRecordedError:recordedError];
#else
    uint64_t statusEpoch = 0;
    BOOL connectAttemptActive = NO;
    @synchronized (self) {
        statusEpoch = _sessionEpoch;
        connectAttemptActive = _connectAttemptActive;
    }
    NSString *extBundleID = [DingoHostTunnelCoordinator tunnelExtensionBundleIdentifier];
    if (![DingoHostTunnelCoordinator hasEmbeddedTunnelExtension]) {
        return [self idleStatusSnapshotWithRecordedError:recordedError];
    }

    NSError *loadErr = nil;
    NETunnelProviderManager *manager = [DingoHostTunnelCoordinator loadManagerForExtension:extBundleID
                                                                                   timeout:kManagerLoadTimeoutSec
                                                                                     error:&loadErr];
    if (loadErr) {
        NSString *msg = DingoHostFormatNEError(loadErr, @"Failed to read VPN status");
        return DingoHostSerializeErrorSnapshot(msg, YES);
    }
    if (!manager) {
        return [self idleStatusSnapshotWithRecordedError:recordedError];
    }

    NETunnelProviderSession *session = (NETunnelProviderSession *)manager.connection;
    NEVPNStatus status = session.status;

    if (status == NEVPNStatusConnected) {
        @synchronized (self) {
            _connectAttemptActive = NO;
            _sawActiveSession = YES;
            _lastError = nil;
        }
        return [self snapshotFromConnectedSession:session
                                         revision:reqRevision
                                        expiresAt:expiresAt
                              includeStatusFields:YES];
    }

    if (status == NEVPNStatusConnecting || status == NEVPNStatusReasserting) {
        int64_t rev = 0;
        @synchronized (self) {
            _sawActiveSession = YES;
            rev = _pendingRevision > 0 ? _pendingRevision : _lastRevision;
        }
        return DingoHostSerializeSimpleSnapshot(DingoStateConnecting, 0, 0, 0, nil, rev, YES);
    }

    if (connectAttemptActive) {
        int64_t rev = 0;
        @synchronized (self) {
            rev = _pendingRevision > 0 ? _pendingRevision : _lastRevision;
        }
        // A start request can leave NETunnelProviderSession at Disconnected until the
        // asynchronous status notification for Connecting is delivered. Keep that
        // intermediate observation inside the current attempt.
        return DingoHostSerializeSimpleSnapshot(DingoStateConnecting, 0, 0, 0, nil, rev, YES);
    }

    if (status == NEVPNStatusDisconnecting) {
        int64_t up = 0, down = 0, connAt = 0, rev = 0;
        @synchronized (self) {
            up = _lastUploaded;
            down = _lastDownloaded;
            connAt = _lastConnectedAtMs;
            rev = _lastRevision;
        }
        return DingoHostSerializeSimpleSnapshot(DingoStateDisconnecting, up, down, connAt, nil, rev, YES);
    }

    BOOL checkUnexpectedDisconnect = NO;
    BOOL staleStatus = NO;
    @synchronized (self) {
        staleStatus = statusEpoch != _sessionEpoch;
        if (!staleStatus && _sawActiveSession && !_userInitiatedDisconnect) {
            checkUnexpectedDisconnect = YES;
        }
        if (!staleStatus) {
            _sawActiveSession = NO;
            _lastUploaded = 0;
            _lastDownloaded = 0;
            _lastConnectedAtMs = 0;
            _lastRevision = 0;
        }
    }

    if (staleStatus) {
        @synchronized (self) {
            if (_connectAttemptActive) {
                int64_t rev = _pendingRevision > 0 ? _pendingRevision : _lastRevision;
                return DingoHostSerializeSimpleSnapshot(DingoStateConnecting, 0, 0, 0, nil, rev, YES);
            }
            recordedError = _lastError;
        }
        return [self idleStatusSnapshotWithRecordedError:recordedError];
    }

    if (checkUnexpectedDisconnect) {
        NSString *disconnectErr = [DingoHostTunnelCoordinator lastDisconnectErrorStringForConnection:session];
        if (disconnectErr.length > 0) {
            @synchronized (self) {
                if (statusEpoch == _sessionEpoch && !_connectAttemptActive && !_userInitiatedDisconnect) {
                    _lastError = disconnectErr;
                    recordedError = disconnectErr;
                }
            }
        }
    }

    return [self idleStatusSnapshotWithRecordedError:recordedError];
#endif
}

- (NSString *)handleConnectLockedWithYAML:(NSString *)yaml
                                 revision:(int64_t)revision
                                expiresAt:(int64_t)expiresAt {
    NSString *extBundleID = [DingoHostTunnelCoordinator tunnelExtensionBundleIdentifier];
    os_log_info(DingoHostLog(),
                "connect requested (ext=%{public}@, revision=%lld, yamlBytes=%lu, expiresAt=%lld)",
                extBundleID, revision, (unsigned long)[yaml lengthOfBytesUsingEncoding:NSUTF8StringEncoding],
                expiresAt);

    // New connection generation: invalidates any in-flight status observation.
    @synchronized (self) {
        _userInitiatedDisconnect = NO;
        _lastError = nil;
        _pendingRevision = revision;
        _sessionEpoch++;
        _connectAttemptActive = NO;
    }

#if TARGET_OS_SIMULATOR
    NSString *simMsg = @"VPN tunnels are not supported on iOS Simulator. Run on a signed iOS device to connect.";
    @synchronized (self) { _lastError = simMsg; }
    return DingoHostSerializeErrorSnapshot(simMsg, NO);
#else
    if (![DingoHostTunnelCoordinator hasEmbeddedTunnelExtension]) {
        NSString *msg = @"Embedded Packet Tunnel extension was not found inside the application bundle.";
        @synchronized (self) { _lastError = msg; }
        return DingoHostSerializeErrorSnapshot(msg, NO);
    }

    NSError *loadErr = nil;
    NETunnelProviderManager *manager = [DingoHostTunnelCoordinator loadManagerForExtension:extBundleID
                                                                                   timeout:kManagerLoadTimeoutSec
                                                                                     error:&loadErr];
    if (loadErr) {
        NSString *msg = DingoHostFormatNEError(loadErr, @"Failed to load VPN configuration");
        @synchronized (self) { _lastError = msg; }
        return DingoHostSerializeErrorSnapshot(msg, NO);
    }

    if (!manager) {
        manager = [[NETunnelProviderManager alloc] init];
    } else if (((NETunnelProviderSession *)manager.connection).status == NEVPNStatusConnected &&
               manager.isEnabled) {
        NETunnelProviderSession *activeSession = (NETunnelProviderSession *)manager.connection;
        os_log_info(DingoHostLog(), "Tunnel already connected; applying revision %lld via reload", revision);
        return [self sendReloadToSession:activeSession yaml:yaml revision:revision expiresAt:expiresAt];
    }

    NSError *saveErr = nil;
    if (![DingoHostTunnelCoordinator configureAndSaveManager:manager extensionID:extBundleID error:&saveErr]) {
        NSString *msg = DingoHostFormatNEError(saveErr, @"Failed to save VPN configuration");
        @synchronized (self) { _lastError = msg; }
        return DingoHostSerializeErrorSnapshot(msg, NO);
    }

    NETunnelProviderSession *session = (NETunnelProviderSession *)manager.connection;
    if (session.status == NEVPNStatusConnected) {
        os_log_info(DingoHostLog(), "Tunnel became connected; applying revision %lld via reload", revision);
        return [self sendReloadToSession:session yaml:yaml revision:revision expiresAt:expiresAt];
    }

    if (session.status == NEVPNStatusDisconnecting) {
        [DingoHostTunnelCoordinator waitForDisconnected:session timeout:kTunnelStopWaitTimeoutSec];
    }

    NSDictionary<NSString *, NSObject *> *startOptions =
        [DingoHostTunnelCoordinator startOptionsWithYAML:yaml revision:revision expiresAt:expiresAt];

    @synchronized (self) {
        _sawActiveSession = YES;
        _connectAttemptActive = YES;
        _lastUploaded = 0;
        _lastDownloaded = 0;
        _lastConnectedAtMs = 0;
    }

    NSError *startErr = nil;
    BOOL started = [session startTunnelWithOptions:startOptions andReturnError:&startErr];
    if (!started || startErr) {
        NSString *msg = DingoHostFormatNEError(startErr, @"Failed to start VPN tunnel");
        @synchronized (self) {
            _connectAttemptActive = NO;
            _sawActiveSession = NO;
            _lastError = msg;
        }
        return DingoHostSerializeErrorSnapshot(msg, NO);
    }

    BOOL observedActive = NO;
    DingoConnectObservation outcome = [DingoHostTunnelCoordinator waitForConnectOutcome:session
                                                                        didObserveActive:&observedActive
                                                                                 timeout:kTunnelStartWaitTimeoutSec];

    if (outcome == DingoConnectObservationConnected) {
        @synchronized (self) {
            _connectAttemptActive = NO;
            _sawActiveSession = YES;
            _lastRevision = revision;
            _lastError = nil;
        }
        return [self snapshotFromConnectedSession:session
                                         revision:revision
                                        expiresAt:expiresAt
                              includeStatusFields:NO];
    }

    if (outcome == DingoConnectObservationActive) {
        return DingoHostSerializeSimpleSnapshot(DingoStateConnecting, 0, 0, 0, nil, revision, NO);
    }

    BOOL timedOutBeforeActivation = outcome == DingoConnectObservationWaiting && !observedActive;
    NSString *disconnectErr = !timedOutBeforeActivation
        ? [DingoHostTunnelCoordinator lastDisconnectErrorStringForConnection:session]
        : nil;
    NSString *msg = disconnectErr.length > 0
        ? disconnectErr
        : (!timedOutBeforeActivation
            ? @"VPN tunnel failed to start. Check VPN permissions and network connectivity."
            : @"VPN tunnel did not start before the connection timeout. Check VPN permissions and network connectivity.");
    @synchronized (self) {
        _connectAttemptActive = NO;
        _sawActiveSession = NO;
        _lastError = msg;
    }
    return DingoHostSerializeErrorSnapshot(msg, NO);
#endif
}

- (NSString *)handleDisconnectLocked {
    os_log_info(DingoHostLog(), "disconnect requested");

    @synchronized (self) {
        _userInitiatedDisconnect = YES;
        _sessionEpoch++;
        _connectAttemptActive = NO;
        _sawActiveSession = NO;
        _lastError = nil;
        _pendingRevision = 0;
    }

#if TARGET_OS_SIMULATOR
    [self clearObservedCounters];
    return DingoHostSerializeSimpleSnapshot(DingoStateDisconnected, 0, 0, 0, nil, 0, NO);
#else
    NSString *extBundleID = [DingoHostTunnelCoordinator tunnelExtensionBundleIdentifier];
    if (![DingoHostTunnelCoordinator hasEmbeddedTunnelExtension]) {
        [self clearObservedCounters];
        return DingoHostSerializeSimpleSnapshot(DingoStateDisconnected, 0, 0, 0, nil, 0, NO);
    }

    NSError *loadErr = nil;
    NETunnelProviderManager *manager = [DingoHostTunnelCoordinator loadManagerForExtension:extBundleID
                                                                                   timeout:kManagerLoadTimeoutSec
                                                                                     error:&loadErr];
    if (loadErr) {
        NSString *msg = DingoHostFormatNEError(loadErr, @"Failed to load VPN configuration for disconnect");
        return DingoHostSerializeErrorSnapshot(msg, NO);
    }
    if (!manager) {
        return DingoHostSerializeSimpleSnapshot(DingoStateDisconnected, 0, 0, 0, nil, 0, NO);
    }

    NETunnelProviderSession *session = (NETunnelProviderSession *)manager.connection;
    if (session.status != NEVPNStatusDisconnected && session.status != NEVPNStatusInvalid) {
        [session stopTunnel];
        [DingoHostTunnelCoordinator waitForDisconnected:session timeout:kTunnelStopWaitTimeoutSec];
    }

    NEVPNStatus st = session.status;
    if (st == NEVPNStatusDisconnected || st == NEVPNStatusInvalid) {
        [self clearObservedCounters];
        return DingoHostSerializeSimpleSnapshot(DingoStateDisconnected, 0, 0, 0, nil, 0, NO);
    }

    int64_t up = 0, down = 0, connAt = 0, rev = 0;
    @synchronized (self) {
        up = _lastUploaded;
        down = _lastDownloaded;
        connAt = _lastConnectedAtMs;
        rev = _lastRevision;
    }
    return DingoHostSerializeSimpleSnapshot(DingoHostStateStringForVPNStatus(st), up, down, connAt, nil, rev, NO);
#endif
}

- (NSString *)handleReloadLockedWithYAML:(NSString *)yaml
                                revision:(int64_t)revision
                               expiresAt:(int64_t)expiresAt {
    NSString *extBundleID = [DingoHostTunnelCoordinator tunnelExtensionBundleIdentifier];
    os_log_info(DingoHostLog(),
                "reload requested (ext=%{public}@, revision=%lld, yamlBytes=%lu, expiresAt=%lld)",
                extBundleID, revision, (unsigned long)[yaml lengthOfBytesUsingEncoding:NSUTF8StringEncoding],
                expiresAt);

#if TARGET_OS_SIMULATOR
    return DingoHostSerializeSimpleSnapshot(DingoStateDisconnected, 0, 0, 0,
                                            @"Cannot reload: VPN tunnel is not connected.", 0, NO);
#else
    if (![DingoHostTunnelCoordinator hasEmbeddedTunnelExtension]) {
        return DingoHostSerializeSimpleSnapshot(DingoStateDisconnected, 0, 0, 0,
                                                @"Cannot reload: VPN tunnel is not configured or connected.",
                                                0, NO);
    }

    NSError *loadErr = nil;
    NETunnelProviderManager *manager = [DingoHostTunnelCoordinator loadManagerForExtension:extBundleID
                                                                                   timeout:kManagerLoadTimeoutSec
                                                                                     error:&loadErr];
    if (loadErr) {
        NSString *msg = DingoHostFormatNEError(loadErr, @"Failed to load VPN configuration for reload");
        return DingoHostSerializeErrorSnapshot(msg, NO);
    }
    if (!manager) {
        return DingoHostSerializeSimpleSnapshot(DingoStateDisconnected, 0, 0, 0,
                                                @"Cannot reload: VPN tunnel is not configured or connected.",
                                                0, NO);
    }

    NETunnelProviderSession *session = (NETunnelProviderSession *)manager.connection;
    if (session.status != NEVPNStatusConnected) {
        NSString *st = DingoHostStateStringForVPNStatus(session.status);
        return DingoHostSerializeSimpleSnapshot(st, 0, 0, 0,
                                                @"Cannot reload: VPN tunnel is not connected.",
                                                0, NO);
    }

    return [self sendReloadToSession:session yaml:yaml revision:revision expiresAt:expiresAt];
#endif
}

- (NSString *)sendReloadToSession:(NETunnelProviderSession *)session
                             yaml:(NSString *)yaml
                         revision:(int64_t)revision
                        expiresAt:(int64_t)expiresAt {
    NSDictionary *cmd = [DingoHostProviderIPC reloadCommandWithYAML:yaml
                                                           revision:revision
                                                          expiresAt:expiresAt];

    NSError *ipcErr = nil;
    NSDictionary *replyDict = [DingoHostProviderIPC sendJSON:cmd
                                                   toSession:session
                                                     timeout:kProviderReloadTimeoutSec
                                                       error:&ipcErr];
    if (!replyDict) {
        NSString *msg = DingoHostFormatNEError(ipcErr, @"Reload IPC failed");
        if (session.status == NEVPNStatusConnected) {
            int64_t up = 0, down = 0, connAt = 0, rev = 0;
            @synchronized (self) {
                up = _lastUploaded;
                down = _lastDownloaded;
                connAt = _lastConnectedAtMs > 0 ? _lastConnectedAtMs : DingoHostUnixMsFromDate(session.connectedDate);
                rev = _lastRevision;
            }
            return DingoHostSerializeSimpleSnapshot(DingoStateConnected, up, down, connAt, msg, rev, NO);
        }
        @synchronized (self) { _lastError = msg; }
        return DingoHostSerializeErrorSnapshot(msg, NO);
    }

    DingoHostProviderReply *reply =
        [DingoHostProviderReply reloadReplyFromDictionary:replyDict
                                    fallbackConnectedAtMs:DingoHostUnixMsFromDate(session.connectedDate)];

    @synchronized (self) {
        _lastUploaded = reply.uploaded;
        _lastDownloaded = reply.downloaded;
        _lastConnectedAtMs = reply.connectedAtMs;
        if (reply.revision > 0) {
            _lastRevision = reply.revision;
        }
        if (reply.ok) {
            _lastError = nil;
        } else if (![reply.state isEqualToString:DingoStateConnected]) {
            _lastError = reply.errorMessage;
        }
    }

    return DingoHostSerializeSimpleSnapshot(reply.state,
                                            reply.uploaded,
                                            reply.downloaded,
                                            reply.connectedAtMs,
                                            reply.ok ? nil : reply.errorMessage,
                                            reply.revision,
                                            NO);
}

@end
