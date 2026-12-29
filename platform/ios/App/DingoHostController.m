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

/// Tunnel is down: `error` when a failure is still recorded, else `disconnected`.
static NSString *DingoIdleState(NSString *_Nullable recordedError) {
    return recordedError.length > 0 ? DingoStateError : DingoStateDisconnected;
}

@implementation DingoHostController {
    dispatch_queue_t _mutationQueue;
#if !TARGET_OS_SIMULATOR
    // Only the read-only sampler uses this manager. Full status always reloads preferences.
    NETunnelProviderManager *_trafficManager;
#endif

    BOOL _userInitiatedDisconnect;
    BOOL _sawActiveSession;
    BOOL _connectAttemptActive;
    // The pending attempt has been seen Connecting, so a later Disconnected is its failure.
    BOOL _connectAttemptObservedActive;
    // Local connect/disconnect operation counter used only to guard concurrent
    // status observations inside this process. Strictly separate from the shared
    // persistent auth `sessionEpoch` (`_knownSharedSessionEpoch`).
    uint64_t _operationGeneration;
    // Monotonic high-water mark of the shared persistent auth `sessionEpoch`
    // (0 = unknown). Never incremented by local connect/disconnect operations.
    uint64_t _knownSharedSessionEpoch;
    NSString *_lastObservedState;
    NSString *_lastError;
    NSString *_lastErrorKind;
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
        _lastObservedState = DingoStateDisconnected;
    }
    return self;
}

#pragma mark - Epoch & State Tracing Helpers

- (uint64_t)currentOperationGeneration {
    @synchronized (self) {
        return _operationGeneration;
    }
}

- (uint64_t)currentSharedSessionEpoch {
    uint64_t persisted = 0;
    uint64_t (^reader)(void) = self.sharedSessionEpochReader;
    if (reader) {
        persisted = reader();
    } else {
        persisted = DingoIOSReadSessionEpoch([DingoHostTunnelCoordinator appGroupDirectory]);
    }
    @synchronized (self) {
        if (persisted > _knownSharedSessionEpoch) {
            _knownSharedSessionEpoch = persisted;
        }
        return _knownSharedSessionEpoch;
    }
}

- (uint64_t)observeSharedSessionEpoch:(uint64_t)epoch {
    @synchronized (self) {
        if (epoch > _knownSharedSessionEpoch) {
            _knownSharedSessionEpoch = epoch;
        }
        return _knownSharedSessionEpoch;
    }
}

/// Returns a stale-session response when the shared epoch has advanced past the
/// request's epoch, otherwise nil. `*epoch` receives the newest known epoch.
/// Call it before every side effect (NE preference save, tunnel start/stop,
/// provider IPC) so a superseded account/server can never mutate the tunnel.
- (nullable NSString *)staleResponseIfSupersededRequest:(DingoHostRequest *)request
                                                 source:(NSString *)source
                                                  epoch:(uint64_t *)epoch
                                    includeStatusFields:(BOOL)includeStatusFields {
    uint64_t current = [self currentSharedSessionEpoch];
    if (request.sessionEpoch > current) {
        current = [self observeSharedSessionEpoch:request.sessionEpoch];
    }
    *epoch = current;
    if (request.sessionEpoch > 0 && current > request.sessionEpoch) {
        return [self staleSessionResponseForRequest:request
                                             source:source
                                       currentEpoch:current
                                includeStatusFields:includeStatusFields];
    }
    return nil;
}

/// Records the observed tunnel state and traces the transition (silent when unchanged).
- (void)recordState:(NSString *)newState
            request:(DingoHostRequest *)request
             source:(NSString *)source
              epoch:(uint64_t)epoch
              opGen:(uint64_t)opGen
           revision:(int64_t)revision {
    if (newState.length == 0) {
        return;
    }
    NSString *prevState = nil;
    @synchronized (self) {
        if ([_lastObservedState isEqualToString:newState]) {
            return;
        }
        prevState = _lastObservedState;
        _lastObservedState = [newState copy];
    }
    DingoHostEmitTrace(NO, source, request.requestId, request.sessionEpoch, epoch, opGen,
                       prevState, newState, DingoHostTimeoutNone, nil,
                       @"transition", revision, 0);
}

- (int64_t)observedRevision {
    @synchronized (self) {
        return _lastRevision > 0 ? _lastRevision : _pendingRevision;
    }
}

/// Last observed counters for a tunnel that is still up, carrying `message`/`kind`
/// (stale reply, IPC failure) instead of fresh provider data.
- (NSString *)observedConnectedSnapshotForRequest:(DingoHostRequest *)request
                                            epoch:(uint64_t)epoch
                            fallbackConnectedAtMs:(int64_t)fallbackConnectedAtMs
                                          message:(nullable NSString *)message
                                             kind:(nullable NSString *)kind
                              includeStatusFields:(BOOL)includeStatusFields {
    int64_t up = 0, down = 0, connAt = fallbackConnectedAtMs;
    @synchronized (self) {
        up = _lastUploaded;
        down = _lastDownloaded;
        if (connAt == 0) {
            connAt = _lastConnectedAtMs;
        }
    }
    return DingoHostSerializeStatusSnapshotWithContext(request.requestId,
                                                       epoch,
                                                       DingoStateConnected,
                                                       up,
                                                       down,
                                                       connAt,
                                                       message,
                                                       kind,
                                                       [self observedRevision],
                                                       includeStatusFields,
                                                       0,
                                                       includeStatusFields ? @[] : nil,
                                                       includeStatusFields);
}

- (NSString *)staleSessionResponseForRequest:(DingoHostRequest *)request
                                      source:(NSString *)source
                                currentEpoch:(uint64_t)currentEpoch
                         includeStatusFields:(BOOL)includeStatusFields {
    uint64_t opGen = 0;
    BOOL preserveConnected = NO;
    @synchronized (self) {
        opGen = _operationGeneration;
        preserveConnected = (_sawActiveSession && !_connectAttemptActive && !_userInitiatedDisconnect);
    }

    DingoHostEmitTrace(YES,
                       source,
                       request.requestId, request.sessionEpoch, currentEpoch, opGen,
                       nil, preserveConnected ? DingoStateConnected : DingoStateError, DingoHostTimeoutNone,
                       DingoIOSErrorKindStaleSession,
                       @"stale", request.revision, 1026);

    if (preserveConnected) {
        return [self observedConnectedSnapshotForRequest:request
                                                   epoch:currentEpoch
                                   fallbackConnectedAtMs:0
                                                 message:DingoIOSStaleSessionErrorMessage
                                                    kind:DingoIOSErrorKindStaleSession
                                     includeStatusFields:includeStatusFields];
    }
    return DingoHostSerializeErrorSnapshotWithContext(request.requestId,
                                                      currentEpoch,
                                                      DingoIOSStaleSessionErrorMessage,
                                                      DingoIOSErrorKindStaleSession,
                                                      includeStatusFields);
}

/// Traces a failed NetworkExtension/IPC step and returns its error snapshot.
/// `record` also remembers the failure for later idle status polls.
- (NSString *)failureSnapshotForError:(nullable NSError *)error
                      fallbackMessage:(NSString *)fallbackMessage
                              request:(DingoHostRequest *)request
                               source:(NSString *)source
                                epoch:(uint64_t)epoch
                                opGen:(uint64_t)opGen
                               record:(BOOL)record
                  includeStatusFields:(BOOL)includeStatusFields {
    NSString *msg = DingoHostFormatNEError(error, fallbackMessage);
    NSString *errKind = DingoIOSErrorKindForError(error);
    NSString *timeoutKind = DingoHostTimeoutKindForError(error, nil);
    if (record) {
        @synchronized (self) {
            _lastError = msg;
            _lastErrorKind = errKind;
        }
    }
    DingoHostEmitTrace(YES,
                       source,
                       request.requestId, request.sessionEpoch, epoch, opGen,
                       nil, DingoStateError, timeoutKind, errKind,
                       [timeoutKind isEqualToString:DingoHostTimeoutNone] ? @"failed" : @"timeout",
                       request.revision, (long)error.code);
    return DingoHostSerializeErrorSnapshotWithContext(
        request.requestId, epoch, msg, errKind, includeStatusFields);
}

#pragma mark - Request Router

- (NSString *)handleRequestJSON:(NSString *)jsonString {
    if ([NSThread isMainThread]) {
        DingoHostEmitTrace(YES,
                           @"host.mainThread",
                           0, 0, [self currentSharedSessionEpoch], [self currentOperationGeneration],
                           nil, DingoStateError, DingoHostTimeoutNone, DingoIOSErrorKindInternal,
                           @"rejected", 0, 0);
        return DingoHostSerializeErrorSnapshotWithContext(
            0,
            [self currentSharedSessionEpoch],
            @"Host bridge must not be called on the main thread.",
            DingoIOSErrorKindInternal,
            NO);
    }

    NSString *errorResponse = nil;
    DingoHostRequest *request = [DingoHostRequest requestFromJSONString:jsonString
                                                           errorResponse:&errorResponse];
    if (!request) {
        DingoHostEmitTrace(YES,
                           @"host.invalid",
                           0, 0, [self currentSharedSessionEpoch], [self currentOperationGeneration],
                           nil, DingoStateError, DingoHostTimeoutNone, DingoIOSErrorKindInvalidRequest,
                           @"rejected", 0, 0);
        return errorResponse;
    }

    switch (request.action) {
        case DingoHostActionTraffic:
            return [self handleTrafficWithRequest:request];
        case DingoHostActionProbe:
            return [self handleProbeWithRequest:request];
        case DingoHostActionStatus:
            return [self handleStatusWithRequest:request];
        case DingoHostActionConnect:
        case DingoHostActionReload: {
            __block NSString *result = nil;
            dispatch_sync(_mutationQueue, ^{
                if (request.action == DingoHostActionConnect) {
                    result = [self handleConnectLockedWithRequest:request];
                } else {
                    result = [self handleReloadLockedWithRequest:request];
                }
            });
            return result;
        }
        case DingoHostActionDisconnect: {
            __block NSString *result = nil;
            dispatch_sync(_mutationQueue, ^{
                result = [self handleDisconnectLockedWithRequest:request];
            });
            return result;
        }
    }
    return DingoHostSerializeErrorSnapshotWithContext(request.requestId,
                                                      [self currentSharedSessionEpoch],
                                                      @"Unsupported host action",
                                                      DingoIOSErrorKindInvalidRequest,
                                                      NO);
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
- (NSString *)idleStatusSnapshotWithRecordedError:(nullable NSString *)recordedError
                                     recordedKind:(nullable NSString *)recordedKind
                                        requestId:(uint64_t)requestId
                                     sessionEpoch:(uint64_t)sessionEpoch {
    if (recordedError.length > 0) {
        return DingoHostSerializeErrorSnapshotWithContext(
            requestId, sessionEpoch, recordedError, recordedKind, YES);
    }
    return DingoHostSerializeSimpleSnapshotWithContext(
        requestId, sessionEpoch, DingoStateDisconnected, 0, 0, 0, nil, nil, 0, YES);
}

#pragma mark - Live Connected Session Snapshot & Reply Processing

- (NSString *)applyStatusProviderReply:(nullable NSDictionary *)replyDict
                              ipcError:(nullable NSError *)ipcErr
                 fallbackConnectedAtMs:(int64_t)fallbackConnectedAtMs
                   includeStatusFields:(BOOL)includeStatusFields
                               request:(DingoHostRequest *)request
                         sentRequestId:(uint64_t)sentRequestId
                          currentEpoch:(uint64_t)currentEpoch {
    uint64_t opGen = [self currentOperationGeneration];

    if (!replyDict) {
        NSString *timeoutKind = DingoHostTimeoutKindForError(ipcErr, DingoHostTimeoutProviderStatus);
        DingoHostEmitTrace(YES,
                           @"host.status",
                           request.requestId, request.sessionEpoch, currentEpoch, opGen,
                           nil, DingoStateConnected, timeoutKind, DingoIOSErrorKindForError(ipcErr),
                           [timeoutKind isEqualToString:DingoHostTimeoutNone] ? @"failed" : @"timeout",
                           request.revision, (long)ipcErr.code);
        @synchronized (self) {
            _sawActiveSession = YES;
            _lastError = nil;
            _lastErrorKind = nil;
        }
        [self recordState:DingoStateConnected request:request source:@"host.status"
                    epoch:currentEpoch opGen:opGen revision:[self observedRevision]];
        return [self observedConnectedSnapshotForRequest:request
                                                   epoch:currentEpoch
                                   fallbackConnectedAtMs:fallbackConnectedAtMs
                                                 message:nil
                                                    kind:nil
                                     includeStatusFields:includeStatusFields];
    }

    DingoHostProviderReply *reply = [DingoHostProviderReply statusReplyFromDictionary:replyDict
                                                                fallbackConnectedAtMs:fallbackConnectedAtMs
                                                                  includeStatusFields:includeStatusFields];
    uint64_t latestEpoch = currentEpoch;
    if (reply.hasSessionEpoch && reply.sessionEpoch > 0) {
        latestEpoch = [self observeSharedSessionEpoch:reply.sessionEpoch];
    }

    NSString *mismatchReason = nil;
    if (![reply matchesExpectedRequestId:sentRequestId
                    expectedSessionEpoch:request.sessionEpoch
                     currentSessionEpoch:currentEpoch
                     mismatchDescription:&mismatchReason]) {
        DingoHostEmitTrace(YES,
                           @"host.status",
                           request.requestId, request.sessionEpoch, latestEpoch, opGen,
                           nil, DingoStateConnected, DingoHostTimeoutNone, DingoIOSErrorKindStaleSession,
                           @"stale", [self observedRevision], 1026);
        return [self observedConnectedSnapshotForRequest:request
                                                   epoch:latestEpoch
                                   fallbackConnectedAtMs:fallbackConnectedAtMs
                                                 message:mismatchReason ?: DingoIOSStaleSessionErrorMessage
                                                    kind:DingoIOSErrorKindStaleSession
                                     includeStatusFields:includeStatusFields];
    }

    NSString *errKind = reply.errorMessage.length > 0 ? reply.errorKind : nil;
    @synchronized (self) {
        _lastUploaded = reply.uploaded;
        _lastDownloaded = reply.downloaded;
        _lastConnectedAtMs = reply.connectedAtMs;
        if (reply.revision > 0) {
            _lastRevision = reply.revision;
        }
        if (!reply.errorMessage) {
            _lastError = nil;
            _lastErrorKind = nil;
        }
        _sawActiveSession = YES;
    }

    [self recordState:reply.state request:request source:@"host.status"
                epoch:latestEpoch opGen:opGen revision:reply.revision];

    if (reply.errorMessage.length > 0) {
        DingoHostEmitTrace(YES,
                           @"host.status",
                           request.requestId, request.sessionEpoch, latestEpoch, opGen,
                           nil, reply.state, DingoHostTimeoutNone, errKind,
                           @"error", reply.revision, 0);
    }

    return DingoHostSerializeStatusSnapshotWithContext(request.requestId,
                                                       latestEpoch,
                                                       reply.state,
                                                       reply.uploaded,
                                                       reply.downloaded,
                                                       reply.connectedAtMs,
                                                       reply.errorMessage,
                                                       errKind,
                                                       reply.revision,
                                                       includeStatusFields,
                                                       reply.activeTcp,
                                                       reply.flows,
                                                       reply.partial);
}

- (NSString *)applyReloadProviderReply:(nullable NSDictionary *)replyDict
                              ipcError:(nullable NSError *)ipcErr
                      sessionConnected:(BOOL)sessionConnected
                 fallbackConnectedAtMs:(int64_t)fallbackConnectedAtMs
                               request:(DingoHostRequest *)request
                         sentRequestId:(uint64_t)sentRequestId
                          currentEpoch:(uint64_t)currentEpoch {
    uint64_t opGen = [self currentOperationGeneration];
    NSString *failedState = sessionConnected ? DingoStateConnected : DingoStateError;

    // Shared failure exit: a live tunnel keeps its counters, otherwise it is an error.
    NSString * (^failure)(uint64_t, NSString *, NSString *, BOOL) =
        ^NSString *(uint64_t epoch, NSString *message, NSString *kind, BOOL remember) {
            if (sessionConnected) {
                return [self observedConnectedSnapshotForRequest:request
                                                           epoch:epoch
                                           fallbackConnectedAtMs:fallbackConnectedAtMs
                                                         message:message
                                                            kind:kind
                                             includeStatusFields:NO];
            }
            if (remember) {
                @synchronized (self) {
                    _lastError = message;
                    _lastErrorKind = kind;
                }
                [self recordState:DingoStateError request:request source:@"host.reload"
                            epoch:epoch opGen:opGen revision:0];
            }
            return DingoHostSerializeErrorSnapshotWithContext(request.requestId, epoch, message, kind, NO);
        };

    if (!replyDict) {
        NSString *msg = DingoHostFormatNEError(ipcErr, @"Reload IPC failed");
        NSString *errKind = DingoIOSErrorKindForError(ipcErr);
        NSString *timeoutKind = DingoHostTimeoutKindForError(ipcErr, DingoHostTimeoutProviderReload);
        DingoHostEmitTrace(YES,
                           @"host.reload",
                           request.requestId, request.sessionEpoch, currentEpoch, opGen,
                           nil, failedState, timeoutKind, errKind,
                           [timeoutKind isEqualToString:DingoHostTimeoutNone] ? @"failed" : @"timeout",
                           request.revision, (long)ipcErr.code);
        return failure(currentEpoch, msg, errKind, YES);
    }

    DingoHostProviderReply *reply =
        [DingoHostProviderReply reloadReplyFromDictionary:replyDict
                                    fallbackConnectedAtMs:fallbackConnectedAtMs];
    uint64_t latestEpoch = currentEpoch;
    if (reply.hasSessionEpoch && reply.sessionEpoch > 0) {
        latestEpoch = [self observeSharedSessionEpoch:reply.sessionEpoch];
    }

    NSString *mismatchReason = nil;
    if (![reply matchesExpectedRequestId:sentRequestId
                    expectedSessionEpoch:request.sessionEpoch
                     currentSessionEpoch:currentEpoch
                     mismatchDescription:&mismatchReason]) {
        DingoHostEmitTrace(YES,
                           @"host.reload",
                           request.requestId, request.sessionEpoch, latestEpoch, opGen,
                           nil, failedState, DingoHostTimeoutNone, DingoIOSErrorKindStaleSession,
                           @"stale", request.revision, 1026);
        return failure(latestEpoch,
                       mismatchReason ?: DingoIOSStaleSessionErrorMessage,
                       DingoIOSErrorKindStaleSession,
                       NO);
    }

    NSString *errKind = reply.ok ? nil : reply.errorKind;
    @synchronized (self) {
        _lastUploaded = reply.uploaded;
        _lastDownloaded = reply.downloaded;
        _lastConnectedAtMs = reply.connectedAtMs;
        if (reply.revision > 0) {
            _lastRevision = reply.revision;
        }
        if (reply.ok) {
            _lastError = nil;
            _lastErrorKind = nil;
        } else if (![reply.state isEqualToString:DingoStateConnected]) {
            _lastError = reply.errorMessage;
            _lastErrorKind = errKind;
        }
    }

    [self recordState:reply.state request:request source:@"host.reload"
                epoch:latestEpoch opGen:opGen revision:reply.revision];

    DingoHostEmitTrace(!reply.ok,
                       @"host.reload",
                       request.requestId, request.sessionEpoch, latestEpoch, opGen,
                       nil, reply.state, DingoHostTimeoutNone, errKind,
                       reply.ok ? @"ok" : @"rejected", reply.revision, 0);

    return DingoHostSerializeSimpleSnapshotWithContext(request.requestId,
                                                       latestEpoch,
                                                       reply.state,
                                                       reply.uploaded,
                                                       reply.downloaded,
                                                       reply.connectedAtMs,
                                                       reply.ok ? nil : reply.errorMessage,
                                                       errKind,
                                                       reply.revision,
                                                       NO);
}

#if !TARGET_OS_SIMULATOR
- (NSString *)snapshotFromConnectedSession:(NETunnelProviderSession *)session
                                   request:(DingoHostRequest *)request
                              currentEpoch:(uint64_t)currentEpoch
                       includeStatusFields:(BOOL)includeStatusFields {
    NSDictionary *cmd = [DingoHostProviderIPC statusCommandWithRevision:request.revision
                                                              expiresAt:request.expiresAt
                                                    includeStatusFields:includeStatusFields
                                                              requestId:request.requestId
                                                           sessionEpoch:request.sessionEpoch];

    NSError *ipcErr = nil;
    NSDictionary *replyDict = [DingoHostProviderIPC sendJSON:cmd
                                                   toSession:session
                                                     timeout:kProviderStatusTimeoutSec
                                                       error:&ipcErr];

    return [self applyStatusProviderReply:replyDict
                                 ipcError:ipcErr
                    fallbackConnectedAtMs:DingoHostUnixMsFromDate(session.connectedDate)
                      includeStatusFields:includeStatusFields
                                  request:request
                            sentRequestId:request.requestId
                             currentEpoch:currentEpoch];
}
#endif

#pragma mark - VPN Action Handlers

- (NSString *)handleTrafficWithRequest:(DingoHostRequest *)request {
    uint64_t epoch = 0;
    NSString *stale = [self staleResponseIfSupersededRequest:request source:@"host.traffic"
                                                      epoch:&epoch includeStatusFields:NO];
    if (stale) return stale;
#if TARGET_OS_SIMULATOR
    return DingoTrafficReplyJSON(nil);
#else
    NETunnelProviderSession *session;
    @synchronized (self) {
        session = (NETunnelProviderSession *)_trafficManager.connection;
    }
    if (session.status != NEVPNStatusConnected) return DingoTrafficReplyJSON(nil);
    NSMutableDictionary *cmd = [@{
        DingoIPCCommandKey: DingoIPCCommandTraffic,
        DingoIOSIPCFieldSessionEpoch: @(epoch),
    } mutableCopy];
    if (request.requestId) cmd[DingoIOSIPCFieldRequestID] = @(request.requestId);
    NSDictionary *reply = [DingoHostProviderIPC sendJSON:cmd toSession:session timeout:0.45 error:NULL];
    if (![reply[DingoIOSIPCFieldRequestID] isEqual:@(request.requestId)] ||
        ![reply[DingoIOSIPCFieldSessionEpoch] isEqual:@(epoch)]) {
        return DingoTrafficReplyJSON(nil);
    }
    return DingoTrafficReplyJSON(reply);
#endif
}

/// Not on the mutation queue: a probe may take DingoProbeTimeoutSec.
- (NSString *)handleProbeWithRequest:(DingoHostRequest *)request {
    uint64_t epoch = 0;
    NSString *stale = [self staleResponseIfSupersededRequest:request source:@"host.probe"
                                                      epoch:&epoch includeStatusFields:NO];
    if (stale) return stale;
#if TARGET_OS_SIMULATOR
    return DingoProbeReplyJSON(nil, @"inactive");
#else
    NETunnelProviderSession *session;
    @synchronized (self) {
        session = (NETunnelProviderSession *)_trafficManager.connection;
    }
    if (session.status != NEVPNStatusConnected) return DingoProbeReplyJSON(nil, @"inactive");
    NSMutableDictionary *cmd = [@{
        DingoIPCCommandKey: DingoIPCCommandProbe,
        DingoIPCFieldProbe: request.probe,
        DingoIOSIPCFieldSessionEpoch: @(epoch),
    } mutableCopy];
    if (request.requestId) cmd[DingoIOSIPCFieldRequestID] = @(request.requestId);
    NSDictionary *reply = [DingoHostProviderIPC sendJSON:cmd toSession:session
                                                 timeout:DingoProbeTimeoutSec error:NULL];
    if (reply && (![reply[DingoIOSIPCFieldRequestID] isEqual:@(request.requestId)] ||
                  ![reply[DingoIOSIPCFieldSessionEpoch] isEqual:@(epoch)])) {
        return DingoProbeReplyJSON(nil, @"failed");
    }
    return DingoProbeReplyJSON(reply, @"timeout");
#endif
}

- (NSString *)handleStatusWithRequest:(DingoHostRequest *)request {
    uint64_t currentEpoch = 0;
    NSString *stale = [self staleResponseIfSupersededRequest:request
                                                      source:@"host.status"
                                                       epoch:&currentEpoch
                                         includeStatusFields:YES];
    if (stale) {
        return stale;
    }

    NSString *recordedError = nil;
    NSString *recordedKind = nil;
    @synchronized (self) {
        recordedError = _lastError;
        recordedKind = _lastErrorKind;
    }

#if TARGET_OS_SIMULATOR
    // NetworkExtension Packet Tunnel providers cannot establish tunnels on iOS Simulator.
    // Return truthful disconnected state (or any recorded error) cleanly without failing status polling.
    [self recordState:DingoIdleState(recordedError) request:request source:@"host.status"
                epoch:currentEpoch opGen:[self currentOperationGeneration] revision:0];
    return [self idleStatusSnapshotWithRecordedError:recordedError
                                        recordedKind:recordedKind
                                           requestId:request.requestId
                                        sessionEpoch:currentEpoch];
#else
    uint64_t statusOpGen = [self currentOperationGeneration];
    NSString *extBundleID = [DingoHostTunnelCoordinator tunnelExtensionBundleIdentifier];
    if (![DingoHostTunnelCoordinator hasEmbeddedTunnelExtension]) {
        [self recordState:DingoIdleState(recordedError) request:request source:@"host.status"
                    epoch:currentEpoch opGen:statusOpGen revision:0];
        return [self idleStatusSnapshotWithRecordedError:recordedError
                                            recordedKind:recordedKind
                                               requestId:request.requestId
                                            sessionEpoch:currentEpoch];
    }

    NSError *loadErr = nil;
    NETunnelProviderManager *manager = [DingoHostTunnelCoordinator loadManagerForExtension:extBundleID
                                                                                   timeout:kManagerLoadTimeoutSec
                                                                                     error:&loadErr];
    if (loadErr) {
        return [self failureSnapshotForError:loadErr
                             fallbackMessage:@"Failed to read VPN status"
                                     request:request
                                      source:@"host.status"
                                       epoch:currentEpoch
                                       opGen:statusOpGen
                                      record:NO
                         includeStatusFields:YES];
    }
    if (!manager) {
        [self recordState:DingoIdleState(recordedError) request:request source:@"host.status"
                    epoch:currentEpoch opGen:statusOpGen revision:0];
        return [self idleStatusSnapshotWithRecordedError:recordedError
                                            recordedKind:recordedKind
                                               requestId:request.requestId
                                            sessionEpoch:currentEpoch];
    }

    @synchronized (self) {
        _trafficManager = manager;
    }
    NETunnelProviderSession *session = (NETunnelProviderSession *)manager.connection;
    // Snapshot the attempt before reading the status: loading preferences can take
    // seconds, and an older Disconnected must never fail a newer attempt.
    uint64_t attemptGen = 0;
    BOOL connectAttemptActive = NO;
    BOOL attemptObservedActive = NO;
    @synchronized (self) {
        attemptGen = _operationGeneration;
        connectAttemptActive = _connectAttemptActive;
        attemptObservedActive = _connectAttemptObservedActive;
    }
    NEVPNStatus status = session.status;

    if (status == NEVPNStatusConnected) {
        NSString *supersededStatus = [self staleResponseIfSupersededRequest:request
                                                                     source:@"host.status"
                                                                      epoch:&currentEpoch
                                                        includeStatusFields:YES];
        if (supersededStatus) {
            return supersededStatus;
        }
        @synchronized (self) {
            if (attemptGen == _operationGeneration) {
                _connectAttemptActive = NO;
            }
            _sawActiveSession = YES;
            _lastError = nil;
            _lastErrorKind = nil;
        }
        return [self snapshotFromConnectedSession:session
                                          request:request
                                     currentEpoch:currentEpoch
                              includeStatusFields:YES];
    }

    if (status == NEVPNStatusConnecting || status == NEVPNStatusReasserting) {
        int64_t rev = 0;
        @synchronized (self) {
            _sawActiveSession = YES;
            if (attemptGen == _operationGeneration && _connectAttemptActive) {
                _connectAttemptObservedActive = YES;
            }
            rev = _pendingRevision > 0 ? _pendingRevision : _lastRevision;
        }
        [self recordState:DingoStateConnecting request:request source:@"host.status"
                    epoch:currentEpoch opGen:statusOpGen revision:rev];
        return DingoHostSerializeSimpleSnapshotWithContext(
            request.requestId, currentEpoch, DingoStateConnecting, 0, 0, 0, nil, nil, rev, YES);
    }

    if (connectAttemptActive && attemptObservedActive &&
        (status == NEVPNStatusDisconnected || status == NEVPNStatusInvalid)) {
        return [self failedConnectAttemptSnapshotForSession:session
                                                    request:request
                                                      epoch:currentEpoch
                                                 generation:attemptGen];
    }

    if (connectAttemptActive) {
        int64_t rev = 0;
        @synchronized (self) {
            rev = _pendingRevision > 0 ? _pendingRevision : _lastRevision;
        }
        // A start request can leave NETunnelProviderSession at Disconnected until the
        // asynchronous status notification for Connecting is delivered. Keep that
        // intermediate observation inside the current attempt; the connect call bounds it.
        [self recordState:DingoStateConnecting request:request source:@"host.status"
                    epoch:currentEpoch opGen:statusOpGen revision:rev];
        return DingoHostSerializeSimpleSnapshotWithContext(
            request.requestId, currentEpoch, DingoStateConnecting, 0, 0, 0, nil, nil, rev, YES);
    }

    if (status == NEVPNStatusDisconnecting) {
        int64_t up = 0, down = 0, connAt = 0, rev = 0;
        @synchronized (self) {
            up = _lastUploaded;
            down = _lastDownloaded;
            connAt = _lastConnectedAtMs;
            rev = _lastRevision;
        }
        [self recordState:DingoStateDisconnecting request:request source:@"host.status"
                    epoch:currentEpoch opGen:statusOpGen revision:rev];
        return DingoHostSerializeSimpleSnapshotWithContext(
            request.requestId, currentEpoch, DingoStateDisconnecting, up, down, connAt, nil, nil, rev, YES);
    }

    BOOL checkUnexpectedDisconnect = NO;
    BOOL staleOp = NO;
    @synchronized (self) {
        // An attempt that started after the snapshot above also supersedes this status.
        staleOp = statusOpGen != _operationGeneration || _connectAttemptActive;
        if (!staleOp && _sawActiveSession && !_userInitiatedDisconnect) {
            checkUnexpectedDisconnect = YES;
        }
        if (!staleOp) {
            _sawActiveSession = NO;
            _lastUploaded = 0;
            _lastDownloaded = 0;
            _lastConnectedAtMs = 0;
            _lastRevision = 0;
        }
    }

    if (staleOp) {
        @synchronized (self) {
            if (_connectAttemptActive) {
                int64_t rev = _pendingRevision > 0 ? _pendingRevision : _lastRevision;
                return DingoHostSerializeSimpleSnapshotWithContext(
                    request.requestId, currentEpoch, DingoStateConnecting, 0, 0, 0, nil, nil, rev, YES);
            }
            recordedError = _lastError;
            recordedKind = _lastErrorKind;
        }
        return [self idleStatusSnapshotWithRecordedError:recordedError
                                            recordedKind:recordedKind
                                               requestId:request.requestId
                                            sessionEpoch:currentEpoch];
    }

    if (checkUnexpectedDisconnect) {
        NSError *disconnect = [DingoHostTunnelCoordinator lastDisconnectErrorForConnection:session];
        if (disconnect) {
            NSString *disconnectErr = DingoHostFormatNEError(disconnect, @"VPN tunnel disconnected");
            // Unknown codes leave `errorKind` to the Rust core.
            NSString *disconnectKind = DingoIOSErrorKindForError(disconnect);
            @synchronized (self) {
                if (statusOpGen == _operationGeneration && !_connectAttemptActive && !_userInitiatedDisconnect) {
                    _lastError = disconnectErr;
                    _lastErrorKind = disconnectKind;
                    recordedError = disconnectErr;
                    recordedKind = disconnectKind;
                }
            }
            DingoHostEmitTrace(YES,
                               @"host.status",
                               request.requestId, request.sessionEpoch, currentEpoch, statusOpGen,
                               nil, DingoStateError, DingoHostTimeoutNone, nil,
                               @"unexpectedDisconnect", 0, 0);
        }
    }

    [self recordState:DingoIdleState(recordedError) request:request source:@"host.status"
                epoch:currentEpoch opGen:statusOpGen revision:0];
    return [self idleStatusSnapshotWithRecordedError:recordedError
                                        recordedKind:recordedKind
                                           requestId:request.requestId
                                        sessionEpoch:currentEpoch];
#endif
}

#if !TARGET_OS_SIMULATOR
/// Ends a pending attempt that reached Connecting and then dropped. The disconnect
/// reason is fetched outside the lock, so commit only if the attempt is still current.
- (NSString *)failedConnectAttemptSnapshotForSession:(NETunnelProviderSession *)session
                                             request:(DingoHostRequest *)request
                                               epoch:(uint64_t)epoch
                                          generation:(uint64_t)generation {
    NSError *disconnect = [DingoHostTunnelCoordinator lastDisconnectErrorForConnection:session];
    NSString *msg = disconnect
        ? DingoHostFormatNEError(disconnect, @"VPN tunnel failed to start")
        : @"VPN tunnel failed to start. Check VPN permissions and network connectivity.";
    NSString *kind = DingoIOSErrorKindForError(disconnect);

    BOOL committed = NO;
    BOOL active = NO;
    NSString *recordedError = nil;
    NSString *recordedKind = nil;
    int64_t rev = 0;
    @synchronized (self) {
        if (generation == _operationGeneration && _connectAttemptActive) {
            committed = YES;
            _connectAttemptActive = NO;
            _sawActiveSession = NO;
            _lastError = msg;
            _lastErrorKind = kind;
            [self clearObservedCounters];
        }
        active = _connectAttemptActive;
        recordedError = _lastError;
        recordedKind = _lastErrorKind;
        rev = _pendingRevision;
    }
    if (active) {
        return DingoHostSerializeSimpleSnapshotWithContext(
            request.requestId, epoch, DingoStateConnecting, 0, 0, 0, nil, nil, rev, YES);
    }
    if (committed) {
        DingoHostEmitTrace(YES,
                           @"host.status",
                           request.requestId, request.sessionEpoch, epoch, generation,
                           nil, DingoStateError, DingoHostTimeoutNone, kind,
                           @"failed", rev, (long)disconnect.code);
    }
    [self recordState:DingoIdleState(recordedError) request:request source:@"host.status"
                epoch:epoch opGen:generation revision:0];
    return [self idleStatusSnapshotWithRecordedError:recordedError
                                        recordedKind:recordedKind
                                           requestId:request.requestId
                                        sessionEpoch:epoch];
}
#endif

- (NSString *)handleConnectLockedWithRequest:(DingoHostRequest *)request {
    uint64_t currentEpoch = 0;
    NSString *stale = [self staleResponseIfSupersededRequest:request
                                                      source:@"host.connect"
                                                       epoch:&currentEpoch
                                         includeStatusFields:NO];
    if (stale) {
        return stale;
    }

    // New local connection operation generation: invalidates any in-flight status observation.
    // Never modifies `_knownSharedSessionEpoch`.
    uint64_t opGen = 0;
    @synchronized (self) {
        _userInitiatedDisconnect = NO;
        _lastError = nil;
        _lastErrorKind = nil;
        _pendingRevision = request.revision;
        opGen = ++_operationGeneration;
        _connectAttemptActive = NO;
    }

    DingoHostEmitTrace(NO,
                       @"host.connect",
                       request.requestId, request.sessionEpoch, currentEpoch, opGen,
                       nil, DingoStateConnecting, DingoHostTimeoutNone, nil,
                       @"begin", request.revision, 0);

#if TARGET_OS_SIMULATOR
    NSString *simMsg = @"VPN tunnels are not supported on iOS Simulator. Run on a signed iOS device to connect.";
    @synchronized (self) {
        _lastError = simMsg;
        _lastErrorKind = DingoIOSErrorKindUnconfigured;
    }
    [self recordState:DingoStateError request:request source:@"host.connect"
                epoch:currentEpoch opGen:opGen revision:request.revision];
    return DingoHostSerializeErrorSnapshotWithContext(
        request.requestId, currentEpoch, simMsg, DingoIOSErrorKindUnconfigured, NO);
#else
    NSString *extBundleID = [DingoHostTunnelCoordinator tunnelExtensionBundleIdentifier];
    if (![DingoHostTunnelCoordinator hasEmbeddedTunnelExtension]) {
        NSString *msg = @"Embedded Packet Tunnel extension was not found inside the application bundle.";
        @synchronized (self) {
            _lastError = msg;
            _lastErrorKind = DingoIOSErrorKindUnconfigured;
        }
        [self recordState:DingoStateError request:request source:@"host.connect"
                    epoch:currentEpoch opGen:opGen revision:request.revision];
        DingoHostEmitTrace(YES,
                           @"host.connect",
                           request.requestId, request.sessionEpoch, currentEpoch, opGen,
                           nil, DingoStateError, DingoHostTimeoutNone, DingoIOSErrorKindUnconfigured,
                           @"failed", request.revision, 0);
        return DingoHostSerializeErrorSnapshotWithContext(
            request.requestId, currentEpoch, msg, DingoIOSErrorKindUnconfigured, NO);
    }

    NSError *loadErr = nil;
    NETunnelProviderManager *manager = [DingoHostTunnelCoordinator loadManagerForExtension:extBundleID
                                                                                   timeout:kManagerLoadTimeoutSec
                                                                                     error:&loadErr];
    if (loadErr) {
        return [self failureSnapshotForError:loadErr
                             fallbackMessage:@"Failed to load VPN configuration"
                                     request:request
                                      source:@"host.connect"
                                       epoch:currentEpoch
                                       opGen:opGen
                                      record:YES
                         includeStatusFields:NO];
    }

    if (!manager) {
        manager = [[NETunnelProviderManager alloc] init];
    } else if (((NETunnelProviderSession *)manager.connection).status == NEVPNStatusConnected &&
               manager.isEnabled) {
        NSString *supersededActive = [self staleResponseIfSupersededRequest:request
                                                                     source:@"host.connect"
                                                                      epoch:&currentEpoch
                                                        includeStatusFields:NO];
        if (supersededActive) {
            return supersededActive;
        }
        NETunnelProviderSession *activeSession = (NETunnelProviderSession *)manager.connection;
        DingoHostEmitTrace(NO,
                           @"host.connect",
                           request.requestId, request.sessionEpoch, currentEpoch, opGen,
                           nil, DingoStateConnected, DingoHostTimeoutNone, nil,
                           @"reloadActive", request.revision, 0);
        return [self sendReloadToSession:activeSession request:request currentEpoch:currentEpoch];
    }

    // A superseded account/server must never rewrite the shared VPN preferences.
    NSString *supersededBeforeSave = [self staleResponseIfSupersededRequest:request
                                                                     source:@"host.connect"
                                                                      epoch:&currentEpoch
                                                        includeStatusFields:NO];
    if (supersededBeforeSave) {
        return supersededBeforeSave;
    }

    NSError *saveErr = nil;
    if (![DingoHostTunnelCoordinator configureAndSaveManager:manager extensionID:extBundleID error:&saveErr]) {
        return [self failureSnapshotForError:saveErr
                             fallbackMessage:@"Failed to save VPN configuration"
                                     request:request
                                      source:@"host.connect"
                                       epoch:currentEpoch
                                       opGen:opGen
                                      record:YES
                         includeStatusFields:NO];
    }

    // The save can block for seconds; re-check before starting the tunnel.
    NSString *supersededBeforeStart = [self staleResponseIfSupersededRequest:request
                                                                      source:@"host.connect"
                                                                       epoch:&currentEpoch
                                                         includeStatusFields:NO];
    if (supersededBeforeStart) {
        return supersededBeforeStart;
    }

    @synchronized (self) {
        _trafficManager = manager;
    }
    NETunnelProviderSession *session = (NETunnelProviderSession *)manager.connection;
    if (session.status == NEVPNStatusConnected) {
        DingoHostEmitTrace(NO,
                           @"host.connect",
                           request.requestId, request.sessionEpoch, currentEpoch, opGen,
                           nil, DingoStateConnected, DingoHostTimeoutNone, nil,
                           @"reloadActive", request.revision, 0);
        return [self sendReloadToSession:session
                                 request:request
                            currentEpoch:currentEpoch];
    }

    if (session.status == NEVPNStatusDisconnecting) {
        [DingoHostTunnelCoordinator waitForDisconnected:session timeout:kTunnelStopWaitTimeoutSec];
    }

    NSDictionary<NSString *, NSObject *> *startOptions =
        [DingoHostTunnelCoordinator startOptionsWithYAML:request.yaml
                                                revision:request.revision
                                               expiresAt:request.expiresAt
                                               requestId:request.requestId
                                            sessionEpoch:request.sessionEpoch];

    @synchronized (self) {
        _sawActiveSession = YES;
        _connectAttemptActive = YES;
        _connectAttemptObservedActive = NO;
        _lastUploaded = 0;
        _lastDownloaded = 0;
        _lastConnectedAtMs = 0;
    }

    NSError *startErr = nil;
    BOOL started = [session startTunnelWithOptions:startOptions andReturnError:&startErr];
    if (!started || startErr) {
        @synchronized (self) {
            _connectAttemptActive = NO;
            _sawActiveSession = NO;
        }
        [self recordState:DingoStateError request:request source:@"host.connect"
                    epoch:currentEpoch opGen:opGen revision:request.revision];
        return [self failureSnapshotForError:startErr
                             fallbackMessage:@"Failed to start VPN tunnel"
                                     request:request
                                      source:@"host.connect"
                                       epoch:currentEpoch
                                       opGen:opGen
                                      record:YES
                         includeStatusFields:NO];
    }

    BOOL observedActive = NO;
    DingoConnectObservation outcome = [DingoHostTunnelCoordinator waitForConnectOutcome:session
                                                                        didObserveActive:&observedActive
                                                                                 timeout:kTunnelStartWaitTimeoutSec];

    if (outcome == DingoConnectObservationConnected) {
        @synchronized (self) {
            _connectAttemptActive = NO;
            _sawActiveSession = YES;
            _lastRevision = request.revision;
            _lastError = nil;
            _lastErrorKind = nil;
        }
        [self recordState:DingoStateConnected request:request source:@"host.connect"
                    epoch:currentEpoch opGen:opGen revision:request.revision];
        return [self snapshotFromConnectedSession:session
                                          request:request
                                     currentEpoch:currentEpoch
                              includeStatusFields:NO];
    }

    if (outcome == DingoConnectObservationActive) {
        // Still connecting: the attempt stays pending and status polls settle it.
        @synchronized (self) {
            _connectAttemptObservedActive = YES;
        }
        [self recordState:DingoStateConnecting request:request source:@"host.connect"
                    epoch:currentEpoch opGen:opGen revision:request.revision];
        return DingoHostSerializeSimpleSnapshotWithContext(
            request.requestId, currentEpoch, DingoStateConnecting, 0, 0, 0, nil, nil, request.revision, NO);
    }

    BOOL timedOutBeforeActivation = outcome == DingoConnectObservationWaiting && !observedActive;
    NSError *disconnect = !timedOutBeforeActivation
        ? [DingoHostTunnelCoordinator lastDisconnectErrorForConnection:session]
        : nil;
    NSString *msg = disconnect
        ? DingoHostFormatNEError(disconnect, @"VPN tunnel failed to start")
        : (!timedOutBeforeActivation
            ? @"VPN tunnel failed to start. Check VPN permissions and network connectivity."
            : @"VPN tunnel did not start before the connection timeout. Check VPN permissions and network connectivity.");
    // Unknown start failures are classified by the Rust core (no `errorKind` sent).
    NSString *errKind = timedOutBeforeActivation
        ? DingoIOSErrorKindNetwork
        : DingoIOSErrorKindForError(disconnect);
    @synchronized (self) {
        _connectAttemptActive = NO;
        _sawActiveSession = NO;
        _lastError = msg;
        _lastErrorKind = errKind;
    }
    [self recordState:DingoStateError request:request source:@"host.connect"
                epoch:currentEpoch opGen:opGen revision:request.revision];
    DingoHostEmitTrace(YES,
                       @"host.connect",
                       request.requestId, request.sessionEpoch, currentEpoch, opGen,
                       nil, DingoStateError,
                       timedOutBeforeActivation ? DingoHostTimeoutTunnelStart : DingoHostTimeoutNone, errKind,
                       timedOutBeforeActivation ? @"timeout" : @"failed", request.revision, 0);
    return DingoHostSerializeErrorSnapshotWithContext(
        request.requestId, currentEpoch, msg, errKind, NO);
#endif
}

- (NSString *)handleDisconnectLockedWithRequest:(DingoHostRequest *)request {
    uint64_t currentEpoch = 0;
    NSString *stale = [self staleResponseIfSupersededRequest:request
                                                      source:@"host.disconnect"
                                                       epoch:&currentEpoch
                                         includeStatusFields:NO];
    if (stale) {
        return stale;
    }

    uint64_t opGen = 0;
    @synchronized (self) {
        _userInitiatedDisconnect = YES;
        opGen = ++_operationGeneration;
        _connectAttemptActive = NO;
        _sawActiveSession = NO;
        _lastError = nil;
        _lastErrorKind = nil;
        _pendingRevision = 0;
    }

    DingoHostEmitTrace(NO,
                       @"host.disconnect",
                       request.requestId, request.sessionEpoch, currentEpoch, opGen,
                       nil, DingoStateDisconnecting, DingoHostTimeoutNone, nil,
                       @"begin", 0, 0);

#if TARGET_OS_SIMULATOR
    [self clearObservedCounters];
    [self recordState:DingoStateDisconnected request:request source:@"host.disconnect"
                epoch:currentEpoch opGen:opGen revision:0];
    return DingoHostSerializeSimpleSnapshotWithContext(
        request.requestId, currentEpoch, DingoStateDisconnected, 0, 0, 0, nil, nil, 0, NO);
#else
    NSString *extBundleID = [DingoHostTunnelCoordinator tunnelExtensionBundleIdentifier];
    if (![DingoHostTunnelCoordinator hasEmbeddedTunnelExtension]) {
        [self clearObservedCounters];
        [self recordState:DingoStateDisconnected request:request source:@"host.disconnect"
                    epoch:currentEpoch opGen:opGen revision:0];
        return DingoHostSerializeSimpleSnapshotWithContext(
            request.requestId, currentEpoch, DingoStateDisconnected, 0, 0, 0, nil, nil, 0, NO);
    }

    NSError *loadErr = nil;
    NETunnelProviderManager *manager = [DingoHostTunnelCoordinator loadManagerForExtension:extBundleID
                                                                                   timeout:kManagerLoadTimeoutSec
                                                                                     error:&loadErr];
    if (loadErr) {
        return [self failureSnapshotForError:loadErr
                             fallbackMessage:@"Failed to load VPN configuration for disconnect"
                                     request:request
                                      source:@"host.disconnect"
                                       epoch:currentEpoch
                                       opGen:opGen
                                      record:NO
                         includeStatusFields:NO];
    }
    if (!manager) {
        [self clearObservedCounters];
        [self recordState:DingoStateDisconnected request:request source:@"host.disconnect"
                    epoch:currentEpoch opGen:opGen revision:0];
        return DingoHostSerializeSimpleSnapshotWithContext(
            request.requestId, currentEpoch, DingoStateDisconnected, 0, 0, 0, nil, nil, 0, NO);
    }

    NETunnelProviderSession *session = (NETunnelProviderSession *)manager.connection;
    if (session.status != NEVPNStatusDisconnected && session.status != NEVPNStatusInvalid) {
        [session stopTunnel];
        [DingoHostTunnelCoordinator waitForDisconnected:session timeout:kTunnelStopWaitTimeoutSec];
    }

    NEVPNStatus st = session.status;
    if (st == NEVPNStatusDisconnected || st == NEVPNStatusInvalid) {
        [self clearObservedCounters];
        [self recordState:DingoStateDisconnected request:request source:@"host.disconnect"
                    epoch:currentEpoch opGen:opGen revision:0];
        return DingoHostSerializeSimpleSnapshotWithContext(
            request.requestId, currentEpoch, DingoStateDisconnected, 0, 0, 0, nil, nil, 0, NO);
    }

    NSString *stateStr = DingoHostStateStringForVPNStatus(st);
    DingoHostEmitTrace(YES,
                       @"host.disconnect",
                       request.requestId, request.sessionEpoch, currentEpoch, opGen,
                       nil, stateStr, DingoHostTimeoutTunnelStop, DingoIOSErrorKindNetwork,
                       @"timeout", 0, 0);

    int64_t up = 0, down = 0, connAt = 0, rev = 0;
    @synchronized (self) {
        up = _lastUploaded;
        down = _lastDownloaded;
        connAt = _lastConnectedAtMs;
        rev = _lastRevision;
    }
    return DingoHostSerializeSimpleSnapshotWithContext(
        request.requestId, currentEpoch, stateStr, up, down, connAt, nil, nil, rev, NO);
#endif
}

- (NSString *)handleReloadLockedWithRequest:(DingoHostRequest *)request {
    uint64_t currentEpoch = 0;
    NSString *stale = [self staleResponseIfSupersededRequest:request
                                                      source:@"host.reload"
                                                       epoch:&currentEpoch
                                         includeStatusFields:NO];
    if (stale) {
        return stale;
    }

    uint64_t opGen = [self currentOperationGeneration];
    DingoHostEmitTrace(NO,
                       @"host.reload",
                       request.requestId, request.sessionEpoch, currentEpoch, opGen,
                       nil, DingoStateConnected, DingoHostTimeoutNone, nil,
                       @"begin", request.revision, 0);

#if TARGET_OS_SIMULATOR
    return DingoHostSerializeSimpleSnapshotWithContext(request.requestId,
                                                       currentEpoch,
                                                       DingoStateDisconnected,
                                                       0,
                                                       0,
                                                       0,
                                                       @"Cannot reload: VPN tunnel is not connected.",
                                                       DingoIOSErrorKindEngine,
                                                       0,
                                                       NO);
#else
    NSString *extBundleID = [DingoHostTunnelCoordinator tunnelExtensionBundleIdentifier];
    if (![DingoHostTunnelCoordinator hasEmbeddedTunnelExtension]) {
        return DingoHostSerializeSimpleSnapshotWithContext(request.requestId,
                                                           currentEpoch,
                                                           DingoStateDisconnected,
                                                           0,
                                                           0,
                                                           0,
                                                           @"Cannot reload: VPN tunnel is not configured or connected.",
                                                           DingoIOSErrorKindUnconfigured,
                                                           0,
                                                           NO);
    }

    NSError *loadErr = nil;
    NETunnelProviderManager *manager = [DingoHostTunnelCoordinator loadManagerForExtension:extBundleID
                                                                                   timeout:kManagerLoadTimeoutSec
                                                                                     error:&loadErr];
    if (loadErr) {
        return [self failureSnapshotForError:loadErr
                             fallbackMessage:@"Failed to load VPN configuration for reload"
                                     request:request
                                      source:@"host.reload"
                                       epoch:currentEpoch
                                       opGen:opGen
                                      record:NO
                         includeStatusFields:NO];
    }
    if (!manager) {
        return DingoHostSerializeSimpleSnapshotWithContext(request.requestId,
                                                           currentEpoch,
                                                           DingoStateDisconnected,
                                                           0,
                                                           0,
                                                           0,
                                                           @"Cannot reload: VPN tunnel is not configured or connected.",
                                                           DingoIOSErrorKindUnconfigured,
                                                           0,
                                                           NO);
    }

    NETunnelProviderSession *session = (NETunnelProviderSession *)manager.connection;
    if (session.status != NEVPNStatusConnected) {
        NSString *st = DingoHostStateStringForVPNStatus(session.status);
        return DingoHostSerializeSimpleSnapshotWithContext(request.requestId,
                                                           currentEpoch,
                                                           st,
                                                           0,
                                                           0,
                                                           0,
                                                           @"Cannot reload: VPN tunnel is not connected.",
                                                           DingoIOSErrorKindEngine,
                                                           0,
                                                           NO);
    }

    NSString *supersededReload = [self staleResponseIfSupersededRequest:request
                                                                 source:@"host.reload"
                                                                  epoch:&currentEpoch
                                                    includeStatusFields:NO];
    if (supersededReload) {
        return supersededReload;
    }

    return [self sendReloadToSession:session request:request currentEpoch:currentEpoch];
#endif
}

#if !TARGET_OS_SIMULATOR
- (NSString *)sendReloadToSession:(NETunnelProviderSession *)session
                          request:(DingoHostRequest *)request
                     currentEpoch:(uint64_t)currentEpoch {
    NSDictionary *cmd = [DingoHostProviderIPC reloadCommandWithYAML:request.yaml
                                                           revision:request.revision
                                                          expiresAt:request.expiresAt
                                                          requestId:request.requestId
                                                       sessionEpoch:request.sessionEpoch];

    NSError *ipcErr = nil;
    NSDictionary *replyDict = [DingoHostProviderIPC sendJSON:cmd
                                                   toSession:session
                                                     timeout:kProviderReloadTimeoutSec
                                                       error:&ipcErr];

    return [self applyReloadProviderReply:replyDict
                                 ipcError:ipcErr
                         sessionConnected:(session.status == NEVPNStatusConnected)
                    fallbackConnectedAtMs:DingoHostUnixMsFromDate(session.connectedDate)
                                  request:request
                            sentRequestId:request.requestId
                             currentEpoch:currentEpoch];
}
#endif

@end
