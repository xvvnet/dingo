#import "DingoHost.h"
#import "DingoIPC.h"

#import <Foundation/Foundation.h>
#import <NetworkExtension/NetworkExtension.h>
#import <SystemExtensions/SystemExtensions.h>
#import <os/log.h>
#import <stdlib.h>
#import <string.h>
#import <time.h>

// Bounded timeouts so worker threads never hang indefinitely.
static const NSTimeInterval kSysExtActivationTimeoutSec = 15.0;
static const NSTimeInterval kManagerLoadTimeoutSec      = 10.0;
static const NSTimeInterval kManagerSaveTimeoutSec      = 30.0;
static const NSTimeInterval kTunnelStartWaitTimeoutSec  = 15.0;
static const NSTimeInterval kTunnelStopWaitTimeoutSec   = 8.0;
static const NSTimeInterval kProviderStatusTimeoutSec   = 3.0;
static const NSTimeInterval kProviderReloadTimeoutSec   = 15.0;
static const NSTimeInterval kDisconnectErrorTimeoutSec  = 2.0;

static const NSUInteger kMaxYAMLBytes = 16U * 1024U * 1024U; // 16 MiB safety cap

static os_log_t DingoHostLog(void) {
    static os_log_t log = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        log = os_log_create("net.xvv.dingo", "host");
    });
    return log;
}

#pragma mark - Helpers

static BOOL DingoIsJSONBoolean(id obj) {
    if (![obj isKindOfClass:[NSNumber class]]) {
        return NO;
    }
    return CFGetTypeID((__bridge CFTypeRef)obj) == CFBooleanGetTypeID();
}

static BOOL DingoExtractNonNegativeInt64(id _Nullable obj, int64_t *outValue) {
    if (![obj isKindOfClass:[NSNumber class]] || DingoIsJSONBoolean(obj)) {
        return NO;
    }
    int64_t val = [(NSNumber *)obj longLongValue];
    if (val < 0) {
        return NO;
    }
    if (outValue) {
        *outValue = val;
    }
    return YES;
}

static BOOL DingoExtractOptionalBool(id _Nullable obj, BOOL defaultVal, BOOL *outValue) {
    if (!obj || obj == [NSNull null]) {
        if (outValue) {
            *outValue = defaultVal;
        }
        return YES;
    }
    if (!DingoIsJSONBoolean(obj)) {
        return NO;
    }
    if (outValue) {
        *outValue = [(NSNumber *)obj boolValue];
    }
    return YES;
}

static BOOL DingoExtractOptionalNonNegativeInt64(id _Nullable obj, int64_t *outValue) {
    if (!obj || obj == [NSNull null]) {
        if (outValue) {
            *outValue = 0;
        }
        return YES;
    }
    return DingoExtractNonNegativeInt64(obj, outValue);
}

static BOOL DingoExtractOptionalPositiveInt64(id _Nullable obj, int64_t *outValue) {
    if (!obj || obj == [NSNull null]) {
        if (outValue) {
            *outValue = 0;
        }
        return YES;
    }
    int64_t val = 0;
    if (!DingoExtractNonNegativeInt64(obj, &val) || val <= 0) {
        return NO;
    }
    if (outValue) {
        *outValue = val;
    }
    return YES;
}

/// The engine checks the values; this only keeps other types off the provider IPC.
static BOOL DingoExtractOptionalResourceSource(id _Nullable obj, NSDictionary *_Nullable *_Nonnull out) {
    *out = nil;
    if (!obj || obj == [NSNull null]) return YES;
    if (![obj isKindOfClass:[NSDictionary class]]) return NO;
    for (id value in [(NSDictionary *)obj allValues]) {
        if (![value isKindOfClass:[NSString class]]) return NO;
    }
    *out = obj;
    return YES;
}

static int64_t DingoNowUnixSeconds(void) {
    return (int64_t)time(NULL);
}

static int64_t DingoUnixMsFromDate(NSDate *_Nullable date) {
    if (!date) {
        return 0;
    }
    double ms = [date timeIntervalSince1970] * 1000.0;
    if (ms <= 0.0) {
        return 0;
    }
    return (int64_t)llround(ms);
}

static NSString *DingoStateStringForVPNStatus(NEVPNStatus status) {
    switch (status) {
        case NEVPNStatusInvalid:
        case NEVPNStatusDisconnected:
            return DingoStateDisconnected;
        case NEVPNStatusConnecting:
        case NEVPNStatusReasserting:
            return DingoStateConnecting;
        case NEVPNStatusConnected:
            return DingoStateConnected;
        case NEVPNStatusDisconnecting:
            return DingoStateDisconnecting;
    }
    return DingoStateDisconnected;
}

static NSString *DingoFormatSysExtError(NSError *error) {
    if (!error) {
        return @"System extension activation failed";
    }
    if ([error.domain isEqualToString:OSSystemExtensionErrorDomain]) {
        switch ((OSSystemExtensionErrorCode)error.code) {
            case OSSystemExtensionErrorUnsupportedParentBundleLocation:
                return @"Dingo must be moved to /Applications before activating the network extension.";
            case OSSystemExtensionErrorMissingEntitlement:
                return @"App is missing the macOS System Extension entitlement (sign with Developer ID and provisioning profile).";
            case OSSystemExtensionErrorExtensionNotFound:
                return @"Embedded Dingo network extension was not found inside the application bundle.";
            case OSSystemExtensionErrorExtensionMissingIdentifier:
                return @"Embedded network extension is missing its bundle identifier.";
            case OSSystemExtensionErrorDuplicateExtensionIdentifer:
                return @"Duplicate network extension bundle identifier detected.";
            case OSSystemExtensionErrorUnknownExtensionCategory:
                return @"Unknown system extension category in bundle Info.plist.";
            case OSSystemExtensionErrorCodeSignatureInvalid:
                return @"Network extension code signature is invalid.";
            case OSSystemExtensionErrorValidationFailed:
                return @"Network extension failed macOS validation.";
            case OSSystemExtensionErrorForbiddenBySystemPolicy:
                return @"Network extension activation is forbidden by macOS system policy.";
            case OSSystemExtensionErrorRequestCanceled:
                return @"System extension activation was cancelled.";
            case OSSystemExtensionErrorRequestSuperseded:
                return @"System extension activation was superseded by a newer request.";
            case OSSystemExtensionErrorAuthorizationRequired:
                return @"Administrator authorization is required to activate the network extension.";
            case OSSystemExtensionErrorUnknown:
            default:
                break;
        }
    }
    NSString *desc = error.localizedDescription;
    if (desc.length > 0) {
        return [NSString stringWithFormat:@"System extension error (%@:%ld): %@",
                error.domain, (long)error.code, desc];
    }
    return [NSString stringWithFormat:@"System extension error (%@:%ld)",
            error.domain, (long)error.code];
}

static NSString *DingoFormatNEError(NSError *error, NSString *context) {
    if (!error) {
        return [NSString stringWithFormat:@"%@ failed", context];
    }
    if ([error.domain isEqualToString:NEVPNErrorDomain]) {
        switch ((NEVPNError)error.code) {
            case NEVPNErrorConfigurationInvalid:
                return [NSString stringWithFormat:@"%@: VPN configuration is invalid", context];
            case NEVPNErrorConfigurationDisabled:
                return [NSString stringWithFormat:@"%@: VPN configuration is disabled", context];
            case NEVPNErrorConnectionFailed:
                return [NSString stringWithFormat:@"%@: VPN connection failed", context];
            case NEVPNErrorConfigurationStale:
                return [NSString stringWithFormat:@"%@: VPN configuration is stale", context];
            case NEVPNErrorConfigurationReadWriteFailed:
                return [NSString stringWithFormat:@"%@: VPN configuration permission denied or unavailable (%@)",
                        context, error.localizedDescription ?: @"read/write failed"];
            case NEVPNErrorConfigurationUnknown:
            default:
                break;
        }
    }
    NSString *desc = error.localizedDescription;
    if (desc.length > 0) {
        return [NSString stringWithFormat:@"%@: %@", context, desc];
    }
    return [NSString stringWithFormat:@"%@ (%@:%ld)", context, error.domain, (long)error.code];
}

static NSString *DingoSerializeStatusSnapshot(NSString *state,
                                              int64_t uploaded,
                                              int64_t downloaded,
                                              int64_t connectedAtMs,
                                              NSString *_Nullable errorMsg,
                                              int64_t revision,
                                              NSArray *_Nullable connections,
                                              int64_t activeTcp,
                                              NSArray *_Nullable flows,
                                              BOOL partial) {
    NSString *safeState = state ?: DingoStateError;
    if (![safeState isEqualToString:DingoStateDisconnected] &&
        ![safeState isEqualToString:DingoStateConnecting] &&
        ![safeState isEqualToString:DingoStateConnected] &&
        ![safeState isEqualToString:DingoStateDisconnecting] &&
        ![safeState isEqualToString:DingoStateError]) {
        safeState = DingoStateError;
    }

    int64_t safeUp = uploaded > 0 ? uploaded : 0;
    int64_t safeDown = downloaded > 0 ? downloaded : 0;
    int64_t safeRev = revision > 0 ? revision : 0;
    int64_t safeActiveTcp = activeTcp > 0 ? activeTcp : 0;
    BOOL includeStatusExtras = (connections != nil || flows != nil);

    NSMutableDictionary *payload = [@{
        DingoIPCFieldState: safeState,
        DingoIPCFieldUploaded: @(safeUp),
        DingoIPCFieldDownloaded: @(safeDown),
        DingoIPCFieldConnectedAt: (connectedAtMs > 0) ? @(connectedAtMs) : [NSNull null],
        DingoIPCFieldError: (errorMsg.length > 0) ? errorMsg : [NSNull null],
        DingoIPCFieldRevision: @(safeRev),
    } mutableCopy];
    if (includeStatusExtras) {
        payload[DingoIPCFieldConnections] = connections ?: @[];
        payload[DingoIPCFieldActiveTcp] = @(safeActiveTcp);
        payload[DingoIPCFieldFlows] = flows ?: @[];
        payload[DingoIPCFieldPartial] = @(partial);
    }

    NSError *jsonErr = nil;
    NSData *data = [NSJSONSerialization dataWithJSONObject:payload options:0 error:&jsonErr];
    if (!data || jsonErr) {
        return includeStatusExtras
            ? @"{\"state\":\"error\",\"uploaded\":0,\"downloaded\":0,\"connectedAt\":null,\"error\":\"JSON serialization failed\",\"revision\":0,\"connections\":[],\"activeTcp\":0,\"flows\":[],\"partial\":false}"
            : @"{\"state\":\"error\",\"uploaded\":0,\"downloaded\":0,\"connectedAt\":null,\"error\":\"JSON serialization failed\",\"revision\":0}";
    }
    NSString *str = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
    if (str) {
        return str;
    }
    return includeStatusExtras
        ? @"{\"state\":\"error\",\"uploaded\":0,\"downloaded\":0,\"connectedAt\":null,\"error\":\"UTF-8 encoding failed\",\"revision\":0,\"connections\":[],\"activeTcp\":0,\"flows\":[],\"partial\":false}"
        : @"{\"state\":\"error\",\"uploaded\":0,\"downloaded\":0,\"connectedAt\":null,\"error\":\"UTF-8 encoding failed\",\"revision\":0}";
}

static NSString *DingoSerializeSnapshotWithConnections(NSString *state,
                                                       int64_t uploaded,
                                                       int64_t downloaded,
                                                       int64_t connectedAtMs,
                                                       NSString *_Nullable errorMsg,
                                                       int64_t revision,
                                                       NSArray *_Nullable connections) {
    return DingoSerializeStatusSnapshot(state,
                                        uploaded,
                                        downloaded,
                                        connectedAtMs,
                                        errorMsg,
                                        revision,
                                        connections,
                                        0,
                                        connections != nil ? @[] : nil,
                                        NO);
}

static NSString *DingoSerializeSnapshot(NSString *state,
                                        int64_t uploaded,
                                        int64_t downloaded,
                                        int64_t connectedAtMs,
                                        NSString *_Nullable errorMsg,
                                        int64_t revision) {
    return DingoSerializeSnapshotWithConnections(state, uploaded, downloaded, connectedAtMs, errorMsg, revision, nil);
}

#pragma mark - Async Result Box

@interface DingoAsyncBox : NSObject
@property (nonatomic, strong, nullable) id value;
@property (nonatomic, strong, nullable) NSError *error;
@property (nonatomic, assign) BOOL finished;
@property (nonatomic, readonly) dispatch_semaphore_t semaphore;
@end

@implementation DingoAsyncBox
- (instancetype)init {
    self = [super init];
    if (self) {
        _semaphore = dispatch_semaphore_create(0);
    }
    return self;
}

- (void)completeWithValue:(nullable id)value error:(nullable NSError *)error {
    @synchronized (self) {
        if (_finished) {
            return;
        }
        _value = value;
        _error = error;
        _finished = YES;
    }
    dispatch_semaphore_signal(_semaphore);
}

- (BOOL)waitWithTimeout:(NSTimeInterval)seconds {
    dispatch_time_t deadline = dispatch_time(DISPATCH_TIME_NOW, (int64_t)(seconds * (double)NSEC_PER_SEC));
    return dispatch_semaphore_wait(_semaphore, deadline) == 0;
}
@end

#pragma mark - System Extension Activation Delegate

typedef NS_ENUM(NSInteger, DingoSysExtOutcome) {
    DingoSysExtOutcomePending = 0,
    DingoSysExtOutcomeCompleted,
    DingoSysExtOutcomeNeedsApproval,
    DingoSysExtOutcomeNeedsReboot,
    DingoSysExtOutcomeFailed,
};

@interface DingoSysExtActivation : NSObject <OSSystemExtensionRequestDelegate>
@property (nonatomic, strong) OSSystemExtensionRequest *request;
@property (nonatomic, assign) DingoSysExtOutcome outcome;
@property (nonatomic, strong, nullable) NSError *error;
@property (nonatomic, copy, nullable) void (^onDeferredResolution)(DingoSysExtActivation *activation, DingoSysExtOutcome finalOutcome, NSError *_Nullable error);
- (DingoSysExtOutcome)waitWithTimeout:(NSTimeInterval)seconds errorOut:(NSError *_Nullable *_Nullable)errorOut;
@end

@implementation DingoSysExtActivation {
    dispatch_semaphore_t _sem;
    BOOL _signalled;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        _sem = dispatch_semaphore_create(0);
        _outcome = DingoSysExtOutcomePending;
        _signalled = NO;
    }
    return self;
}

- (void)signalInitialOutcome:(DingoSysExtOutcome)outcome error:(nullable NSError *)error {
    BOOL shouldSignal = NO;
    void (^deferredBlock)(DingoSysExtActivation *, DingoSysExtOutcome, NSError *) = nil;

    @synchronized (self) {
        _outcome = outcome;
        _error = error;
        if (!_signalled) {
            _signalled = YES;
            shouldSignal = YES;
        } else {
            deferredBlock = self.onDeferredResolution;
        }
    }

    if (shouldSignal) {
        dispatch_semaphore_signal(_sem);
    } else if (deferredBlock) {
        deferredBlock(self, outcome, error);
    }
}

- (DingoSysExtOutcome)waitWithTimeout:(NSTimeInterval)seconds errorOut:(NSError *_Nullable *_Nullable)errorOut {
    dispatch_time_t deadline = dispatch_time(DISPATCH_TIME_NOW, (int64_t)(seconds * (double)NSEC_PER_SEC));
    long rc = dispatch_semaphore_wait(_sem, deadline);
    @synchronized (self) {
        if (rc != 0 && !_signalled) {
            _signalled = YES;
            if (errorOut) {
                *errorOut = [NSError errorWithDomain:DingoHostErrorDomain
                                                code:1001
                                            userInfo:@{NSLocalizedDescriptionKey: @"Timed out waiting for macOS System Extension activation."}];
            }
            return DingoSysExtOutcomeFailed;
        }
        if (errorOut) {
            *errorOut = _error;
        }
        return _outcome;
    }
}

- (OSSystemExtensionReplacementAction)request:(OSSystemExtensionRequest *)request
                  actionForReplacingExtension:(OSSystemExtensionProperties *)existing
                                withExtension:(OSSystemExtensionProperties *)ext {
    (void)request;
    os_log_info(DingoHostLog(),
                "Replacing system extension %{public}@ (%{public}@/%{public}@ -> %{public}@/%{public}@)",
                ext.bundleIdentifier,
                existing.bundleShortVersion,
                existing.bundleVersion,
                ext.bundleShortVersion,
                ext.bundleVersion);
    return OSSystemExtensionReplacementActionReplace;
}

- (void)requestNeedsUserApproval:(OSSystemExtensionRequest *)request {
    os_log_info(DingoHostLog(), "System extension %{public}@ requires user approval", request.identifier);
    NSError *err = [NSError errorWithDomain:DingoHostErrorDomain
                                       code:1002
                                   userInfo:@{
        NSLocalizedDescriptionKey: @"System extension approval required: open System Settings -> General -> Login Items & Extensions (or Privacy & Security) to allow Dingo, then retry connecting."
    }];
    [self signalInitialOutcome:DingoSysExtOutcomeNeedsApproval error:err];
}

- (void)request:(OSSystemExtensionRequest *)request didFinishWithResult:(OSSystemExtensionRequestResult)result {
    os_log_info(DingoHostLog(), "System extension %{public}@ finished with result=%ld", request.identifier, (long)result);
    if (result == OSSystemExtensionRequestWillCompleteAfterReboot) {
        NSError *err = [NSError errorWithDomain:DingoHostErrorDomain
                                           code:1003
                                       userInfo:@{
            NSLocalizedDescriptionKey: @"System extension update requires restarting your Mac before connecting."
        }];
        [self signalInitialOutcome:DingoSysExtOutcomeNeedsReboot error:err];
    } else {
        [self signalInitialOutcome:DingoSysExtOutcomeCompleted error:nil];
    }
}

- (void)request:(OSSystemExtensionRequest *)request didFailWithError:(NSError *)error {
    os_log_error(DingoHostLog(), "System extension %{public}@ failed: %{public}@", request.identifier, error);
    [self signalInitialOutcome:DingoSysExtOutcomeFailed error:error];
}

@end

#pragma mark - Host Bridge Controller

@interface DingoHostController : NSObject
+ (instancetype)sharedController;
- (NSString *)handleRequestJSON:(NSString *)jsonString;
@end

@implementation DingoHostController {
    dispatch_queue_t _mutationQueue;
    // Only the read-only sampler uses this manager. Full status always reloads preferences.
    NETunnelProviderManager *_trafficManager;
    dispatch_queue_t _sysextQueue;

    // Synchronized via @synchronized(self)
    DingoSysExtActivation *_activeSysExtActivation;
    BOOL _approvalPending;
    BOOL _rebootRequired;
    BOOL _userInitiatedDisconnect;
    BOOL _sawActiveSession;
    NSString *_lastError;
    int64_t _lastUploaded;
    int64_t _lastDownloaded;
    int64_t _lastConnectedAtMs;
    int64_t _lastRevision;
    int64_t _pendingRevision;
}

+ (instancetype)sharedController {
    static DingoHostController *shared = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        shared = [[DingoHostController alloc] init];
    });
    return shared;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        _mutationQueue = dispatch_queue_create("net.xvv.dingo.host.mutation", DISPATCH_QUEUE_SERIAL);
        _sysextQueue = dispatch_queue_create("net.xvv.dingo.host.sysext", DISPATCH_QUEUE_SERIAL);
    }
    return self;
}

#pragma mark - Bundle / Environment Inspection

- (NSString *)tunnelExtensionBundleIdentifier {
    const char *envOverride = getenv("DINGO_TUNNEL_BUNDLE_ID");
    if (envOverride && envOverride[0] != '\0') {
        NSString *s = [NSString stringWithUTF8String:envOverride];
        if (s.length > 0) {
            return s;
        }
    }

    NSBundle *mainBundle = [NSBundle mainBundle];
    NSString *explicitID = mainBundle.infoDictionary[DingoInfoPlistTunnelBundleIDKey];
    if ([explicitID isKindOfClass:[NSString class]] && explicitID.length > 0) {
        return explicitID;
    }

    NSString *appID = mainBundle.bundleIdentifier;
    if ([appID isKindOfClass:[NSString class]] && appID.length > 0) {
        if ([appID hasSuffix:DingoTunnelBundleSuffix]) {
            return appID;
        }
        return [appID stringByAppendingString:DingoTunnelBundleSuffix];
    }

    return DingoDefaultTunnelBundleID;
}

- (NSString *)embeddedSystemExtensionPathForIdentifier:(NSString *)extBundleID {
    NSString *bundlePath = [NSBundle mainBundle].bundlePath ?: @"";
    NSString *sysExtName = [extBundleID stringByAppendingString:@".systemextension"];
    return [[bundlePath stringByAppendingPathComponent:@"Contents/Library/SystemExtensions"]
            stringByAppendingPathComponent:sysExtName];
}

- (BOOL)hasEmbeddedSystemExtensionForIdentifier:(NSString *)extBundleID {
    NSString *bundlePath = [NSBundle mainBundle].bundlePath ?: @"";
    if (![bundlePath hasSuffix:@".app"]) {
        return NO;
    }
    NSString *sysExtPath = [self embeddedSystemExtensionPathForIdentifier:extBundleID];
    BOOL isDir = NO;
    return [[NSFileManager defaultManager] fileExistsAtPath:sysExtPath isDirectory:&isDir] && isDir;
}

#pragma mark - Entry Point

- (NSString *)handleRequestJSON:(NSString *)jsonString {
    NSData *data = [jsonString dataUsingEncoding:NSUTF8StringEncoding];
    if (!data || data.length == 0) {
        return DingoSerializeSnapshot(DingoStateError, 0, 0, 0, @"Empty request JSON", 0);
    }

    NSError *parseErr = nil;
    id parsed = [NSJSONSerialization JSONObjectWithData:data options:0 error:&parseErr];
    if (![parsed isKindOfClass:[NSDictionary class]]) {
        NSString *msg = parseErr.localizedDescription ?: @"Request must be a JSON object";
        return DingoSerializeSnapshot(DingoStateError, 0, 0, 0,
                                      [NSString stringWithFormat:@"Invalid request JSON: %@", msg], 0);
    }

    NSDictionary *req = (NSDictionary *)parsed;
    id actionObj = req[DingoIPCFieldAction];
    if (![actionObj isKindOfClass:[NSString class]] || [(NSString *)actionObj length] == 0) {
        return DingoSerializeSnapshot(DingoStateError, 0, 0, 0, @"Missing or invalid 'action' field", 0);
    }
    NSString *action = (NSString *)actionObj;

    if ([NSThread isMainThread]) {
        return DingoSerializeSnapshot(DingoStateError, 0, 0, 0,
                                      @"dingo_host_request must be called on a background worker thread, not the main thread",
                                      0);
    }

    if ([action isEqualToString:DingoIPCCommandTraffic]) {
        NETunnelProviderSession *session;
        @synchronized (self) {
            session = (NETunnelProviderSession *)_trafficManager.connection;
        }
        if (session.status != NEVPNStatusConnected) return DingoTrafficReplyJSON(nil);
        NSDictionary *reply = [self sendProviderJSON:@{DingoIPCCommandKey: DingoIPCCommandTraffic}
                                          toSession:session timeout:0.45 error:NULL];
        return DingoTrafficReplyJSON(reply);
    }

    // Not on the mutation queue: a probe may take DingoProbeTimeoutSec.
    if ([action isEqualToString:DingoIPCCommandProbe]) {
        NSDictionary *probe = req[DingoIPCFieldProbe];
        if (![probe isKindOfClass:[NSDictionary class]]) return DingoProbeReplyJSON(nil, @"failed");
        NETunnelProviderSession *session;
        @synchronized (self) {
            session = (NETunnelProviderSession *)_trafficManager.connection;
        }
        if (session.status != NEVPNStatusConnected) return DingoProbeReplyJSON(nil, @"inactive");
        NSDictionary *reply = [self sendProviderJSON:@{DingoIPCCommandKey: DingoIPCCommandProbe,
                                                       DingoIPCFieldProbe: probe}
                                          toSession:session timeout:DingoProbeTimeoutSec error:NULL];
        return DingoProbeReplyJSON(reply, @"timeout");
    }

    if ([action isEqualToString:@"status"]) {
        BOOL diagnostics = NO;
        if (!DingoExtractOptionalBool(req[DingoIPCFieldDiagnostics], NO, &diagnostics)) {
            return DingoSerializeSnapshotWithConnections(DingoStateError, 0, 0, 0,
                                                         @"'status' field 'diagnostics' must be a boolean",
                                                         0, @[]);
        }
        int64_t revision = 0;
        if (!DingoExtractOptionalNonNegativeInt64(req[DingoIPCFieldRevision], &revision)) {
            return DingoSerializeSnapshotWithConnections(DingoStateError, 0, 0, 0,
                                                         @"'status' field 'revision' must be a non-negative integer",
                                                         0, @[]);
        }
        int64_t expiresAt = 0;
        if (!DingoExtractOptionalPositiveInt64(req[DingoIPCFieldExpiresAt], &expiresAt)) {
            return DingoSerializeSnapshotWithConnections(DingoStateError, 0, 0, 0,
                                                         @"'status' field 'expiresAt' must be a positive integer",
                                                         0, @[]);
        }
        NSDictionary *resourceSource = nil;
        if (!DingoExtractOptionalResourceSource(req[DingoIPCFieldResourceSource], &resourceSource)) {
            return DingoSerializeSnapshotWithConnections(DingoStateError, 0, 0, 0,
                                                         @"'status' field 'resourceSource' is invalid",
                                                         0, @[]);
        }
        return [self handleStatusWithDiagnostics:diagnostics
                                        revision:revision
                                       expiresAt:expiresAt
                                  resourceSource:resourceSource];
    }

    if ([action isEqualToString:@"disconnect"]) {
        __block NSString *result = nil;
        dispatch_sync(_mutationQueue, ^{
            result = [self handleDisconnectLocked];
        });
        return result;
    }

    if ([action isEqualToString:@"connect"] || [action isEqualToString:@"reload"]) {
        id yamlObj = req[DingoIPCFieldYAML];
        if (![yamlObj isKindOfClass:[NSString class]] || [(NSString *)yamlObj length] == 0) {
            return DingoSerializeSnapshot(DingoStateError, 0, 0, 0,
                                          [NSString stringWithFormat:@"'%@' requires a non-empty string 'yaml' field", action],
                                          0);
        }
        NSString *yaml = (NSString *)yamlObj;
        NSUInteger yamlBytes = [yaml lengthOfBytesUsingEncoding:NSUTF8StringEncoding];
        if (yamlBytes == 0 || yamlBytes > kMaxYAMLBytes) {
            return DingoSerializeSnapshot(DingoStateError, 0, 0, 0,
                                          @"Configuration YAML size is invalid", 0);
        }

        int64_t revision = 0;
        if (!DingoExtractNonNegativeInt64(req[DingoIPCFieldRevision], &revision) || revision <= 0) {
            return DingoSerializeSnapshot(DingoStateError, 0, 0, 0,
                                          [NSString stringWithFormat:@"'%@' requires a positive integer 'revision' field", action],
                                          0);
        }

        BOOL diagnostics = NO;
        if (!DingoExtractOptionalBool(req[DingoIPCFieldDiagnostics], NO, &diagnostics)) {
            return DingoSerializeSnapshot(DingoStateError, 0, 0, 0,
                                          [NSString stringWithFormat:@"'%@' field 'diagnostics' must be a boolean", action],
                                          0);
        }

        int64_t expiresAt = 0;
        if (!DingoExtractOptionalPositiveInt64(req[DingoIPCFieldExpiresAt], &expiresAt)) {
            return DingoSerializeSnapshot(DingoStateError, 0, 0, 0,
                                          [NSString stringWithFormat:@"'%@' field 'expiresAt' must be a positive integer", action],
                                          0);
        }

        NSDictionary *resourceSource = nil;
        if (!DingoExtractOptionalResourceSource(req[DingoIPCFieldResourceSource], &resourceSource)) {
            return DingoSerializeSnapshot(DingoStateError, 0, 0, 0,
                                          [NSString stringWithFormat:@"'%@' field 'resourceSource' is invalid", action],
                                          0);
        }

        if ([action isEqualToString:@"connect"] && expiresAt > 0 && expiresAt <= DingoNowUnixSeconds()) {
            return DingoSerializeSnapshot(DingoStateError, 0, 0, 0,
                                          @"VPN configuration has expired.", 0);
        }

        __block NSString *result = nil;
        dispatch_sync(_mutationQueue, ^{
            if ([action isEqualToString:@"connect"]) {
                result = [self handleConnectLockedWithYAML:yaml
                                                  revision:revision
                                               diagnostics:diagnostics
                                                 expiresAt:expiresAt
                                            resourceSource:resourceSource];
            } else {
                result = [self handleReloadLockedWithYAML:yaml
                                                 revision:revision
                                              diagnostics:diagnostics
                                                expiresAt:expiresAt
                                           resourceSource:resourceSource];
            }
        });
        return result;
    }

    return DingoSerializeSnapshot(DingoStateError, 0, 0, 0,
                                  [NSString stringWithFormat:@"Unknown action '%@'", action], 0);
}

#pragma mark - NetworkExtension Helpers

- (nullable NETunnelProviderManager *)loadManagerForExtension:(NSString *)extBundleID
                                                      timeout:(NSTimeInterval)timeout
                                                        error:(NSError *_Nullable *_Nullable)errorOut {
    DingoAsyncBox *box = [[DingoAsyncBox alloc] init];
    [NETunnelProviderManager loadAllFromPreferencesWithCompletionHandler:^(NSArray<NETunnelProviderManager *> *managers, NSError *error) {
        [box completeWithValue:managers error:error];
    }];

    if (![box waitWithTimeout:timeout]) {
        if (errorOut) {
            *errorOut = [NSError errorWithDomain:DingoHostErrorDomain
                                            code:1010
                                        userInfo:@{NSLocalizedDescriptionKey: @"Timed out loading VPN preferences from macOS."}];
        }
        return nil;
    }

    if (box.error) {
        if (errorOut) {
            *errorOut = box.error;
        }
        return nil;
    }

    NSArray<NETunnelProviderManager *> *managers = (NSArray<NETunnelProviderManager *> *)box.value;
    for (NETunnelProviderManager *mgr in managers) {
        NEVPNProtocol *proto = mgr.protocolConfiguration;
        if ([proto isKindOfClass:[NETunnelProviderProtocol class]]) {
            NETunnelProviderProtocol *tp = (NETunnelProviderProtocol *)proto;
            if ([tp.providerBundleIdentifier isEqualToString:extBundleID]) {
                return mgr;
            }
        }
    }
    return nil;
}

- (BOOL)configureAndSaveManager:(NETunnelProviderManager *)manager
                    extensionID:(NSString *)extBundleID
                          error:(NSError *_Nullable *_Nullable)errorOut {
    for (int attempt = 0; attempt < 2; attempt++) {
        NETunnelProviderProtocol *proto = nil;
        if ([manager.protocolConfiguration isKindOfClass:[NETunnelProviderProtocol class]]) {
            proto = (NETunnelProviderProtocol *)manager.protocolConfiguration;
        } else {
            proto = [[NETunnelProviderProtocol alloc] init];
        }

        proto.providerBundleIdentifier = extBundleID;
        proto.serverAddress = DingoTunnelRemoteServerAddress;
        proto.disconnectOnSleep = NO;
        // Never persist YAML or credentials in NEVPNPreferences; only store schema version.
        proto.providerConfiguration = @{
            DingoProtocolConfigVersionKey: @(1),
        };

        manager.protocolConfiguration = proto;
        manager.localizedDescription = DingoVPNLocalizedDescription;
        manager.enabled = YES;

        DingoAsyncBox *saveBox = [[DingoAsyncBox alloc] init];
        [manager saveToPreferencesWithCompletionHandler:^(NSError *saveErr) {
            [saveBox completeWithValue:@(saveErr == nil) error:saveErr];
        }];

        if (![saveBox waitWithTimeout:kManagerSaveTimeoutSec]) {
            if (errorOut) {
                *errorOut = [NSError errorWithDomain:DingoHostErrorDomain
                                                code:1011
                                            userInfo:@{NSLocalizedDescriptionKey: @"Timed out waiting to save VPN configuration (check macOS permission dialog)."}];
            }
            return NO;
        }

        if (saveBox.error) {
            if (attempt == 0 &&
                [saveBox.error.domain isEqualToString:NEVPNErrorDomain] &&
                saveBox.error.code == NEVPNErrorConfigurationStale) {
                os_log_info(DingoHostLog(), "VPN configuration stale; reloading and retrying save");
                DingoAsyncBox *reloadBox = [[DingoAsyncBox alloc] init];
                [manager loadFromPreferencesWithCompletionHandler:^(NSError *reloadErr) {
                    [reloadBox completeWithValue:@(reloadErr == nil) error:reloadErr];
                }];
                [reloadBox waitWithTimeout:kManagerLoadTimeoutSec];
                continue;
            }
            if (errorOut) {
                *errorOut = saveBox.error;
            }
            return NO;
        }

        // Apple NetworkExtension requirement: reload from preferences after saving
        // before calling startTunnelWithOptions:, otherwise start fails with ConfigurationInvalid.
        DingoAsyncBox *postLoadBox = [[DingoAsyncBox alloc] init];
        [manager loadFromPreferencesWithCompletionHandler:^(NSError *loadErr) {
            [postLoadBox completeWithValue:@(loadErr == nil) error:loadErr];
        }];
        if (![postLoadBox waitWithTimeout:kManagerLoadTimeoutSec]) {
            if (errorOut) {
                *errorOut = [NSError errorWithDomain:DingoHostErrorDomain
                                                code:1012
                                            userInfo:@{NSLocalizedDescriptionKey: @"Timed out reloading VPN configuration after save."}];
            }
            return NO;
        }
        if (postLoadBox.error) {
            if (errorOut) {
                *errorOut = postLoadBox.error;
            }
            return NO;
        }
        return YES;
    }

    return NO;
}

- (nullable NSDictionary *)sendProviderJSON:(NSDictionary *)payload
                                  toSession:(NETunnelProviderSession *)session
                                    timeout:(NSTimeInterval)timeout
                                      error:(NSError *_Nullable *_Nullable)errorOut {
    NSError *jsonErr = nil;
    NSData *reqData = [NSJSONSerialization dataWithJSONObject:payload options:0 error:&jsonErr];
    if (!reqData || jsonErr) {
        if (errorOut) {
            *errorOut = jsonErr ?: [NSError errorWithDomain:DingoHostErrorDomain
                                                       code:1020
                                                   userInfo:@{NSLocalizedDescriptionKey: @"Failed to encode provider IPC message"}];
        }
        return nil;
    }

    DingoAsyncBox *box = [[DingoAsyncBox alloc] init];
    NSError *sendErr = nil;
    BOOL queued = [session sendProviderMessage:reqData
                                   returnError:&sendErr
                               responseHandler:^(NSData *responseData) {
        [box completeWithValue:responseData error:nil];
    }];

    if (!queued || sendErr) {
        if (errorOut) {
            *errorOut = sendErr ?: [NSError errorWithDomain:DingoHostErrorDomain
                                                       code:1021
                                                   userInfo:@{NSLocalizedDescriptionKey: @"Failed to send IPC message to tunnel extension"}];
        }
        return nil;
    }

    if (![box waitWithTimeout:timeout]) {
        if (errorOut) {
            *errorOut = [NSError errorWithDomain:DingoHostErrorDomain
                                            code:1022
                                        userInfo:@{NSLocalizedDescriptionKey: @"Timed out waiting for tunnel extension response"}];
        }
        return nil;
    }

    NSData *respData = (NSData *)box.value;
    if (![respData isKindOfClass:[NSData class]] || respData.length == 0) {
        if (errorOut) {
            *errorOut = [NSError errorWithDomain:DingoHostErrorDomain
                                            code:1023
                                        userInfo:@{NSLocalizedDescriptionKey: @"Empty response from tunnel extension"}];
        }
        return nil;
    }

    NSError *respErr = nil;
    id parsed = [NSJSONSerialization JSONObjectWithData:respData options:0 error:&respErr];
    if (![parsed isKindOfClass:[NSDictionary class]]) {
        if (errorOut) {
            *errorOut = respErr ?: [NSError errorWithDomain:DingoHostErrorDomain
                                                       code:1024
                                                   userInfo:@{NSLocalizedDescriptionKey: @"Malformed JSON response from tunnel extension"}];
        }
        return nil;
    }

    return (NSDictionary *)parsed;
}

- (nullable NSString *)fetchLastDisconnectErrorStringForConnection:(NEVPNConnection *)connection {
    if (@available(macOS 13.0, *)) {
        DingoAsyncBox *box = [[DingoAsyncBox alloc] init];
        [connection fetchLastDisconnectErrorWithCompletionHandler:^(NSError *_Nullable error) {
            [box completeWithValue:error error:nil];
        }];
        if (![box waitWithTimeout:kDisconnectErrorTimeoutSec]) {
            return nil;
        }
        NSError *err = (NSError *)box.value;
        if (![err isKindOfClass:[NSError class]]) {
            return nil;
        }
        NSString *desc = err.localizedDescription;
        if (desc.length > 0) {
            return desc;
        }
        return [NSString stringWithFormat:@"Tunnel disconnected (%@:%ld)", err.domain, (long)err.code];
    }
    return nil;
}

- (BOOL)activateSystemExtensionWithIdentifier:(NSString *)extBundleID
                                     errorOut:(NSString *_Nullable *_Nullable)errorOut {
    if (![self hasEmbeddedSystemExtensionForIdentifier:extBundleID]) {
        NSString *msg = [NSString stringWithFormat:
            @"System extension '%@.systemextension' is not embedded in this app bundle. Package with scripts/package-macos.sh and run from /Applications.",
            extBundleID];
        @synchronized (self) {
            _lastError = msg;
        }
        if (errorOut) *errorOut = msg;
        return NO;
    }

    DingoSysExtActivation *activation = [[DingoSysExtActivation alloc] init];
    OSSystemExtensionRequest *req =
        [OSSystemExtensionRequest activationRequestForExtension:extBundleID queue:_sysextQueue];
    req.delegate = activation;
    activation.request = req;

    __weak typeof(self) weakSelf = self;
    activation.onDeferredResolution = ^(DingoSysExtActivation *act, DingoSysExtOutcome finalOutcome, NSError *err) {
        __strong typeof(weakSelf) strongSelf = weakSelf;
        if (!strongSelf) return;
        @synchronized (strongSelf) {
            // Ignore callbacks from superseded requests.
            if (strongSelf->_activeSysExtActivation != act) {
                return;
            }
            if (finalOutcome == DingoSysExtOutcomeCompleted) {
                strongSelf->_approvalPending = NO;
                strongSelf->_rebootRequired = NO;
                strongSelf->_lastError = nil;
                os_log_info(DingoHostLog(), "Deferred system extension approval completed");
            } else if (finalOutcome == DingoSysExtOutcomeNeedsReboot) {
                strongSelf->_approvalPending = NO;
                strongSelf->_rebootRequired = YES;
                strongSelf->_lastError = err.localizedDescription
                    ?: @"System extension update requires restarting your Mac.";
            } else if (finalOutcome == DingoSysExtOutcomeFailed) {
                strongSelf->_approvalPending = NO;
                if ([err.domain isEqualToString:OSSystemExtensionErrorDomain] &&
                    err.code == OSSystemExtensionErrorRequestSuperseded) {
                    return;
                }
                strongSelf->_lastError = DingoFormatSysExtError(err);
            }
        }
    };

    @synchronized (self) {
        _activeSysExtActivation = activation;
        _approvalPending = NO;
        _rebootRequired = NO;
    }

    os_log_info(DingoHostLog(), "Submitting system extension activation for %{public}@", extBundleID);
    [[OSSystemExtensionManager sharedManager] submitRequest:req];

    NSError *sysextErr = nil;
    DingoSysExtOutcome outcome = [activation waitWithTimeout:kSysExtActivationTimeoutSec errorOut:&sysextErr];

    if (outcome == DingoSysExtOutcomeCompleted) {
        @synchronized (self) {
            _approvalPending = NO;
            _rebootRequired = NO;
        }
        return YES;
    }

    NSString *errMsg = nil;
    if (outcome == DingoSysExtOutcomeNeedsApproval) {
        errMsg = sysextErr.localizedDescription
            ?: @"System extension approval required in System Settings.";
        @synchronized (self) {
            _approvalPending = YES;
            _lastError = errMsg;
        }
    } else if (outcome == DingoSysExtOutcomeNeedsReboot) {
        errMsg = sysextErr.localizedDescription
            ?: @"System extension update will complete after restarting your Mac.";
        @synchronized (self) {
            _approvalPending = NO;
            _rebootRequired = YES;
            _lastError = errMsg;
        }
    } else {
        errMsg = DingoFormatSysExtError(sysextErr);
        @synchronized (self) {
            _approvalPending = NO;
            _lastError = errMsg;
        }
    }

    if (errorOut) *errorOut = errMsg;
    return NO;
}

- (NEVPNStatus)waitForSession:(NETunnelProviderSession *)session
                  untilMatch:(BOOL (^)(NEVPNStatus status))predicate
                     timeout:(NSTimeInterval)timeout {
    if (predicate(session.status)) {
        return session.status;
    }

    DingoAsyncBox *box = [[DingoAsyncBox alloc] init];
    id observer = [[NSNotificationCenter defaultCenter]
        addObserverForName:NEVPNStatusDidChangeNotification
                    object:session
                     queue:nil
                usingBlock:^(NSNotification *note) {
        (void)note;
        NEVPNStatus st = session.status;
        if (predicate(st)) {
            [box completeWithValue:@(st) error:nil];
        }
    }];

    // Re-check after registering observer to avoid missing a transition race.
    NEVPNStatus current = session.status;
    if (predicate(current)) {
        [[NSNotificationCenter defaultCenter] removeObserver:observer];
        return current;
    }

    [box waitWithTimeout:timeout];
    [[NSNotificationCenter defaultCenter] removeObserver:observer];
    return session.status;
}

#pragma mark - Snapshot Builder From Live Connected Session

- (NSString *)snapshotFromConnectedSession:(NETunnelProviderSession *)session
                               diagnostics:(BOOL)diagnostics
                                  revision:(int64_t)reqRevision
                                 expiresAt:(int64_t)expiresAt
                        includeConnections:(BOOL)includeConnections
                            resourceSource:(nullable NSDictionary *)resourceSource {
    NSMutableDictionary *cmd = DingoIPCStatusCommand(diagnostics,
                                              includeConnections ? nil : @NO,
                                              reqRevision,
                                              expiresAt);
    cmd[DingoIPCFieldResourceSource] = resourceSource;

    NSError *ipcErr = nil;
    NSDictionary *reply = [self sendProviderJSON:cmd
                                       toSession:session
                                         timeout:kProviderStatusTimeoutSec
                                           error:&ipcErr];

    int64_t uploaded = 0;
    int64_t downloaded = 0;
    int64_t connectedAtMs = DingoUnixMsFromDate(session.connectedDate);
    int64_t revision = 0;
    NSString *state = DingoStateConnected;
    NSString *errorMsg = nil;
    NSArray *connections = includeConnections ? @[] : nil;
    int64_t activeTcp = 0;
    NSArray *flows = includeConnections ? @[] : nil;
    BOOL partial = NO;

    if (reply) {
        int64_t val = 0;
        if (DingoExtractNonNegativeInt64(reply[DingoIPCFieldUploaded], &val)) uploaded = val;
        if (DingoExtractNonNegativeInt64(reply[DingoIPCFieldDownloaded], &val)) downloaded = val;
        if (DingoExtractNonNegativeInt64(reply[DingoIPCFieldConnectedAt], &val) && val > 0) {
            connectedAtMs = val;
        }
        if (DingoExtractNonNegativeInt64(reply[DingoIPCFieldRevision], &val)) revision = val;

        id stObj = reply[DingoIPCFieldState];
        if ([stObj isKindOfClass:[NSString class]] && [(NSString *)stObj length] > 0) {
            state = (NSString *)stObj;
        }
        id errObj = reply[DingoIPCFieldError];
        if ([errObj isKindOfClass:[NSString class]] && [(NSString *)errObj length] > 0) {
            errorMsg = (NSString *)errObj;
        }
        if (includeConnections && diagnostics) {
            id connsObj = reply[DingoIPCFieldConnections];
            if ([connsObj isKindOfClass:[NSArray class]]) {
                NSMutableArray *filtered = [NSMutableArray arrayWithCapacity:[(NSArray *)connsObj count]];
                for (id item in (NSArray *)connsObj) {
                    if ([item isKindOfClass:[NSDictionary class]]) {
                        [filtered addObject:item];
                    }
                }
                connections = filtered;
            }
        }
        if (includeConnections) {
            if (DingoExtractNonNegativeInt64(reply[DingoIPCFieldActiveTcp], &val)) {
                activeTcp = val;
            }
            BOOL replyPartial = NO;
            if (DingoExtractOptionalBool(reply[DingoIPCFieldPartial], NO, &replyPartial)) {
                partial = replyPartial;
            }
            id flowsObj = reply[DingoIPCFieldFlows];
            if ([flowsObj isKindOfClass:[NSArray class]]) {
                NSMutableArray *filteredFlows = [NSMutableArray arrayWithCapacity:[(NSArray *)flowsObj count]];
                for (id item in (NSArray *)flowsObj) {
                    if ([item isKindOfClass:[NSDictionary class]]) {
                        [filteredFlows addObject:item];
                    }
                }
                flows = filteredFlows;
            }
        }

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
            _approvalPending = NO;
            _sawActiveSession = YES;
        }
    } else {
        os_log_error(DingoHostLog(), "Status IPC query failed while connected: %{public}@", ipcErr);
        if (includeConnections) {
            partial = YES;
        }
        if (resourceSource) {
            errorMsg = @"The running tunnel did not receive the new engine resource source.";
        }
        @synchronized (self) {
            uploaded = _lastUploaded;
            downloaded = _lastDownloaded;
            if (connectedAtMs == 0) {
                connectedAtMs = _lastConnectedAtMs;
            }
            revision = _lastRevision > 0 ? _lastRevision : _pendingRevision;
            _sawActiveSession = YES;
            _lastError = nil;
            _approvalPending = NO;
        }
    }

    return DingoSerializeStatusSnapshot(state,
                                        uploaded,
                                        downloaded,
                                        connectedAtMs,
                                        errorMsg,
                                        revision,
                                        connections,
                                        activeTcp,
                                        flows,
                                        partial);
}

#pragma mark - Action Handlers

- (NSString *)handleStatusWithDiagnostics:(BOOL)diagnostics
                                 revision:(int64_t)reqRevision
                                expiresAt:(int64_t)expiresAt
                           resourceSource:(nullable NSDictionary *)resourceSource {
    BOOL approvalPending = NO;
    BOOL rebootRequired = NO;
    NSString *recordedError = nil;
    @synchronized (self) {
        approvalPending = _approvalPending;
        rebootRequired = _rebootRequired;
        recordedError = _lastError;
    }

    if (approvalPending || rebootRequired) {
        return DingoSerializeSnapshotWithConnections(DingoStateError, 0, 0, 0,
                                                     recordedError ?: @"System extension requires user action.",
                                                     0, @[]);
    }

    NSString *extBundleID = [self tunnelExtensionBundleIdentifier];
    if (![self hasEmbeddedSystemExtensionForIdentifier:extBundleID]) {
        // Running unpackaged (e.g. local `nsh run` dev binary or headless `cargo test`
        // without an embedded .systemextension or NE entitlement): return truthful
        // disconnected state (or any recorded connect error) without blocking on nehelper.
        if (recordedError.length > 0) {
            return DingoSerializeSnapshotWithConnections(DingoStateError, 0, 0, 0, recordedError, 0, @[]);
        }
        return DingoSerializeSnapshotWithConnections(DingoStateDisconnected, 0, 0, 0, nil, 0, @[]);
    }

    NSError *loadErr = nil;
    NETunnelProviderManager *manager = [self loadManagerForExtension:extBundleID
                                                             timeout:kManagerLoadTimeoutSec
                                                               error:&loadErr];
    if (loadErr) {
        NSString *msg = DingoFormatNEError(loadErr, @"Failed to read VPN status");
        return DingoSerializeSnapshotWithConnections(DingoStateError, 0, 0, 0, msg, 0, @[]);
    }

    if (!manager) {
        if (recordedError.length > 0) {
            return DingoSerializeSnapshotWithConnections(DingoStateError, 0, 0, 0, recordedError, 0, @[]);
        }
        return DingoSerializeSnapshotWithConnections(DingoStateDisconnected, 0, 0, 0, nil, 0, @[]);
    }

    @synchronized (self) {
        _trafficManager = manager;
    }
    NETunnelProviderSession *session = (NETunnelProviderSession *)manager.connection;
    NEVPNStatus status = session.status;

    if (status == NEVPNStatusConnected) {
        return [self snapshotFromConnectedSession:session
                                      diagnostics:diagnostics
                                         revision:reqRevision
                                        expiresAt:expiresAt
                               includeConnections:YES
                                   resourceSource:resourceSource];
    }

    if (status == NEVPNStatusConnecting || status == NEVPNStatusReasserting) {
        int64_t rev = 0;
        @synchronized (self) {
            _sawActiveSession = YES;
            rev = _pendingRevision > 0 ? _pendingRevision : _lastRevision;
        }
        return DingoSerializeSnapshotWithConnections(DingoStateConnecting, 0, 0, 0, nil, rev, @[]);
    }

    if (status == NEVPNStatusDisconnecting) {
        int64_t up = 0, down = 0, connAt = 0, rev = 0;
        @synchronized (self) {
            up = _lastUploaded;
            down = _lastDownloaded;
            connAt = _lastConnectedAtMs;
            rev = _lastRevision;
        }
        return DingoSerializeSnapshotWithConnections(DingoStateDisconnecting, up, down, connAt, nil, rev, @[]);
    }

    // Disconnected or Invalid.
    BOOL checkUnexpectedDisconnect = NO;
    @synchronized (self) {
        if (_sawActiveSession && !_userInitiatedDisconnect) {
            checkUnexpectedDisconnect = YES;
        }
        _sawActiveSession = NO;
        _lastUploaded = 0;
        _lastDownloaded = 0;
        _lastConnectedAtMs = 0;
        _lastRevision = 0;
    }

    if (checkUnexpectedDisconnect) {
        NSString *disconnectErr = [self fetchLastDisconnectErrorStringForConnection:session];
        if (disconnectErr.length > 0) {
            @synchronized (self) {
                _lastError = disconnectErr;
                recordedError = disconnectErr;
            }
        }
    }

    if (recordedError.length > 0) {
        return DingoSerializeSnapshotWithConnections(DingoStateError, 0, 0, 0, recordedError, 0, @[]);
    }
    return DingoSerializeSnapshotWithConnections(DingoStateDisconnected, 0, 0, 0, nil, 0, @[]);
}

- (NSString *)handleConnectLockedWithYAML:(NSString *)yaml
                                 revision:(int64_t)revision
                              diagnostics:(BOOL)diagnostics
                                expiresAt:(int64_t)expiresAt
                           resourceSource:(nullable NSDictionary *)resourceSource {
    NSString *extBundleID = [self tunnelExtensionBundleIdentifier];
    os_log_info(DingoHostLog(), "connect requested (ext=%{public}@, revision=%lld, yamlBytes=%lu, diag=%d, expiresAt=%lld)",
                extBundleID, revision, (unsigned long)[yaml lengthOfBytesUsingEncoding:NSUTF8StringEncoding],
                diagnostics ? 1 : 0, expiresAt);

    @synchronized (self) {
        _userInitiatedDisconnect = NO;
        _lastError = nil;
        _pendingRevision = revision;
    }

    // Step 1: Ensure System Extension is activated / upgraded.
    NSString *sysextErr = nil;
    if (![self activateSystemExtensionWithIdentifier:extBundleID errorOut:&sysextErr]) {
        return DingoSerializeSnapshot(DingoStateError, 0, 0, 0,
                                      sysextErr ?: @"System extension activation failed.", 0);
    }

    // Step 2: Load or create NETunnelProviderManager and save configuration.
    NSError *loadErr = nil;
    NETunnelProviderManager *manager = [self loadManagerForExtension:extBundleID
                                                             timeout:kManagerLoadTimeoutSec
                                                               error:&loadErr];
    if (loadErr) {
        NSString *msg = DingoFormatNEError(loadErr, @"Failed to load VPN configuration");
        @synchronized (self) { _lastError = msg; }
        return DingoSerializeSnapshot(DingoStateError, 0, 0, 0, msg, 0);
    }

    if (!manager) {
        manager = [[NETunnelProviderManager alloc] init];
    } else if (((NETunnelProviderSession *)manager.connection).status == NEVPNStatusConnected &&
               manager.isEnabled) {
        // Already connected with the active Dingo profile: reload in-place without
        // calling saveToPreferences (which can disrupt an active NE session on macOS).
        NETunnelProviderSession *activeSession = (NETunnelProviderSession *)manager.connection;
        os_log_info(DingoHostLog(), "Tunnel already connected; applying revision %lld via reload", revision);
        return [self sendReloadToSession:activeSession
                                    yaml:yaml
                                revision:revision
                             diagnostics:diagnostics
                               expiresAt:expiresAt
                          resourceSource:resourceSource];
    }

    NSError *saveErr = nil;
    if (![self configureAndSaveManager:manager extensionID:extBundleID error:&saveErr]) {
        NSString *msg = DingoFormatNEError(saveErr, @"Failed to save VPN configuration");
        @synchronized (self) { _lastError = msg; }
        return DingoSerializeSnapshot(DingoStateError, 0, 0, 0, msg, 0);
    }

    @synchronized (self) {
        _trafficManager = manager;
    }
    NETunnelProviderSession *session = (NETunnelProviderSession *)manager.connection;

    // Re-check in case tunnel reached connected while saving/loading preferences.
    if (session.status == NEVPNStatusConnected) {
        os_log_info(DingoHostLog(), "Tunnel became connected; applying revision %lld via reload", revision);
        return [self sendReloadToSession:session
                                    yaml:yaml
                                revision:revision
                             diagnostics:diagnostics
                               expiresAt:expiresAt
                          resourceSource:resourceSource];
    }

    // Wait briefly if a previous disconnect is finishing.
    if (session.status == NEVPNStatusDisconnecting) {
        [self waitForSession:session
                  untilMatch:^BOOL(NEVPNStatus st) {
                      return st == NEVPNStatusDisconnected || st == NEVPNStatusInvalid;
                  }
                     timeout:kTunnelStopWaitTimeoutSec];
    }

    // Step 3: Start tunnel with YAML, revision, diagnostics, and optional expiry passed in memory via NE XPC options.
    NSMutableDictionary<NSString *, NSObject *> *startOptions = [@{
        DingoTunnelOptionYAMLKey: yaml,
        DingoTunnelOptionRevisionKey: @(revision),
        DingoTunnelOptionDiagnosticsKey: @(diagnostics),
    } mutableCopy];
    if (expiresAt > 0) {
        startOptions[DingoTunnelOptionExpiresAtKey] = @(expiresAt);
    }
    startOptions[DingoTunnelOptionResourceSourceKey] = resourceSource;

    @synchronized (self) {
        _sawActiveSession = YES;
        _lastUploaded = 0;
        _lastDownloaded = 0;
        _lastConnectedAtMs = 0;
    }

    NSError *startErr = nil;
    BOOL started = [session startTunnelWithOptions:startOptions andReturnError:&startErr];
    if (!started || startErr) {
        NSString *msg = DingoFormatNEError(startErr, @"Failed to start VPN tunnel");
        @synchronized (self) {
            _sawActiveSession = NO;
            _lastError = msg;
        }
        return DingoSerializeSnapshot(DingoStateError, 0, 0, 0, msg, 0);
    }

    // Step 4: Wait until connected or failed (bounded timeout).
    NEVPNStatus finalStatus = [self waitForSession:session
                                        untilMatch:^BOOL(NEVPNStatus st) {
                                            return st == NEVPNStatusConnected ||
                                                   st == NEVPNStatusDisconnected ||
                                                   st == NEVPNStatusInvalid;
                                        }
                                           timeout:kTunnelStartWaitTimeoutSec];

    if (finalStatus == NEVPNStatusConnected) {
        @synchronized (self) {
            _lastRevision = revision;
            _lastError = nil;
        }
        return [self snapshotFromConnectedSession:session
                                      diagnostics:diagnostics
                                         revision:revision
                                        expiresAt:expiresAt
                               includeConnections:NO
                                   resourceSource:nil];
    }

    if (finalStatus == NEVPNStatusConnecting || finalStatus == NEVPNStatusReasserting) {
        return DingoSerializeSnapshot(DingoStateConnecting, 0, 0, 0, nil, revision);
    }

    // Tunnel failed to come up.
    NSString *disconnectErr = [self fetchLastDisconnectErrorStringForConnection:session];
    NSString *msg = disconnectErr.length > 0
        ? disconnectErr
        : @"VPN tunnel failed to start (check system extension status and configuration).";
    @synchronized (self) {
        _sawActiveSession = NO;
        _lastError = msg;
    }
    return DingoSerializeSnapshot(DingoStateError, 0, 0, 0, msg, 0);
}

- (NSString *)handleDisconnectLocked {
    os_log_info(DingoHostLog(), "disconnect requested");

    @synchronized (self) {
        _userInitiatedDisconnect = YES;
        _sawActiveSession = NO;
        _lastError = nil;
        _approvalPending = NO;
        _pendingRevision = 0;
    }

    NSString *extBundleID = [self tunnelExtensionBundleIdentifier];
    if (![self hasEmbeddedSystemExtensionForIdentifier:extBundleID]) {
        @synchronized (self) {
            _lastUploaded = 0;
            _lastDownloaded = 0;
            _lastConnectedAtMs = 0;
            _lastRevision = 0;
        }
        return DingoSerializeSnapshot(DingoStateDisconnected, 0, 0, 0, nil, 0);
    }

    NSError *loadErr = nil;
    NETunnelProviderManager *manager = [self loadManagerForExtension:extBundleID
                                                             timeout:kManagerLoadTimeoutSec
                                                               error:&loadErr];
    if (loadErr) {
        NSString *msg = DingoFormatNEError(loadErr, @"Failed to load VPN configuration for disconnect");
        return DingoSerializeSnapshot(DingoStateError, 0, 0, 0, msg, 0);
    }

    if (!manager) {
        return DingoSerializeSnapshot(DingoStateDisconnected, 0, 0, 0, nil, 0);
    }

    NETunnelProviderSession *session = (NETunnelProviderSession *)manager.connection;
    if (session.status != NEVPNStatusDisconnected && session.status != NEVPNStatusInvalid) {
        [session stopTunnel];
        [self waitForSession:session
                  untilMatch:^BOOL(NEVPNStatus st) {
                      return st == NEVPNStatusDisconnected || st == NEVPNStatusInvalid;
                  }
                     timeout:kTunnelStopWaitTimeoutSec];
    }

    NEVPNStatus st = session.status;
    if (st == NEVPNStatusDisconnected || st == NEVPNStatusInvalid) {
        @synchronized (self) {
            _lastUploaded = 0;
            _lastDownloaded = 0;
            _lastConnectedAtMs = 0;
            _lastRevision = 0;
        }
        return DingoSerializeSnapshot(DingoStateDisconnected, 0, 0, 0, nil, 0);
    }

    int64_t up = 0, down = 0, connAt = 0, rev = 0;
    @synchronized (self) {
        up = _lastUploaded;
        down = _lastDownloaded;
        connAt = _lastConnectedAtMs;
        rev = _lastRevision;
    }
    return DingoSerializeSnapshot(DingoStateStringForVPNStatus(st), up, down, connAt, nil, rev);
}

- (NSString *)handleReloadLockedWithYAML:(NSString *)yaml
                                revision:(int64_t)revision
                             diagnostics:(BOOL)diagnostics
                               expiresAt:(int64_t)expiresAt
                          resourceSource:(nullable NSDictionary *)resourceSource {
    NSString *extBundleID = [self tunnelExtensionBundleIdentifier];
    os_log_info(DingoHostLog(), "reload requested (ext=%{public}@, revision=%lld, yamlBytes=%lu, diag=%d, expiresAt=%lld)",
                extBundleID, revision, (unsigned long)[yaml lengthOfBytesUsingEncoding:NSUTF8StringEncoding],
                diagnostics ? 1 : 0, expiresAt);

    if (![self hasEmbeddedSystemExtensionForIdentifier:extBundleID]) {
        return DingoSerializeSnapshot(DingoStateDisconnected, 0, 0, 0,
                                      @"Cannot reload: VPN tunnel is not configured or connected.", 0);
    }

    NSError *loadErr = nil;
    NETunnelProviderManager *manager = [self loadManagerForExtension:extBundleID
                                                             timeout:kManagerLoadTimeoutSec
                                                               error:&loadErr];
    if (loadErr) {
        NSString *msg = DingoFormatNEError(loadErr, @"Failed to load VPN configuration for reload");
        return DingoSerializeSnapshot(DingoStateError, 0, 0, 0, msg, 0);
    }
    if (!manager) {
        return DingoSerializeSnapshot(DingoStateDisconnected, 0, 0, 0,
                                      @"Cannot reload: VPN tunnel is not configured or connected.", 0);
    }

    NETunnelProviderSession *session = (NETunnelProviderSession *)manager.connection;
    if (session.status != NEVPNStatusConnected) {
        NSString *st = DingoStateStringForVPNStatus(session.status);
        return DingoSerializeSnapshot(st, 0, 0, 0,
                                      @"Cannot reload: VPN tunnel is not connected.", 0);
    }

    return [self sendReloadToSession:session
                                yaml:yaml
                            revision:revision
                         diagnostics:diagnostics
                           expiresAt:expiresAt
                      resourceSource:resourceSource];
}

- (NSString *)sendReloadToSession:(NETunnelProviderSession *)session
                             yaml:(NSString *)yaml
                         revision:(int64_t)revision
                      diagnostics:(BOOL)diagnostics
                        expiresAt:(int64_t)expiresAt
                   resourceSource:(nullable NSDictionary *)resourceSource {
    NSMutableDictionary *cmd = DingoIPCReloadCommand(yaml, revision, diagnostics, expiresAt);
    cmd[DingoIPCFieldResourceSource] = resourceSource;

    NSError *ipcErr = nil;
    NSDictionary *reply = [self sendProviderJSON:cmd
                                       toSession:session
                                         timeout:kProviderReloadTimeoutSec
                                           error:&ipcErr];
    if (!reply) {
        NSString *msg = DingoFormatNEError(ipcErr, @"Reload IPC failed");
        NEVPNStatus currentStatus = session.status;
        if (currentStatus == NEVPNStatusConnected) {
            int64_t up = 0, down = 0, connAt = 0, rev = 0;
            @synchronized (self) {
                up = _lastUploaded;
                down = _lastDownloaded;
                connAt = _lastConnectedAtMs > 0 ? _lastConnectedAtMs : DingoUnixMsFromDate(session.connectedDate);
                rev = _lastRevision;
            }
            return DingoSerializeSnapshot(DingoStateConnected, up, down, connAt, msg, rev);
        }
        @synchronized (self) { _lastError = msg; }
        return DingoSerializeSnapshot(DingoStateError, 0, 0, 0, msg, 0);
    }

    BOOL ok = NO;
    id okObj = reply[DingoIPCFieldOK];
    if ([okObj isKindOfClass:[NSNumber class]]) {
        ok = [(NSNumber *)okObj boolValue];
    }

    int64_t uploaded = 0, downloaded = 0, connectedAtMs = DingoUnixMsFromDate(session.connectedDate), rev = 0;
    int64_t val = 0;
    if (DingoExtractNonNegativeInt64(reply[DingoIPCFieldUploaded], &val)) uploaded = val;
    if (DingoExtractNonNegativeInt64(reply[DingoIPCFieldDownloaded], &val)) downloaded = val;
    if (DingoExtractNonNegativeInt64(reply[DingoIPCFieldConnectedAt], &val) && val > 0) {
        connectedAtMs = val;
    }
    if (DingoExtractNonNegativeInt64(reply[DingoIPCFieldRevision], &val)) rev = val;

    NSString *state = DingoStateConnected;
    id stObj = reply[DingoIPCFieldState];
    if ([stObj isKindOfClass:[NSString class]] && [(NSString *)stObj length] > 0) {
        state = (NSString *)stObj;
    }

    NSString *errorMsg = nil;
    id errObj = reply[DingoIPCFieldError];
    if ([errObj isKindOfClass:[NSString class]] && [(NSString *)errObj length] > 0) {
        errorMsg = (NSString *)errObj;
    }
    if (!ok && errorMsg.length == 0) {
        errorMsg = @"Configuration reload failed";
    }

    @synchronized (self) {
        _lastUploaded = uploaded;
        _lastDownloaded = downloaded;
        _lastConnectedAtMs = connectedAtMs;
        if (rev > 0) {
            _lastRevision = rev;
        }
        if (ok) {
            _lastError = nil;
        } else if (![state isEqualToString:DingoStateConnected]) {
            _lastError = errorMsg;
        }
    }

    return DingoSerializeSnapshot(state, uploaded, downloaded, connectedAtMs, ok ? nil : errorMsg, rev);
}

@end

#pragma mark - C ABI Entry Point

char *dingo_host_request(const char *json) {
    @autoreleasepool {
        NSString *response = nil;
        if (!json) {
            response = DingoSerializeSnapshot(DingoStateError, 0, 0, 0, @"Request JSON pointer is NULL", 0);
        } else {
            NSString *input = [NSString stringWithUTF8String:json];
            if (!input) {
                response = DingoSerializeSnapshot(DingoStateError, 0, 0, 0, @"Request is not valid UTF-8", 0);
            } else {
                response = [[DingoHostController sharedController] handleRequestJSON:input];
            }
        }
        const char *utf8 = response.UTF8String;
        if (!utf8) {
            utf8 = "{\"state\":\"error\",\"uploaded\":0,\"downloaded\":0,\"connectedAt\":null,\"error\":\"UTF-8 encode failure\",\"revision\":0}";
        }
        return strdup(utf8);
    }
}
