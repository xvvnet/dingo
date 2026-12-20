#import "DingoPacketTunnelProvider.h"
#import "DingoTunnelControlBridge.h"
#import "../Shared/DingoIOSIPC.h"
#import "../../apple/Tunnel/DingoEngineFFI.h"
#import "../../apple/Tunnel/DingoTunnelEngine.h"
#import "../../apple/Tunnel/DingoTunnelSettings.h"

#import <malloc/malloc.h>
#import <math.h>
#import <os/log.h>
#import <string.h>
#import <stdatomic.h>
#import <time.h>
#import <unistd.h>

static const NSTimeInterval kIOSSettingsUpdateTimeoutSec = 5.0;
static const int kIOSHealthProbeTimeoutMs = 1500;
static void *const kDingoIOSControlQueueKey = (void *)&kDingoIOSControlQueueKey;
static void *const kDingoIOSDefaultPathKVOContext = (void *)&kDingoIOSDefaultPathKVOContext;
static _Atomic uint64_t gDingoIOSNextRequestID = 1;
static NSString *const kDingoIOSTimeoutSettingsUpdate = @"settingsUpdate";
static NSString *const kDingoIOSTimeoutHealthProbe = @"healthProbe";

typedef void (^DingoIOSProviderTraceObserver)(NSString *line, BOOL isError);
static DingoIOSProviderTraceObserver gDingoIOSProviderTraceObserver = nil;

static NSObject *DingoIOSProviderTraceObserverLock(void) {
    static NSObject *lock = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        lock = [[NSObject alloc] init];
    });
    return lock;
}

static os_log_t DingoIOSProviderLog(void) {
    static os_log_t log = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        log = os_log_create("net.xvv.dingo.ios.tunnel", "provider");
    });
    return log;
}

static void DingoIOSProviderEmitTrace(BOOL isError,
                                      NSString *source,
                                      uint64_t requestId,
                                      uint64_t reqEpoch,
                                      uint64_t curEpoch,
                                      uint64_t lifecycleGen,
                                      NSString *_Nullable fromState,
                                      NSString *_Nullable toState,
                                      NSString *_Nullable timeoutKind,
                                      NSString *_Nullable errorKind,
                                      NSString *outcome,
                                      int64_t revision,
                                      long errorCode) {
    NSString *line = DingoIOSFormatTraceLine(source, requestId, reqEpoch, curEpoch, lifecycleGen,
                                             fromState, toState, timeoutKind, errorKind,
                                             outcome, revision, errorCode);
    if (isError) {
        os_log_error(DingoIOSProviderLog(), "%{public}@", line);
    } else {
        os_log_info(DingoIOSProviderLog(), "%{public}@", line);
    }

    DingoIOSProviderTraceObserver observer = nil;
    @synchronized (DingoIOSProviderTraceObserverLock()) {
        observer = gDingoIOSProviderTraceObserver;
    }
    if (observer) {
        observer(line, isError);
    }
}

static NSString *DingoIOSStateStringFromEngineState(uint8_t state) {
    switch (state) {
        case 1:  return DingoStateConnecting;
        case 2:  return DingoStateConnected;
        case 3:  return DingoStateDisconnecting;
        case 4:  return DingoStateError;
        default: return DingoStateDisconnected;
    }
}

static NSError *DingoIOSTunnelError(NSInteger code, NSString *message) {
    return [NSError errorWithDomain:DingoTunnelErrorDomain
                               code:code
                           userInfo:@{NSLocalizedDescriptionKey: message}];
}

static NSData *DingoIOSEncodeJSONResponse(NSDictionary *dict) {
    NSError *err = nil;
    NSData *data = [NSJSONSerialization dataWithJSONObject:dict options:0 error:&err];
    if (data && !err) {
        return data;
    }
    return [@"{\"ok\":false,\"requestId\":0,\"sessionEpoch\":0,\"state\":\"error\",\"error\":\"JSON encode failed\",\"errorKind\":\"internal\"}"
            dataUsingEncoding:NSUTF8StringEncoding];
}

static NSData *DingoIOSEncodeJSONResponseWithContext(NSDictionary *dict,
                                                     uint64_t requestID,
                                                     uint64_t sessionEpoch,
                                                     NSString *_Nullable errorKind) {
    NSMutableDictionary *copy = [dict mutableCopy];
    copy[DingoIOSIPCFieldRequestID] = @(requestID);
    copy[DingoIOSIPCFieldSessionEpoch] = @(sessionEpoch);
    NSString *normalized = DingoIOSNormalizeErrorKind(errorKind);
    if (normalized) {
        copy[DingoIOSIPCFieldErrorKind] = normalized;
    } else if (copy[DingoIOSIPCFieldErrorKind] == nil) {
        copy[DingoIOSIPCFieldErrorKind] = [NSNull null];
    }
    return DingoIOSEncodeJSONResponse(copy);
}

static BOOL DingoIOSExtractPositiveInt64(id _Nullable obj, int64_t *outValue) {
    uint64_t uval = 0;
    if (!DingoIOSExtractUnsignedInt64(obj, &uval) || uval == 0 || uval > (uint64_t)INT64_MAX) {
        return NO;
    }
    if (outValue) {
        *outValue = (int64_t)uval;
    }
    return YES;
}

static BOOL DingoIOSExtractOptionalJSONBool(id _Nullable obj, BOOL defaultVal) {
    if (![obj isKindOfClass:[NSNumber class]]) {
        return defaultVal;
    }
    if (CFGetTypeID((__bridge CFTypeRef)obj) != CFBooleanGetTypeID()) {
        return defaultVal;
    }
    return [(NSNumber *)obj boolValue];
}

static BOOL DingoIOSParseRequestIDFromMessage(NSDictionary *_Nullable message, uint64_t *outRequestID) {
    id raw = message[DingoIOSIPCFieldRequestID];
    if (!raw || raw == [NSNull null]) {
        if (outRequestID) {
            *outRequestID = atomic_fetch_add_explicit(&gDingoIOSNextRequestID, 1, memory_order_relaxed);
        }
        return YES;
    }
    uint64_t val = 0;
    if (!DingoIOSExtractUnsignedInt64(raw, &val) || val == 0) {
        if (outRequestID) {
            *outRequestID = 0;
        }
        return NO;
    }
    if (outRequestID) {
        *outRequestID = val;
    }
    return YES;
}

static NSDictionary *_Nullable DingoIOSParseControlJSON(const char *raw) {
    if (!raw || raw[0] == '\0') {
        return nil;
    }
    NSData *data = [NSData dataWithBytes:raw length:strlen(raw)];
    id parsed = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
    return [parsed isKindOfClass:[NSDictionary class]] ? (NSDictionary *)parsed : nil;
}

static void DingoIOSMergeControlMetadata(NSMutableDictionary *snapshot,
                                         NSDictionary *_Nullable status,
                                         uint64_t fallbackRequestID,
                                         uint64_t fallbackSessionEpoch) {
    snapshot[DingoIOSIPCFieldRequestID] = @(fallbackRequestID);
    snapshot[DingoIOSIPCFieldSessionEpoch] = @(fallbackSessionEpoch);
    if (status) {
        uint64_t val = 0;
        if (DingoIOSExtractUnsignedInt64(status[DingoIOSIPCFieldRequestID], &val) && val > 0) {
            snapshot[DingoIOSIPCFieldRequestID] = @(val);
        }
        if (DingoIOSExtractUnsignedInt64(status[DingoIOSIPCFieldSessionEpoch], &val) &&
            val > fallbackSessionEpoch) {
            snapshot[DingoIOSIPCFieldSessionEpoch] = @(val);
        }
        NSString *errKind = DingoIOSNormalizeErrorKind(status[DingoIOSIPCFieldErrorKind]);
        if (errKind) {
            snapshot[DingoIOSIPCFieldErrorKind] = errKind;
        }
    }
    if (snapshot[DingoIOSIPCFieldErrorKind] == nil) {
        // Free-text errors are classified by the Rust core when no kind is sent.
        snapshot[DingoIOSIPCFieldErrorKind] = [NSNull null];
    }
}

static void DingoIOSCopyCError(NSString *_Nullable message, char *_Nullable errBuf, size_t errBufLen) {
    if (!errBuf || errBufLen == 0) {
        return;
    }
    const char *utf8 = (message.length > 0 ? message.UTF8String : "Tunnel operation failed");
    if (!utf8) {
        utf8 = "Tunnel operation failed";
    }
    size_t copyLen = strnlen(utf8, errBufLen - 1);
    memcpy(errBuf, utf8, copyLen);
    errBuf[copyLen] = '\0';
}

static NSString *_Nullable DingoIOSInfoPlistString(NSString *key) {
    id val = [NSBundle mainBundle].infoDictionary[key];
    if (![val isKindOfClass:[NSString class]]) {
        return nil;
    }
    NSString *trimmed = [(NSString *)val stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (trimmed.length == 0 || [trimmed containsString:@"$("] || [trimmed containsString:@"${"]) {
        return nil;
    }
    return trimmed;
}

static NSInteger DingoIOSErrorCodeForTerminationReason(uint32_t reasonCode) {
    switch (reasonCode) {
        case 1:  return 3011; // session revoked
        case 2:  return 3010; // configuration expired
        case 3:  return 3012; // logged out or server switched
        default: return 3019; // control plane terminated
    }
}

static NSString *DingoIOSFallbackMessageForTerminationReason(uint32_t reasonCode) {
    switch (reasonCode) {
        case 1:  return @"Session was revoked. Please sign in again.";
        case 2:  return @"VPN configuration expired. Please reconnect to renew.";
        case 3:  return @"Session ended. Please reconnect from the Dingo app.";
        default: return @"VPN tunnel was terminated.";
    }
}

@interface DingoIOSControlCallbackBox : NSObject
@property (nonatomic, weak, nullable) DingoPacketTunnelProvider *provider;
@end

@implementation DingoIOSControlCallbackBox
@end

/**
 * ARC-managed owner for a `DingoTunnelControl *` handle and its retained callback box.
 * Holding a strong reference across async calls (`sync_now`, `notify_wake`) prevents
 * use-after-free if `stopTunnelWithReason:` or `on_terminate_tunnel` races concurrently,
 * while `[handle stop]` still signals immediate worker cancellation without deadlocking.
 */
@interface DingoIOSControlHandle : NSObject
@property (nonatomic, readonly, nullable) DingoTunnelControl *rawHandle;
- (instancetype)initWithRawHandle:(DingoTunnelControl *)rawHandle
                      retainedCtx:(void *)retainedCtx;
- (void)stop;
@end

@implementation DingoIOSControlHandle {
    DingoTunnelControl *_rawHandle;
    void *_retainedCtx;
    BOOL _stopped;
}

- (instancetype)initWithRawHandle:(DingoTunnelControl *)rawHandle
                      retainedCtx:(void *)retainedCtx {
    self = [super init];
    if (self) {
        _rawHandle = rawHandle;
        _retainedCtx = retainedCtx;
    }
    return self;
}

- (nullable DingoTunnelControl *)rawHandle {
    return _rawHandle;
}

- (void)stop {
    DingoTunnelControl *ctrl = NULL;
    @synchronized (self) {
        if (_stopped) {
            return;
        }
        _stopped = YES;
        ctrl = _rawHandle;
    }
    if (ctrl) {
        dingo_tunnel_control_stop(ctrl);
    }
}

- (void)dealloc {
    DingoTunnelControl *ctrl = _rawHandle;
    void *ctx = _retainedCtx;
    BOOL wasStopped = _stopped;
    _rawHandle = NULL;
    _retainedCtx = NULL;
    if (ctrl) {
        if (!wasStopped) {
            dingo_tunnel_control_stop(ctrl);
        }
        dingo_tunnel_control_destroy(ctrl);
    }
    if (ctx) {
        CFBridgingRelease(ctx);
    }
}

@end

@interface DingoPacketTunnelProvider ()
- (BOOL)handleControlGetStats:(DingoTunnelEngineStats *)outStats;
- (int32_t)handleControlReloadYAML:(NSString *)yaml
                          revision:(int64_t)revision
                         expiresAt:(int64_t)expiresAt
                            errBuf:(char *_Nullable)errBuf
                         errBufLen:(size_t)errBufLen;
- (BOOL)handleControlRenewExpiry:(int64_t)expiresAt forRevision:(int64_t)revision;
- (void)handleControlTerminateWithReasonCode:(uint32_t)reasonCode message:(NSString *)message;
@end

#pragma mark - Rust Control C Callbacks

static bool DingoIOSControlGetStatsCB(void *ctx, DingoTunnelEngineStats *out_stats) {
    if (!ctx || !out_stats) {
        return false;
    }
    @autoreleasepool {
        DingoIOSControlCallbackBox *box = (__bridge DingoIOSControlCallbackBox *)ctx;
        DingoPacketTunnelProvider *provider = box.provider;
        if (!provider) {
            return false;
        }
        return [provider handleControlGetStats:out_stats] ? true : false;
    }
}

static int32_t DingoIOSControlReloadConfigCB(void *ctx,
                                             const char *yaml_utf8,
                                             uint64_t revision,
                                             uint64_t expires_at_secs,
                                             bool diagnostics,
                                             char *err_buf,
                                             size_t err_buf_len) {
    // Remote diagnostics are permanently disabled on iOS.
    (void)diagnostics;
    if (!ctx || !yaml_utf8 || yaml_utf8[0] == '\0') {
        DingoIOSCopyCError(@"Missing YAML configuration", err_buf, err_buf_len);
        return -1;
    }
    @autoreleasepool {
        DingoIOSControlCallbackBox *box = (__bridge DingoIOSControlCallbackBox *)ctx;
        DingoPacketTunnelProvider *provider = box.provider;
        if (!provider) {
            DingoIOSCopyCError(@"Tunnel provider unavailable", err_buf, err_buf_len);
            return -1;
        }
        NSString *yaml = [NSString stringWithUTF8String:yaml_utf8];
        if (yaml.length == 0) {
            DingoIOSCopyCError(@"Invalid UTF-8 YAML configuration", err_buf, err_buf_len);
            return -1;
        }
        int64_t rev = (revision <= (uint64_t)INT64_MAX) ? (int64_t)revision : INT64_MAX;
        int64_t exp = (expires_at_secs <= (uint64_t)INT64_MAX) ? (int64_t)expires_at_secs : INT64_MAX;
        return [provider handleControlReloadYAML:yaml
                                        revision:rev
                                       expiresAt:exp
                                          errBuf:err_buf
                                       errBufLen:err_buf_len];
    }
}

static bool DingoIOSControlRenewExpiryCB(void *ctx,
                                         uint64_t revision,
                                         uint64_t expires_at_secs) {
    if (!ctx) {
        return false;
    }
    @autoreleasepool {
        DingoIOSControlCallbackBox *box = (__bridge DingoIOSControlCallbackBox *)ctx;
        DingoPacketTunnelProvider *provider = box.provider;
        if (!provider) {
            return false;
        }
        int64_t rev = (revision <= (uint64_t)INT64_MAX) ? (int64_t)revision : INT64_MAX;
        int64_t exp = (expires_at_secs <= (uint64_t)INT64_MAX) ? (int64_t)expires_at_secs : INT64_MAX;
        return [provider handleControlRenewExpiry:exp forRevision:rev] ? true : false;
    }
}

static void DingoIOSControlTerminateCB(void *ctx,
                                       uint32_t reason_code,
                                       const char *reason_utf8) {
    if (!ctx) {
        return;
    }
    @autoreleasepool {
        DingoIOSControlCallbackBox *box = (__bridge DingoIOSControlCallbackBox *)ctx;
        DingoPacketTunnelProvider *provider = box.provider;
        if (!provider) {
            return;
        }
        NSString *msg = nil;
        if (reason_utf8 && reason_utf8[0] != '\0') {
            msg = [NSString stringWithUTF8String:reason_utf8];
        }
        if (msg.length == 0) {
            msg = DingoIOSFallbackMessageForTerminationReason(reason_code);
        }
        [provider handleControlTerminateWithReasonCode:reason_code message:msg];
    }
}

#pragma mark - DingoPacketTunnelProvider

@implementation DingoPacketTunnelProvider {
    DingoTunnelEngine *_engine;
    DingoIOSControlHandle *_controlHandle;

    dispatch_queue_t _controlQueue;
    dispatch_queue_t _syncQueue;
    dispatch_source_t _memoryPressureSource;

    NSString *_lastError;
    NSString *_lastTracedState;
    BOOL _osIPv6Enabled;
    BOOL _tunnelEstablished;
    BOOL _stopping;
    uint64_t _lifecycleGeneration;
    // Shared persistent auth `sessionEpoch` observed from App Group coordination
    // or Rust tunnel control (`0` = unknown). Strictly distinct from `_lifecycleGeneration`.
    uint64_t _activeSessionEpoch;
    // Epoch the running tunnel was started under (reported through `get_stats`,
    // which Rust matches against the epoch its worker owns). 0 = unknown.
    uint64_t _tunnelSessionEpoch;
    BOOL _pathUnsatisfied;
    BOOL _observingDefaultPath;
    uint64_t _pathGeneration;
    int _lastPhysicalNetworkKind;
    BOOL _physicalPathUnavailable;
    NWPath *_lastDefaultPath;
}

+ (void)setTraceObserver:(nullable void (^)(NSString *line, BOOL isError))observer {
    @synchronized (DingoIOSProviderTraceObserverLock()) {
        gDingoIOSProviderTraceObserver = [observer copy];
    }
}

- (instancetype)init {
    self = [super init];
    if (self) {
        dispatch_queue_attr_t ctrlAttr =
            dispatch_queue_attr_make_with_qos_class(DISPATCH_QUEUE_SERIAL,
                                                    QOS_CLASS_USER_INITIATED,
                                                    0);
        _controlQueue = dispatch_queue_create("net.xvv.dingo.ios.tunnel.control", ctrlAttr);
        dispatch_queue_set_specific(_controlQueue, kDingoIOSControlQueueKey, (void *)1, NULL);

        dispatch_queue_attr_t syncAttr =
            dispatch_queue_attr_make_with_qos_class(DISPATCH_QUEUE_SERIAL,
                                                    QOS_CLASS_UTILITY,
                                                    0);
        _syncQueue = dispatch_queue_create("net.xvv.dingo.ios.tunnel.sync", syncAttr);
        _lastPhysicalNetworkKind = MEOW_NETWORK_KIND_NONE;
        _lastTracedState = DingoStateDisconnected;
    }
    return self;
}

#pragma mark - Shared Session Epoch & Redacted State Trace

- (uint64_t)currentLifecycleGeneration {
    @synchronized (self) {
        return _lifecycleGeneration;
    }
}

/// Reads the App Group epoch file once (the Rust core owns its contents) and
/// returns the epoch to report: the file value, or the last one seen while it
/// is unreadable.
- (uint64_t)currentSharedSessionEpoch {
    uint64_t resolved = 0;
    [self checkRequestedEpoch:0 diskEpoch:DingoIOSReadSessionEpoch([self appGroupDirectory]) resolved:&resolved];
    return resolved;
}

/// Compares a request's epoch (0 = legacy caller, never stale) with the epoch just
/// read from the App Group file (`disk`, 0 = unreadable). `*resolved` receives the
/// epoch to report. A readable file is authoritative in both directions; while it
/// is unreadable only an older request than the last seen epoch is stale.
- (BOOL)checkRequestedEpoch:(uint64_t)requested
                  diskEpoch:(uint64_t)disk
                   resolved:(uint64_t *)resolved {
    @synchronized (self) {
        BOOL stale = NO;
        if (disk > 0) {
            _activeSessionEpoch = disk;
            stale = requested > 0 && requested != disk;
        } else if (requested > 0) {
            if (requested < _activeSessionEpoch) {
                stale = YES;
            } else {
                _activeSessionEpoch = requested;
            }
        }
        *resolved = _activeSessionEpoch;
        return stale;
    }
}

- (void)recordTracedState:(NSString *)newState
                   source:(NSString *)source
                requestId:(uint64_t)requestId
                 reqEpoch:(uint64_t)reqEpoch
                 curEpoch:(uint64_t)curEpoch
                 revision:(int64_t)revision {
    if (newState.length == 0) {
        return;
    }
    NSString *prevState = nil;
    uint64_t lifeGen = 0;
    @synchronized (self) {
        lifeGen = _lifecycleGeneration;
        if ([_lastTracedState isEqualToString:newState]) {
            return;
        }
        prevState = _lastTracedState;
        _lastTracedState = [newState copy];
    }
    DingoIOSProviderEmitTrace(NO,
                              source,
                              requestId, reqEpoch, curEpoch, lifeGen,
                              prevState, newState, DingoIOSTimeoutKindNone, nil,
                              @"transition", revision, 0);
}

- (NSMutableDictionary *)nonDestructiveStatusSnapshotWithCollect:(BOOL)collect {
    DingoTunnelEngine *engine = nil;
    NSString *lastErr = nil;
    BOOL established = NO;
    BOOL stopping = NO;
    @synchronized (self) {
        engine = _engine;
        lastErr = _lastError;
        established = _tunnelEstablished;
        stopping = _stopping;
    }
    uint8_t st = 0;
    uint64_t up = 0, down = 0, connAt = 0, rev = 0, activeTcp = 0;
    BOOL running = NO;
    if (engine) {
        running = [engine readStatsWithState:&st
                                    uploaded:&up
                                  downloaded:&down
                               connectedAtMs:&connAt
                                    revision:&rev
                                   activeTcp:&activeTcp];
    }
    NSString *stateStr = engine
        ? DingoIOSStateStringFromEngineState(st)
        : (lastErr.length > 0 ? DingoStateError : DingoStateDisconnected);
    if (stopping) {
        stateStr = DingoStateDisconnecting;
    } else if (running && established && self.reasserting) {
        stateStr = DingoStateConnecting;
    }
    return [@{
        DingoIPCFieldState: stateStr,
        DingoIPCFieldUploaded: @(up),
        DingoIPCFieldDownloaded: @(down),
        DingoIPCFieldConnectedAt: connAt > 0 ? @(connAt) : [NSNull null],
        DingoIPCFieldRevision: @(rev),
        DingoIPCFieldConnections: @[],
        DingoIPCFieldActiveTcp: @(activeTcp),
        DingoIPCFieldFlows: @[],
        DingoIPCFieldPartial: @(collect),
    } mutableCopy];
}

- (void)dealloc {
    [self stopDefaultPathObserver];
    [self stopMemoryPressureMonitor];
    DingoIOSControlHandle *handle = _controlHandle;
    _controlHandle = nil;
    [handle stop];
}

#pragma mark - Overridable Configuration Hooks (for tests)

- (nullable NSString *)engineHomeDirectory {
    return nil;
}

- (nullable NSString *)appGroupDirectory {
    NSString *groupID = DingoIOSInfoPlistString(DingoInfoPlistAppGroupIDKey) ?: DingoIOSDefaultAppGroupID;
    NSURL *url = [[NSFileManager defaultManager] containerURLForSecurityApplicationGroupIdentifier:groupID];
    return url.path.length > 0 ? url.path : nil;
}

- (NSString *)canonicalAppBundleIdentifier {
    NSString *configured = DingoIOSInfoPlistString(DingoInfoPlistAppBundleIDKey);
    if (configured.length > 0) {
        return configured;
    }
    NSString *bundleID = [NSBundle mainBundle].bundleIdentifier;
    if ([bundleID hasSuffix:DingoTunnelBundleSuffix] && bundleID.length > DingoTunnelBundleSuffix.length) {
        return [bundleID substringToIndex:(bundleID.length - DingoTunnelBundleSuffix.length)];
    }
    return DingoIOSDefaultAppBundleID;
}

- (nullable NSString *)embeddedServerURL {
    return DingoIOSInfoPlistString(DingoInfoPlistServerURLKey);
}

- (nullable NSString *)embeddedServerKey {
    return DingoIOSInfoPlistString(DingoInfoPlistServerKeyKey);
}

- (nullable NSString *)productVersionString {
    return DingoIOSInfoPlistString(DingoInfoPlistProductVersionKey)
        ?: DingoIOSInfoPlistString(@"CFBundleShortVersionString");
}

#pragma mark - Serial Control Queue Helper

- (void)runSyncOnControlQueue:(void (^)(void))block {
    if (dispatch_get_specific(kDingoIOSControlQueueKey) != NULL) {
        block();
    } else {
        dispatch_sync(_controlQueue, block);
    }
}

#pragma mark - Rust Control Creation / Teardown

- (nullable DingoIOSControlHandle *)createControlHandle {
    NSString *groupDir = [self appGroupDirectory];
    if (groupDir.length == 0) {
        os_log_error(DingoIOSProviderLog(), "App Group container unavailable");
        return nil;
    }

    NSString *appBundleID = [self canonicalAppBundleIdentifier];
    NSString *serverURL = [self embeddedServerURL];
    NSString *serverKey = [self embeddedServerKey];
    NSString *productVer = [self productVersionString];

    DingoIOSControlCallbackBox *box = [[DingoIOSControlCallbackBox alloc] init];
    box.provider = self;
    void *retainedBox = (void *)CFBridgingRetain(box);

    DingoTunnelControlConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.app_group_dir = groupDir.fileSystemRepresentation;
    cfg.app_bundle_id = appBundleID.UTF8String;
    // Only pass embedded defaults when both URL and Key are explicitly present.
    if (serverURL.length > 0 && serverKey.length > 0) {
        cfg.default_server_url = serverURL.UTF8String;
        cfg.default_server_key = serverKey.UTF8String;
    }
    if (productVer.length > 0) {
        cfg.product_version = productVer.UTF8String;
    }

    DingoTunnelControlCallbacks cbs;
    memset(&cbs, 0, sizeof(cbs));
    cbs.ctx = retainedBox;
    cbs.get_stats = DingoIOSControlGetStatsCB;
    cbs.on_reload_config = DingoIOSControlReloadConfigCB;
    cbs.on_renew_expiry = DingoIOSControlRenewExpiryCB;
    cbs.on_terminate_tunnel = DingoIOSControlTerminateCB;

    DingoTunnelControl *ctrl = dingo_tunnel_control_create(&cfg, &cbs);
    if (!ctrl) {
        CFBridgingRelease(retainedBox);
        os_log_error(DingoIOSProviderLog(), "dingo_tunnel_control_create returned NULL");
        return nil;
    }

    return [[DingoIOSControlHandle alloc] initWithRawHandle:ctrl retainedCtx:retainedBox];
}

- (void)stopAndDestroyControlOnControlQueue {
    DingoIOSControlHandle *handle = nil;
    @synchronized (self) {
        handle = _controlHandle;
        _controlHandle = nil;
    }
    [handle stop];
}

#pragma mark - Reassertion Helper

- (void)updateReassertingIfEstablished:(BOOL)reasserting {
    BOOL shouldUpdate = NO;
    @synchronized (self) {
        shouldUpdate = (_tunnelEstablished && !_stopping);
    }
    if (!shouldUpdate) {
        return;
    }
    if (self.reasserting != reasserting) {
        self.reasserting = reasserting;
    }
}

#pragma mark - Memory Pressure Monitor

- (void)startMemoryPressureMonitor {
    @synchronized (self) {
        if (_memoryPressureSource) {
            return;
        }
        dispatch_queue_t q = dispatch_get_global_queue(QOS_CLASS_UTILITY, 0);
        dispatch_source_t src = dispatch_source_create(
            DISPATCH_SOURCE_TYPE_MEMORYPRESSURE,
            0,
            DISPATCH_MEMORYPRESSURE_WARN | DISPATCH_MEMORYPRESSURE_CRITICAL,
            q);
        __weak __typeof__(self) weak = self;
        dispatch_source_set_event_handler(src, ^{
            __strong __typeof__(weak) self = weak;
            if (!self) return;
            unsigned long flags = dispatch_source_get_data(src);
            BOOL critical = ((flags & DISPATCH_MEMORYPRESSURE_CRITICAL) != 0);
            DingoTunnelEngine *engine = nil;
            @synchronized (self) {
                engine = self->_engine;
            }
            if (engine) {
                [engine handleMemoryPressureCritical:critical];
            } else {
                malloc_zone_pressure_relief(NULL, 0);
            }
        });
        _memoryPressureSource = src;
        dispatch_resume(src);
    }
}

- (void)stopMemoryPressureMonitor {
    dispatch_source_t src = nil;
    @synchronized (self) {
        src = _memoryPressureSource;
        _memoryPressureSource = nil;
    }
    if (src) {
        dispatch_source_cancel(src);
    }
}

#pragma mark - Default Path KVO & Physical Network Transition Handling

- (void)startDefaultPathObserver {
    @synchronized (self) {
        if (_observingDefaultPath) {
            return;
        }
        _observingDefaultPath = YES;
        _lastDefaultPath = self.defaultPath;
        _pathUnsatisfied = (_lastDefaultPath != nil && _lastDefaultPath.status == NWPathStatusUnsatisfied);
    }
    [self addObserver:self
           forKeyPath:@"defaultPath"
              options:NSKeyValueObservingOptionNew
              context:kDingoIOSDefaultPathKVOContext];
}

- (void)stopDefaultPathObserver {
    BOOL wasObserving = NO;
    @synchronized (self) {
        wasObserving = _observingDefaultPath;
        _observingDefaultPath = NO;
        _pathGeneration++;
        _lastPhysicalNetworkKind = MEOW_NETWORK_KIND_NONE;
        _physicalPathUnavailable = NO;
        _lastDefaultPath = nil;
        _pathUnsatisfied = NO;
    }
    if (wasObserving) {
        @try {
            [self removeObserver:self
                      forKeyPath:@"defaultPath"
                         context:kDingoIOSDefaultPathKVOContext];
        } @catch (NSException *ignored) {
            (void)ignored;
        }
    }
}

- (void)observeValueForKeyPath:(nullable NSString *)keyPath
                      ofObject:(nullable id)object
                        change:(nullable NSDictionary<NSKeyValueChangeKey, id> *)change
                       context:(nullable void *)context {
    if (context == kDingoIOSDefaultPathKVOContext && [keyPath isEqualToString:@"defaultPath"]) {
        NWPath *newPath = self.defaultPath;
        [self handleDefaultPathChange:newPath];
        return;
    }
    [super observeValueForKeyPath:keyPath ofObject:object change:change context:context];
}

- (void)handleDefaultPathChange:(nullable NWPath *)newPath {
    if (!newPath) return;
    BOOL satisfied = newPath.status == NWPathStatusSatisfied;
    uint64_t generation;
    @synchronized (self) {
        if (!_tunnelEstablished || _stopping || !_engine) return;
        if (satisfied ? [_lastDefaultPath isEqualToPath:newPath] : _pathUnsatisfied) return;
        _lastDefaultPath = newPath;
        _pathUnsatisfied = !satisfied;
        generation = ++_pathGeneration;
    }

    __weak __typeof__(self) weak = self;
    dispatch_async(_controlQueue, ^{
        __strong __typeof__(weak) self = weak;
        if (!self) return;

        DingoTunnelEngine *engine;
        int kind;
        @synchronized (self) {
            if (!self->_tunnelEstablished || self->_stopping || generation != self->_pathGeneration) return;
            engine = self->_engine;
            kind = self->_physicalPathUnavailable ? MEOW_NETWORK_KIND_NONE : self->_lastPhysicalNetworkKind;
        }
        if (!engine.isStarted) return;
        if (!satisfied) {
            os_log_info(DingoIOSProviderLog(), "Underlying network path unavailable");
            [self updateReassertingIfEstablished:YES];
            [engine updateNetworkKind:MEOW_NETWORK_KIND_NONE];
            malloc_zone_pressure_relief(NULL, 0);
            return;
        }

        // KVO can report changed path properties on the same working
        // interface. Only the physical monitor can establish a handoff.
        if (kind != MEOW_NETWORK_KIND_NONE) {
            [engine updateNetworkKind:kind];
        }
        if (![self verifyOrRecoverEngineOnControlQueue:engine generation:generation]) return;
        [self updateReassertingIfEstablished:NO];
        [engine evaluateExpiryIfNeeded];
        DingoIOSControlHandle *handle = self->_controlHandle;
        if (handle.rawHandle) {
            dingo_tunnel_control_notify_wake(handle.rawHandle);
        }
    });
}

- (void)handlePhysicalNetworkKindTransitionSatisfied:(BOOL)satisfied kind:(int)kind {
    // Both observers publish on the control queue. Keep the last known
    // interface through an outage to distinguish a return from a handoff.
    DingoTunnelEngine *engine;
    BOOL handoff;
    int effectiveKind;
    @synchronized (self) {
        if (!_tunnelEstablished || _stopping) return;
        engine = _engine;
        _physicalPathUnavailable = !satisfied || kind == MEOW_NETWORK_KIND_NONE;
        handoff = !_physicalPathUnavailable && _lastPhysicalNetworkKind != MEOW_NETWORK_KIND_NONE &&
                  _lastPhysicalNetworkKind != kind;
        if (!_physicalPathUnavailable) _lastPhysicalNetworkKind = kind;
        effectiveKind = _physicalPathUnavailable || _pathUnsatisfied ? MEOW_NETWORK_KIND_NONE : kind;
    }
    [engine updateNetworkKind:effectiveKind];
    if (!handoff) return;
    int aborted = [engine closeAllTCPFlows];
    os_log(DingoIOSProviderLog(), "Physical interface handoff, abortedTcp=%d", aborted);
    DingoIOSControlHandle *handle = _controlHandle;
    if (handle.rawHandle) {
        dingo_tunnel_control_notify_wake(handle.rawHandle);
    }
}

- (BOOL)verifyOrRecoverEngineOnControlQueue:(DingoTunnelEngine *)engine generation:(uint64_t)generation {
    // The synthetic DNS request shares the data queues. Confirm a timeout
    // once before tearing down active connections under load.
    for (int attempt = 0; attempt < 2; attempt++) {
        int rc = [engine runHealthProbeWithTimeoutMs:kIOSHealthProbeTimeoutMs];
        @synchronized (self) {
            if (_stopping || !_tunnelEstablished || engine != _engine ||
                _pathUnsatisfied || generation != _pathGeneration) return NO;
        }
        if (rc == 0) return YES;
        if (rc == -2 && attempt == 0) {
            DingoIOSProviderEmitTrace(NO,
                                      @"provider.lifecycle.path",
                                      0, 0, [self currentSharedSessionEpoch], [self currentLifecycleGeneration],
                                      nil, nil, kDingoIOSTimeoutHealthProbe, DingoIOSErrorKindNetwork,
                                      @"timeout", engine.revision, rc);
            os_log(DingoIOSProviderLog(), "In-TUN probe timed out, confirming");
            continue;
        }
        DingoIOSProviderEmitTrace(YES,
                                  @"provider.lifecycle.path",
                                  0, 0, [self currentSharedSessionEpoch], [self currentLifecycleGeneration],
                                  nil, DingoStateConnecting, (rc == -2) ? kDingoIOSTimeoutHealthProbe : DingoIOSTimeoutKindNone, (rc == -2) ? DingoIOSErrorKindNetwork : DingoIOSErrorKindEngine,
                                  (rc == -2) ? @"timeout" : @"failed", engine.revision, rc);
        os_log_error(DingoIOSProviderLog(), "In-TUN probe failed (rc=%d), restarting engine", rc);
        break;
    }
    [self updateReassertingIfEstablished:YES];
    NSError *restartErr = nil;
    if ([engine restartCurrentConfigWithError:&restartErr]) {
        @synchronized (self) {
            return !_stopping && !_pathUnsatisfied && generation == _pathGeneration;
        }
    }

    NSString *msg = @"Tunnel recovery failed after network change.";
    @synchronized (self) {
        if (self->_engine == engine) {
            self->_engine = nil;
            self->_osIPv6Enabled = NO;
        }
        self->_tunnelEstablished = NO;
        self->_stopping = YES;
        self->_lastError = msg;
    }
    [self stopDefaultPathObserver];
    [self stopMemoryPressureMonitor];
    if (self.reasserting) {
        self.reasserting = NO;
    }
    [self stopAndDestroyControlOnControlQueue];
    NSError *cancelErr = restartErr ?: DingoIOSTunnelError(3020, msg);
    [self cancelTunnelWithError:cancelErr];
    return NO;
}

#pragma mark - Shared Reload Implementation (IPC & Rust Control)

- (BOOL)applyReloadOnControlQueueWithYAML:(NSString *)yaml
                                 revision:(int64_t)revision
                                expiresAt:(int64_t)expiresAt
                             restartedOut:(nullable BOOL *)restartedOut
                                    error:(NSError *_Nullable *_Nullable)errorOut {
    if (restartedOut) {
        *restartedOut = NO;
    }

    DingoTunnelEngine *engine = nil;
    BOOL oldOSIPv6 = NO;
    BOOL active = NO;
    @synchronized (self) {
        active = !_stopping;
        engine = _engine;
        oldOSIPv6 = _osIPv6Enabled;
    }
    if (!active || !engine || !engine.isStarted) {
        if (errorOut) {
            *errorOut = DingoIOSTunnelError(3005, @"Tunnel engine is not running");
        }
        return NO;
    }

    BOOL newIPv6 = [DingoTunnelSettings configYAMLRequestsIPv6:yaml];
    // When turning IPv6 ON, keep tun2socks AAAA disabled until OS IPv6 routes succeed.
    // When turning IPv6 OFF, disable tun2socks AAAA first before removing OS IPv6 routes.
    BOOL engineTargetIPv6 = (newIPv6 && !oldOSIPv6) ? NO : newIPv6;
    BOOL restarted = NO;
    NSError *reloadErr = nil;

    [self updateReassertingIfEstablished:YES];

    BOOL ok = [engine reloadWithYAML:yaml
                            revision:revision
                         ipv6Enabled:engineTargetIPv6
                  diagnosticsEnabled:NO
                           expiresAt:expiresAt
                        restartedOut:&restarted
                               error:&reloadErr];
    if (!ok) {
        BOOL stillRunning = engine.isStarted;
        if (!stillRunning) {
            NSString *errMsg = reloadErr.localizedDescription ?: @"Reload failed";
            @synchronized (self) {
                self->_engine = nil;
                self->_osIPv6Enabled = NO;
                self->_tunnelEstablished = NO;
                self->_stopping = YES;
                self->_lastError = errMsg;
            }
            [self stopDefaultPathObserver];
            [self stopMemoryPressureMonitor];
            if (self.reasserting) {
                self.reasserting = NO;
            }
            [self stopAndDestroyControlOnControlQueue];
            [self cancelTunnelWithError:reloadErr];
        } else {
            BOOL unsatisfied = NO;
            @synchronized (self) { unsatisfied = self->_pathUnsatisfied; }
            if (!unsatisfied) {
                [self updateReassertingIfEstablished:NO];
            }
        }
        if (errorOut) {
            *errorOut = reloadErr;
        }
        return NO;
    }

    if (newIPv6 != oldOSIPv6) {
        os_log_info(DingoIOSProviderLog(),
                    "IPv6 mode changed on reload (%d -> %d); updating tunnel network settings",
                    oldOSIPv6 ? 1 : 0, newIPv6 ? 1 : 0);
        NEPacketTunnelNetworkSettings *updatedSettings =
            [DingoTunnelSettings settingsWithRemoteAddress:self.protocolConfiguration.serverAddress
                                               ipv6Enabled:newIPv6];
        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        NSMutableDictionary *resultBox = [NSMutableDictionary dictionary];
        [self setTunnelNetworkSettings:updatedSettings completionHandler:^(NSError *e) {
            @synchronized (resultBox) {
                if (e) resultBox[@"error"] = e;
                resultBox[@"done"] = @YES;
            }
            dispatch_semaphore_signal(sem);
        }];
        dispatch_time_t deadline = dispatch_time(DISPATCH_TIME_NOW,
                                                 (int64_t)(kIOSSettingsUpdateTimeoutSec * (double)NSEC_PER_SEC));
        long waitRC = dispatch_semaphore_wait(sem, deadline);
        NSError *netErr = nil;
        @synchronized (resultBox) {
            netErr = resultBox[@"error"];
        }
        if (waitRC != 0 || netErr) {
            DingoIOSProviderEmitTrace(YES,
                                      @"provider.reload.settings",
                                      0, 0, [self currentSharedSessionEpoch], [self currentLifecycleGeneration],
                                      nil, nil, (waitRC != 0) ? kDingoIOSTimeoutSettingsUpdate : DingoIOSTimeoutKindNone, (waitRC != 0) ? DingoIOSErrorKindNetwork : DingoIOSErrorKindEngine,
                                      (waitRC != 0) ? @"timeout" : @"failed", revision, (long)netErr.code);
            os_log_error(DingoIOSProviderLog(),
                         "Failed updating IPv6 tunnel settings after reload (timeout=%d, code=%ld)",
                         waitRC != 0 ? 1 : 0, (long)netErr.code);
            if (newIPv6) {
                [engine applyIPv6Enabled:NO];
            }
        } else {
            @synchronized (self) {
                self->_osIPv6Enabled = newIPv6;
            }
            if (newIPv6) {
                [engine applyIPv6Enabled:YES];
            }
        }
    }

    BOOL unsatisfied = NO;
    @synchronized (self) { unsatisfied = self->_pathUnsatisfied; }
    if (!unsatisfied) {
        [self updateReassertingIfEstablished:NO];
    }

    if (restartedOut) {
        *restartedOut = restarted;
    }
    return YES;
}

#pragma mark - Rust Control Callback Handlers

- (BOOL)handleControlGetStats:(DingoTunnelEngineStats *)outStats {
    memset(outStats, 0, sizeof(*outStats));
    // Called by Rust worker threads (possibly from inside `dingo_tunnel_control_status`):
    // one short lock, no file or queue access.
    DingoTunnelEngine *engine = nil;
    BOOL stopping = NO;
    BOOL established = NO;
    uint64_t sessionEpoch = 0;
    @synchronized (self) {
        engine = _engine;
        stopping = _stopping;
        established = _tunnelEstablished;
        sessionEpoch = _tunnelSessionEpoch;
    }
    if (!engine) {
        outStats->state = stopping ? 3 : 0;
        return NO;
    }
    uint8_t st = 0;
    uint64_t up = 0, down = 0, connAt = 0, rev = 0, activeTcp = 0;
    BOOL running = [engine readStatsWithState:&st
                                     uploaded:&up
                                   downloaded:&down
                                connectedAtMs:&connAt
                                     revision:&rev
                                    activeTcp:&activeTcp];
    if (stopping) {
        st = 3;
    } else if (running && established && self.reasserting && st == 2) {
        st = 1;
    }
    outStats->state = st;
    outStats->uploaded = up;
    outStats->downloaded = down;
    outStats->connected_at_ms = connAt;
    outStats->revision = rev;
    outStats->active_tcp = activeTcp;
    outStats->session_epoch = sessionEpoch;
    return running;
}

- (int32_t)handleControlReloadYAML:(NSString *)yaml
                          revision:(int64_t)revision
                         expiresAt:(int64_t)expiresAt
                            errBuf:(char *_Nullable)errBuf
                         errBufLen:(size_t)errBufLen {
    __block BOOL ok = NO;
    __block NSError *reloadErr = nil;
    [self runSyncOnControlQueue:^{
        ok = [self applyReloadOnControlQueueWithYAML:yaml
                                            revision:revision
                                           expiresAt:expiresAt
                                        restartedOut:nil
                                               error:&reloadErr];
    }];
    uint64_t epoch = [self currentSharedSessionEpoch];
    if (!ok) {
        DingoIOSProviderEmitTrace(YES,
                                  @"provider.ctrl.reload",
                                  0, 0, epoch, [self currentLifecycleGeneration],
                                  nil, nil, DingoIOSTimeoutKindNone,
                                  DingoIOSErrorKindForError(reloadErr) ?: DingoIOSErrorKindEngine,
                                  @"failed", revision, (long)reloadErr.code);
        DingoIOSCopyCError(reloadErr.localizedDescription ?: @"Reload failed", errBuf, errBufLen);
        return -1;
    }
    DingoIOSProviderEmitTrace(NO,
                              @"provider.ctrl.reload",
                              0, 0, epoch, [self currentLifecycleGeneration],
                              nil, DingoStateConnected, DingoIOSTimeoutKindNone, nil,
                              @"ok", revision, 0);
    return 0;
}

- (BOOL)handleControlRenewExpiry:(int64_t)expiresAt forRevision:(int64_t)revision {
    DingoTunnelEngine *engine = nil;
    @synchronized (self) {
        engine = _engine;
    }
    if (!engine) {
        return NO;
    }
    BOOL accepted = [engine renewExpiry:expiresAt forMatchingRevision:revision];
    DingoIOSProviderEmitTrace(!accepted,
                              @"provider.ctrl.renew",
                              0, 0, [self currentSharedSessionEpoch], [self currentLifecycleGeneration],
                              nil, nil, DingoIOSTimeoutKindNone, accepted ? nil : DingoIOSErrorKindStaleSession,
                              accepted ? @"ok" : @"ignored", revision, 0);
    return accepted;
}

- (void)handleControlTerminateWithReasonCode:(uint32_t)reasonCode message:(NSString *)message {
    NSString *termErrKind = DingoIOSErrorKindCancelled;
    switch (reasonCode) {
        case 1: termErrKind = DingoIOSErrorKindRevoked; break;
        case 2: termErrKind = DingoIOSErrorKindExpired; break;
        case 3: termErrKind = DingoIOSErrorKindStaleSession; break;
        default: break;
    }
    DingoIOSProviderEmitTrace(YES,
                              @"provider.ctrl.terminate",
                              0, 0, [self currentSharedSessionEpoch], [self currentLifecycleGeneration],
                              nil, DingoStateDisconnected, DingoIOSTimeoutKindNone, termErrKind,
                              @"terminate", 0, (long)reasonCode);
    os_log_info(DingoIOSProviderLog(),
                "Rust control plane requested tunnel termination (reason=%u)", reasonCode);
    __weak __typeof__(self) weak = self;
    dispatch_async(_controlQueue, ^{
        __strong __typeof__(weak) self = weak;
        if (!self) return;

        DingoTunnelEngine *engine = nil;
        BOOL alreadyStopping = NO;
        @synchronized (self) {
            alreadyStopping = self->_stopping;
            self->_stopping = YES;
            self->_tunnelEstablished = NO;
            self->_lastError = message;
            engine = self->_engine;
            self->_engine = nil;
            self->_osIPv6Enabled = NO;
        }
        [self stopDefaultPathObserver];
        [self stopMemoryPressureMonitor];
        if (self.reasserting) {
            self.reasserting = NO;
        }
        if (engine) {
            [engine stop];
        } else {
            dingo_enable_diagnostics(0);
        }
        // Stop/destroy control cleanly off the Rust callback thread so cleanup is deterministic
        // even if the OS skips or delays stopTunnelWithReason:.
        [self stopAndDestroyControlOnControlQueue];

        if (!alreadyStopping) {
            NSError *err = DingoIOSTunnelError(DingoIOSErrorCodeForTerminationReason(reasonCode), message);
            [self cancelTunnelWithError:err];
        }
    });
}

#pragma mark - NEPacketTunnelProvider Lifecycle

/// Returns a stale-session start error (after tracing it) when `requested` is no
/// longer the shared session epoch, otherwise nil. `*resolved` receives the epoch.
- (nullable NSError *)staleStartErrorForEpoch:(uint64_t)requested
                                    requestID:(uint64_t)requestID
                                       source:(NSString *)source
                                   generation:(uint64_t)generation
                                     revision:(int64_t)revision
                                     resolved:(uint64_t *)resolved {
    if (![self checkRequestedEpoch:requested
                         diskEpoch:DingoIOSReadSessionEpoch([self appGroupDirectory])
                          resolved:resolved]) {
        return nil;
    }
    DingoIOSProviderEmitTrace(YES,
                              source,
                              requestID, requested, *resolved, generation,
                              nil, DingoStateError, DingoIOSTimeoutKindNone, DingoIOSErrorKindStaleSession,
                              @"stale", revision, 3012);
    return DingoIOSTunnelError(3012, DingoIOSStaleSessionErrorMessage);
}

- (void)startTunnelWithOptions:(nullable NSDictionary<NSString *, NSObject *> *)options
             completionHandler:(void (^)(NSError *_Nullable error))completionHandler {
    // Extract non-sensitive inline options (if launched by the Dingo app).
    NSString *inlineYAML = nil;
    id yamlObj = options[DingoTunnelOptionYAMLKey];
    if ([yamlObj isKindOfClass:[NSString class]] && [(NSString *)yamlObj length] > 0) {
        inlineYAML = (NSString *)yamlObj;
    }
    int64_t inlineRevision = 0;
    DingoIOSExtractPositiveInt64(options[DingoTunnelOptionRevisionKey], &inlineRevision);
    int64_t inlineExpiresAt = 0;
    DingoIOSExtractPositiveInt64(options[DingoTunnelOptionExpiresAtKey], &inlineExpiresAt);
    uint64_t inlineRequestID = 0;
    DingoIOSExtractUnsignedInt64(options[DingoIOSTunnelOptionRequestIDKey], &inlineRequestID);
    uint64_t inlineSessionEpoch = 0;
    DingoIOSExtractUnsignedInt64(options[DingoIOSTunnelOptionSessionEpochKey], &inlineSessionEpoch);
    NSString *startSource = inlineYAML.length > 0 ? @"provider.start.inline" : @"provider.start.settings";

    // Reject stale start requests BEFORE mutating lifecycle generation, stopping
    // any active engine, or applying YAML/network settings.
    uint64_t preResolvedEpoch = 0;
    NSError *preStaleErr = [self staleStartErrorForEpoch:inlineSessionEpoch
                                               requestID:inlineRequestID
                                                  source:startSource
                                              generation:[self currentLifecycleGeneration]
                                                revision:inlineRevision
                                                resolved:&preResolvedEpoch];
    if (preStaleErr) {
        completionHandler(preStaleErr);
        return;
    }

    uint64_t startGeneration;
    @synchronized (self) {
        startGeneration = ++_lifecycleGeneration;
        _stopping = NO;
    }

    DingoIOSProviderEmitTrace(NO,
                              startSource,
                              inlineRequestID, inlineSessionEpoch, preResolvedEpoch, startGeneration,
                              nil, DingoStateConnecting, DingoIOSTimeoutKindNone, nil,
                              @"begin", inlineRevision, 0);
    [self recordTracedState:DingoStateConnecting
                     source:startSource
                  requestId:inlineRequestID
                   reqEpoch:inlineSessionEpoch
                   curEpoch:preResolvedEpoch
                   revision:inlineRevision];

    __weak __typeof__(self) weak = self;
    dispatch_async(_controlQueue, ^{
        __strong __typeof__(weak) self = weak;
        if (!self) {
            completionHandler(nil);
            return;
        }

        BOOL cancelledBeforeQueue = NO;
        @synchronized (self) {
            cancelledBeforeQueue = self->_lifecycleGeneration != startGeneration || self->_stopping;
        }
        if (cancelledBeforeQueue) {
            NSError *cancelErr = DingoIOSTunnelError(3009, @"Tunnel startup was cancelled.");
            completionHandler(cancelErr);
            return;
        }

        uint64_t queueResolvedEpoch = 0;
        NSError *queueStaleErr = [self staleStartErrorForEpoch:inlineSessionEpoch
                                                     requestID:inlineRequestID
                                                        source:startSource
                                                    generation:startGeneration
                                                      revision:inlineRevision
                                                      resolved:&queueResolvedEpoch];
        if (queueStaleErr) {
            completionHandler(queueStaleErr);
            return;
        }

        // Clean up any stale state from an interrupted prior run.
        [self stopDefaultPathObserver];
        [self stopMemoryPressureMonitor];
        [self stopAndDestroyControlOnControlQueue];
        DingoTunnelEngine *staleEngine = nil;
        @synchronized (self) {
            staleEngine = self->_engine;
            self->_engine = nil;
            self->_osIPv6Enabled = NO;
            self->_tunnelEstablished = NO;
        }
        if (staleEngine) {
            [staleEngine stop];
        }

        DingoIOSControlHandle *ctrlHandle = [self createControlHandle];

        NSString *yaml = inlineYAML;
        int64_t revision = inlineRevision > 0 ? inlineRevision : 1;
        int64_t expiresAt = inlineExpiresAt;

        // Both launch paths need the control worker to observe logout and revocation.
        if (!ctrlHandle.rawHandle) {
            NSError *err = yaml.length == 0
                ? DingoIOSTunnelError(3001, @"No Dingo configuration supplied. Please connect from the Dingo app.")
                : DingoIOSTunnelError(3020, @"Tunnel control plane failed to start.");
            @synchronized (self) { self->_lastError = err.localizedDescription; }
            os_log_error(DingoIOSProviderLog(), "startTunnel failed: control plane unavailable");
            completionHandler(err);
            return;
        }

        // Settings and On-Demand launches obtain signed configuration through Rust.
        if (yaml.length == 0) {
            DingoTunnelStartConfig *startCfg = dingo_tunnel_control_prepare_start_config(ctrlHandle.rawHandle, true);
            if (!startCfg) {
                [ctrlHandle stop];
                NSError *err = DingoIOSTunnelError(3002, @"Failed to load signed VPN configuration. Please open the Dingo app.");
                @synchronized (self) { self->_lastError = err.localizedDescription; }
                os_log_error(DingoIOSProviderLog(), "startTunnel failed: prepare_start_config returned NULL");
                completionHandler(err);
                return;
            }

            if (startCfg->error != NULL && startCfg->error[0] != '\0') {
                NSString *errMsg = [NSString stringWithUTF8String:startCfg->error]
                    ?: @"Failed to verify signed VPN configuration.";
                dingo_tunnel_control_free_start_config(startCfg);
                [ctrlHandle stop];
                NSError *err = DingoIOSTunnelError(3003, errMsg);
                @synchronized (self) { self->_lastError = errMsg; }
                os_log_error(DingoIOSProviderLog(), "startTunnel failed: signed config preparation rejected");
                completionHandler(err);
                return;
            }

            if (startCfg->yaml != NULL && startCfg->yaml[0] != '\0') {
                yaml = [NSString stringWithUTF8String:startCfg->yaml];
            }
            revision = (startCfg->revision > 0 && startCfg->revision <= (uint64_t)INT64_MAX)
                ? (int64_t)startCfg->revision
                : 1;
            expiresAt = (startCfg->expires_at_secs <= (uint64_t)INT64_MAX)
                ? (int64_t)startCfg->expires_at_secs
                : INT64_MAX;
            dingo_tunnel_control_free_start_config(startCfg);

            if (yaml.length == 0) {
                [ctrlHandle stop];
                NSError *err = DingoIOSTunnelError(3001, @"No Dingo configuration available. Please connect from the Dingo app.");
                @synchronized (self) { self->_lastError = err.localizedDescription; }
                completionHandler(err);
                return;
            }
        }

        if (expiresAt > 0 && expiresAt <= (int64_t)time(NULL)) {
            [ctrlHandle stop];
            NSError *err = DingoIOSTunnelError(3010, @"VPN configuration has expired. Please reconnect to renew.");
            @synchronized (self) { self->_lastError = err.localizedDescription; }
            os_log_error(DingoIOSProviderLog(), "startTunnel failed: configuration already expired (expiresAt=%lld)", expiresAt);
            completionHandler(err);
            return;
        }

        BOOL ipv6Enabled = [DingoTunnelSettings configYAMLRequestsIPv6:yaml];
        NSString *remoteAddr = self.protocolConfiguration.serverAddress;
        NEPacketTunnelNetworkSettings *settings =
            [DingoTunnelSettings settingsWithRemoteAddress:remoteAddr ipv6Enabled:ipv6Enabled];

        os_log_info(DingoIOSProviderLog(),
                    "Applying iOS tunnel network settings (revision=%lld, ipv6=%d, expiresAt=%lld)",
                    revision, ipv6Enabled ? 1 : 0, expiresAt);

        dispatch_queue_t controlQueue = self->_controlQueue;
        [self setTunnelNetworkSettings:settings completionHandler:^(NSError *settingsErr) {
            dispatch_async(controlQueue, ^{
                __strong __typeof__(weak) strongSelf = weak;
                if (!strongSelf) {
                    [ctrlHandle stop];
                    completionHandler(settingsErr);
                    return;
                }
                BOOL cancelledWhileStarting = NO;
                @synchronized (strongSelf) {
                    cancelledWhileStarting = strongSelf->_stopping ||
                        strongSelf->_lifecycleGeneration != startGeneration;
                }
                if (cancelledWhileStarting) {
                    [ctrlHandle stop];
                    NSError *cancelErr = DingoIOSTunnelError(3009, @"Tunnel startup was cancelled.");
                    completionHandler(cancelErr);
                    return;
                }
                if (settingsErr) {
                    [ctrlHandle stop];
                    @synchronized (strongSelf) {
                        strongSelf->_lastError = settingsErr.localizedDescription;
                    }
                    os_log_error(DingoIOSProviderLog(),
                                 "setTunnelNetworkSettings failed (code=%ld)", (long)settingsErr.code);
                    completionHandler(settingsErr);
                    return;
                }

                uint64_t postSettingsEpoch = 0;
                NSError *staleErr = [strongSelf staleStartErrorForEpoch:inlineSessionEpoch
                                                              requestID:inlineRequestID
                                                                 source:startSource
                                                             generation:startGeneration
                                                               revision:revision
                                                               resolved:&postSettingsEpoch];
                if (staleErr) {
                    [ctrlHandle stop];
                    [strongSelf setTunnelNetworkSettings:nil completionHandler:^(NSError *clearErr) {
                        (void)clearErr;
                        completionHandler(staleErr);
                    }];
                    return;
                }

                DingoTunnelEngine *engine =
                    [[DingoTunnelEngine alloc] initWithPacketFlow:strongSelf.packetFlow
                                                    homeDirectory:[strongSelf engineHomeDirectory]
                                                     controlQueue:strongSelf->_controlQueue];
                engine.mobileMode = YES;

                __weak __typeof__(strongSelf) weakProvider = strongSelf;
                __weak __typeof__(engine) weakEngine = engine;
                engine.onExpired = ^(int64_t expiredRev, int64_t expiredAt) {
                    __strong __typeof__(weakProvider) provider = weakProvider;
                    __strong __typeof__(weakEngine) strongEngine = weakEngine;
                    if (!provider) {
                        return;
                    }
                    NSString *msg = @"VPN configuration expired. Please reconnect to renew.";
                    BOOL alreadyStopping = NO;
                    @synchronized (provider) {
                        alreadyStopping = provider->_stopping;
                        provider->_stopping = YES;
                        provider->_tunnelEstablished = NO;
                        if (provider->_engine == strongEngine) {
                            provider->_engine = nil;
                            provider->_osIPv6Enabled = NO;
                        }
                        provider->_lastError = msg;
                    }
                    [provider stopDefaultPathObserver];
                    [provider stopMemoryPressureMonitor];
                    if (provider.reasserting) {
                        provider.reasserting = NO;
                    }
                    [provider stopAndDestroyControlOnControlQueue];
                    os_log_info(DingoIOSProviderLog(),
                                "Configuration expired (revision=%lld, expiresAt=%lld); cancelling tunnel",
                                expiredRev, expiredAt);
                    if (!alreadyStopping) {
                        NSError *expiryErr = DingoIOSTunnelError(3010, msg);
                        [provider cancelTunnelWithError:expiryErr];
                    }
                };
                engine.onNetworkPathChanged = ^(BOOL satisfied, int kind) {
                    dispatch_async(controlQueue, ^{
                        __strong __typeof__(weakProvider) provider = weakProvider;
                        if (!provider || provider->_engine != weakEngine) return;
                        [provider handlePhysicalNetworkKindTransitionSatisfied:satisfied kind:kind];
                    });
                };

                NSError *startErr = nil;
                if (![engine startWithYAML:yaml
                                  revision:revision
                               ipv6Enabled:ipv6Enabled
                        diagnosticsEnabled:NO
                                 expiresAt:expiresAt
                                     error:&startErr]) {
                    [ctrlHandle stop];
                    NSString *msg = startErr.localizedDescription ?: @"Engine start failed";
                    @synchronized (strongSelf) {
                        strongSelf->_osIPv6Enabled = NO;
                        strongSelf->_tunnelEstablished = NO;
                        strongSelf->_lastError = msg;
                    }
                    os_log_error(DingoIOSProviderLog(),
                                 "Engine start failed (code=%ld)", (long)startErr.code);
                    [strongSelf setTunnelNetworkSettings:nil completionHandler:^(NSError *clearErr) {
                        (void)clearErr;
                        completionHandler(startErr);
                    }];
                    return;
                }

                // Rust records the epoch inside `dingo_tunnel_control_start`; the same
                // value is what this tunnel reports as the session it runs under.
                uint64_t epochBeforeControl = DingoIOSReadSessionEpoch([strongSelf appGroupDirectory]);
                @synchronized (strongSelf) {
                    strongSelf->_engine = engine;
                    strongSelf->_controlHandle = ctrlHandle;
                    strongSelf->_osIPv6Enabled = ipv6Enabled;
                    strongSelf->_tunnelEstablished = YES;
                    strongSelf->_stopping = NO;
                    strongSelf->_lastError = nil;
                    strongSelf->_tunnelSessionEpoch = epochBeforeControl > 0 ? epochBeforeControl : inlineSessionEpoch;
                }

                [strongSelf startMemoryPressureMonitor];
                [strongSelf startDefaultPathObserver];

                // A tunnel whose control plane is not running can never be revoked, logged
                // out or switched away, and the app may have changed the session while the
                // engine was starting. Fail closed instead of leaving it up unwatched.
                int32_t rc = dingo_tunnel_control_start(
                    ctrlHandle.rawHandle,
                    (uint64_t)(revision > 0 ? revision : 0),
                    (uint64_t)(expiresAt > 0 ? expiresAt : 0));
                uint64_t epochAfterControl = DingoIOSReadSessionEpoch([strongSelf appGroupDirectory]);
                BOOL epochMoved = epochAfterControl > 0 &&
                    ((epochBeforeControl > 0 && epochAfterControl != epochBeforeControl) ||
                     (inlineSessionEpoch > 0 && epochAfterControl != inlineSessionEpoch));
                if (rc != 0 || epochMoved) {
                    NSError *startupErr = epochMoved
                        ? DingoIOSTunnelError(3012, DingoIOSStaleSessionErrorMessage)
                        : DingoIOSTunnelError(3020, @"Tunnel control plane failed to start.");
                    DingoIOSProviderEmitTrace(YES,
                                              startSource,
                                              inlineRequestID, inlineSessionEpoch, epochAfterControl,
                                              startGeneration,
                                              nil, DingoStateError, DingoIOSTimeoutKindNone,
                                              DingoIOSErrorKindForError(startupErr),
                                              epochMoved ? @"stale" : @"failed", revision, rc);
                    [strongSelf recordTracedState:DingoStateError
                                           source:startSource
                                        requestId:inlineRequestID
                                         reqEpoch:inlineSessionEpoch
                                         curEpoch:epochAfterControl
                                         revision:revision];
                    [strongSelf abortStartupWithError:startupErr
                                           generation:startGeneration
                                           completion:completionHandler];
                    return;
                }

                [strongSelf recordTracedState:DingoStateConnected
                                       source:startSource
                                    requestId:inlineRequestID
                                     reqEpoch:inlineSessionEpoch
                                     curEpoch:[strongSelf currentSharedSessionEpoch]
                                     revision:revision];
                os_log_info(DingoIOSProviderLog(), "iOS tunnel started successfully (revision=%lld)", revision);
                completionHandler(nil);
            });
        }];
    });
}

/// Tears down a tunnel whose control plane failed or went stale during startup.
/// A concurrent `stopTunnelWithReason:` (new lifecycle generation) owns teardown.
- (void)abortStartupWithError:(NSError *)error
                   generation:(uint64_t)generation
                   completion:(void (^)(NSError *_Nullable))completion {
    DingoTunnelEngine *engine = nil;
    BOOL superseded = NO;
    @synchronized (self) {
        superseded = _lifecycleGeneration != generation;
        if (!superseded) {
            engine = _engine;
            _engine = nil;
            _osIPv6Enabled = NO;
            _tunnelEstablished = NO;
            _stopping = YES;
            _lastError = error.localizedDescription;
        }
    }
    if (superseded) {
        completion(error);
        return;
    }
    [self stopDefaultPathObserver];
    [self stopMemoryPressureMonitor];
    if (self.reasserting) {
        self.reasserting = NO;
    }
    [self stopAndDestroyControlOnControlQueue];
    [engine stop];
    [self setTunnelNetworkSettings:nil completionHandler:^(NSError *clearErr) {
        (void)clearErr;
        completion(error);
    }];
}

- (void)stopTunnelWithReason:(NEProviderStopReason)reason
           completionHandler:(void (^)(void))completionHandler {
    os_log_info(DingoIOSProviderLog(), "stopTunnelWithReason=%ld", (long)reason);
    meow_core_log(2, "Dingo: stopTunnel requested");

    uint64_t stopGeneration;
    @synchronized (self) {
        stopGeneration = ++_lifecycleGeneration;
        _stopping = YES;
        _tunnelEstablished = NO;
    }
    uint64_t stopEpoch = [self currentSharedSessionEpoch];
    DingoIOSProviderEmitTrace(NO,
                              @"provider.lifecycle.stop",
                              0, 0, stopEpoch, stopGeneration,
                              nil, DingoStateDisconnecting, DingoIOSTimeoutKindNone, nil,
                              @"begin", 0, (long)reason);
    [self recordTracedState:DingoStateDisconnecting
                     source:@"provider.lifecycle.stop"
                  requestId:0
                   reqEpoch:0
                   curEpoch:stopEpoch
                   revision:0];
    [self stopDefaultPathObserver];
    [self stopMemoryPressureMonitor];

    __weak __typeof__(self) weak = self;
    dispatch_async(_controlQueue, ^{
        __strong __typeof__(weak) self = weak;
        if (!self) {
            completionHandler();
            return;
        }
        if (self.reasserting) {
            self.reasserting = NO;
        }

        // Stop Rust control BEFORE stopping engine so final aggregate traffic counters
        // can be read via get_stats and best-effort flushed while the session concludes.
        [self stopAndDestroyControlOnControlQueue];

        DingoTunnelEngine *engine = nil;
        @synchronized (self) {
            engine = self->_engine;
            self->_engine = nil;
            self->_osIPv6Enabled = NO;
        }
        if (engine) {
            [engine stop];
        } else {
            dingo_enable_diagnostics(0);
        }

        malloc_zone_pressure_relief(NULL, 0);
        [self recordTracedState:DingoStateDisconnected
                         source:@"provider.lifecycle.stop"
                      requestId:0
                       reqEpoch:0
                       curEpoch:[self currentSharedSessionEpoch]
                       revision:0];
        os_log_info(DingoIOSProviderLog(), "iOS tunnel stopped cleanly");
        completionHandler();
    });
}

- (void)sleepWithCompletionHandler:(void (^)(void))completionHandler {
    os_log_info(DingoIOSProviderLog(), "sleep: preserving iOS tunnel across device sleep");
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        malloc_zone_pressure_relief(NULL, 0);
        completionHandler();
    });
}

- (void)wake {
    os_log_info(DingoIOSProviderLog(), "wake: resuming iOS tunnel");
    __weak __typeof__(self) weak = self;
    dispatch_async(_controlQueue, ^{
        __strong __typeof__(weak) self = weak;
        if (!self) return;

        DingoTunnelEngine *engine = nil;
        DingoIOSControlHandle *ctrlHandle = nil;
        BOOL active = NO;
        @synchronized (self) {
            active = (self->_tunnelEstablished && !self->_stopping);
            engine = self->_engine;
            ctrlHandle = self->_controlHandle;
        }
        if (!active || !engine || !engine.isStarted) {
            return;
        }

        [engine evaluateExpiryIfNeeded];
        if (ctrlHandle.rawHandle) {
            dingo_tunnel_control_notify_wake(ctrlHandle.rawHandle);
        }

        uint64_t generation;
        @synchronized (self) {
            if (self->_pathUnsatisfied) return;
            generation = self->_pathGeneration;
        }
        if ([self verifyOrRecoverEngineOnControlQueue:engine generation:generation]) {
            [self updateReassertingIfEstablished:NO];
        }
    });
}

#pragma mark - App Message IPC

/// Current structured control-plane status from Rust (`nil` when no control plane).
/// Rust calls back into `handleControlGetStats` from inside this call, which takes
/// the provider lock only briefly; callers must therefore not hold it here.
- (nullable NSDictionary *)controlStatusForRequestID:(uint64_t)requestID {
    DingoIOSControlHandle *handle = nil;
    @synchronized (self) {
        handle = _controlHandle;
    }
    if (!handle.rawHandle) {
        return nil;
    }
    char *raw = dingo_tunnel_control_status(handle.rawHandle, requestID);
    if (!raw) {
        return nil;
    }
    NSDictionary *parsed = DingoIOSParseControlJSON(raw);
    dingo_tunnel_control_free_string(raw);
    return parsed;
}

/// `ok:false` reply for a request whose epoch is stale; traces it once.
- (NSData *)staleReplyForSource:(NSString *)source
                      requestID:(uint64_t)requestID
                 requestedEpoch:(uint64_t)requestedEpoch
                  resolvedEpoch:(uint64_t)resolvedEpoch
                       revision:(int64_t)revision
                           body:(NSDictionary *)body {
    DingoIOSProviderEmitTrace(YES,
                              source,
                              requestID, requestedEpoch, resolvedEpoch, [self currentLifecycleGeneration],
                              nil, nil, DingoIOSTimeoutKindNone, DingoIOSErrorKindStaleSession,
                              @"stale", revision, 3012);
    NSMutableDictionary *resp = [body mutableCopy];
    resp[DingoIPCFieldOK] = @NO;
    if (resp[DingoIPCFieldError] == nil) {
        resp[DingoIPCFieldError] = DingoIOSStaleSessionErrorMessage;
    }
    return DingoIOSEncodeJSONResponseWithContext(resp, requestID, resolvedEpoch,
                                                 DingoIOSErrorKindStaleSession);
}

- (void)handleAppMessage:(NSData *)messageData
       completionHandler:(nullable void (^)(NSData *_Nullable responseData))completionHandler {
    if (!completionHandler) {
        return;
    }
    // One epoch-file read per message; steady-state status polling stays cheap.
    uint64_t diskEpoch = DingoIOSReadSessionEpoch([self appGroupDirectory]);
    uint64_t baseEpoch = 0;
    [self checkRequestedEpoch:0 diskEpoch:diskEpoch resolved:&baseEpoch];

    // Every rejected message: one trace line and one `invalidRequest` reply.
    NSData *(^reject)(NSString *, uint64_t, uint64_t, NSString *) =
        ^NSData *(NSString *source, uint64_t reqID, uint64_t reqEpoch, NSString *message) {
            DingoIOSProviderEmitTrace(YES,
                                      source,
                                      reqID, reqEpoch, baseEpoch, [self currentLifecycleGeneration],
                                      nil, DingoStateError, DingoIOSTimeoutKindNone, DingoIOSErrorKindInvalidRequest,
                                      @"rejected", 0, 0);
            return DingoIOSEncodeJSONResponseWithContext(@{
                DingoIPCFieldOK: @NO,
                DingoIPCFieldState: DingoStateError,
                DingoIPCFieldError: message,
            }, reqID, baseEpoch, DingoIOSErrorKindInvalidRequest);
        };

    if (!messageData || messageData.length == 0) {
        completionHandler(reject(@"provider.ipc.invalid", 0, 0, @"Empty IPC message"));
        return;
    }
    id parsed = [NSJSONSerialization JSONObjectWithData:messageData options:0 error:nil];
    if (![parsed isKindOfClass:[NSDictionary class]]) {
        completionHandler(reject(@"provider.ipc.invalid", 0, 0, @"Invalid IPC JSON"));
        return;
    }

    NSDictionary *msg = (NSDictionary *)parsed;
    uint64_t requestID = 0;
    uint64_t requestedEpoch = 0;
    BOOL validReqID = DingoIOSParseRequestIDFromMessage(msg, &requestID);
    BOOL validEpoch = DingoIOSExtractOptionalUnsignedInt64(msg[DingoIOSIPCFieldSessionEpoch], &requestedEpoch);
    if (!validReqID) {
        completionHandler(reject(@"provider.ipc.invalid", 0, validEpoch ? requestedEpoch : 0,
                                 @"Invalid IPC requestId"));
        return;
    }
    if (!validEpoch) {
        completionHandler(reject(@"provider.ipc.invalid", requestID, 0, @"Invalid IPC sessionEpoch"));
        return;
    }
    id cmdObj = msg[DingoIPCCommandKey];
    if (![cmdObj isKindOfClass:[NSString class]]) {
        completionHandler(reject(@"provider.ipc.invalid", requestID, requestedEpoch, @"Missing IPC command"));
        return;
    }
    NSString *cmd = (NSString *)cmdObj;

    if ([cmd isEqualToString:DingoIPCCommandStatus]) {
        // Local IPC supports real bounded local flows when collect=true; remote
        // diagnostics are permanently disabled on iOS regardless of caller input.
        BOOL collect = DingoIOSExtractOptionalJSONBool(msg[DingoIPCFieldCollect], YES);
        int64_t reqRevision = 0;
        DingoIOSExtractPositiveInt64(msg[DingoIPCFieldRevision], &reqRevision);
        int64_t reqExpiresAt = 0;
        DingoIOSExtractPositiveInt64(msg[DingoIPCFieldExpiresAt], &reqExpiresAt);

        NSDictionary *ctrlStatus = [self controlStatusForRequestID:requestID];
        uint64_t authoritativeEpoch = diskEpoch;
        if (authoritativeEpoch == 0) {
            DingoIOSExtractUnsignedInt64(ctrlStatus[DingoIOSIPCFieldSessionEpoch], &authoritativeEpoch);
        }
        uint64_t resolvedEpoch = 0;
        if ([self checkRequestedEpoch:requestedEpoch diskEpoch:authoritativeEpoch resolved:&resolvedEpoch]) {
            completionHandler([self staleReplyForSource:@"provider.ipc.status"
                                              requestID:requestID
                                         requestedEpoch:requestedEpoch
                                          resolvedEpoch:resolvedEpoch
                                               revision:reqRevision
                                                   body:[self nonDestructiveStatusSnapshotWithCollect:collect]]);
            return;
        }

        DingoTunnelEngine *engine = nil;
        NSString *lastErr = nil;
        BOOL established = NO;
        BOOL stopping = NO;
        @synchronized (self) {
            engine = _engine;
            lastErr = _lastError;
            established = _tunnelEstablished;
            stopping = _stopping;
        }

        if (engine && reqExpiresAt > 0 && reqRevision > 0) {
            [engine renewExpiry:reqExpiresAt forMatchingRevision:reqRevision];
        }

        NSMutableDictionary *snap = engine
            ? [[engine statusSnapshotWithDiagnostics:NO collectConnections:collect] mutableCopy]
            : [@{
                DingoIPCFieldState: lastErr.length > 0 ? DingoStateError : DingoStateDisconnected,
                DingoIPCFieldUploaded: @0,
                DingoIPCFieldDownloaded: @0,
                DingoIPCFieldConnectedAt: [NSNull null],
                DingoIPCFieldError: lastErr.length > 0 ? lastErr : [NSNull null],
                DingoIPCFieldRevision: @0,
                DingoIPCFieldConnections: @[],
                DingoIPCFieldActiveTcp: @0,
                DingoIPCFieldFlows: @[],
                DingoIPCFieldPartial: @NO,
            } mutableCopy];

        if (stopping) {
            snap[DingoIPCFieldState] = DingoStateDisconnecting;
        } else if (engine && engine.isStarted && established && self.reasserting) {
            snap[DingoIPCFieldState] = DingoStateConnecting;
        }

        snap[DingoIPCFieldConnections] = @[];
        snap[DingoIPCFieldOK] = @YES;
        DingoIOSMergeControlMetadata(snap, ctrlStatus, requestID, resolvedEpoch);

        NSString *snapState = [snap[DingoIPCFieldState] isKindOfClass:[NSString class]]
            ? (NSString *)snap[DingoIPCFieldState]
            : DingoStateDisconnected;
        int64_t snapRev = [snap[DingoIPCFieldRevision] isKindOfClass:[NSNumber class]]
            ? [(NSNumber *)snap[DingoIPCFieldRevision] longLongValue]
            : 0;
        [self recordTracedState:snapState
                         source:@"provider.ipc.status"
                      requestId:requestID
                       reqEpoch:requestedEpoch
                       curEpoch:resolvedEpoch
                       revision:snapRev];

        completionHandler(DingoIOSEncodeJSONResponse(snap));
        return;
    }

    if ([cmd isEqualToString:DingoIPCCommandValidate]) {
        uint64_t resolvedEpoch = 0;
        if ([self checkRequestedEpoch:requestedEpoch diskEpoch:diskEpoch resolved:&resolvedEpoch]) {
            completionHandler([self staleReplyForSource:@"provider.ipc.validate"
                                              requestID:requestID
                                         requestedEpoch:requestedEpoch
                                          resolvedEpoch:resolvedEpoch
                                               revision:0
                                                   body:@{}]);
            return;
        }
        id yamlObj = msg[DingoIPCFieldYAML];
        if (![yamlObj isKindOfClass:[NSString class]] || [(NSString *)yamlObj length] == 0) {
            completionHandler(DingoIOSEncodeJSONResponseWithContext(@{
                DingoIPCFieldOK: @NO,
                DingoIPCFieldError: @"Missing YAML for validate",
            }, requestID, resolvedEpoch, DingoIOSErrorKindInvalidRequest));
            return;
        }
        NSError *valErr = nil;
        BOOL valid = [DingoTunnelEngine validateYAML:(NSString *)yamlObj error:&valErr];
        completionHandler(DingoIOSEncodeJSONResponseWithContext(@{
            DingoIPCFieldOK: valid ? @YES : @NO,
            DingoIPCFieldError: (!valid && valErr.localizedDescription.length > 0)
                ? valErr.localizedDescription
                : [NSNull null],
        }, requestID, resolvedEpoch, valid ? nil : DingoIOSErrorKindInvalidRequest));
        return;
    }

    if ([cmd isEqualToString:DingoIPCCommandSync]) {
        __weak __typeof__(self) weak = self;
        dispatch_async(_syncQueue, ^{
            __strong __typeof__(weak) self = weak;
            if (!self) {
                completionHandler(DingoIOSEncodeJSONResponseWithContext(@{
                    DingoIPCFieldOK: @NO,
                    DingoIPCFieldError: @"Provider deallocated",
                }, requestID, 0, DingoIOSErrorKindCancelled));
                return;
            }
            uint64_t resolvedEpoch = 0;
            if ([self checkRequestedEpoch:requestedEpoch
                                diskEpoch:DingoIOSReadSessionEpoch([self appGroupDirectory])
                                 resolved:&resolvedEpoch]) {
                completionHandler([self staleReplyForSource:@"provider.ipc.sync"
                                                  requestID:requestID
                                             requestedEpoch:requestedEpoch
                                              resolvedEpoch:resolvedEpoch
                                                   revision:0
                                                       body:@{}]);
                return;
            }

            DingoIOSControlHandle *ctrlHandle = nil;
            BOOL active = NO;
            @synchronized (self) {
                active = (self->_tunnelEstablished && !self->_stopping);
                ctrlHandle = self->_controlHandle;
            }
            // Local failures share one exit: trace + `ok:false` reply with a structural kind.
            void (^fail)(NSString *, NSString *, NSString *, long) =
                ^(NSString *state, NSString *message, NSString *kind, long code) {
                    DingoIOSProviderEmitTrace(YES,
                                              @"provider.ipc.sync",
                                              requestID, requestedEpoch, resolvedEpoch,
                                              [self currentLifecycleGeneration],
                                              nil, state, DingoIOSTimeoutKindNone, kind,
                                              @"failed", 0, code);
                    completionHandler(DingoIOSEncodeJSONResponseWithContext(@{
                        DingoIPCFieldOK: @NO,
                        DingoIPCFieldError: message,
                    }, requestID, resolvedEpoch, kind));
                };
            if (!active || !ctrlHandle || !ctrlHandle.rawHandle) {
                fail(DingoStateDisconnected, @"Tunnel control plane is not active", DingoIOSErrorKindEngine, 3005);
                return;
            }
            char *raw = dingo_tunnel_control_sync_now_with_context(
                ctrlHandle.rawHandle,
                requestID,
                requestedEpoch);
            if (!raw) {
                fail(nil, @"Control sync returned empty response", DingoIOSErrorKindInternal, 0);
                return;
            }
            NSDictionary *parsedSync = DingoIOSParseControlJSON(raw);
            dingo_tunnel_control_free_string(raw);
            if (!parsedSync) {
                fail(nil, @"Control sync returned malformed JSON", DingoIOSErrorKindInternal, 0);
                return;
            }

            uint64_t replyReqID = 0;
            BOOL hasReplyReqID = DingoIOSExtractUnsignedInt64(parsedSync[DingoIOSIPCFieldRequestID], &replyReqID) && replyReqID > 0;
            uint64_t replyEpoch = resolvedEpoch;
            if (!DingoIOSExtractUnsignedInt64(parsedSync[DingoIOSIPCFieldSessionEpoch], &replyEpoch) || replyEpoch == 0) {
                replyEpoch = resolvedEpoch;
            }
            if (hasReplyReqID && replyReqID != requestID) {
                completionHandler([self staleReplyForSource:@"provider.ipc.sync"
                                                  requestID:requestID
                                             requestedEpoch:requestedEpoch
                                              resolvedEpoch:replyEpoch
                                                   revision:0
                                                       body:@{DingoIPCFieldError: @"Stale session: sync reply request ID mismatch."}]);
                return;
            }

            NSMutableDictionary *resp = [parsedSync mutableCopy];
            resp[DingoIOSIPCFieldRequestID] = @(requestID);
            resp[DingoIOSIPCFieldSessionEpoch] = @(replyEpoch);
            BOOL syncOK = [resp[DingoIPCFieldOK] isKindOfClass:[NSNumber class]] && [(NSNumber *)resp[DingoIPCFieldOK] boolValue];
            // Rust supplies its own `errorKind` for failures; free text is never re-classified here.
            NSString *syncErrKind = DingoIOSNormalizeErrorKind(resp[DingoIOSIPCFieldErrorKind]);
            resp[DingoIOSIPCFieldErrorKind] = syncErrKind ?: [NSNull null];
            int64_t syncRev = [resp[DingoIPCFieldRevision] isKindOfClass:[NSNumber class]]
                ? [(NSNumber *)resp[DingoIPCFieldRevision] longLongValue]
                : 0;
            DingoIOSProviderEmitTrace(!syncOK,
                                      @"provider.ipc.sync",
                                      requestID, requestedEpoch, replyEpoch, [self currentLifecycleGeneration],
                                      nil, nil, DingoIOSTimeoutKindNone, syncErrKind,
                                      syncOK ? @"ok" : @"rejected", syncRev, 0);
            completionHandler(DingoIOSEncodeJSONResponse(resp));
        });
        return;
    }

    if ([cmd isEqualToString:DingoIPCCommandReload]) {
        id yamlObj = msg[DingoIPCFieldYAML];
        if (![yamlObj isKindOfClass:[NSString class]] || [(NSString *)yamlObj length] == 0) {
            completionHandler(DingoIOSEncodeJSONResponseWithContext(@{
                DingoIPCFieldOK: @NO,
                DingoIPCFieldState: DingoStateConnected,
                DingoIPCFieldError: @"Reload requires a non-empty YAML configuration",
            }, requestID, baseEpoch, DingoIOSErrorKindInvalidRequest));
            return;
        }
        NSString *yaml = (NSString *)yamlObj;

        int64_t revision = 0;
        if (!DingoIOSExtractPositiveInt64(msg[DingoIPCFieldRevision], &revision)) {
            completionHandler(DingoIOSEncodeJSONResponseWithContext(@{
                DingoIPCFieldOK: @NO,
                DingoIPCFieldState: DingoStateConnected,
                DingoIPCFieldError: @"Reload requires a positive integer revision",
            }, requestID, baseEpoch, DingoIOSErrorKindInvalidRequest));
            return;
        }

        int64_t expiresAt = 0;
        DingoIOSExtractPositiveInt64(msg[DingoIPCFieldExpiresAt], &expiresAt);
        if (expiresAt > 0 && expiresAt <= (int64_t)time(NULL)) {
            DingoIOSProviderEmitTrace(YES,
                                      @"provider.ipc.reload",
                                      requestID, requestedEpoch, baseEpoch, [self currentLifecycleGeneration],
                                      nil, DingoStateConnected, DingoIOSTimeoutKindNone, DingoIOSErrorKindExpired,
                                      @"rejected", revision, 3010);
            completionHandler(DingoIOSEncodeJSONResponseWithContext(@{
                DingoIPCFieldOK: @NO,
                DingoIPCFieldState: DingoStateConnected,
                DingoIPCFieldError: @"VPN configuration has expired. Please sync to renew.",
            }, requestID, baseEpoch, DingoIOSErrorKindExpired));
            return;
        }

        __weak __typeof__(self) weak = self;
        dispatch_async(_controlQueue, ^{
            __strong __typeof__(weak) self = weak;
            if (!self) {
                completionHandler(DingoIOSEncodeJSONResponseWithContext(@{
                    DingoIPCFieldOK: @NO,
                    DingoIPCFieldState: DingoStateDisconnected,
                    DingoIPCFieldError: @"Provider deallocated",
                }, requestID, 0, DingoIOSErrorKindCancelled));
                return;
            }

            // Enforce the shared sessionEpoch guard BEFORE touching engine, YAML, or network
            // settings. Re-read: this block ran behind other control-queue work.
            uint64_t resolvedEpoch = 0;
            DingoTunnelEngine *liveEngine = nil;
            @synchronized (self) {
                liveEngine = self->_engine;
            }
            if ([self checkRequestedEpoch:requestedEpoch
                                diskEpoch:DingoIOSReadSessionEpoch([self appGroupDirectory])
                                 resolved:&resolvedEpoch]) {
                NSMutableDictionary *body = (liveEngine && liveEngine.isStarted)
                    ? [[liveEngine statusSnapshot] mutableCopy]
                    : [@{
                        DingoIPCFieldState: DingoStateError,
                        DingoIPCFieldUploaded: @0,
                        DingoIPCFieldDownloaded: @0,
                        DingoIPCFieldConnectedAt: [NSNull null],
                        DingoIPCFieldRevision: @0,
                    } mutableCopy];
                body[DingoIPCFieldRestarted] = @NO;
                completionHandler([self staleReplyForSource:@"provider.ipc.reload"
                                                  requestID:requestID
                                             requestedEpoch:requestedEpoch
                                              resolvedEpoch:resolvedEpoch
                                                   revision:revision
                                                       body:body]);
                return;
            }

            BOOL restarted = NO;
            NSError *reloadErr = nil;
            BOOL ok = [self applyReloadOnControlQueueWithYAML:yaml
                                                     revision:revision
                                                    expiresAt:expiresAt
                                                 restartedOut:&restarted
                                                        error:&reloadErr];
            DingoTunnelEngine *engine = nil;
            @synchronized (self) {
                engine = self->_engine;
            }
            if (!ok) {
                NSString *errMsg = reloadErr.localizedDescription ?: @"Reload failed";
                NSString *errKind = DingoIOSErrorKindForError(reloadErr) ?: DingoIOSErrorKindEngine;
                BOOL stillRunning = (engine != nil && engine.isStarted);
                NSMutableDictionary *resp = stillRunning
                    ? [[engine statusSnapshot] mutableCopy]
                    : [@{
                        DingoIPCFieldState: DingoStateError,
                        DingoIPCFieldUploaded: @0,
                        DingoIPCFieldDownloaded: @0,
                        DingoIPCFieldConnectedAt: [NSNull null],
                        DingoIPCFieldRevision: @0,
                    } mutableCopy];
                resp[DingoIPCFieldOK] = @NO;
                resp[DingoIPCFieldRestarted] = @NO;
                resp[DingoIPCFieldError] = errMsg;
                DingoIOSProviderEmitTrace(YES,
                                          @"provider.ipc.reload",
                                          requestID, requestedEpoch, resolvedEpoch, [self currentLifecycleGeneration],
                                          nil, stillRunning ? DingoStateConnected : DingoStateError,
                                          DingoIOSTimeoutKindNone, errKind,
                                          @"failed", revision, (long)reloadErr.code);
                completionHandler(DingoIOSEncodeJSONResponseWithContext(
                    resp, requestID, resolvedEpoch, errKind));
                return;
            }

            NSMutableDictionary *resp = engine
                ? [[engine statusSnapshot] mutableCopy]
                : [@{
                    DingoIPCFieldState: DingoStateConnected,
                    DingoIPCFieldUploaded: @0,
                    DingoIPCFieldDownloaded: @0,
                    DingoIPCFieldConnectedAt: [NSNull null],
                    DingoIPCFieldRevision: @(revision),
                } mutableCopy];
            resp[DingoIPCFieldOK] = @YES;
            resp[DingoIPCFieldRestarted] = restarted ? @YES : @NO;
            resp[DingoIPCFieldError] = [NSNull null];
            DingoIOSProviderEmitTrace(NO,
                                      @"provider.ipc.reload",
                                      requestID, requestedEpoch, resolvedEpoch, [self currentLifecycleGeneration],
                                      nil, DingoStateConnected, DingoIOSTimeoutKindNone, nil,
                                      @"ok", revision, 0);
            completionHandler(DingoIOSEncodeJSONResponseWithContext(resp, requestID, resolvedEpoch, nil));
        });
        return;
    }

    completionHandler(reject(@"provider.ipc.unknown", requestID, requestedEpoch, @"Unknown IPC command"));
}

@end
