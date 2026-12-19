#import "DingoHostBridge.h"
#import "DingoIOSIPC.h"

#import <Foundation/Foundation.h>
#import <NetworkExtension/NetworkExtension.h>
#import <TargetConditionals.h>
#import <dispatch/dispatch.h>
#import <os/log.h>
#import <stdlib.h>
#import <string.h>
#import <time.h>

static const NSTimeInterval kManagerLoadTimeoutSec      = 10.0;
static const NSTimeInterval kManagerSaveTimeoutSec      = 30.0;
#if !TARGET_OS_SIMULATOR
static const NSTimeInterval kTunnelStartWaitTimeoutSec  = 15.0;
static const NSTimeInterval kTunnelStopWaitTimeoutSec   = 8.0;
#endif
static const NSTimeInterval kProviderStatusTimeoutSec   = 3.0;
static const NSTimeInterval kProviderReloadTimeoutSec   = 15.0;
static const NSTimeInterval kDisconnectErrorTimeoutSec  = 2.0;
static const NSTimeInterval kQRScanTimeoutSec           = 180.0;

static const NSUInteger kMaxYAMLBytes          = 16U * 1024U * 1024U; // 16 MiB safety cap
static const NSUInteger kMaxProviderReplyBytes = 512U * 1024U;        // 512 KiB IPC reply safety cap
static const NSUInteger kMaxStatusFlowRows     = 128U;                // Matches engine FLOW_MAX_ROWS_PER_CALL
static const NSUInteger kMaxFlowPayloadBytes   = 192U * 1024U;        // Matches engine FLOW_MAX_PAYLOAD_BYTES

static os_log_t DingoIOSHostLog(void) {
    static os_log_t log = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        log = os_log_create("net.xvv.dingo.ios", "host");
    });
    return log;
}

#pragma mark - JSON Helpers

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

#if !TARGET_OS_SIMULATOR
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
#endif

static NSString *DingoSerializeJSONDictionary(NSDictionary *dict, NSString *fallback) {
    NSError *jsonErr = nil;
    NSData *data = [NSJSONSerialization dataWithJSONObject:dict options:0 error:&jsonErr];
    if (!data || jsonErr) {
        return fallback;
    }
    return [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] ?: fallback;
}

static NSString *DingoFormatNEError(NSError *_Nullable error, NSString *context) {
    if (!error) {
        return context;
    }
    if ([error.domain isEqualToString:NEVPNErrorDomain]) {
        switch ((NEVPNError)error.code) {
            case NEVPNErrorConfigurationReadWriteFailed:
                return @"VPN permission was denied or configuration could not be saved. Allow Dingo to add VPN configurations in iOS Settings.";
            case NEVPNErrorConfigurationInvalid:
                return @"VPN configuration is invalid. Verify app signing and Packet Tunnel entitlements.";
            case NEVPNErrorConfigurationDisabled:
                return @"Dingo VPN configuration is disabled in iOS Settings.";
            case NEVPNErrorConnectionFailed:
                return @"VPN tunnel connection failed.";
            case NEVPNErrorConfigurationStale:
                return @"VPN configuration changed concurrently; please try again.";
            case NEVPNErrorConfigurationUnknown:
                return @"Unknown VPN configuration error.";
        }
    }
    NSString *desc = error.localizedDescription;
    if (desc.length > 0) {
        return [NSString stringWithFormat:@"%@: %@", context, desc];
    }
    return [NSString stringWithFormat:@"%@ (%@:%ld)", context, error.domain, (long)error.code];
}

static NSArray<NSDictionary<NSString *, id> *> *DingoFilterBoundedFlowRows(id _Nullable flowsObj,
                                                                           BOOL *outTruncated) {
    if (outTruncated) {
        *outTruncated = NO;
    }
    if (![flowsObj isKindOfClass:[NSArray class]]) {
        return @[];
    }
    NSArray *rawFlows = (NSArray *)flowsObj;
    NSMutableArray<NSDictionary<NSString *, id> *> *filtered =
        [NSMutableArray arrayWithCapacity:MIN(rawFlows.count, kMaxStatusFlowRows)];
    NSUInteger usedBytes = 2U; // "[]"
    for (id item in rawFlows) {
        if (![item isKindOfClass:[NSDictionary class]]) {
            continue;
        }
        NSDictionary *row = (NSDictionary *)item;
        if (![NSJSONSerialization isValidJSONObject:row]) {
            continue;
        }
        if (filtered.count >= kMaxStatusFlowRows) {
            if (outTruncated) {
                *outTruncated = YES;
            }
            break;
        }
        NSError *rowErr = nil;
        NSData *rowData = [NSJSONSerialization dataWithJSONObject:row options:0 error:&rowErr];
        if (!rowData || rowErr) {
            continue;
        }
        NSUInteger addedBytes = rowData.length + (filtered.count > 0 ? 1U : 0U);
        if (usedBytes + addedBytes > kMaxFlowPayloadBytes) {
            if (outTruncated) {
                *outTruncated = YES;
            }
            break;
        }
        [filtered addObject:row];
        usedBytes += addedBytes;
    }
    return filtered;
}

static NSString *DingoSerializeStatusSnapshot(NSString *state,
                                              int64_t uploaded,
                                              int64_t downloaded,
                                              int64_t connectedAtMs,
                                              NSString *_Nullable errorMsg,
                                              int64_t revision,
                                              BOOL includeStatusFields,
                                              int64_t activeTcp,
                                              NSArray *_Nullable flows,
                                              BOOL partial) {
    NSString *safeState = state ?: DingoStateDisconnected;
    if (![safeState isEqualToString:DingoStateDisconnected] &&
        ![safeState isEqualToString:DingoStateConnecting] &&
        ![safeState isEqualToString:DingoStateConnected] &&
        ![safeState isEqualToString:DingoStateDisconnecting] &&
        ![safeState isEqualToString:DingoStateError]) {
        safeState = DingoStateError;
    }

    NSMutableDictionary *dict = [@{
        DingoIPCFieldState: safeState,
        DingoIPCFieldUploaded: @(uploaded >= 0 ? uploaded : 0),
        DingoIPCFieldDownloaded: @(downloaded >= 0 ? downloaded : 0),
        DingoIPCFieldConnectedAt: connectedAtMs > 0 ? @(connectedAtMs) : [NSNull null],
        DingoIPCFieldError: errorMsg.length > 0 ? errorMsg : [NSNull null],
        DingoIPCFieldRevision: @(revision >= 0 ? revision : 0),
    } mutableCopy];
    if (includeStatusFields) {
        // Remote diagnostics uploads remain disabled on iOS (`connections: []`),
        // while bounded on-device `flows` from local IPC are delivered to the foreground app UI.
        dict[DingoIPCFieldConnections] = @[];
        dict[DingoIPCFieldActiveTcp] = @(activeTcp >= 0 ? activeTcp : 0);
        dict[DingoIPCFieldFlows] = [flows isKindOfClass:[NSArray class]] ? flows : @[];
        dict[DingoIPCFieldPartial] = @(partial);
    }
    NSString *fallback = includeStatusFields
        ? @"{\"state\":\"error\",\"uploaded\":0,\"downloaded\":0,\"connectedAt\":null,\"error\":\"JSON serialization failed\",\"revision\":0,\"connections\":[],\"activeTcp\":0,\"flows\":[],\"partial\":false}"
        : @"{\"state\":\"error\",\"uploaded\":0,\"downloaded\":0,\"connectedAt\":null,\"error\":\"JSON serialization failed\",\"revision\":0}";
    return DingoSerializeJSONDictionary(dict, fallback);
}

static NSString *DingoSerializeActionResult(BOOL ok,
                                            NSString *_Nullable key,
                                            NSString *_Nullable value,
                                            NSString *_Nullable errorMsg) {
    NSMutableDictionary *dict = [@{
        DingoIPCFieldOK: @(ok),
    } mutableCopy];
    if (ok && key.length > 0 && value) {
        dict[key] = value;
    }
    if (!ok) {
        dict[DingoIPCFieldError] = errorMsg.length > 0 ? errorMsg : @"Action failed.";
    }
    return DingoSerializeJSONDictionary(dict, @"{\"ok\":false,\"error\":\"JSON serialization failed\"}");
}

#pragma mark - Bounded Async Wait Box

@interface DingoIOSAsyncBox : NSObject
@property (nonatomic, strong, nullable) id value;
@property (nonatomic, strong, nullable) NSError *error;
@end

@implementation DingoIOSAsyncBox {
    dispatch_semaphore_t _sem;
    BOOL _completed;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        _sem = dispatch_semaphore_create(0);
    }
    return self;
}

- (void)completeWithValue:(nullable id)value error:(nullable NSError *)error {
    @synchronized (self) {
        if (_completed) {
            return;
        }
        _completed = YES;
        self.value = value;
        self.error = error;
    }
    dispatch_semaphore_signal(_sem);
}

- (BOOL)waitWithTimeout:(NSTimeInterval)seconds {
    dispatch_time_t deadline = dispatch_time(DISPATCH_TIME_NOW, (int64_t)(seconds * (double)NSEC_PER_SEC));
    return dispatch_semaphore_wait(_sem, deadline) == 0;
}

@end

#pragma mark - Host Controller Singleton

@interface DingoIOSHostController : NSObject
+ (instancetype)sharedController;
- (void)setQRScanHandler:(nullable DingoQRScanHandler)handler;
- (void)notifyLifecycleActive:(BOOL)isActive;
- (NSString *)handleRequestJSON:(NSString *)jsonString;
@end

typedef NS_ENUM(NSUInteger, DingoConnectObservation) {
    DingoConnectObservationWaiting = 0,
    DingoConnectObservationActive = 1,
    DingoConnectObservationConnected = 2,
    DingoConnectObservationFailed = 3,
};

@implementation DingoIOSHostController {
    dispatch_queue_t _mutationQueue;
    DingoQRScanHandler _qrScanHandler;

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
    static DingoIOSHostController *instance = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        instance = [[DingoIOSHostController alloc] init];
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

- (void)setQRScanHandler:(nullable DingoQRScanHandler)handler {
    @synchronized (self) {
        _qrScanHandler = [handler copy];
    }
}

- (void)notifyLifecycleActive:(BOOL)isActive {
    if (isActive) {
        os_log_info(DingoIOSHostLog(), "App became active");
    } else {
        os_log_info(DingoIOSHostLog(), "App entered background/inactive");
    }
}

- (NSString *)tunnelExtensionBundleIdentifier {
    NSBundle *mainBundle = [NSBundle mainBundle];
    id explicit = [mainBundle objectForInfoDictionaryKey:DingoInfoPlistTunnelBundleIDKey];
    if ([explicit isKindOfClass:[NSString class]]) {
        NSString *trimmed = [(NSString *)explicit stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        if (trimmed.length > 0 && ![trimmed containsString:@"$("]) {
            return trimmed;
        }
    }
    NSString *appID = mainBundle.bundleIdentifier;
    if (appID.length > 0) {
        return [appID stringByAppendingString:DingoTunnelBundleSuffix];
    }
    return DingoIOSDefaultTunnelBundleID;
}

- (BOOL)hasEmbeddedTunnelExtension {
    NSString *pluginsPath = [NSBundle mainBundle].builtInPlugInsPath;
    if (pluginsPath.length == 0) {
        return NO;
    }
    NSString *extBundleID = [self tunnelExtensionBundleIdentifier];
    NSArray<NSString *> *items = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:pluginsPath error:nil];
    for (NSString *item in items) {
        if (![item hasSuffix:@".appex"]) {
            continue;
        }
        NSBundle *extBundle = [NSBundle bundleWithPath:[pluginsPath stringByAppendingPathComponent:item]];
        if ([extBundle.bundleIdentifier isEqualToString:extBundleID]) {
            return YES;
        }
    }
    return NO;
}

#pragma mark - Request Router

- (NSString *)handleRequestJSON:(NSString *)jsonString {
    if ([NSThread isMainThread]) {
        os_log_error(DingoIOSHostLog(), "dingo_host_request invoked on main thread; refusing to block UI");
        return DingoSerializeStatusSnapshot(DingoStateError, 0, 0, 0,
                                            @"Host bridge must not be called on the main thread.",
                                            0, NO, 0, nil, NO);
    }

    NSData *data = [jsonString dataUsingEncoding:NSUTF8StringEncoding];
    if (!data) {
        return DingoSerializeStatusSnapshot(DingoStateError, 0, 0, 0,
                                            @"Invalid UTF-8 request JSON", 0, NO, 0, nil, NO);
    }

    NSError *parseErr = nil;
    id parsed = [NSJSONSerialization JSONObjectWithData:data options:0 error:&parseErr];
    if (![parsed isKindOfClass:[NSDictionary class]]) {
        return DingoSerializeStatusSnapshot(DingoStateError, 0, 0, 0,
                                            parseErr.localizedDescription ?: @"Request must be a JSON object",
                                            0, NO, 0, nil, NO);
    }

    NSDictionary *req = (NSDictionary *)parsed;
    id actionObj = req[DingoIPCFieldAction];
    if (![actionObj isKindOfClass:[NSString class]]) {
        return DingoSerializeStatusSnapshot(DingoStateError, 0, 0, 0,
                                            @"Missing or invalid 'action' field", 0, NO, 0, nil, NO);
    }
    NSString *action = (NSString *)actionObj;

    if ([action isEqualToString:DingoIOSActionScanSetupLink]) {
        return [self handleScanSetupLink];
    }

    if ([action isEqualToString:@"status"]) {
        // Remote diagnostics uploads are disabled on iOS (never forwarded as true),
        // while bounded local flows are returned via local IPC (`collect: true`)
        // for on-device foreground inspection. Still validate request field types
        // to mirror macOS DingoHost.m.
        BOOL ignoredDiagnostics = NO;
        if (!DingoExtractOptionalBool(req[DingoIPCFieldDiagnostics], NO, &ignoredDiagnostics)) {
            return DingoSerializeStatusSnapshot(DingoStateError, 0, 0, 0,
                                                @"Invalid 'diagnostics' for status", 0, YES, 0, @[], NO);
        }

        int64_t reqRevision = 0;
        if (req[DingoIPCFieldRevision] != nil && req[DingoIPCFieldRevision] != [NSNull null]) {
            if (!DingoExtractNonNegativeInt64(req[DingoIPCFieldRevision], &reqRevision)) {
                return DingoSerializeStatusSnapshot(DingoStateError, 0, 0, 0,
                                                    @"Invalid 'revision' for status", 0, YES, 0, @[], NO);
            }
        }
        int64_t expiresAt = 0;
        if (!DingoExtractOptionalPositiveInt64(req[DingoIPCFieldExpiresAt], &expiresAt)) {
            return DingoSerializeStatusSnapshot(DingoStateError, 0, 0, 0,
                                                @"Invalid 'expiresAt' for status", 0, YES, 0, @[], NO);
        }
        return [self handleStatusWithRevision:reqRevision expiresAt:expiresAt];
    }

    if ([action isEqualToString:@"connect"] || [action isEqualToString:@"reload"]) {
        id yamlObj = req[DingoIPCFieldYAML];
        if (![yamlObj isKindOfClass:[NSString class]] || [(NSString *)yamlObj length] == 0) {
            return DingoSerializeStatusSnapshot(DingoStateError, 0, 0, 0,
                                                [NSString stringWithFormat:@"Missing or empty 'yaml' for %@", action],
                                                0, NO, 0, nil, NO);
        }
        NSString *yaml = (NSString *)yamlObj;
        if ([yaml lengthOfBytesUsingEncoding:NSUTF8StringEncoding] > kMaxYAMLBytes) {
            return DingoSerializeStatusSnapshot(DingoStateError, 0, 0, 0,
                                                @"Configuration YAML exceeds size limit", 0, NO, 0, nil, NO);
        }

        int64_t revision = 0;
        if (!DingoExtractNonNegativeInt64(req[DingoIPCFieldRevision], &revision) || revision <= 0) {
            return DingoSerializeStatusSnapshot(DingoStateError, 0, 0, 0,
                                                [NSString stringWithFormat:@"Missing or invalid positive 'revision' for %@", action],
                                                0, NO, 0, nil, NO);
        }

        BOOL ignoredDiagnostics = NO;
        if (!DingoExtractOptionalBool(req[DingoIPCFieldDiagnostics], NO, &ignoredDiagnostics)) {
            return DingoSerializeStatusSnapshot(DingoStateError, 0, 0, 0,
                                                [NSString stringWithFormat:@"Invalid 'diagnostics' for %@", action],
                                                0, NO, 0, nil, NO);
        }

        int64_t expiresAt = 0;
        if (!DingoExtractOptionalPositiveInt64(req[DingoIPCFieldExpiresAt], &expiresAt)) {
            return DingoSerializeStatusSnapshot(DingoStateError, 0, 0, 0,
                                                [NSString stringWithFormat:@"Invalid 'expiresAt' for %@", action],
                                                0, NO, 0, nil, NO);
        }
        if (expiresAt > 0 && expiresAt <= (int64_t)time(NULL)) {
            return DingoSerializeStatusSnapshot(DingoStateError, 0, 0, 0,
                                                @"VPN configuration has expired. Please sync to renew.",
                                                0, NO, 0, nil, NO);
        }

        __block NSString *result = nil;
        dispatch_sync(_mutationQueue, ^{
            if ([action isEqualToString:@"connect"]) {
                result = [self handleConnectLockedWithYAML:yaml revision:revision expiresAt:expiresAt];
            } else {
                result = [self handleReloadLockedWithYAML:yaml revision:revision expiresAt:expiresAt];
            }
        });
        return result;
    }

    if ([action isEqualToString:@"disconnect"]) {
        __block NSString *result = nil;
        dispatch_sync(_mutationQueue, ^{
            result = [self handleDisconnectLocked];
        });
        return result;
    }

    return DingoSerializeStatusSnapshot(DingoStateError, 0, 0, 0,
                                        [NSString stringWithFormat:@"Unsupported host action: %@", action],
                                        0, NO, 0, nil, NO);
}

#pragma mark - QR Scan Action

- (NSString *)handleScanSetupLink {
    DingoQRScanHandler handler = nil;
    @synchronized (self) {
        handler = _qrScanHandler;
    }
    if (!handler) {
        return DingoSerializeActionResult(NO, nil, nil, @"Camera QR scanner is unavailable.");
    }

    DingoIOSAsyncBox *box = [[DingoIOSAsyncBox alloc] init];
    dispatch_async(dispatch_get_main_queue(), ^{
        handler(^(NSString *_Nullable link, NSString *_Nullable errorMessage) {
            if (link.length > 0) {
                [box completeWithValue:link error:nil];
            } else {
                NSError *err = [NSError errorWithDomain:DingoIOSHostErrorDomain
                                                   code:2001
                                               userInfo:@{
                    NSLocalizedDescriptionKey: errorMessage.length > 0 ? errorMessage : @"QR scan cancelled."
                }];
                [box completeWithValue:nil error:err];
            }
        });
    });

    if (![box waitWithTimeout:kQRScanTimeoutSec]) {
        return DingoSerializeActionResult(NO, nil, nil, @"QR code scan timed out.");
    }

    NSString *link = [box.value isKindOfClass:[NSString class]] ? (NSString *)box.value : nil;
    if (link.length > 0) {
        return DingoSerializeActionResult(YES, @"link", link, nil);
    }
    NSString *msg = box.error.localizedDescription ?: @"QR scan cancelled.";
    return DingoSerializeActionResult(NO, nil, nil, msg);
}

#pragma mark - NetworkExtension Helpers

- (nullable NETunnelProviderManager *)loadManagerForExtension:(NSString *)extBundleID
                                                      timeout:(NSTimeInterval)timeout
                                                        error:(NSError *_Nullable *_Nullable)errorOut {
    DingoIOSAsyncBox *box = [[DingoIOSAsyncBox alloc] init];
    [NETunnelProviderManager loadAllFromPreferencesWithCompletionHandler:^(NSArray<NETunnelProviderManager *> *managers, NSError *error) {
        [box completeWithValue:managers error:error];
    }];

    if (![box waitWithTimeout:timeout]) {
        if (errorOut) {
            *errorOut = [NSError errorWithDomain:DingoIOSHostErrorDomain
                                            code:1010
                                        userInfo:@{NSLocalizedDescriptionKey: @"Timed out loading VPN preferences from iOS."}];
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
        // Never persist YAML or credentials in NEVPNPreferences; store only schema version.
        proto.providerConfiguration = @{
            DingoProtocolConfigVersionKey: @(1),
        };

        manager.protocolConfiguration = proto;
        manager.localizedDescription = DingoVPNLocalizedDescription;
        manager.enabled = YES;

        DingoIOSAsyncBox *saveBox = [[DingoIOSAsyncBox alloc] init];
        [manager saveToPreferencesWithCompletionHandler:^(NSError *saveErr) {
            [saveBox completeWithValue:@(saveErr == nil) error:saveErr];
        }];

        if (![saveBox waitWithTimeout:kManagerSaveTimeoutSec]) {
            if (errorOut) {
                *errorOut = [NSError errorWithDomain:DingoIOSHostErrorDomain
                                                code:1011
                                            userInfo:@{NSLocalizedDescriptionKey: @"Timed out waiting to save VPN configuration (check iOS permission prompt)."}];
            }
            return NO;
        }

        if (saveBox.error) {
            if (attempt == 0 &&
                [saveBox.error.domain isEqualToString:NEVPNErrorDomain] &&
                saveBox.error.code == NEVPNErrorConfigurationStale) {
                os_log_info(DingoIOSHostLog(), "VPN configuration stale; reloading and retrying save");
                DingoIOSAsyncBox *reloadBox = [[DingoIOSAsyncBox alloc] init];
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
        // before calling startTunnelWithOptions:.
        DingoIOSAsyncBox *postLoadBox = [[DingoIOSAsyncBox alloc] init];
        [manager loadFromPreferencesWithCompletionHandler:^(NSError *loadErr) {
            [postLoadBox completeWithValue:@(loadErr == nil) error:loadErr];
        }];
        if (![postLoadBox waitWithTimeout:kManagerLoadTimeoutSec]) {
            if (errorOut) {
                *errorOut = [NSError errorWithDomain:DingoIOSHostErrorDomain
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
            *errorOut = jsonErr ?: [NSError errorWithDomain:DingoIOSHostErrorDomain
                                                       code:1020
                                                   userInfo:@{NSLocalizedDescriptionKey: @"Failed to encode provider IPC message"}];
        }
        return nil;
    }

    DingoIOSAsyncBox *box = [[DingoIOSAsyncBox alloc] init];
    NSError *sendErr = nil;
    BOOL queued = [session sendProviderMessage:reqData
                                   returnError:&sendErr
                               responseHandler:^(NSData *responseData) {
        [box completeWithValue:responseData error:nil];
    }];

    if (!queued || sendErr) {
        if (errorOut) {
            *errorOut = sendErr ?: [NSError errorWithDomain:DingoIOSHostErrorDomain
                                                       code:1021
                                                   userInfo:@{NSLocalizedDescriptionKey: @"Failed to send IPC message to tunnel extension"}];
        }
        return nil;
    }

    if (![box waitWithTimeout:timeout]) {
        if (errorOut) {
            *errorOut = [NSError errorWithDomain:DingoIOSHostErrorDomain
                                            code:1022
                                        userInfo:@{NSLocalizedDescriptionKey: @"Timed out waiting for tunnel extension response"}];
        }
        return nil;
    }

    NSData *respData = (NSData *)box.value;
    if (![respData isKindOfClass:[NSData class]] || respData.length == 0) {
        if (errorOut) {
            *errorOut = [NSError errorWithDomain:DingoIOSHostErrorDomain
                                            code:1023
                                        userInfo:@{NSLocalizedDescriptionKey: @"Empty response from tunnel extension"}];
        }
        return nil;
    }
    if (respData.length > kMaxProviderReplyBytes) {
        if (errorOut) {
            *errorOut = [NSError errorWithDomain:DingoIOSHostErrorDomain
                                            code:1025
                                        userInfo:@{NSLocalizedDescriptionKey: @"Tunnel extension response exceeds IPC size limit"}];
        }
        return nil;
    }

    NSError *respErr = nil;
    id parsed = [NSJSONSerialization JSONObjectWithData:respData options:0 error:&respErr];
    if (![parsed isKindOfClass:[NSDictionary class]]) {
        if (errorOut) {
            *errorOut = respErr ?: [NSError errorWithDomain:DingoIOSHostErrorDomain
                                                       code:1024
                                                   userInfo:@{NSLocalizedDescriptionKey: @"Malformed JSON response from tunnel extension"}];
        }
        return nil;
    }

    return (NSDictionary *)parsed;
}

- (nullable NSString *)fetchLastDisconnectErrorStringForConnection:(NEVPNConnection *)connection {
    if (@available(iOS 16.0, *)) {
        DingoIOSAsyncBox *box = [[DingoIOSAsyncBox alloc] init];
        [connection fetchLastDisconnectErrorWithCompletionHandler:^(NSError *_Nullable error) {
            [box completeWithValue:error error:nil];
        }];
        if (![box waitWithTimeout:kDisconnectErrorTimeoutSec]) {
            return nil;
        }
        NSError *err = [box.value isKindOfClass:[NSError class]] ? (NSError *)box.value : nil;
        if (!err) {
            return nil;
        }
        if (err.localizedDescription.length > 0) {
            return err.localizedDescription;
        }
        return [NSString stringWithFormat:@"Tunnel disconnected (%@:%ld)", err.domain, (long)err.code];
    }
    return nil;
}

- (NEVPNStatus)waitForSession:(NETunnelProviderSession *)session
                   untilMatch:(BOOL (^)(NEVPNStatus status))predicate
                      timeout:(NSTimeInterval)timeout {
    if (predicate(session.status)) {
        return session.status;
    }

    DingoIOSAsyncBox *box = [[DingoIOSAsyncBox alloc] init];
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

    NEVPNStatus current = session.status;
    if (predicate(current)) {
        [[NSNotificationCenter defaultCenter] removeObserver:observer];
        return current;
    }

    [box waitWithTimeout:timeout];
    [[NSNotificationCenter defaultCenter] removeObserver:observer];
    return session.status;
}

- (DingoConnectObservation)waitForConnectOutcome:(NETunnelProviderSession *)session
                                  didObserveActive:(BOOL *)outObservedActive
                                         timeout:(NSTimeInterval)timeout {
    NEVPNStatus initialStatus = session.status;
    BOOL initialActive = initialStatus == NEVPNStatusConnecting ||
                         initialStatus == NEVPNStatusReasserting;
    if (initialStatus == NEVPNStatusConnected) {
        if (outObservedActive) {
            *outObservedActive = YES;
        }
        return DingoConnectObservationConnected;
    }

    DingoIOSAsyncBox *box = [[DingoIOSAsyncBox alloc] init];
    __block BOOL observedActive = initialActive;
    id observer = [[NSNotificationCenter defaultCenter]
        addObserverForName:NEVPNStatusDidChangeNotification
                    object:session
                     queue:nil
                usingBlock:^(NSNotification *note) {
        (void)note;
        NEVPNStatus status = session.status;
        @synchronized (box) {
            if (status == NEVPNStatusConnecting || status == NEVPNStatusReasserting) {
                observedActive = YES;
                return;
            }
            if (status == NEVPNStatusConnected) {
                observedActive = YES;
                [box completeWithValue:@(DingoConnectObservationConnected) error:nil];
                return;
            }
            if (status == NEVPNStatusInvalid ||
                (status == NEVPNStatusDisconnected && observedActive)) {
                [box completeWithValue:@(DingoConnectObservationFailed) error:nil];
            }
        }
    }];

    NEVPNStatus current = session.status;
    @synchronized (box) {
        if (current == NEVPNStatusConnecting || current == NEVPNStatusReasserting) {
            observedActive = YES;
        } else if (current == NEVPNStatusConnected) {
            observedActive = YES;
            [box completeWithValue:@(DingoConnectObservationConnected) error:nil];
        } else if (current == NEVPNStatusInvalid ||
                   (current == NEVPNStatusDisconnected && observedActive)) {
            [box completeWithValue:@(DingoConnectObservationFailed) error:nil];
        }
    }

    [box waitWithTimeout:timeout];
    [[NSNotificationCenter defaultCenter] removeObserver:observer];

    DingoConnectObservation outcome = DingoConnectObservationWaiting;
    @synchronized (box) {
        if ([box.value isKindOfClass:[NSNumber class]]) {
            outcome = (DingoConnectObservation)[(NSNumber *)box.value unsignedIntegerValue];
        }
    }

    if (outcome == DingoConnectObservationWaiting) {
        NEVPNStatus currentStatus = session.status;
        if (currentStatus == NEVPNStatusConnected) {
            outcome = DingoConnectObservationConnected;
            observedActive = YES;
        } else if (currentStatus == NEVPNStatusConnecting ||
                   currentStatus == NEVPNStatusReasserting) {
            outcome = DingoConnectObservationActive;
            observedActive = YES;
        } else if (currentStatus == NEVPNStatusInvalid ||
                   (currentStatus == NEVPNStatusDisconnected && observedActive)) {
            outcome = DingoConnectObservationFailed;
        }
    }

    if (outObservedActive) {
        @synchronized (box) {
            *outObservedActive = observedActive;
        }
    }
    return outcome;
}

#pragma mark - Live Connected Session Snapshot

- (NSString *)snapshotFromConnectedSession:(NETunnelProviderSession *)session
                                  revision:(int64_t)reqRevision
                                 expiresAt:(int64_t)expiresAt
                       includeStatusFields:(BOOL)includeStatusFields {
    NSMutableDictionary *cmd = [@{
        DingoIPCCommandKey: DingoIPCCommandStatus,
        DingoIPCFieldDiagnostics: @NO,
        DingoIPCFieldCollect: @(includeStatusFields),
    } mutableCopy];
    if (expiresAt > 0) {
        cmd[DingoIPCFieldExpiresAt] = @(expiresAt);
        if (reqRevision > 0) {
            cmd[DingoIPCFieldRevision] = @(reqRevision);
        }
    }

    NSError *ipcErr = nil;
    NSDictionary *reply = [self sendProviderJSON:cmd
                                       toSession:session
                                         timeout:kProviderStatusTimeoutSec
                                           error:&ipcErr];

    int64_t uploaded = 0;
    int64_t downloaded = 0;
    int64_t connectedAtMs = DingoUnixMsFromDate(session.connectedDate);
    int64_t revision = 0;
    int64_t activeTcp = 0;
    NSString *state = DingoStateConnected;
    NSString *errorMsg = nil;
    NSArray *flows = includeStatusFields ? @[] : nil;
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
        if (includeStatusFields) {
            if (DingoExtractNonNegativeInt64(reply[DingoIPCFieldActiveTcp], &val)) {
                activeTcp = val;
            }
            BOOL replyPartial = NO;
            if (DingoExtractOptionalBool(reply[DingoIPCFieldPartial], NO, &replyPartial)) {
                partial = replyPartial;
            }
            id flowsObj = reply[DingoIPCFieldFlows];
            if ([flowsObj isKindOfClass:[NSArray class]]) {
                BOOL truncated = NO;
                flows = DingoFilterBoundedFlowRows(flowsObj, &truncated);
                if (truncated) {
                    partial = YES;
                }
            } else if (flowsObj != nil && flowsObj != [NSNull null]) {
                partial = YES;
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
            _sawActiveSession = YES;
        }
    } else {
        os_log_error(DingoIOSHostLog(), "Status IPC query failed while connected: %{public}@", ipcErr);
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

    return DingoSerializeStatusSnapshot(state,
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
    if (recordedError.length > 0) {
        return DingoSerializeStatusSnapshot(DingoStateError, 0, 0, 0, recordedError, 0, YES, 0, @[], NO);
    }
    return DingoSerializeStatusSnapshot(DingoStateDisconnected, 0, 0, 0, nil, 0, YES, 0, @[], NO);
#else
    uint64_t statusEpoch = 0;
    BOOL connectAttemptActive = NO;
    @synchronized (self) {
        statusEpoch = _sessionEpoch;
        connectAttemptActive = _connectAttemptActive;
    }
    NSString *extBundleID = [self tunnelExtensionBundleIdentifier];
    if (![self hasEmbeddedTunnelExtension]) {
        if (recordedError.length > 0) {
            return DingoSerializeStatusSnapshot(DingoStateError, 0, 0, 0, recordedError, 0, YES, 0, @[], NO);
        }
        return DingoSerializeStatusSnapshot(DingoStateDisconnected, 0, 0, 0, nil, 0, YES, 0, @[], NO);
    }

    NSError *loadErr = nil;
    NETunnelProviderManager *manager = [self loadManagerForExtension:extBundleID
                                                             timeout:kManagerLoadTimeoutSec
                                                               error:&loadErr];
    if (loadErr) {
        NSString *msg = DingoFormatNEError(loadErr, @"Failed to read VPN status");
        return DingoSerializeStatusSnapshot(DingoStateError, 0, 0, 0, msg, 0, YES, 0, @[], NO);
    }
    if (!manager) {
        if (recordedError.length > 0) {
            return DingoSerializeStatusSnapshot(DingoStateError, 0, 0, 0, recordedError, 0, YES, 0, @[], NO);
        }
        return DingoSerializeStatusSnapshot(DingoStateDisconnected, 0, 0, 0, nil, 0, YES, 0, @[], NO);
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
        return DingoSerializeStatusSnapshot(DingoStateConnecting, 0, 0, 0, nil, rev, YES, 0, @[], NO);
    }

    if (connectAttemptActive) {
        int64_t rev = 0;
        @synchronized (self) {
            rev = _pendingRevision > 0 ? _pendingRevision : _lastRevision;
        }
        // A start request can leave NETunnelProviderSession at Disconnected until the
        // asynchronous status notification for Connecting is delivered. Keep that
        // intermediate observation inside the current attempt.
        return DingoSerializeStatusSnapshot(DingoStateConnecting, 0, 0, 0, nil, rev, YES, 0, @[], NO);
    }

    if (status == NEVPNStatusDisconnecting) {
        int64_t up = 0, down = 0, connAt = 0, rev = 0;
        @synchronized (self) {
            up = _lastUploaded;
            down = _lastDownloaded;
            connAt = _lastConnectedAtMs;
            rev = _lastRevision;
        }
        return DingoSerializeStatusSnapshot(DingoStateDisconnecting, up, down, connAt, nil, rev, YES, 0, @[], NO);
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
                return DingoSerializeStatusSnapshot(DingoStateConnecting, 0, 0, 0, nil, rev, YES, 0, @[], NO);
            }
            recordedError = _lastError;
        }
        if (recordedError.length > 0) {
            return DingoSerializeStatusSnapshot(DingoStateError, 0, 0, 0, recordedError, 0, YES, 0, @[], NO);
        }
        return DingoSerializeStatusSnapshot(DingoStateDisconnected, 0, 0, 0, nil, 0, YES, 0, @[], NO);
    }

    if (checkUnexpectedDisconnect) {
        NSString *disconnectErr = [self fetchLastDisconnectErrorStringForConnection:session];
        if (disconnectErr.length > 0) {
            @synchronized (self) {
                if (statusEpoch == _sessionEpoch && !_connectAttemptActive && !_userInitiatedDisconnect) {
                    _lastError = disconnectErr;
                    recordedError = disconnectErr;
                }
            }
        }
    }

    if (recordedError.length > 0) {
        return DingoSerializeStatusSnapshot(DingoStateError, 0, 0, 0, recordedError, 0, YES, 0, @[], NO);
    }
    return DingoSerializeStatusSnapshot(DingoStateDisconnected, 0, 0, 0, nil, 0, YES, 0, @[], NO);
#endif
}

- (NSString *)handleConnectLockedWithYAML:(NSString *)yaml
                                 revision:(int64_t)revision
                                expiresAt:(int64_t)expiresAt {
    NSString *extBundleID = [self tunnelExtensionBundleIdentifier];
    os_log_info(DingoIOSHostLog(),
                "connect requested (ext=%{public}@, revision=%lld, yamlBytes=%lu, expiresAt=%lld)",
                extBundleID, revision, (unsigned long)[yaml lengthOfBytesUsingEncoding:NSUTF8StringEncoding],
                expiresAt);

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
    return DingoSerializeStatusSnapshot(DingoStateError, 0, 0, 0, simMsg, 0, NO, 0, nil, NO);
#else
    if (![self hasEmbeddedTunnelExtension]) {
        NSString *msg = @"Embedded Packet Tunnel extension was not found inside the application bundle.";
        @synchronized (self) { _lastError = msg; }
        return DingoSerializeStatusSnapshot(DingoStateError, 0, 0, 0, msg, 0, NO, 0, nil, NO);
    }

    NSError *loadErr = nil;
    NETunnelProviderManager *manager = [self loadManagerForExtension:extBundleID
                                                             timeout:kManagerLoadTimeoutSec
                                                               error:&loadErr];
    if (loadErr) {
        NSString *msg = DingoFormatNEError(loadErr, @"Failed to load VPN configuration");
        @synchronized (self) { _lastError = msg; }
        return DingoSerializeStatusSnapshot(DingoStateError, 0, 0, 0, msg, 0, NO, 0, nil, NO);
    }

    if (!manager) {
        manager = [[NETunnelProviderManager alloc] init];
    } else if (((NETunnelProviderSession *)manager.connection).status == NEVPNStatusConnected &&
               manager.isEnabled) {
        NETunnelProviderSession *activeSession = (NETunnelProviderSession *)manager.connection;
        os_log_info(DingoIOSHostLog(), "Tunnel already connected; applying revision %lld via reload", revision);
        return [self sendReloadToSession:activeSession yaml:yaml revision:revision expiresAt:expiresAt];
    }

    NSError *saveErr = nil;
    if (![self configureAndSaveManager:manager extensionID:extBundleID error:&saveErr]) {
        NSString *msg = DingoFormatNEError(saveErr, @"Failed to save VPN configuration");
        @synchronized (self) { _lastError = msg; }
        return DingoSerializeStatusSnapshot(DingoStateError, 0, 0, 0, msg, 0, NO, 0, nil, NO);
    }

    NETunnelProviderSession *session = (NETunnelProviderSession *)manager.connection;
    if (session.status == NEVPNStatusConnected) {
        os_log_info(DingoIOSHostLog(), "Tunnel became connected; applying revision %lld via reload", revision);
        return [self sendReloadToSession:session yaml:yaml revision:revision expiresAt:expiresAt];
    }

    if (session.status == NEVPNStatusDisconnecting) {
        [self waitForSession:session
                  untilMatch:^BOOL(NEVPNStatus st) {
                      return st == NEVPNStatusDisconnected || st == NEVPNStatusInvalid;
                  }
                     timeout:kTunnelStopWaitTimeoutSec];
    }

    NSMutableDictionary<NSString *, NSObject *> *startOptions = [@{
        DingoTunnelOptionYAMLKey: yaml,
        DingoTunnelOptionRevisionKey: @(revision),
        DingoTunnelOptionDiagnosticsKey: @NO,
    } mutableCopy];
    if (expiresAt > 0) {
        startOptions[DingoTunnelOptionExpiresAtKey] = @(expiresAt);
    }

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
        NSString *msg = DingoFormatNEError(startErr, @"Failed to start VPN tunnel");
        @synchronized (self) {
            _connectAttemptActive = NO;
            _sawActiveSession = NO;
            _lastError = msg;
        }
        return DingoSerializeStatusSnapshot(DingoStateError, 0, 0, 0, msg, 0, NO, 0, nil, NO);
    }

    BOOL observedActive = NO;
    DingoConnectObservation outcome = [self waitForConnectOutcome:session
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
        return DingoSerializeStatusSnapshot(DingoStateConnecting, 0, 0, 0, nil, revision, NO, 0, nil, NO);
    }

    BOOL timedOutBeforeActivation = outcome == DingoConnectObservationWaiting && !observedActive;
    NSString *disconnectErr = !timedOutBeforeActivation
        ? [self fetchLastDisconnectErrorStringForConnection:session]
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
    return DingoSerializeStatusSnapshot(DingoStateError, 0, 0, 0, msg, 0, NO, 0, nil, NO);
#endif
}

- (NSString *)handleDisconnectLocked {
    os_log_info(DingoIOSHostLog(), "disconnect requested");

    @synchronized (self) {
        _userInitiatedDisconnect = YES;
        _sessionEpoch++;
        _connectAttemptActive = NO;
        _sawActiveSession = NO;
        _lastError = nil;
        _pendingRevision = 0;
    }

#if TARGET_OS_SIMULATOR
    @synchronized (self) {
        _lastUploaded = 0;
        _lastDownloaded = 0;
        _lastConnectedAtMs = 0;
        _lastRevision = 0;
    }
    return DingoSerializeStatusSnapshot(DingoStateDisconnected, 0, 0, 0, nil, 0, NO, 0, nil, NO);
#else
    NSString *extBundleID = [self tunnelExtensionBundleIdentifier];
    if (![self hasEmbeddedTunnelExtension]) {
        @synchronized (self) {
            _lastUploaded = 0;
            _lastDownloaded = 0;
            _lastConnectedAtMs = 0;
            _lastRevision = 0;
        }
        return DingoSerializeStatusSnapshot(DingoStateDisconnected, 0, 0, 0, nil, 0, NO, 0, nil, NO);
    }

    NSError *loadErr = nil;
    NETunnelProviderManager *manager = [self loadManagerForExtension:extBundleID
                                                             timeout:kManagerLoadTimeoutSec
                                                               error:&loadErr];
    if (loadErr) {
        NSString *msg = DingoFormatNEError(loadErr, @"Failed to load VPN configuration for disconnect");
        return DingoSerializeStatusSnapshot(DingoStateError, 0, 0, 0, msg, 0, NO, 0, nil, NO);
    }
    if (!manager) {
        return DingoSerializeStatusSnapshot(DingoStateDisconnected, 0, 0, 0, nil, 0, NO, 0, nil, NO);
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
        return DingoSerializeStatusSnapshot(DingoStateDisconnected, 0, 0, 0, nil, 0, NO, 0, nil, NO);
    }

    int64_t up = 0, down = 0, connAt = 0, rev = 0;
    @synchronized (self) {
        up = _lastUploaded;
        down = _lastDownloaded;
        connAt = _lastConnectedAtMs;
        rev = _lastRevision;
    }
    return DingoSerializeStatusSnapshot(DingoStateStringForVPNStatus(st), up, down, connAt, nil, rev, NO, 0, nil, NO);
#endif
}

- (NSString *)handleReloadLockedWithYAML:(NSString *)yaml
                                revision:(int64_t)revision
                               expiresAt:(int64_t)expiresAt {
    NSString *extBundleID = [self tunnelExtensionBundleIdentifier];
    os_log_info(DingoIOSHostLog(),
                "reload requested (ext=%{public}@, revision=%lld, yamlBytes=%lu, expiresAt=%lld)",
                extBundleID, revision, (unsigned long)[yaml lengthOfBytesUsingEncoding:NSUTF8StringEncoding],
                expiresAt);

#if TARGET_OS_SIMULATOR
    return DingoSerializeStatusSnapshot(DingoStateDisconnected, 0, 0, 0,
                                        @"Cannot reload: VPN tunnel is not connected.", 0, NO, 0, nil, NO);
#else
    if (![self hasEmbeddedTunnelExtension]) {
        return DingoSerializeStatusSnapshot(DingoStateDisconnected, 0, 0, 0,
                                            @"Cannot reload: VPN tunnel is not configured or connected.",
                                            0, NO, 0, nil, NO);
    }

    NSError *loadErr = nil;
    NETunnelProviderManager *manager = [self loadManagerForExtension:extBundleID
                                                             timeout:kManagerLoadTimeoutSec
                                                               error:&loadErr];
    if (loadErr) {
        NSString *msg = DingoFormatNEError(loadErr, @"Failed to load VPN configuration for reload");
        return DingoSerializeStatusSnapshot(DingoStateError, 0, 0, 0, msg, 0, NO, 0, nil, NO);
    }
    if (!manager) {
        return DingoSerializeStatusSnapshot(DingoStateDisconnected, 0, 0, 0,
                                            @"Cannot reload: VPN tunnel is not configured or connected.",
                                            0, NO, 0, nil, NO);
    }

    NETunnelProviderSession *session = (NETunnelProviderSession *)manager.connection;
    if (session.status != NEVPNStatusConnected) {
        NSString *st = DingoStateStringForVPNStatus(session.status);
        return DingoSerializeStatusSnapshot(st, 0, 0, 0,
                                            @"Cannot reload: VPN tunnel is not connected.",
                                            0, NO, 0, nil, NO);
    }

    return [self sendReloadToSession:session yaml:yaml revision:revision expiresAt:expiresAt];
#endif
}

- (NSString *)sendReloadToSession:(NETunnelProviderSession *)session
                             yaml:(NSString *)yaml
                         revision:(int64_t)revision
                        expiresAt:(int64_t)expiresAt {
    NSMutableDictionary *cmd = [@{
        DingoIPCCommandKey: DingoIPCCommandReload,
        DingoIPCFieldYAML: yaml,
        DingoIPCFieldRevision: @(revision),
        DingoIPCFieldDiagnostics: @NO,
    } mutableCopy];
    if (expiresAt > 0) {
        cmd[DingoIPCFieldExpiresAt] = @(expiresAt);
    }

    NSError *ipcErr = nil;
    NSDictionary *reply = [self sendProviderJSON:cmd
                                       toSession:session
                                         timeout:kProviderReloadTimeoutSec
                                           error:&ipcErr];
    if (!reply) {
        NSString *msg = DingoFormatNEError(ipcErr, @"Reload IPC failed");
        if (session.status == NEVPNStatusConnected) {
            int64_t up = 0, down = 0, connAt = 0, rev = 0;
            @synchronized (self) {
                up = _lastUploaded;
                down = _lastDownloaded;
                connAt = _lastConnectedAtMs > 0 ? _lastConnectedAtMs : DingoUnixMsFromDate(session.connectedDate);
                rev = _lastRevision;
            }
            return DingoSerializeStatusSnapshot(DingoStateConnected, up, down, connAt, msg, rev, NO, 0, nil, NO);
        }
        @synchronized (self) { _lastError = msg; }
        return DingoSerializeStatusSnapshot(DingoStateError, 0, 0, 0, msg, 0, NO, 0, nil, NO);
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

    return DingoSerializeStatusSnapshot(state, uploaded, downloaded, connectedAtMs, ok ? nil : errorMsg, rev, NO, 0, nil, NO);
}

@end

#pragma mark - C & ObjC Entry Points

void DingoHostRegisterQRScanHandler(DingoQRScanHandler _Nullable handler) {
    [[DingoIOSHostController sharedController] setQRScanHandler:handler];
}

void DingoHostNotifyLifecycleEvent(BOOL isActive) {
    [[DingoIOSHostController sharedController] notifyLifecycleActive:isActive];
}

char *dingo_host_request(const char *json) {
    @autoreleasepool {
        NSString *response = nil;
        if (!json) {
            response = DingoSerializeStatusSnapshot(DingoStateError, 0, 0, 0,
                                                    @"Request JSON pointer is NULL", 0, NO, 0, nil, NO);
        } else {
            NSString *input = [NSString stringWithUTF8String:json];
            if (!input) {
                response = DingoSerializeStatusSnapshot(DingoStateError, 0, 0, 0,
                                                        @"Request is not valid UTF-8", 0, NO, 0, nil, NO);
            } else {
                response = [[DingoIOSHostController sharedController] handleRequestJSON:input];
            }
        }
        const char *utf8 = response.UTF8String;
        if (!utf8) {
            utf8 = "{\"state\":\"error\",\"uploaded\":0,\"downloaded\":0,\"connectedAt\":null,\"error\":\"UTF-8 encode failure\",\"revision\":0}";
        }
        return strdup(utf8);
    }
}
