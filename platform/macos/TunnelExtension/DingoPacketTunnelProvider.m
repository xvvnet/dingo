#import "DingoPacketTunnelProvider.h"
#import "DingoEngineFFI.h"
#import "DingoTunnelEngine.h"
#import "DingoTunnelSettings.h"
#import "../DingoIPC.h"

#import <malloc/malloc.h>
#import <os/log.h>
#import <time.h>

static const NSTimeInterval kSettingsUpdateTimeoutSec = 5.0;

static os_log_t DingoProviderLog(void) {
    static os_log_t log = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        log = os_log_create("net.xvv.dingo.tunnel", "provider");
    });
    return log;
}

static NSData *DingoEncodeJSONResponse(NSDictionary *dict) {
    NSError *err = nil;
    NSData *data = [NSJSONSerialization dataWithJSONObject:dict options:0 error:&err];
    if (data && !err) {
        return data;
    }
    return [@"{\"ok\":false,\"state\":\"error\",\"error\":\"JSON encode failed\"}"
            dataUsingEncoding:NSUTF8StringEncoding];
}

static BOOL DingoExtractPositiveInt64(id _Nullable obj, int64_t *outValue) {
    if (![obj isKindOfClass:[NSNumber class]]) {
        return NO;
    }
    if (CFGetTypeID((__bridge CFTypeRef)obj) == CFBooleanGetTypeID()) {
        return NO;
    }
    int64_t val = [(NSNumber *)obj longLongValue];
    if (val <= 0) {
        return NO;
    }
    if (outValue) {
        *outValue = val;
    }
    return YES;
}

static BOOL DingoExtractOptionalJSONBool(id _Nullable obj, BOOL defaultVal) {
    if (![obj isKindOfClass:[NSNumber class]]) {
        return defaultVal;
    }
    if (CFGetTypeID((__bridge CFTypeRef)obj) != CFBooleanGetTypeID()) {
        return defaultVal;
    }
    return [(NSNumber *)obj boolValue];
}

@implementation DingoPacketTunnelProvider {
    DingoTunnelEngine *_engine;
    dispatch_queue_t _controlQueue;
    NSString *_lastError;
    BOOL _osIPv6Enabled;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        dispatch_queue_attr_t attr =
            dispatch_queue_attr_make_with_qos_class(DISPATCH_QUEUE_SERIAL,
                                                    QOS_CLASS_USER_INITIATED,
                                                    0);
        _controlQueue = dispatch_queue_create("net.xvv.dingo.tunnel.control", attr);
    }
    return self;
}

- (nullable NSString *)engineHomeDirectory {
    return nil;
}

#pragma mark - NEPacketTunnelProvider Lifecycle

- (void)startTunnelWithOptions:(nullable NSDictionary<NSString *, NSObject *> *)options
             completionHandler:(void (^)(NSError *_Nullable error))completionHandler {
    os_log_info(DingoProviderLog(), "startTunnelWithOptions invoked");

    id yamlObj = options[DingoTunnelOptionYAMLKey];
    if (![yamlObj isKindOfClass:[NSString class]] || [(NSString *)yamlObj length] == 0) {
        NSError *err = [NSError errorWithDomain:DingoTunnelErrorDomain
                                           code:3001
                                       userInfo:@{
            NSLocalizedDescriptionKey: @"No Dingo configuration supplied. Please connect from the Dingo app."
        }];
        @synchronized (self) { _lastError = err.localizedDescription; }
        os_log_error(DingoProviderLog(), "startTunnel failed: missing configuration YAML");
        completionHandler(err);
        return;
    }
    NSString *yaml = (NSString *)yamlObj;

    int64_t revision = 0;
    if (!DingoExtractPositiveInt64(options[DingoTunnelOptionRevisionKey], &revision)) {
        revision = 1;
    }

    BOOL diagnostics = NO;
    id diagObj = options[DingoTunnelOptionDiagnosticsKey];
    if ([diagObj isKindOfClass:[NSNumber class]]) {
        diagnostics = [(NSNumber *)diagObj boolValue];
    }

    int64_t expiresAt = 0;
    DingoExtractPositiveInt64(options[DingoTunnelOptionExpiresAtKey], &expiresAt);
    if (expiresAt > 0 && expiresAt <= (int64_t)time(NULL)) {
        NSError *err = [NSError errorWithDomain:DingoTunnelErrorDomain
                                           code:3010
                                       userInfo:@{
            NSLocalizedDescriptionKey: @"VPN configuration has expired. Please reconnect to renew."
        }];
        @synchronized (self) { _lastError = err.localizedDescription; }
        os_log_error(DingoProviderLog(), "startTunnel failed: configuration already expired (expiresAt=%lld)", expiresAt);
        completionHandler(err);
        return;
    }

    id resourceSource = options[DingoTunnelOptionResourceSourceKey];
    BOOL ipv6Enabled = [DingoTunnelSettings configYAMLRequestsIPv6:yaml];
    NSString *remoteAddr = self.protocolConfiguration.serverAddress;
    NEPacketTunnelNetworkSettings *settings =
        [DingoTunnelSettings settingsWithRemoteAddress:remoteAddr ipv6Enabled:ipv6Enabled];

    os_log_info(DingoProviderLog(),
                "Applying tunnel network settings (revision=%lld, ipv6=%d, diag=%d, expiresAt=%lld)",
                revision, ipv6Enabled ? 1 : 0, diagnostics ? 1 : 0, expiresAt);

    __weak __typeof__(self) weak = self;
    [self setTunnelNetworkSettings:settings completionHandler:^(NSError *settingsErr) {
        __strong __typeof__(weak) self = weak;
        if (!self) {
            completionHandler(settingsErr);
            return;
        }
        if (settingsErr) {
            @synchronized (self) { self->_lastError = settingsErr.localizedDescription; }
            os_log_error(DingoProviderLog(), "setTunnelNetworkSettings failed: %{public}@", settingsErr);
            completionHandler(settingsErr);
            return;
        }

        dispatch_async(self->_controlQueue, ^{
            // Ensure any stale engine instance is stopped first.
            if (self->_engine) {
                [self->_engine stop];
                self->_engine = nil;
            }

            DingoTunnelEngine *engine =
                [[DingoTunnelEngine alloc] initWithPacketFlow:self.packetFlow
                                                homeDirectory:[self engineHomeDirectory]
                                                 controlQueue:self->_controlQueue];
            __weak __typeof__(self) weakProvider = self;
            __weak __typeof__(engine) weakEngine = engine;
            engine.onExpired = ^(int64_t expiredRev, int64_t expiredAt) {
                __strong __typeof__(weakProvider) provider = weakProvider;
                __strong __typeof__(weakEngine) strongEngine = weakEngine;
                if (!provider) {
                    return;
                }
                NSString *msg = @"VPN configuration expired. Please reconnect to renew.";
                @synchronized (provider) {
                    if (provider->_engine == strongEngine) {
                        provider->_engine = nil;
                        provider->_osIPv6Enabled = NO;
                    }
                    provider->_lastError = msg;
                }
                os_log_info(DingoProviderLog(),
                            "Configuration expired (revision=%lld, expiresAt=%lld); cancelling tunnel",
                            expiredRev, expiredAt);
                NSError *expiryErr = [NSError errorWithDomain:DingoTunnelErrorDomain
                                                         code:3010
                                                     userInfo:@{NSLocalizedDescriptionKey: msg}];
                [provider cancelTunnelWithError:expiryErr];
            };

            NSError *startErr = nil;
            // An app without the setting sends none: cached files still work, downloads say why not.
            BOOL sourceOK = !resourceSource ||
                [DingoTunnelEngine setResourceSource:resourceSource error:&startErr];
            if (!sourceOK ||
                ![engine startWithYAML:yaml
                              revision:revision
                           ipv6Enabled:ipv6Enabled
                    diagnosticsEnabled:diagnostics
                             expiresAt:expiresAt
                                 error:&startErr]) {
                NSString *msg = startErr.localizedDescription ?: @"Engine start failed";
                @synchronized (self) {
                    self->_osIPv6Enabled = NO;
                    self->_lastError = msg;
                }
                os_log_error(DingoProviderLog(), "Engine start failed: %{public}@", msg);
                // Clear network settings on startup failure before reporting error.
                [self setTunnelNetworkSettings:nil completionHandler:^(NSError *clearErr) {
                    (void)clearErr;
                    completionHandler(startErr);
                }];
                return;
            }

            @synchronized (self) {
                self->_engine = engine;
                self->_osIPv6Enabled = ipv6Enabled;
                self->_lastError = nil;
            }
            os_log_info(DingoProviderLog(), "Tunnel started successfully (revision=%lld)", revision);
            completionHandler(nil);
        });
    }];
}

- (void)stopTunnelWithReason:(NEProviderStopReason)reason
           completionHandler:(void (^)(void))completionHandler {
    os_log_info(DingoProviderLog(), "stopTunnelWithReason=%ld", (long)reason);
    meow_core_log(2, "Dingo: stopTunnel requested");

    dispatch_async(_controlQueue, ^{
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
            dingo_clear_resource_source();
        }
        os_log_info(DingoProviderLog(), "Tunnel stopped cleanly");
        completionHandler();
    });
}

- (void)sleepWithCompletionHandler:(void (^)(void))completionHandler {
    os_log_info(DingoProviderLog(), "sleep: preserving tunnel across macOS sleep");
    meow_core_log(2, "Dingo: sleep");
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        malloc_zone_pressure_relief(NULL, 0);
        completionHandler();
    });
}

- (void)wake {
    os_log_info(DingoProviderLog(), "wake: tunnel resumed");
    meow_core_log(2, "Dingo: wake");
    DingoTunnelEngine *engine = nil;
    @synchronized (self) {
        engine = _engine;
    }
    [engine evaluateExpiryIfNeeded];
}

#pragma mark - App Message IPC

- (void)handleAppMessage:(NSData *)messageData
       completionHandler:(nullable void (^)(NSData *_Nullable responseData))completionHandler {
    if (!completionHandler) {
        return;
    }
    if (!messageData || messageData.length == 0) {
        completionHandler(DingoEncodeJSONResponse(@{
            DingoIPCFieldOK: @NO,
            DingoIPCFieldState: DingoStateError,
            DingoIPCFieldError: @"Empty IPC message",
        }));
        return;
    }

    NSError *parseErr = nil;
    id parsed = [NSJSONSerialization JSONObjectWithData:messageData options:0 error:&parseErr];
    if (![parsed isKindOfClass:[NSDictionary class]]) {
        completionHandler(DingoEncodeJSONResponse(@{
            DingoIPCFieldOK: @NO,
            DingoIPCFieldState: DingoStateError,
            DingoIPCFieldError: parseErr.localizedDescription ?: @"Invalid IPC JSON",
        }));
        return;
    }

    NSDictionary *msg = (NSDictionary *)parsed;
    id cmdObj = msg[DingoIPCCommandKey];
    if (![cmdObj isKindOfClass:[NSString class]]) {
        completionHandler(DingoEncodeJSONResponse(@{
            DingoIPCFieldOK: @NO,
            DingoIPCFieldState: DingoStateError,
            DingoIPCFieldError: @"Missing IPC command",
        }));
        return;
    }
    NSString *cmd = (NSString *)cmdObj;

    if ([cmd isEqualToString:DingoIPCCommandTraffic]) {
        DingoTunnelEngine *engine;
        @synchronized (self) {
            engine = _engine;
        }
        completionHandler(DingoEncodeJSONResponse([engine trafficSnapshot] ?: @{
            DingoIPCFieldOK: @NO, DingoIPCFieldState: DingoStateDisconnected,
        }));
        return;
    }

    if ([cmd isEqualToString:DingoIPCCommandProbe]) {
        DingoTunnelEngine *engine;
        @synchronized (self) {
            engine = _engine;
        }
        id probe = msg[DingoIPCFieldProbe];
        if (!engine || ![probe isKindOfClass:[NSDictionary class]]) {
            completionHandler(DingoEncodeJSONResponse(@{
                DingoIPCFieldOK: @NO, DingoIPCFieldState: DingoStateError,
                DingoIPCFieldError: engine ? @"failed" : @"inactive",
            }));
            return;
        }
        NSData *request = [NSJSONSerialization dataWithJSONObject:probe options:0 error:NULL];
        // Blocks until the probe ends, so never on the control queue.
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            completionHandler(DingoEncodeJSONResponse(
                DingoProbeProviderReply([engine probeWithRequest:request])));
        });
        return;
    }

    if ([cmd isEqualToString:DingoIPCCommandStatus]) {
        BOOL diagnostics = DingoExtractOptionalJSONBool(msg[DingoIPCFieldDiagnostics], NO);
        BOOL collect = DingoExtractOptionalJSONBool(msg[DingoIPCFieldCollect], YES);
        int64_t reqRevision = 0;
        DingoExtractPositiveInt64(msg[DingoIPCFieldRevision], &reqRevision);
        int64_t reqExpiresAt = 0;
        DingoExtractPositiveInt64(msg[DingoIPCFieldExpiresAt], &reqExpiresAt);

        DingoTunnelEngine *engine = nil;
        NSString *lastErr = nil;
        NSError *sourceErr = nil;
        id resourceSource = msg[DingoIPCFieldResourceSource];
        @synchronized (self) {
            engine = _engine;
            lastErr = _lastError;
            // Under the lock that retires `_engine` before it stops, so the token cannot be set
            // again after a stop has cleared it.
            if (engine && resourceSource) {
                [DingoTunnelEngine setResourceSource:resourceSource error:&sourceErr];
            }
        }

        if (engine && reqExpiresAt > 0 && reqRevision > 0) {
            [engine renewExpiry:reqExpiresAt forMatchingRevision:reqRevision];
        }

        NSMutableDictionary *snap = engine
            ? [[engine statusSnapshotWithDiagnostics:diagnostics collectConnections:collect] mutableCopy]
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
        snap[DingoIPCFieldOK] = @YES;
        if (sourceErr) {
            snap[DingoIPCFieldError] = sourceErr.localizedDescription;
        }
        completionHandler(DingoEncodeJSONResponse(snap));
        return;
    }

    if ([cmd isEqualToString:DingoIPCCommandValidate]) {
        id yamlObj = msg[DingoIPCFieldYAML];
        if (![yamlObj isKindOfClass:[NSString class]] || [(NSString *)yamlObj length] == 0) {
            completionHandler(DingoEncodeJSONResponse(@{
                DingoIPCFieldOK: @NO,
                DingoIPCFieldError: @"Missing YAML for validate",
            }));
            return;
        }
        NSError *valErr = nil;
        BOOL valid = [DingoTunnelEngine validateYAML:(NSString *)yamlObj error:&valErr];
        completionHandler(DingoEncodeJSONResponse(@{
            DingoIPCFieldOK: valid ? @YES : @NO,
            DingoIPCFieldError: (!valid && valErr.localizedDescription.length > 0)
                ? valErr.localizedDescription
                : [NSNull null],
        }));
        return;
    }

    if ([cmd isEqualToString:DingoIPCCommandReload]) {
        id yamlObj = msg[DingoIPCFieldYAML];
        if (![yamlObj isKindOfClass:[NSString class]] || [(NSString *)yamlObj length] == 0) {
            completionHandler(DingoEncodeJSONResponse(@{
                DingoIPCFieldOK: @NO,
                DingoIPCFieldState: DingoStateConnected,
                DingoIPCFieldError: @"Reload requires a non-empty YAML configuration",
            }));
            return;
        }
        NSString *yaml = (NSString *)yamlObj;

        int64_t revision = 0;
        if (!DingoExtractPositiveInt64(msg[DingoIPCFieldRevision], &revision)) {
            completionHandler(DingoEncodeJSONResponse(@{
                DingoIPCFieldOK: @NO,
                DingoIPCFieldState: DingoStateConnected,
                DingoIPCFieldError: @"Reload requires a positive integer revision",
            }));
            return;
        }

        BOOL diagnostics = DingoExtractOptionalJSONBool(msg[DingoIPCFieldDiagnostics], NO);
        int64_t expiresAt = 0;
        DingoExtractPositiveInt64(msg[DingoIPCFieldExpiresAt], &expiresAt);
        id resourceSource = msg[DingoIPCFieldResourceSource];

        __weak __typeof__(self) weak = self;
        dispatch_async(_controlQueue, ^{
            __strong __typeof__(weak) self = weak;
            if (!self) {
                completionHandler(DingoEncodeJSONResponse(@{
                    DingoIPCFieldOK: @NO,
                    DingoIPCFieldState: DingoStateDisconnected,
                    DingoIPCFieldError: @"Provider deallocated",
                }));
                return;
            }

            DingoTunnelEngine *engine = nil;
            BOOL oldOSIPv6 = NO;
            @synchronized (self) {
                engine = self->_engine;
                oldOSIPv6 = self->_osIPv6Enabled;
            }
            if (!engine || !engine.isStarted) {
                completionHandler(DingoEncodeJSONResponse(@{
                    DingoIPCFieldOK: @NO,
                    DingoIPCFieldState: DingoStateDisconnected,
                    DingoIPCFieldUploaded: @0,
                    DingoIPCFieldDownloaded: @0,
                    DingoIPCFieldConnectedAt: [NSNull null],
                    DingoIPCFieldRevision: @0,
                    DingoIPCFieldError: @"Tunnel engine is not running",
                }));
                return;
            }

            BOOL newIPv6 = [DingoTunnelSettings configYAMLRequestsIPv6:yaml];
            // When turning IPv6 ON, keep tun2socks AAAA disabled until OS IPv6 routes succeed.
            // When turning IPv6 OFF, disable tun2socks AAAA first before removing OS IPv6 routes.
            BOOL engineTargetIPv6 = (newIPv6 && !oldOSIPv6) ? NO : newIPv6;
            BOOL restarted = NO;
            NSError *reloadErr = nil;

            BOOL ok = (!resourceSource ||
                       [DingoTunnelEngine setResourceSource:resourceSource error:&reloadErr]) &&
                      [engine reloadWithYAML:yaml
                                    revision:revision
                                 ipv6Enabled:engineTargetIPv6
                          diagnosticsEnabled:diagnostics
                                   expiresAt:expiresAt
                                restartedOut:&restarted
                                       error:&reloadErr];
            if (!ok) {
                NSString *errMsg = reloadErr.localizedDescription ?: @"Reload failed";
                BOOL stillRunning = engine.isStarted;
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

                if (!stillRunning) {
                    @synchronized (self) {
                        self->_engine = nil;
                        self->_osIPv6Enabled = NO;
                        self->_lastError = errMsg;
                    }
                }

                completionHandler(DingoEncodeJSONResponse(resp));

                if (!stillRunning) {
                    os_log_error(DingoProviderLog(),
                                 "Reload restart/rollback failed (%{public}@); cancelling tunnel",
                                 errMsg);
                    [self cancelTunnelWithError:reloadErr];
                }
                return;
            }

            // Re-apply tunnel network settings whenever desired IPv6 mode differs from OS routes.
            if (newIPv6 != oldOSIPv6) {
                os_log_info(DingoProviderLog(),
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
                dispatch_time_t deadline = dispatch_time(DISPATCH_TIME_NOW, (int64_t)(kSettingsUpdateTimeoutSec * (double)NSEC_PER_SEC));
                long waitRC = dispatch_semaphore_wait(sem, deadline);
                NSError *netErr = nil;
                @synchronized (resultBox) {
                    netErr = resultBox[@"error"];
                }
                if (waitRC != 0 || netErr) {
                    os_log_error(DingoProviderLog(),
                                 "Failed updating IPv6 tunnel settings after reload: %{public}@",
                                 waitRC != 0 ? @"timeout" : netErr.localizedDescription);
                    // Avoid black-holing IPv6 if enabling v6 routes failed; keep engine synced.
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

            NSMutableDictionary *resp = [[engine statusSnapshot] mutableCopy];
            resp[DingoIPCFieldOK] = @YES;
            resp[DingoIPCFieldRestarted] = restarted ? @YES : @NO;
            resp[DingoIPCFieldError] = [NSNull null];
            completionHandler(DingoEncodeJSONResponse(resp));
        });
        return;
    }

    completionHandler(DingoEncodeJSONResponse(@{
        DingoIPCFieldOK: @NO,
        DingoIPCFieldState: DingoStateError,
        DingoIPCFieldError: [NSString stringWithFormat:@"Unknown IPC command '%@'", cmd],
    }));
}

@end
