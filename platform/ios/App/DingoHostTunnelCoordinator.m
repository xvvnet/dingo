#import "DingoHostTunnelCoordinator.h"

#import "DingoHostAsyncBox.h"
#import "DingoHostLog.h"
#import "DingoSharedKeychain.h"

NSString *DingoHostFormatNEError(NSError *_Nullable error, NSString *context) {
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

NSString *DingoHostStateStringForVPNStatus(NEVPNStatus status) {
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

@implementation DingoHostTunnelCoordinator

+ (NSString *)tunnelExtensionBundleIdentifier {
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

+ (BOOL)hasEmbeddedTunnelExtension {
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

+ (nullable NSString *)appGroupDirectory {
    // Same resolver Rust uses through the C ABI, so the App reads the very
    // `runtime/` directory the core publishes `session-epoch.json` into.
    char *raw = dingo_ios_app_group_dir();
    if (!raw) {
        return nil;
    }
    NSString *path = [NSString stringWithUTF8String:raw];
    dingo_host_free(raw);
    return path.length > 0 ? path : nil;
}

#pragma mark - Manager discovery / configuration

+ (nullable NETunnelProviderManager *)loadManagerForExtension:(NSString *)extBundleID
                                                      timeout:(NSTimeInterval)timeout
                                                        error:(NSError *_Nullable *_Nullable)errorOut {
    DingoHostAsyncBox *box = [[DingoHostAsyncBox alloc] init];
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

+ (BOOL)configureAndSaveManager:(NETunnelProviderManager *)manager
                    extensionID:(NSString *)extBundleID
                          error:(NSError *_Nullable *_Nullable)errorOut {
    // Distinguish separately installed builds in Settings using the name on the Home Screen.
    id displayName = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"CFBundleDisplayName"];
    NSString *vpnName = [displayName isKindOfClass:[NSString class]] ? displayName : nil;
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
        manager.localizedDescription = vpnName.length > 0 ? vpnName : DingoVPNLocalizedDescription;
        manager.enabled = YES;

        DingoHostAsyncBox *saveBox = [[DingoHostAsyncBox alloc] init];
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
                os_log_info(DingoHostLog(), "VPN configuration stale; reloading and retrying save");
                DingoHostAsyncBox *reloadBox = [[DingoHostAsyncBox alloc] init];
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
        DingoHostAsyncBox *postLoadBox = [[DingoHostAsyncBox alloc] init];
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

#pragma mark - Session waits

+ (nullable NSError *)lastDisconnectErrorForConnection:(NEVPNConnection *)connection {
    if (@available(iOS 16.0, macOS 13.0, *)) {
        DingoHostAsyncBox *box = [[DingoHostAsyncBox alloc] init];
        [connection fetchLastDisconnectErrorWithCompletionHandler:^(NSError *_Nullable error) {
            [box completeWithValue:error error:nil];
        }];
        if (![box waitWithTimeout:kDisconnectErrorTimeoutSec]) {
            DingoHostEmitTrace(YES,
                               @"host.disconnectError",
                               0,
                               0,
                               0,
                               0,
                               nil,
                               nil,
                               DingoHostTimeoutDisconnectError,
                               DingoIOSErrorKindNetwork,
                               @"timeout",
                               0,
                               0);
            return nil;
        }
        NSError *err = [box.value isKindOfClass:[NSError class]] ? (NSError *)box.value : nil;
        // iOS may wrap the provider's error. Prefer ours: it names the failure.
        for (NSError *cause = err; cause; cause = cause.userInfo[NSUnderlyingErrorKey]) {
            if ([cause.domain isEqualToString:DingoTunnelErrorDomain]) {
                return cause;
            }
        }
        return err;
    }
    return nil;
}

+ (NEVPNStatus)waitForSession:(NETunnelProviderSession *)session
                   untilMatch:(BOOL (^)(NEVPNStatus status))predicate
                      timeout:(NSTimeInterval)timeout {
    if (predicate(session.status)) {
        return session.status;
    }

    DingoHostAsyncBox *box = [[DingoHostAsyncBox alloc] init];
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

+ (void)waitForDisconnected:(NETunnelProviderSession *)session timeout:(NSTimeInterval)timeout {
    [self waitForSession:session
              untilMatch:^BOOL(NEVPNStatus st) {
                  return st == NEVPNStatusDisconnected || st == NEVPNStatusInvalid;
              }
                 timeout:timeout];
}

+ (DingoConnectObservation)waitForConnectOutcome:(NETunnelProviderSession *)session
                                didObserveActive:(BOOL *_Nullable)outObservedActive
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

    DingoHostAsyncBox *box = [[DingoHostAsyncBox alloc] init];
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

#pragma mark - Start options

+ (NSDictionary<NSString *, NSObject *> *)startOptionsWithYAML:(NSString *)yaml
                                                      revision:(int64_t)revision
                                                     expiresAt:(int64_t)expiresAt
                                                     requestId:(uint64_t)requestId
                                                  sessionEpoch:(uint64_t)sessionEpoch {
    NSMutableDictionary<NSString *, NSObject *> *startOptions = [@{
        DingoTunnelOptionYAMLKey: yaml,
        DingoTunnelOptionRevisionKey: @(revision),
        DingoTunnelOptionDiagnosticsKey: @NO,
        DingoIOSTunnelOptionSessionEpochKey: @(sessionEpoch),
    } mutableCopy];
    if (requestId > 0) {
        startOptions[DingoIOSTunnelOptionRequestIDKey] = @(requestId);
    }
    if (expiresAt > 0) {
        startOptions[DingoTunnelOptionExpiresAtKey] = @(expiresAt);
    }
    return startOptions;
}

@end
