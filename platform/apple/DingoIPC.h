#ifndef DINGO_IPC_H
#define DINGO_IPC_H

#import <Foundation/Foundation.h>
#import <stdint.h>

NS_ASSUME_NONNULL_BEGIN

// Default macOS identifiers matching nsh.json ("id": "net.xvv.dingo").
// Overridable at packaging time via Info.plist key DingoTunnelExtensionBundleIdentifier
// or via CFBundleIdentifier + ".tunnel".
static NSString *const DingoDefaultAppBundleID = @"net.xvv.dingo";
static NSString *const DingoTunnelBundleSuffix = @".tunnel";
static NSString *const DingoDefaultTunnelBundleID = @"net.xvv.dingo.tunnel";
static NSString *const DingoInfoPlistTunnelBundleIDKey = @"DingoTunnelExtensionBundleIdentifier";
static NSString *const DingoVPNLocalizedDescription = @"Dingo";

// Default iOS identifiers (iOS 17+ App + Packet Tunnel Extension).
static NSString *const DingoIOSDefaultAppBundleID = @"net.xvv.dingo.ios";
static NSString *const DingoIOSDefaultTunnelBundleID = @"net.xvv.dingo.ios.tunnel";
static NSString *const DingoIOSDefaultAppGroupID = @"group.net.xvv.dingo.ios";
static NSString *const DingoInfoPlistAppBundleIDKey = @"DingoAppBundleIdentifier";
static NSString *const DingoInfoPlistAppGroupIDKey = @"DingoAppGroupIdentifier";
static NSString *const DingoInfoPlistProductVersionKey = @"DingoProductVersion";
static NSString *const DingoInfoPlistServerURLKey = @"DingoServerURL";
static NSString *const DingoInfoPlistServerKeyKey = @"DingoServerKey";

// Protocol & tunnel start option keys passed over NE XPC (in-memory only).
static NSString *const DingoProtocolConfigVersionKey = @"dingoProtocolVersion";
static NSString *const DingoTunnelOptionYAMLKey = @"yaml";
static NSString *const DingoTunnelOptionRevisionKey = @"revision";
static NSString *const DingoTunnelOptionDiagnosticsKey = @"diagnostics";
static NSString *const DingoTunnelOptionExpiresAtKey = @"expiresAt";
static NSString *const DingoTunnelOptionResourceSourceKey = @"resourceSource";

// Provider app-message JSON keys (sendProviderMessage <-> handleAppMessage).
static NSString *const DingoIPCCommandKey = @"cmd";
static NSString *const DingoIPCCommandStatus = @"status";
static NSString *const DingoIPCCommandTraffic = @"traffic";
static NSString *const DingoIPCCommandProbe = @"probe";
/// The request inside a `probe` message: {id, revision, kind, node?}.
static NSString *const DingoIPCFieldProbe = @"probe";
static NSString *const DingoIPCFieldProbeResult = @"probeResult";
/// Longer than the engine's own limit for the slowest probe.
static const NSTimeInterval DingoProbeTimeoutSec = 50.0;
static NSString *const DingoIPCFieldSampledAt = @"sampledAt";
static NSString *const DingoIPCCommandReload = @"reload";
static NSString *const DingoIPCCommandValidate = @"validate";
static NSString *const DingoIPCCommandSync = @"sync";

static NSString *const DingoIPCFieldAction = @"action";
static NSString *const DingoIPCFieldYAML = @"yaml";
static NSString *const DingoIPCFieldRevision = @"revision";
static NSString *const DingoIPCFieldDiagnostics = @"diagnostics";
static NSString *const DingoIPCFieldExpiresAt = @"expiresAt";
/// macOS only: `{source, serverUrl?, token?}`. Carries the login token: never log or store it.
/// The iOS extension reads the same values from shared storage instead.
static NSString *const DingoIPCFieldResourceSource = @"resourceSource";
static NSString *const DingoIPCFieldCollect = @"collect";
static NSString *const DingoIPCFieldState = @"state";
static NSString *const DingoIPCFieldUploaded = @"uploaded";
static NSString *const DingoIPCFieldDownloaded = @"downloaded";
static NSString *const DingoIPCFieldConnectedAt = @"connectedAt";
static NSString *const DingoIPCFieldError = @"error";
static NSString *const DingoIPCFieldOK = @"ok";
static NSString *const DingoIPCFieldRestarted = @"restarted";
static NSString *const DingoIPCFieldConnections = @"connections";
static NSString *const DingoIPCFieldActiveTcp = @"activeTcp";
static NSString *const DingoIPCFieldFlows = @"flows";
static NSString *const DingoIPCFieldPartial = @"partial";

// Canonical Snapshot state strings.
static NSString *const DingoStateDisconnected = @"disconnected";
static NSString *const DingoStateConnecting = @"connecting";
static NSString *const DingoStateConnected = @"connected";
static NSString *const DingoStateDisconnecting = @"disconnecting";
static NSString *const DingoStateError = @"error";

// Tunnel network constants (aligned with meow-ios / meow-ios-ffi fake-ip TUN).
// Remote address must be a valid IP literal for NEPacketTunnelNetworkSettings.
static NSString *const DingoTunnelRemoteServerAddress = @"192.0.2.1";
static NSString *const DingoTunnelClientIPv4Address = @"172.19.0.1";
static NSString *const DingoTunnelClientIPv4Mask = @"255.255.255.252";
static NSString *const DingoTunnelDNSServerIPv4Address = @"172.19.0.2";
static NSString *const DingoTunnelClientIPv6Address = @"fd6d:6577::1";
static const NSInteger DingoTunnelClientIPv6PrefixLength = 64;
static const NSInteger DingoTunnelMTU = 1400;

// Error domains.
static NSString *const DingoHostErrorDomain = @"net.xvv.dingo.host";
static NSString *const DingoTunnelErrorDomain = @"net.xvv.dingo.tunnel";

// MARK: Shared Provider App-Message Builders (Host -> Packet Tunnel Provider)
//
// Header-only on purpose: both macOS (`ext/dingo-native/build.rs`) and iOS
// (`platform/ios/project.yml` & test harnesses) already track `DingoIPC.h`
// directly without introducing extra translation units or exported symbols.

/// Keep the fast path independent of host status caches, including on IPC timeout.
static inline NSString *DingoTrafficReplyJSON(NSDictionary *_Nullable reply) {
    if ([reply[DingoIPCFieldOK] isEqual:@YES] &&
        [reply[DingoIPCFieldState] isEqual:DingoStateConnected] &&
        reply[DingoIPCFieldUploaded] && reply[DingoIPCFieldDownloaded] &&
        reply[DingoIPCFieldConnectedAt] && reply[DingoIPCFieldSampledAt]) {
        NSData *data = [NSJSONSerialization dataWithJSONObject:reply options:0 error:NULL];
        NSString *json = data ? [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] : nil;
        if (json) return json;
    }
    return @"{\"state\":\"disconnected\"}";
}

/// The provider's reply for the engine's answer, {"id","results"} or {"error"}.
static inline NSDictionary<NSString *, id> *DingoProbeProviderReply(NSData *_Nullable answer) {
    id parsed = answer ? [NSJSONSerialization JSONObjectWithData:answer options:0 error:NULL] : nil;
    if ([parsed isKindOfClass:[NSDictionary class]] && parsed[@"results"]) {
        return @{
            DingoIPCFieldOK: @YES,
            DingoIPCFieldState: DingoStateConnected,
            DingoIPCFieldProbeResult: parsed,
        };
    }
    id error = [parsed isKindOfClass:[NSDictionary class]] ? parsed[DingoIPCFieldError] : nil;
    return @{
        DingoIPCFieldOK: @NO,
        DingoIPCFieldState: DingoStateError,
        DingoIPCFieldError: [error isKindOfClass:[NSString class]] ? error : @"failed",
    };
}

/// The host's answer for a provider reply. `reply` is nil when none came: `error` says why.
/// An extension that predates probes rejects the command without a probe result.
static inline NSString *DingoProbeReplyJSON(NSDictionary *_Nullable reply, NSString *error) {
    NSMutableDictionary *out = [@{DingoIPCFieldState: DingoStateError} mutableCopy];
    id result = reply[DingoIPCFieldProbeResult];
    if ([reply[DingoIPCFieldOK] isEqual:@YES] && [result isKindOfClass:[NSDictionary class]]) {
        out[DingoIPCFieldState] = DingoStateConnected;
        out[DingoIPCFieldProbeResult] = result;
    } else {
        id reason = reply[DingoIPCFieldError];
        if (![reason isKindOfClass:[NSString class]]) {
            reason = error;
        } else if ([reason hasPrefix:@"Unknown IPC command"]) {
            reason = @"unsupported";
        }
        out[DingoIPCFieldError] = reason;
    }
    NSData *data = [NSJSONSerialization dataWithJSONObject:out options:0 error:NULL];
    NSString *json = data ? [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] : nil;
    return json ?: @"{\"state\":\"error\",\"error\":\"failed\"}";
}

/// Builds the shared `status` provider IPC request payload.
/// - `diagnostics`: enables diagnostic connection sampling on macOS (iOS passes `NO`).
/// - `collect`: optional boolean (`nil` omits `collect` to preserve macOS default-true
///   behavior; `@NO` skips draining; `@YES` explicitly requests collection).
/// - `revision` & `expiresAt`: renewal metadata; `expiresAt` is emitted only when `> 0`,
///   and `revision` is emitted only alongside a positive `expiresAt` when `revision > 0`.
static inline NSMutableDictionary<NSString *, id> *DingoIPCStatusCommand(
    BOOL diagnostics,
    NSNumber *_Nullable collect,
    int64_t revision,
    int64_t expiresAt) {
    NSMutableDictionary<NSString *, id> *cmd = [@{
        DingoIPCCommandKey: DingoIPCCommandStatus,
        DingoIPCFieldDiagnostics: @(diagnostics),
    } mutableCopy];
    if (collect != nil) {
        cmd[DingoIPCFieldCollect] = @([collect boolValue]);
    }
    if (expiresAt > 0) {
        cmd[DingoIPCFieldExpiresAt] = @(expiresAt);
        if (revision > 0) {
            cmd[DingoIPCFieldRevision] = @(revision);
        }
    }
    return cmd;
}

/// Builds the shared `reload` provider IPC request payload.
/// - `expiresAt` is omitted when `<= 0`; `diagnostics` is `NO` on iOS.
static inline NSMutableDictionary<NSString *, id> *DingoIPCReloadCommand(
    NSString *yaml,
    int64_t revision,
    BOOL diagnostics,
    int64_t expiresAt) {
    NSMutableDictionary<NSString *, id> *cmd = [@{
        DingoIPCCommandKey: DingoIPCCommandReload,
        DingoIPCFieldYAML: yaml,
        DingoIPCFieldRevision: @(revision),
        DingoIPCFieldDiagnostics: @(diagnostics),
    } mutableCopy];
    if (expiresAt > 0) {
        cmd[DingoIPCFieldExpiresAt] = @(expiresAt);
    }
    return cmd;
}

NS_ASSUME_NONNULL_END

#endif /* DINGO_IPC_H */
