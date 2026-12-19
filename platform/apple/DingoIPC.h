#ifndef DINGO_IPC_H
#define DINGO_IPC_H

#import <Foundation/Foundation.h>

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

// Provider app-message JSON keys (sendProviderMessage <-> handleAppMessage).
static NSString *const DingoIPCCommandKey = @"cmd";
static NSString *const DingoIPCCommandStatus = @"status";
static NSString *const DingoIPCCommandReload = @"reload";
static NSString *const DingoIPCCommandValidate = @"validate";
static NSString *const DingoIPCCommandSync = @"sync";

static NSString *const DingoIPCFieldAction = @"action";
static NSString *const DingoIPCFieldYAML = @"yaml";
static NSString *const DingoIPCFieldRevision = @"revision";
static NSString *const DingoIPCFieldDiagnostics = @"diagnostics";
static NSString *const DingoIPCFieldExpiresAt = @"expiresAt";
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

NS_ASSUME_NONNULL_END

#endif /* DINGO_IPC_H */
