#ifndef DINGO_IOS_PACKET_TUNNEL_PROVIDER_H
#define DINGO_IOS_PACKET_TUNNEL_PROVIDER_H

#import <NetworkExtension/NetworkExtension.h>

NS_ASSUME_NONNULL_BEGIN

/**
 * iOS 17+ Packet Tunnel Network Extension principal class
 * (`NSExtensionPrincipalClass = DingoPacketTunnelProvider`,
 * bundle ID `net.xvv.dingo.ios.tunnel`).
 *
 * Bridges Apple's `NEPacketTunnelProvider` lifecycle with the shared Apple
 * `DingoTunnelEngine` (`meow-ios-ffi`) and the Rust `dingo-tunnel-control`
 * staticlib (config refresh/verification, expiry enforcement, WebSocket
 * revocation, and aggregate traffic reporting).
 */
@interface DingoPacketTunnelProvider : NEPacketTunnelProvider
@end

NS_ASSUME_NONNULL_END

#endif /* DINGO_IOS_PACKET_TUNNEL_PROVIDER_H */
