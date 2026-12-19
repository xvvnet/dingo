#ifndef DINGO_TUNNEL_SETTINGS_H
#define DINGO_TUNNEL_SETTINGS_H

#import <Foundation/Foundation.h>
#import <NetworkExtension/NetworkExtension.h>

NS_ASSUME_NONNULL_BEGIN

@interface DingoTunnelSettings : NSObject

/**
 * Returns YES if `address` is a valid IPv4 or IPv6 address literal.
 */
+ (BOOL)isValidIPAddressLiteral:(nullable NSString *)address;

/**
 * Inspects a Clash/meow YAML string to determine whether IPv6 should be
 * enabled on the TUN interface and in meow-ios-ffi (`meow_tun_set_ipv6_enabled`).
 *
 * Precedence:
 *   1. Top-level `ipv6: true|false`
 *   2. Nested `dns.ipv6: true|false`
 *   3. Default NO (IPv4-only + AAAA NOERROR-empty strip)
 */
+ (BOOL)configYAMLRequestsIPv6:(NSString *)yaml;

/**
 * Builds Apple (macOS / iOS) NEPacketTunnelNetworkSettings configured for
 * meow-rs Fake-IP DNS (172.19.0.2 with matchDomains = @[@""]), IPv4 default
 * route with LAN exclusions around 172.19.0.0/16, optional IPv6 ULA default
 * route with LAN exclusions, and conservative 1400-byte MTU.
 */
+ (NEPacketTunnelNetworkSettings *)settingsWithRemoteAddress:(nullable NSString *)remoteAddress
                                                 ipv6Enabled:(BOOL)ipv6Enabled;

+ (NSArray<NEIPv4Route *> *)ipv4LanExcludedRoutes;
+ (NSArray<NEIPv6Route *> *)ipv6LanExcludedRoutes;

@end

NS_ASSUME_NONNULL_END

#endif /* DINGO_TUNNEL_SETTINGS_H */
