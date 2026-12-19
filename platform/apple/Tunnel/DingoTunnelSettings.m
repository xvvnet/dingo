#import "DingoTunnelSettings.h"
#import "../DingoIPC.h"

#import <arpa/inet.h>

NS_ASSUME_NONNULL_BEGIN

static BOOL DingoParseYAMLBoolScalar(NSString *rawValue, BOOL *_Nullable outValue) {
    // Strip inline comments starting with `#` outside quotes.
    NSString *s = [rawValue stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (s.length == 0) {
        return NO;
    }

    unichar first = [s characterAtIndex:0];
    if (first == '"' || first == '\'') {
        NSRange closing = [s rangeOfString:[NSString stringWithCharacters:&first length:1]
                                   options:0
                                     range:NSMakeRange(1, s.length - 1)];
        if (closing.location != NSNotFound) {
            s = [s substringWithRange:NSMakeRange(1, closing.location - 1)];
        }
    } else {
        NSRange hashRange = [s rangeOfString:@"#"];
        if (hashRange.location != NSNotFound) {
            s = [s substringToIndex:hashRange.location];
        }
    }

    s = [[s stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] lowercaseString];
    if ([s isEqualToString:@"true"] || [s isEqualToString:@"yes"] || [s isEqualToString:@"on"] || [s isEqualToString:@"1"]) {
        if (outValue) *outValue = YES;
        return YES;
    }
    if ([s isEqualToString:@"false"] || [s isEqualToString:@"no"] || [s isEqualToString:@"off"] || [s isEqualToString:@"0"]) {
        if (outValue) *outValue = NO;
        return YES;
    }
    return NO;
}

@implementation DingoTunnelSettings

+ (BOOL)isValidIPAddressLiteral:(nullable NSString *)address {
    if (![address isKindOfClass:[NSString class]] || address.length == 0) {
        return NO;
    }
    const char *cstr = address.UTF8String;
    if (!cstr) {
        return NO;
    }
    struct in_addr v4;
    if (inet_pton(AF_INET, cstr, &v4) == 1) {
        return YES;
    }
    struct in6_addr v6;
    if (inet_pton(AF_INET6, cstr, &v6) == 1) {
        return YES;
    }
    return NO;
}

+ (BOOL)configYAMLRequestsIPv6:(NSString *)yaml {
    if (![yaml isKindOfClass:[NSString class]] || yaml.length == 0) {
        return NO;
    }

    NSString *input = yaml;
    if (input.length > 0 && [input characterAtIndex:0] == 0xFEFF) {
        input = [input substringFromIndex:1];
    }

    BOOL hasTopLevelIPv6 = NO;
    BOOL topLevelIPv6 = NO;
    BOOL hasDNSIPv6 = NO;
    BOOL dnsIPv6 = NO;
    BOOL inDNSSection = NO;
    NSUInteger dnsIndent = 0;

    NSArray<NSString *> *lines = [input componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]];
    for (NSString *rawLine in lines) {
        NSString *line = [rawLine stringByTrimmingCharactersInSet:[NSCharacterSet characterSetWithCharactersInString:@"\r"]];
        NSString *trimmed = [line stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        if (trimmed.length == 0 || [trimmed hasPrefix:@"#"] ||
            [trimmed isEqualToString:@"---"] || [trimmed isEqualToString:@"..."]) {
            continue;
        }

        NSUInteger indent = 0;
        while (indent < line.length && [line characterAtIndex:indent] == ' ') {
            indent++;
        }

        if (indent == 0) {
            inDNSSection = NO;
            if ([trimmed hasPrefix:@"ipv6:"]) {
                BOOL val = NO;
                NSString *rhs = [trimmed substringFromIndex:5];
                if (DingoParseYAMLBoolScalar(rhs, &val)) {
                    hasTopLevelIPv6 = YES;
                    topLevelIPv6 = val;
                }
            } else if ([trimmed hasPrefix:@"dns:"]) {
                NSString *rhs = [[trimmed substringFromIndex:4]
                    stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
                if (rhs.length == 0 || [rhs hasPrefix:@"#"]) {
                    inDNSSection = YES;
                    dnsIndent = 0;
                } else if ([rhs hasPrefix:@"{"]) {
                    NSRange closeBrace = [rhs rangeOfString:@"}"];
                    NSString *inner = (closeBrace.location != NSNotFound)
                        ? [rhs substringWithRange:NSMakeRange(1, closeBrace.location - 1)]
                        : [rhs substringFromIndex:1];
                    for (NSString *entry in [inner componentsSeparatedByString:@","]) {
                        NSString *kv = [entry stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
                        if ([kv hasPrefix:@"ipv6:"]) {
                            BOOL val = NO;
                            if (DingoParseYAMLBoolScalar([kv substringFromIndex:5], &val)) {
                                hasDNSIPv6 = YES;
                                dnsIPv6 = val;
                            }
                        }
                    }
                }
            }
        } else if (inDNSSection) {
            if (dnsIndent == 0) {
                dnsIndent = indent;
            }
            if (indent == dnsIndent && [trimmed hasPrefix:@"ipv6:"]) {
                BOOL val = NO;
                NSString *rhs = [trimmed substringFromIndex:5];
                if (DingoParseYAMLBoolScalar(rhs, &val)) {
                    hasDNSIPv6 = YES;
                    dnsIPv6 = val;
                }
            }
        }
    }

    if (hasTopLevelIPv6) {
        return topLevelIPv6;
    }
    if (hasDNSIPv6) {
        return dnsIPv6;
    }
    return NO;
}

+ (NEPacketTunnelNetworkSettings *)settingsWithRemoteAddress:(nullable NSString *)remoteAddress
                                                 ipv6Enabled:(BOOL)ipv6Enabled {
    NSString *validatedRemote = [self isValidIPAddressLiteral:remoteAddress]
        ? remoteAddress
        : DingoTunnelRemoteServerAddress;

    NEPacketTunnelNetworkSettings *settings =
        [[NEPacketTunnelNetworkSettings alloc] initWithTunnelRemoteAddress:validatedRemote];

    // IPv4: 172.19.0.1/30 with in-TUN DNS at 172.19.0.2.
    // Default route captures all non-LAN IPv4 traffic including Fake-IP range (28.0.0.0/8).
    NEIPv4Settings *ipv4 = [[NEIPv4Settings alloc]
        initWithAddresses:@[DingoTunnelClientIPv4Address]
              subnetMasks:@[DingoTunnelClientIPv4Mask]];
    ipv4.includedRoutes = @[[NEIPv4Route defaultRoute]];
    ipv4.excludedRoutes = [self ipv4LanExcludedRoutes];
    settings.IPv4Settings = ipv4;

    // IPv6: enabled strictly in lockstep with meow_tun_set_ipv6_enabled().
    // When off, IPv6Settings is nil and meow-ios-ffi returns NOERROR-empty for AAAA
    // so clients cleanly use Fake-IP IPv4 without leaking IPv6 traffic natively.
    if (ipv6Enabled) {
        NEIPv6Settings *ipv6 = [[NEIPv6Settings alloc]
            initWithAddresses:@[DingoTunnelClientIPv6Address]
         networkPrefixLengths:@[@(DingoTunnelClientIPv6PrefixLength)]];
        ipv6.includedRoutes = @[[NEIPv6Route defaultRoute]];
        ipv6.excludedRoutes = [self ipv6LanExcludedRoutes];
        settings.IPv6Settings = ipv6;
    } else {
        settings.IPv6Settings = nil;
    }

    // DNS: matchDomains = @[@""] routes ALL DNS queries to the in-TUN Fake-IP DNS
    // server (172.19.0.2), while matchDomainsNoSearch avoids an empty search domain.
    NEDNSSettings *dns =
        [[NEDNSSettings alloc] initWithServers:@[DingoTunnelDNSServerIPv4Address]];
    dns.matchDomains = @[@""];
    dns.matchDomainsNoSearch = YES;
    settings.DNSSettings = dns;

    // Conservative MTU matching meow-ios to avoid PMTU black-holes on cellular/upstream paths.
    settings.MTU = @(DingoTunnelMTU);
    return settings;
}

+ (NSArray<NEIPv4Route *> *)ipv4LanExcludedRoutes {
    return @[
        [[NEIPv4Route alloc] initWithDestinationAddress:@"10.0.0.0"        subnetMask:@"255.0.0.0"],
        // Split 172.16.0.0/12 around 172.19.0.0/16 so TUN (172.19.0.1) and DNS (172.19.0.2) stay routed in-tunnel.
        [[NEIPv4Route alloc] initWithDestinationAddress:@"172.16.0.0"      subnetMask:@"255.254.0.0"],
        [[NEIPv4Route alloc] initWithDestinationAddress:@"172.18.0.0"      subnetMask:@"255.255.0.0"],
        [[NEIPv4Route alloc] initWithDestinationAddress:@"172.20.0.0"      subnetMask:@"255.252.0.0"],
        [[NEIPv4Route alloc] initWithDestinationAddress:@"172.24.0.0"      subnetMask:@"255.248.0.0"],
        [[NEIPv4Route alloc] initWithDestinationAddress:@"192.168.0.0"     subnetMask:@"255.255.0.0"],
        [[NEIPv4Route alloc] initWithDestinationAddress:@"169.254.0.0"     subnetMask:@"255.255.0.0"],
        // 127.0.0.0/8 intentionally omitted: Apple NE rejects loopback routes and discards excludedRoutes.
        [[NEIPv4Route alloc] initWithDestinationAddress:@"224.0.0.0"       subnetMask:@"240.0.0.0"],
        [[NEIPv4Route alloc] initWithDestinationAddress:@"255.255.255.255" subnetMask:@"255.255.255.255"],
    ];
}

+ (NSArray<NEIPv6Route *> *)ipv6LanExcludedRoutes {
    return @[
        [[NEIPv6Route alloc] initWithDestinationAddress:@"fe80::" networkPrefixLength:@10], // link-local
        [[NEIPv6Route alloc] initWithDestinationAddress:@"fc00::" networkPrefixLength:@7],  // unique local (ULA)
        [[NEIPv6Route alloc] initWithDestinationAddress:@"ff00::" networkPrefixLength:@8],  // multicast
    ];
}

@end

NS_ASSUME_NONNULL_END
