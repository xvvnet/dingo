#import <Foundation/Foundation.h>
#import <arpa/inet.h>
#import <assert.h>
#import <errno.h>
#import <netinet/in.h>
#import <poll.h>
#import <pthread.h>
#import <stdatomic.h>
#import <stdio.h>
#import <string.h>
#import <sys/socket.h>
#import <sys/stat.h>
#import <sys/time.h>
#import <unistd.h>

#import "../DingoIPC.h"
#import "../TunnelExtension/DingoPacketWriter.h"
#import "../TunnelExtension/DingoTunnelEngine.h"
#import "../TunnelExtension/DingoTunnelSettings.h"

@interface SmokePacketFlow : NSObject <DingoPacketFlow>
@property (nonatomic, assign) int writes;
@end

@implementation SmokePacketFlow
- (void)readPacketsWithCompletionHandler:(void (^)(NSArray<NSData *> *, NSArray<NSNumber *> *))completionHandler {
    // Keep callback reference idle (no kernel utun in headless smoke test).
    (void)completionHandler;
}
- (BOOL)writePackets:(NSArray<NSData *> *)packets withProtocols:(NSArray<NSNumber *> *)protocols {
    (void)packets; (void)protocols;
    self.writes++;
    return YES;
}
@end

static atomic_int gStopLocalServers = 0;

static int ListenLoopbackTCP(uint16_t *outPort) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(fd, 8) != 0) {
        close(fd);
        return -1;
    }
    socklen_t len = sizeof(addr);
    if (getsockname(fd, (struct sockaddr *)&addr, &len) != 0) {
        close(fd);
        return -1;
    }
    *outPort = ntohs(addr.sin_port);
    return fd;
}

static int BindLoopbackUDP(uint16_t *outPort) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    socklen_t len = sizeof(addr);
    if (getsockname(fd, (struct sockaddr *)&addr, &len) != 0) {
        close(fd);
        return -1;
    }
    *outPort = ntohs(addr.sin_port);
    return fd;
}

static void *LocalTCPEchoThread(void *arg) {
    int lfd = (int)(intptr_t)arg;
    while (!atomic_load(&gStopLocalServers)) {
        struct pollfd pfd = {.fd = lfd, .events = POLLIN};
        if (poll(&pfd, 1, 100) <= 0) continue;
        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) continue;
        struct timeval tv = {.tv_sec = 2, .tv_usec = 0};
        setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        char buf[256];
        ssize_t n = recv(cfd, buf, sizeof(buf), 0);
        if (n > 0) {
            const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
            (void)send(cfd, resp, strlen(resp), 0);
        }
        close(cfd);
    }
    close(lfd);
    return NULL;
}

static void *LocalUDPEchoThread(void *arg) {
    int ufd = (int)(intptr_t)arg;
    while (!atomic_load(&gStopLocalServers)) {
        struct pollfd pfd = {.fd = ufd, .events = POLLIN};
        if (poll(&pfd, 1, 100) <= 0) continue;
        uint8_t buf[512];
        struct sockaddr_in peer;
        socklen_t plen = sizeof(peer);
        ssize_t n = recvfrom(ufd, buf, sizeof(buf), 0, (struct sockaddr *)&peer, &plen);
        if (n > 0) {
            (void)sendto(ufd, buf, (size_t)n, 0, (struct sockaddr *)&peer, plen);
        }
    }
    close(ufd);
    return NULL;
}

static int ConnectLoopback(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    struct timeval tv = {.tv_sec = 3, .tv_usec = 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    return fd;
}

static BOOL WriteAll(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, p + sent, len - sent, 0);
        if (n <= 0) return NO;
        sent += (size_t)n;
    }
    return YES;
}

static BOOL ReadExact(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(fd, p + got, len - got, 0);
        if (n <= 0) return NO;
        got += (size_t)n;
    }
    return YES;
}

static BOOL SendSocks5TCPDomain(int mixedPort, const char *domain, uint16_t dstPort, BOOL expectBody) {
    int fd = ConnectLoopback((uint16_t)mixedPort);
    if (fd < 0) return NO;
    const uint8_t greet[3] = {0x05, 0x01, 0x00};
    uint8_t greply[2] = {0};
    if (!WriteAll(fd, greet, sizeof(greet)) || !ReadExact(fd, greply, 2) ||
        greply[0] != 0x05 || greply[1] != 0x00) {
        close(fd);
        return NO;
    }
    size_t dlen = strlen(domain);
    uint8_t req[300];
    req[0] = 0x05; req[1] = 0x01; req[2] = 0x00; req[3] = 0x03;
    req[4] = (uint8_t)dlen;
    memcpy(req + 5, domain, dlen);
    req[5 + dlen] = (uint8_t)(dstPort >> 8);
    req[6 + dlen] = (uint8_t)(dstPort & 0xff);
    uint8_t reply[10] = {0};
    if (!WriteAll(fd, req, 7 + dlen) || !ReadExact(fd, reply, 10) ||
        reply[0] != 0x05 || reply[1] != 0x00) {
        close(fd);
        return NO;
    }
    char httpReq[256];
    int hlen = snprintf(httpReq, sizeof(httpReq), "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", domain);
    if (hlen <= 0 || !WriteAll(fd, httpReq, (size_t)hlen)) {
        close(fd);
        return NO;
    }
    char resp[256] = {0};
    size_t got = 0;
    while (got + 1 < sizeof(resp)) {
        ssize_t n = recv(fd, resp + got, sizeof(resp) - 1 - got, 0);
        if (n <= 0) break;
        got += (size_t)n;
    }
    close(fd);
    if (expectBody) {
        return strstr(resp, "200 OK") != NULL;
    }
    return YES;
}

static BOOL SendSocks5UDPDomain(int mixedPort, const char *domain, uint16_t dstPort, BOOL expectEcho) {
    int ctrl = ConnectLoopback((uint16_t)mixedPort);
    if (ctrl < 0) return NO;
    const uint8_t greet[3] = {0x05, 0x01, 0x00};
    uint8_t greply[2] = {0};
    if (!WriteAll(ctrl, greet, sizeof(greet)) || !ReadExact(ctrl, greply, 2) ||
        greply[0] != 0x05 || greply[1] != 0x00) {
        close(ctrl);
        return NO;
    }
    const uint8_t assoc[10] = {0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
    uint8_t areply[10] = {0};
    if (!WriteAll(ctrl, assoc, sizeof(assoc)) || !ReadExact(ctrl, areply, 10) ||
        areply[0] != 0x05 || areply[1] != 0x00 || areply[3] != 0x01) {
        close(ctrl);
        return NO;
    }
    struct sockaddr_in relayAddr;
    memset(&relayAddr, 0, sizeof(relayAddr));
    relayAddr.sin_family = AF_INET;
    memcpy(&relayAddr.sin_addr.s_addr, areply + 4, 4);
    memcpy(&relayAddr.sin_port, areply + 8, 2);

    int ufd = socket(AF_INET, SOCK_DGRAM, 0);
    if (ufd < 0) {
        close(ctrl);
        return NO;
    }
    struct timeval tv = {.tv_sec = 2, .tv_usec = 0};
    setsockopt(ufd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    const char *payload = "dingo-udp-ping";
    size_t dlen = strlen(domain);
    size_t plen = strlen(payload);
    uint8_t pkt[384];
    pkt[0] = 0; pkt[1] = 0; pkt[2] = 0; pkt[3] = 0x03;
    pkt[4] = (uint8_t)dlen;
    memcpy(pkt + 5, domain, dlen);
    pkt[5 + dlen] = (uint8_t)(dstPort >> 8);
    pkt[6 + dlen] = (uint8_t)(dstPort & 0xff);
    memcpy(pkt + 7 + dlen, payload, plen);
    if (sendto(ufd, pkt, 7 + dlen + plen, 0, (struct sockaddr *)&relayAddr, sizeof(relayAddr)) < 0) {
        close(ufd);
        close(ctrl);
        return NO;
    }

    BOOL ok = YES;
    if (expectEcho) {
        uint8_t rbuf[512];
        ssize_t n = recvfrom(ufd, rbuf, sizeof(rbuf), 0, NULL, NULL);
        ok = (n > 10 && memcmp(rbuf + n - (ssize_t)plen, payload, plen) == 0);
    } else {
        usleep(120 * 1000);
    }

    close(ufd);
    close(ctrl);
    return ok;
}

static NSDictionary *FindRowByDomain(NSArray<NSDictionary *> *rows, NSString *domain) {
    for (NSDictionary *row in rows) {
        if ([row[@"domain"] isEqualToString:domain]) {
            return row;
        }
    }
    return nil;
}

int main(void) {
    @autoreleasepool {
        NSString *homeDir = [NSTemporaryDirectory() stringByAppendingPathComponent:
                             [NSString stringWithFormat:@"dingo-real-engine-smoke-%u", arc4random()]];
        SmokePacketFlow *flow = [[SmokePacketFlow alloc] init];
        DingoTunnelEngine *engine = [[DingoTunnelEngine alloc] initWithPacketFlow:flow homeDirectory:homeDir];

        // Minimal valid Clash/meow YAML using DIRECT only (no external network required).
        NSString *yamlV1 =
            @"mode: rule\n"
             "allow-lan: true\n"
             "external-controller: 0.0.0.0:9090\n"
             "proxies:\n"
             "  - name: direct-out\n"
             "    type: direct\n"
             "rules:\n"
             "  - MATCH,direct-out\n";

        // 1. Validate rejects broken YAML
        NSError *err = nil;
        if ([DingoTunnelEngine validateYAML:@"not: [valid: yaml" error:&err]) {
            fprintf(stderr, "FAIL: expected invalid YAML to be rejected\n");
            return 1;
        }

        // 2. Start real meow-rs engine + tun2socks (must override allow-lan & 0.0.0.0 controller!)
        err = nil;
        if (![engine startWithYAML:yamlV1 revision:1 ipv6Enabled:NO error:&err]) {
            fprintf(stderr, "FAIL: startWithYAML failed: %s\n", err.localizedDescription.UTF8String);
            return 1;
        }
        printf("[smoke] real engine started: mixed=127.0.0.1:%d dns=127.0.0.1:%d rev=%lld\n",
               engine.mixedPort, engine.dnsPort, engine.revision);

        // Verify permissions
        NSString *effPath = [homeDir stringByAppendingPathComponent:@"effective-config.yaml"];
        struct stat st;
        if (stat(effPath.fileSystemRepresentation, &st) != 0 || (st.st_mode & 0777) != 0600) {
            fprintf(stderr, "FAIL: effective-config.yaml not 0600\n");
            [engine stop];
            return 1;
        }

        // 3. Run real in-TUN Fake-IP DNS health probe (172.19.0.1:53535 -> 172.19.0.2:53 -> lwip -> meow-dns)!
        int probeRC = [engine runHealthProbeWithTimeoutMs:3000];
        printf("[smoke] meow_tun_health_probe rc=%d\n", probeRC);
        if (probeRC != 0) {
            fprintf(stderr, "FAIL: meow_tun_health_probe returned %d\n", probeRC);
            [engine stop];
            return 1;
        }

        // 4. Reject bad YAML on reload without disturbing active engine
        BOOL restarted = NO;
        err = nil;
        if ([engine reloadWithYAML:@"broken: [yaml" revision:2 ipv6Enabled:NO restartedOut:&restarted error:&err]) {
            fprintf(stderr, "FAIL: bad reload should have failed\n");
            [engine stop];
            return 1;
        }
        if (!engine.isStarted || engine.revision != 1) {
            fprintf(stderr, "FAIL: bad reload disturbed active engine\n");
            [engine stop];
            return 1;
        }

        // 5. Real hot reload with valid v2 YAML (IPv6 toggled on + loopback hosts + REJECT rules)
        NSString *yamlV2 =
            @"mode: rule\n"
             "ipv6: true\n"
             "hosts:\n"
             "  tcp-ok.example.test: 127.0.0.1\n"
             "  udp-ok.example.test: 127.0.0.1\n"
             "  udp-block.example.test: 127.0.0.1\n"
             "proxies:\n"
             "  - name: direct-out\n"
             "    type: direct\n"
             "rules:\n"
             "  - DOMAIN,tcp-block.example.test,REJECT\n"
             "  - DOMAIN,udp-block.example.test,REJECT\n"
             "  - DOMAIN,tcp-ok.example.test,DIRECT\n"
             "  - DOMAIN,udp-ok.example.test,DIRECT\n"
             "  - MATCH,direct-out\n";
        err = nil;
        restarted = NO;
        if (![engine reloadWithYAML:yamlV2 revision:2 ipv6Enabled:[DingoTunnelSettings configYAMLRequestsIPv6:yamlV2]
                       restartedOut:&restarted error:&err]) {
            fprintf(stderr, "FAIL: real reload failed: %s\n", err.localizedDescription.UTF8String);
            [engine stop];
            return 1;
        }
        printf("[smoke] real engine reload ok (restarted=%d, rev=%lld, ipv6=%d)\n",
               restarted ? 1 : 0, engine.revision, engine.ipv6Enabled ? 1 : 0);

        // 6. Health probe still passes after reload
        probeRC = [engine runHealthProbeWithTimeoutMs:3000];
        printf("[smoke] post-reload meow_tun_health_probe rc=%d\n", probeRC);
        if (probeRC != 0) {
            fprintf(stderr, "FAIL: post-reload health probe returned %d\n", probeRC);
            [engine stop];
            return 1;
        }

        // 7. Status snapshot + real engine TCP/UDP flows & diagnostics (with extended fields)
        NSDictionary *snap = [engine statusSnapshot];
        if (![snap[DingoIPCFieldState] isEqualToString:DingoStateConnected] ||
            [snap[DingoIPCFieldRevision] longLongValue] != 2) {
            fprintf(stderr, "FAIL: unexpected status snapshot: %s\n", snap.description.UTF8String);
            [engine stop];
            return 1;
        }
        NSDictionary *fullSnap = [engine statusSnapshotWithDiagnostics:NO collectConnections:YES];
        if (![fullSnap[DingoIPCFieldState] isEqualToString:DingoStateConnected] ||
            ![fullSnap[DingoIPCFieldConnections] isKindOfClass:[NSArray class]] ||
            [(NSArray *)fullSnap[DingoIPCFieldConnections] count] != 0 ||
            ![fullSnap[DingoIPCFieldActiveTcp] isKindOfClass:[NSNumber class]] ||
            ![fullSnap[DingoIPCFieldFlows] isKindOfClass:[NSArray class]] ||
            ![fullSnap[DingoIPCFieldPartial] isKindOfClass:[NSNumber class]] ||
            [fullSnap[DingoIPCFieldPartial] boolValue] != NO) {
            fprintf(stderr, "FAIL: unexpected full status snapshot: %s\n", fullSnap.description.UTF8String);
            [engine stop];
            return 1;
        }

        // Enable diagnostics before generating synthetic loopback TCP + UDP traffic.
        (void)[engine statusSnapshotWithDiagnostics:YES collectConnections:YES];

        uint16_t tcpEchoPort = 0, udpEchoPort = 0;
        int tcpLfd = ListenLoopbackTCP(&tcpEchoPort);
        int udpFd = BindLoopbackUDP(&udpEchoPort);
        if (tcpLfd < 0 || udpFd < 0) {
            fprintf(stderr, "FAIL: could not bind local loopback echo sockets\n");
            [engine stop];
            return 1;
        }
        pthread_t tcpTh, udpTh;
        pthread_create(&tcpTh, NULL, LocalTCPEchoThread, (void *)(intptr_t)tcpLfd);
        pthread_create(&udpTh, NULL, LocalUDPEchoThread, (void *)(intptr_t)udpFd);

        BOOL trafficOK =
            SendSocks5TCPDomain(engine.mixedPort, "tcp-ok.example.test", tcpEchoPort, YES) &&
            SendSocks5TCPDomain(engine.mixedPort, "tcp-block.example.test", tcpEchoPort, NO) &&
            SendSocks5UDPDomain(engine.mixedPort, "udp-ok.example.test", udpEchoPort, YES) &&
            SendSocks5UDPDomain(engine.mixedPort, "udp-block.example.test", udpEchoPort, NO);
        if (!trafficOK) {
            fprintf(stderr, "FAIL: loopback SOCKS5 TCP/UDP traffic exchange failed\n");
            atomic_store(&gStopLocalServers, 1);
            pthread_join(tcpTh, NULL);
            pthread_join(udpTh, NULL);
            [engine stop];
            return 1;
        }

        NSMutableArray<NSDictionary *> *allFlows = [NSMutableArray array];
        NSMutableArray<NSDictionary *> *allConns = [NSMutableArray array];
        for (int attempt = 0; attempt < 40; attempt++) {
            NSDictionary *poll = [engine statusSnapshotWithDiagnostics:YES collectConnections:YES];
            for (NSDictionary *row in poll[DingoIPCFieldFlows]) {
                if ([row[@"endedAt"] longLongValue] > 0) {
                    [allFlows addObject:row];
                }
            }
            for (NSDictionary *row in poll[DingoIPCFieldConnections]) {
                [allConns addObject:row];
            }
            if (FindRowByDomain(allFlows, @"tcp-ok.example.test") &&
                FindRowByDomain(allFlows, @"tcp-block.example.test") &&
                FindRowByDomain(allFlows, @"udp-ok.example.test") &&
                FindRowByDomain(allFlows, @"udp-block.example.test") &&
                FindRowByDomain(allConns, @"tcp-ok.example.test") &&
                FindRowByDomain(allConns, @"tcp-block.example.test") &&
                FindRowByDomain(allConns, @"udp-ok.example.test") &&
                FindRowByDomain(allConns, @"udp-block.example.test")) {
                break;
            }
            usleep(50 * 1000);
        }

        atomic_store(&gStopLocalServers, 1);
        pthread_join(tcpTh, NULL);
        pthread_join(udpTh, NULL);

        NSDictionary *fTcpOk = FindRowByDomain(allFlows, @"tcp-ok.example.test");
        NSDictionary *fTcpBlk = FindRowByDomain(allFlows, @"tcp-block.example.test");
        NSDictionary *fUdpOk = FindRowByDomain(allFlows, @"udp-ok.example.test");
        NSDictionary *fUdpBlk = FindRowByDomain(allFlows, @"udp-block.example.test");
        NSDictionary *cTcpOk = FindRowByDomain(allConns, @"tcp-ok.example.test");
        NSDictionary *cTcpBlk = FindRowByDomain(allConns, @"tcp-block.example.test");
        NSDictionary *cUdpOk = FindRowByDomain(allConns, @"udp-ok.example.test");
        NSDictionary *cUdpBlk = FindRowByDomain(allConns, @"udp-block.example.test");

        BOOL fieldsOK =
            fTcpOk && [fTcpOk[@"network"] isEqualToString:@"tcp"] &&
            [fTcpOk[@"status"] isEqualToString:@"closed"] &&
            [fTcpOk[@"latencyMs"] isKindOfClass:[NSNumber class]] &&
            [fTcpOk[@"outbound"] isEqualToString:@"直连"] &&
            fTcpBlk && [fTcpBlk[@"network"] isEqualToString:@"tcp"] &&
            [fTcpBlk[@"status"] isEqualToString:@"blocked"] &&
            fTcpBlk[@"latencyMs"] == [NSNull null] &&
            [fTcpBlk[@"outbound"] isEqualToString:@"拦截"] &&
            fUdpOk && [fUdpOk[@"network"] isEqualToString:@"udp"] &&
            [fUdpOk[@"status"] isEqualToString:@"closed"] &&
            fUdpOk[@"latencyMs"] == [NSNull null] &&
            [fUdpOk[@"uploaded"] longLongValue] > 0 &&
            [fUdpOk[@"downloaded"] longLongValue] > 0 &&
            fUdpBlk && [fUdpBlk[@"network"] isEqualToString:@"udp"] &&
            [fUdpBlk[@"status"] isEqualToString:@"blocked"] &&
            fUdpBlk[@"latencyMs"] == [NSNull null] &&
            cTcpOk && [cTcpOk[@"network"] isEqualToString:@"tcp"] &&
            [cTcpOk[@"status"] isEqualToString:@"closed"] &&
            [cTcpOk[@"latencyMs"] isKindOfClass:[NSNumber class]] &&
            [cTcpOk[@"route"] isEqualToArray:@[@"DIRECT"]] &&
            [cTcpOk[@"outbound"] isEqualToString:@"直连"] &&
            cTcpBlk && [cTcpBlk[@"network"] isEqualToString:@"tcp"] &&
            [cTcpBlk[@"status"] isEqualToString:@"blocked"] &&
            cTcpBlk[@"latencyMs"] == [NSNull null] &&
            [cTcpBlk[@"route"] isEqualToArray:@[@"REJECT"]] &&
            cUdpOk && [cUdpOk[@"network"] isEqualToString:@"udp"] &&
            [cUdpOk[@"status"] isEqualToString:@"closed"] &&
            cUdpOk[@"latencyMs"] == [NSNull null] &&
            [cUdpOk[@"route"] isEqualToArray:@[@"DIRECT"]] &&
            cUdpBlk && [cUdpBlk[@"network"] isEqualToString:@"udp"] &&
            [cUdpBlk[@"status"] isEqualToString:@"blocked"] &&
            cUdpBlk[@"latencyMs"] == [NSNull null] &&
            [cUdpBlk[@"route"] isEqualToArray:@[@"REJECT"]];
        if (!fieldsOK) {
            fprintf(stderr, "FAIL: real-engine TCP/UDP extended flow/diagnostic mismatch\nflows=%s\nconns=%s\n",
                    allFlows.description.UTF8String, allConns.description.UTF8String);
            [engine stop];
            return 1;
        }
        printf("[smoke] real TCP/UDP closed+blocked flows & diagnostics verified through DingoTunnelEngine\n");

        // 8. Clean terminal stop & cleanup
        [engine stop];
        if (access(effPath.fileSystemRepresentation, F_OK) == 0) {
            fprintf(stderr, "FAIL: effective-config.yaml still exists after stop\n");
            return 1;
        }

        [[NSFileManager defaultManager] removeItemAtPath:homeDir error:nil];
        printf("[smoke] REAL libmeow_core.a INTEGRATION SMOKE PASSED!\n");
        return 0;
    }
}
