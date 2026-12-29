#import <Foundation/Foundation.h>
#import <NetworkExtension/NetworkExtension.h>
#import <arpa/inet.h>
#import <assert.h>
#import <stdatomic.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <sys/socket.h>
#import <sys/stat.h>
#import <time.h>
#import <unistd.h>

#import "../DingoHost.h"
#import "../DingoIPC.h"
#import "../TunnelExtension/DingoEngineFFI.h"
#import "../TunnelExtension/DingoPacketWriter.h"
#import "../TunnelExtension/DingoTunnelEngine.h"
#import "../TunnelExtension/DingoTunnelSettings.h"

#pragma mark - Minimal Test Framework

static int gTestsRun = 0;
static int gTestsFailed = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "  FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        gTestsFailed++; \
        return; \
    } \
} while (0)

#define RUN_TEST(fn) do { \
    gTestsRun++; \
    int before = gTestsFailed; \
    printf("[TEST] %s\n", #fn); \
    fn(); \
    if (gTestsFailed == before) { \
        printf("  PASS %s\n", #fn); \
    } \
} while (0)

#pragma mark - Mock meow-ios-ffi Implementation (for isolated engine unit tests)

static int gInitCalls = 0;
static char gHomeDir[1024] = {0};
static char gLastError[512] = {0};
static int gEngineRunning = 0;
static int gEngineStartCalls = 0;
static int gEngineStopCalls = 0;
static int gEngineReloadCalls = 0;
static int gTunStartCalls = 0;
static int gTunStopBlockingCalls = 0;
static int gLastAllowLan = -1;
static int gLastMixedPort = 0;
static int gLastDnsPort = 0;
static int gIpv6Flag = 0;
static int gBlockHttp3Flag = 0;
static int gNetworkKind = 0;
static int gForceReloadFail = 0;
static int gForceTamperPatch = 0;
static int gFailNextEngineStarts = 0;
static int64_t gMockUpload = 0;
static int64_t gMockDownload = 0;
static int gIngestCount = 0;
static size_t gLastIngestLen = 0;
static uint8_t gLastIngestBuf[256] = {0};
static void *gSavedWriteCtx = NULL;
static MeowWritePacket gSavedWriteCB = NULL;
static int gStopOrderValid = 1;
static char gLastStartedConfig[8192] = {0};

// Mock diagnostics & local flow overlay state
static int gDiagEnabled = 0;
static int gDiagEnableCalls = 0;
static int gDiagEnabledAtEngineStop = -1;
static int gDiagRecentCalls = 0;
static int gFlowsRecentCalls = 0;
static int gForceNullFlows = 0;
static int gStringAllocCount = 0;
static int gStringFreeCount = 0;
static char gMockDiagPayload[4096] = "{\"connections\":[]}";
static char gMockFlowsPayload[4096] = "{\"activeTcp\":0,\"flows\":[],\"partial\":false}";

static void ResetMockFFI(void) {
    gInitCalls = 0;
    gHomeDir[0] = '\0';
    gLastError[0] = '\0';
    gEngineRunning = 0;
    gEngineStartCalls = 0;
    gEngineStopCalls = 0;
    gEngineReloadCalls = 0;
    gTunStartCalls = 0;
    gTunStopBlockingCalls = 0;
    gLastAllowLan = -1;
    gLastMixedPort = 0;
    gLastDnsPort = 0;
    gIpv6Flag = 0;
    gBlockHttp3Flag = 0;
    gNetworkKind = 0;
    gForceReloadFail = 0;
    gForceTamperPatch = 0;
    gFailNextEngineStarts = 0;
    gMockUpload = 0;
    gMockDownload = 0;
    gIngestCount = 0;
    gLastIngestLen = 0;
    memset(gLastIngestBuf, 0, sizeof(gLastIngestBuf));
    gSavedWriteCtx = NULL;
    gSavedWriteCB = NULL;
    gStopOrderValid = 1;
    gLastStartedConfig[0] = '\0';

    gDiagEnabled = 0;
    gDiagEnableCalls = 0;
    gDiagEnabledAtEngineStop = -1;
    gDiagRecentCalls = 0;
    gFlowsRecentCalls = 0;
    gForceNullFlows = 0;
    gStringAllocCount = 0;
    gStringFreeCount = 0;
    snprintf(gMockDiagPayload, sizeof(gMockDiagPayload), "{\"connections\":[]}");
    snprintf(gMockFlowsPayload, sizeof(gMockFlowsPayload), "{\"activeTcp\":0,\"flows\":[],\"partial\":false}");
}

void meow_core_init(void) { gInitCalls++; }
void meow_core_log(int level, const char *msg) { (void)level; (void)msg; }
void meow_core_set_home_dir(const char *dir) {
    if (dir) {
        snprintf(gHomeDir, sizeof(gHomeDir), "%s", dir);
    } else {
        gHomeDir[0] = '\0';
    }
}
const char *meow_core_last_error(void) { return gLastError; }

void meow_string_free(char *s) {
    if (s) {
        gStringFreeCount++;
        free(s);
    }
}

static char gResourceSource[256] = {0};
int dingo_set_resource_source(const char *source, const char *server_url, const char *token) {
    BOOL dingo = source && strcmp(source, "dingo") == 0;
    if (!dingo && !(source && strcmp(source, "direct") == 0)) {
        gResourceSource[0] = '\0';
        snprintf(gLastError, sizeof(gLastError), "invalid resource source");
        return -1;
    }
    snprintf(gResourceSource, sizeof(gResourceSource), "%s|%s|%s",
             source, server_url ?: "", token ?: "");
    return 0;
}
void dingo_clear_resource_source(void) { gResourceSource[0] = '\0'; }
char *dingo_probe(const char *request, int64_t revision) { (void)request; (void)revision; return NULL; }

void dingo_enable_diagnostics(int enabled) {
    gDiagEnableCalls++;
    gDiagEnabled = enabled ? 1 : 0;
}

char *dingo_recent_diagnostics(void) {
    gDiagRecentCalls++;
    gStringAllocCount++;
    if (!gDiagEnabled) {
        return strdup("{\"connections\":[]}");
    }
    return strdup(gMockDiagPayload);
}

char *dingo_recent_flows(void) {
    gFlowsRecentCalls++;
    if (gForceNullFlows) {
        return NULL;
    }
    gStringAllocCount++;
    return strdup(gMockFlowsPayload);
}

int meow_engine_validate_config(const char *yaml, int len) {
    if (!yaml || len <= 0) {
        snprintf(gLastError, sizeof(gLastError), "empty yaml");
        return -1;
    }
    if (strstr(yaml, "INVALID_YAML") != NULL || strstr(yaml, "proxies:") == NULL) {
        snprintf(gLastError, sizeof(gLastError), "missing proxies or invalid yaml");
        return -1;
    }
    return 0;
}

int meow_patch_config(const char *source_yaml,
                      int mixed_port,
                      int allow_lan,
                      int dns_port,
                      char *out,
                      int out_cap) {
    if (!source_yaml || strstr(source_yaml, "PARSE_ERROR") != NULL) {
        snprintf(gLastError, sizeof(gLastError), "yaml parse error");
        return -1;
    }
    gLastMixedPort = mixed_port;
    gLastAllowLan = allow_lan;
    gLastDnsPort = dns_port;

    // Mint api-credentials.json in gHomeDir like real meow-ios-ffi.
    if (gHomeDir[0] != '\0') {
        char credsPath[1200];
        snprintf(credsPath, sizeof(credsPath), "%s/api-credentials.json", gHomeDir);
        FILE *fp = fopen(credsPath, "wb");
        if (fp) {
            fprintf(fp, "{\"port\":51999,\"secret\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"}");
            fclose(fp);
        }
    }

    char buf[4096];
    int n = snprintf(
        buf, sizeof(buf),
        "mixed-port: %d\n"
        "allow-lan: %s\n"
        "bind-address: %s\n"
        "external-controller: 127.0.0.1:51999\n"
        "secret: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
        "dns:\n"
        "  enable: true\n"
        "  listen: 127.0.0.1:%d\n"
        "  enhanced-mode: fake-ip\n"
        "  store-fake-ip: true\n"
        "  fake-ip-range: 28.0.0.0/8\n"
        "%s\n",
        mixed_port,
        (allow_lan || gForceTamperPatch) ? "true" : "false",
        (allow_lan || gForceTamperPatch) ? "0.0.0.0" : "127.0.0.1",
        dns_port,
        source_yaml);

    if (out && out_cap > 0) {
        int copyLen = (n < out_cap - 1) ? n : (out_cap - 1);
        memcpy(out, buf, (size_t)copyLen);
        out[copyLen] = '\0';
    }
    return n;
}

int meow_engine_start(const char *config_path) {
    if (!config_path || access(config_path, R_OK) != 0) {
        snprintf(gLastError, sizeof(gLastError), "config file unreadable");
        return -1;
    }
    char content[8192] = {0};
    FILE *fp = fopen(config_path, "rb");
    if (fp) {
        size_t nr = fread(content, 1, sizeof(content) - 1, fp);
        content[nr] = '\0';
        fclose(fp);
    }
    if (gFailNextEngineStarts > 0) {
        gFailNextEngineStarts--;
        snprintf(gLastError, sizeof(gLastError), "simulated engine start failure");
        return -1;
    }
    if (strstr(content, "FAIL_START") != NULL) {
        snprintf(gLastError, sizeof(gLastError), "runtime DNS bind failed");
        return -1;
    }
    snprintf(gLastStartedConfig, sizeof(gLastStartedConfig), "%s", content);
    gEngineStartCalls++;
    gEngineRunning = 1;
    return 0;
}

void meow_engine_stop(void) {
    // Verify tun2socks was stopped BEFORE engine stop.
    if (gSavedWriteCtx != NULL) {
        gStopOrderValid = 0;
    }
    gDiagEnabledAtEngineStop = gDiagEnabled;
    gEngineStopCalls++;
    gEngineRunning = 0;
    gMockUpload = 0;
    gMockDownload = 0;
}

int meow_engine_is_running(void) { return gEngineRunning; }

int meow_engine_reload(const char *config_path) {
    (void)config_path;
    gEngineReloadCalls++;
    if (gForceReloadFail) {
        snprintf(gLastError, sizeof(gLastError), "structural change requires restart");
        return -1;
    }
    // Mirror upstream meow_engine_reload resetting connection_notes from YAML.
    gDiagEnabled = 0;
    return 0;
}

void meow_engine_traffic(int64_t *out_upload, int64_t *out_download) {
    if (out_upload) *out_upload = gMockUpload;
    if (out_download) *out_download = gMockDownload;
}

int meow_engine_set_network_kind(int kind) {
    gNetworkKind = kind;
    return 0;
}

void meow_traffic_set_time_zone(int32_t offset, int64_t next_at, int32_t next_offset) {
    (void)offset; (void)next_at; (void)next_offset;
}

int meow_tun_set_block_http3(int enabled) { gBlockHttp3Flag = enabled; return 0; }
int meow_tun_set_ipv6_enabled(int enabled) { gIpv6Flag = enabled; return 0; }
int64_t meow_active_tcp_conns(void) { return 0; }
int meow_tun_close_all_tcp_flows(void) { return 0; }
int meow_tun_set_tcp_first_payload_wait_ms(int ms) { (void)ms; return 0; }
int meow_tun_set_udp_first_reply_deadline_ms(int ms) { (void)ms; return 0; }
int meow_tun_set_tcp_idle_ttl_ms(int ms) { (void)ms; return 0; }

int meow_tun_start(void *ctx, MeowWritePacket write_cb) {
    gTunStartCalls++;
    gSavedWriteCtx = ctx;
    gSavedWriteCB = write_cb;
    return 0;
}

int meow_tun_ingest(const uint8_t *data, uintptr_t len) {
    gIngestCount++;
    gLastIngestLen = (size_t)len;
    if (data && len > 0) {
        size_t copy = len < sizeof(gLastIngestBuf) ? (size_t)len : sizeof(gLastIngestBuf);
        memcpy(gLastIngestBuf, data, copy);
    }
    return 0;
}

void meow_tun_stop_blocking(void) {
    gTunStopBlockingCalls++;
    gSavedWriteCtx = NULL;
    gSavedWriteCB = NULL;
}

int meow_tun_health_probe(const char *src_ip, const char *dns_ip, int timeout_ms) {
    (void)timeout_ms;
    if (!gEngineRunning) return -1;
    if (!src_ip || !dns_ip) return -3;
    return (strcmp(src_ip, "172.19.0.1") == 0 && strcmp(dns_ip, "172.19.0.2") == 0) ? 0 : -3;
}

#pragma mark - Mock Packet Flow

@interface MockPacketFlow : NSObject <DingoPacketFlow>
@property (nonatomic, strong) NSMutableArray<NSData *> *writtenPackets;
@property (nonatomic, strong) NSMutableArray<NSNumber *> *writtenProtocols;
@property (nonatomic, assign) int readArmCount;
@property (nonatomic, copy, nullable) void (^pendingReadHandler)(NSArray<NSData *> *, NSArray<NSNumber *> *);
- (void)injectPacket:(NSData *)pkt protocol:(int)af;
@end

@implementation MockPacketFlow
- (instancetype)init {
    self = [super init];
    if (self) {
        _writtenPackets = [NSMutableArray array];
        _writtenProtocols = [NSMutableArray array];
    }
    return self;
}

- (void)readPacketsWithCompletionHandler:(void (^)(NSArray<NSData *> *, NSArray<NSNumber *> *))completionHandler {
    @synchronized (self) {
        self.readArmCount++;
        self.pendingReadHandler = completionHandler;
    }
}

- (BOOL)writePackets:(NSArray<NSData *> *)packets withProtocols:(NSArray<NSNumber *> *)protocols {
    @synchronized (self) {
        [self.writtenPackets addObjectsFromArray:packets];
        [self.writtenProtocols addObjectsFromArray:protocols];
    }
    return YES;
}

- (void)injectPacket:(NSData *)pkt protocol:(int)af {
    void (^handler)(NSArray<NSData *> *, NSArray<NSNumber *> *) = nil;
    @synchronized (self) {
        handler = self.pendingReadHandler;
        self.pendingReadHandler = nil;
    }
    if (handler) {
        handler(@[pkt], @[@(af)]);
    }
}
@end

#pragma mark - Helper for Host C ABI Calls on Worker Thread

static NSDictionary *CallHostOnWorker(const char *jsonInput) {
    __block NSDictionary *parsed = nil;
    __block _Atomic BOOL done = NO;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        char *raw = dingo_host_request(jsonInput);
        assert(raw != NULL);
        NSData *data = [NSData dataWithBytes:raw length:strlen(raw)];
        free(raw);
        parsed = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        atomic_store(&done, YES);
    });
    while (!atomic_load(&done)) {
        CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.005, true);
    }
    return parsed;
}

#pragma mark - Tests

static void TestTunnelSettingsIPv4AndIPv6AndDNS(void) {
    CHECK([DingoTunnelSettings isValidIPAddressLiteral:@"192.0.2.1"], "valid v4");
    CHECK([DingoTunnelSettings isValidIPAddressLiteral:@"fd6d:6577::1"], "valid v6");
    CHECK(![DingoTunnelSettings isValidIPAddressLiteral:@"Dingo"], "reject hostname");
    CHECK(![DingoTunnelSettings isValidIPAddressLiteral:@""], "reject empty");
    CHECK(![DingoTunnelSettings isValidIPAddressLiteral:nil], "reject nil");

    // YAML IPv6 detection (block + flow syntax)
    CHECK(![DingoTunnelSettings configYAMLRequestsIPv6:@"proxies: []\n"], "default ipv6 off");
    CHECK([DingoTunnelSettings configYAMLRequestsIPv6:@"ipv6: true\nproxies: []\n"], "top-level ipv6 true");
    CHECK([DingoTunnelSettings configYAMLRequestsIPv6:@"ipv6: \"true\" # comment\n"], "quoted ipv6 true");
    CHECK(![DingoTunnelSettings configYAMLRequestsIPv6:@"# ipv6: true\nproxies: []\n"], "comment ignored");
    CHECK(![DingoTunnelSettings configYAMLRequestsIPv6:@"ipv6: false\ndns:\n  ipv6: true\n"], "top-level false overrides dns.ipv6");
    CHECK([DingoTunnelSettings configYAMLRequestsIPv6:@"dns:\n  ipv6: true\n"], "dns.ipv6 fallback");
    CHECK([DingoTunnelSettings configYAMLRequestsIPv6:@"dns: { enable: true, ipv6: true }\n"], "flow-style dns.ipv6");
    CHECK(![DingoTunnelSettings configYAMLRequestsIPv6:@"ipv6: false\ndns: { enable: true, ipv6: true }\n"], "top-level false overrides flow dns.ipv6");
    CHECK(![DingoTunnelSettings configYAMLRequestsIPv6:@"proxies:\n  ipv6: true\n"], "non-dns nested ipv6 ignored");

    // IPv4-only settings
    NEPacketTunnelNetworkSettings *v4Only =
        [DingoTunnelSettings settingsWithRemoteAddress:@"not-an-ip" ipv6Enabled:NO];
    CHECK([v4Only.tunnelRemoteAddress isEqualToString:@"192.0.2.1"], "fallback remote IP");
    CHECK([v4Only.IPv4Settings.addresses isEqualToArray:@[@"172.19.0.1"]], "TUN v4 address");
    CHECK([v4Only.IPv4Settings.subnetMasks isEqualToArray:@[@"255.255.255.252"]], "TUN v4 mask");
    CHECK(v4Only.IPv4Settings.includedRoutes.count == 1, "default v4 included route");
    CHECK(v4Only.IPv6Settings == nil, "v6 nil when disabled");
    CHECK([v4Only.DNSSettings.servers isEqualToArray:@[@"172.19.0.2"]], "DNS server 172.19.0.2");
    CHECK([v4Only.DNSSettings.matchDomains isEqualToArray:@[@""]], "macOS matchDomains wildcard");
    CHECK(v4Only.DNSSettings.matchDomainsNoSearch == YES, "matchDomainsNoSearch enabled");
    CHECK([v4Only.MTU isEqualToNumber:@1400], "MTU 1400");

    // Ensure 172.19/16, 28/8 (fake-ip), and 127/8 (loopback) are NOT excluded.
    for (NEIPv4Route *r in v4Only.IPv4Settings.excludedRoutes) {
        CHECK(![r.destinationAddress hasPrefix:@"127."], "127/8 must not be excluded");
        CHECK(![r.destinationAddress hasPrefix:@"172.19."], "172.19/16 must not be excluded");
        CHECK(![r.destinationAddress hasPrefix:@"28."], "28/8 fake-ip must not be excluded");
    }

    // Dual-stack IPv4 + IPv6 settings
    NEPacketTunnelNetworkSettings *dual =
        [DingoTunnelSettings settingsWithRemoteAddress:@"198.51.100.1" ipv6Enabled:YES];
    CHECK([dual.tunnelRemoteAddress isEqualToString:@"198.51.100.1"], "explicit valid remote IP kept");
    CHECK(dual.IPv6Settings != nil, "v6 enabled");
    CHECK([dual.IPv6Settings.addresses isEqualToArray:@[@"fd6d:6577::1"]], "TUN v6 ULA");
    CHECK([dual.IPv6Settings.networkPrefixLengths isEqualToArray:@[@64]], "TUN v6 /64");
    CHECK(dual.IPv6Settings.includedRoutes.count == 1, "default v6 included route");
    CHECK(dual.IPv6Settings.excludedRoutes.count == 3, "v6 LAN exclusions");
}

static void TestPacketWriterIPv4AndIPv6(void) {
    MockPacketFlow *flow = [[MockPacketFlow alloc] init];
    DingoPacketWriter *writer = [[DingoPacketWriter alloc] initWithFlow:flow];
    void *ctx = (void *)CFBridgingRetain(writer);

    uint8_t v4pkt[20] = {0x45, 0x00, 0x00, 0x14};
    uint8_t v6pkt[40] = {0x60, 0x00, 0x00, 0x00};
    uint8_t badpkt[4] = {0x30, 0x00, 0x00, 0x00};

    DingoPacketWriterCallback(ctx, v4pkt, sizeof(v4pkt));
    DingoPacketWriterCallback(ctx, v6pkt, sizeof(v6pkt));
    DingoPacketWriterCallback(ctx, badpkt, sizeof(badpkt));
    DingoPacketWriterCallback(ctx, NULL, 10);
    DingoPacketWriterCallback(ctx, v4pkt, 0);

    CHECK(writer.egressPackets == 2, "expected 2 valid packets, got %lld", writer.egressPackets);
    CHECK(flow.writtenPackets.count == 2, "flow received 2 packets");
    CHECK([flow.writtenProtocols[0] intValue] == AF_INET, "first packet AF_INET");
    CHECK([flow.writtenProtocols[1] intValue] == AF_INET6, "second packet AF_INET6");
    CHECK(flow.writtenPackets[0].length == sizeof(v4pkt), "v4 len matches");
    CHECK(flow.writtenPackets[1].length == sizeof(v6pkt), "v6 len matches");

    CFBridgingRelease(ctx);
}

static void TestTunnelEngineLifecycleReloadRestartAndSecurity(void) {
    ResetMockFFI();
    NSString *tmpHome = [NSTemporaryDirectory() stringByAppendingPathComponent:
                         [NSString stringWithFormat:@"dingo-engine-test-%u", arc4random()]];
    MockPacketFlow *flow = [[MockPacketFlow alloc] init];
    DingoTunnelEngine *engine = [[DingoTunnelEngine alloc] initWithPacketFlow:flow homeDirectory:tmpHome];

    NSString *validYAML = @"proxies:\n  - name: p1\n    type: direct\nrules:\n  - MATCH,p1\n";

    // 1. Security guard rejects tampered allow-lan: true patch
    gForceTamperPatch = 1;
    NSError *err = nil;
    CHECK(![engine startWithYAML:validYAML revision:1 ipv6Enabled:NO error:&err],
          "must reject tampered non-loopback config");
    CHECK(err != nil && !engine.isStarted, "engine stays stopped after rejected patch");
    gForceTamperPatch = 0;

    // 2. Clean start (diagnostics default OFF)
    err = nil;
    CHECK([engine startWithYAML:validYAML revision:1 ipv6Enabled:NO error:&err],
          "start failed: %s", err.localizedDescription.UTF8String);
    CHECK(engine.isStarted, "engine started");
    CHECK(gInitCalls >= 1, "meow_core_init called");
    CHECK(strcmp(gHomeDir, tmpHome.fileSystemRepresentation) == 0, "home dir set");
    CHECK(gLastAllowLan == 0, "allow_lan forced to 0");
    CHECK(gLastMixedPort >= 1024 && gLastDnsPort >= 1024 && gLastMixedPort != gLastDnsPort,
          "distinct ephemeral loopback ports");
    CHECK(gIpv6Flag == 0, "ipv6 off initially");
    CHECK(gDiagEnabled == 0 && !engine.diagnosticsEnabled, "diagnostics off by default");
    CHECK(engine.revision == 1, "revision 1");
    CHECK(flow.readArmCount == 1, "single ingress read chain armed");

    // Verify private 0700 home dir and 0600 effective-config.yaml & api-credentials.json
    struct stat st;
    CHECK(stat(tmpHome.fileSystemRepresentation, &st) == 0 && (st.st_mode & 0777) == 0700,
          "home dir mode 0700");
    NSString *effPath = [tmpHome stringByAppendingPathComponent:@"effective-config.yaml"];
    CHECK(stat(effPath.fileSystemRepresentation, &st) == 0 && (st.st_mode & 0777) == 0600,
          "effective-config.yaml mode 0600");
    NSString *credsPath = [tmpHome stringByAppendingPathComponent:@"api-credentials.json"];
    CHECK(stat(credsPath.fileSystemRepresentation, &st) == 0 && (st.st_mode & 0777) == 0600,
          "api-credentials.json mode 0600");

    // 3. Health probe + Packet I/O (both directions)
    CHECK([engine runHealthProbeWithTimeoutMs:1000] == 0, "health probe ok");

    uint8_t inPkt[20] = {0x45, 0x11, 0x22, 0x33};
    [flow injectPacket:[NSData dataWithBytes:inPkt length:sizeof(inPkt)] protocol:AF_INET];
    CHECK(gIngestCount == 1 && gLastIngestLen == sizeof(inPkt) && gLastIngestBuf[1] == 0x11,
          "ingress packet forwarded to meow_tun_ingest");
    CHECK(flow.readArmCount == 2, "ingress loop re-armed");

    uint8_t outPkt[40] = {0x60, 0xAA, 0xBB, 0xCC};
    CHECK(gSavedWriteCB != NULL && gSavedWriteCtx != NULL, "egress callback registered");
    gSavedWriteCB(gSavedWriteCtx, outPkt, sizeof(outPkt));
    CHECK(flow.writtenPackets.count == 1 && [flow.writtenProtocols[0] intValue] == AF_INET6,
          "egress IPv6 packet delivered to packetFlow");

    // 4. Traffic snapshot
    gMockUpload = 1000;
    gMockDownload = 2500;
    NSDictionary *snap = [engine statusSnapshot];
    CHECK([snap[DingoIPCFieldState] isEqualToString:DingoStateConnected], "state connected");
    CHECK([snap[DingoIPCFieldUploaded] longLongValue] == 1000, "uploaded 1000");
    CHECK([snap[DingoIPCFieldDownloaded] longLongValue] == 2500, "downloaded 2500");
    CHECK([snap[DingoIPCFieldRevision] longLongValue] == 1, "revision 1");

    // 5. Invalid YAML reload MUST fail without disturbing active engine
    BOOL restarted = YES;
    err = nil;
    CHECK(![engine reloadWithYAML:@"INVALID_YAML" revision:2 ipv6Enabled:NO restartedOut:&restarted error:&err],
          "invalid YAML reload rejected");
    CHECK(engine.isStarted && gEngineReloadCalls == 0 && gEngineStopCalls == 0,
          "running engine completely untouched on invalid reload");
    CHECK(engine.revision == 1, "revision remains 1");

    // 6. Hot reload succeeds without restart when YAML is unchanged
    int savedMixed = engine.mixedPort;
    int savedDNS = engine.dnsPort;
    err = nil;
    CHECK([engine reloadWithYAML:validYAML revision:2 ipv6Enabled:YES restartedOut:&restarted error:&err],
          "hot reload failed: %s", err.localizedDescription.UTF8String);
    CHECK(restarted == NO, "hot reload did not restart");
    CHECK(gEngineReloadCalls == 1 && gEngineStopCalls == 0, "reload called without stop");
    CHECK(engine.mixedPort == savedMixed && engine.dnsPort == savedDNS, "ports preserved on hot reload");
    CHECK(gIpv6Flag == 1 && engine.ipv6Enabled == YES, "ipv6 toggled on");
    CHECK(engine.revision == 2, "revision updated to 2");

    // 7. Hot reload failure falls back to in-place engine restart + preserves monotonic session bytes
    gForceReloadFail = 1;
    err = nil;
    int readArmsBeforeRestart = flow.readArmCount;
    CHECK([engine reloadWithYAML:validYAML revision:3 ipv6Enabled:NO restartedOut:&restarted error:&err],
          "fallback restart failed: %s", err.localizedDescription.UTF8String);
    CHECK(restarted == YES, "reported restarted=YES");
    CHECK(gTunStopBlockingCalls == 1 && gEngineStopCalls == 1 && gEngineStartCalls == 2,
          "blocking tun stop -> engine stop -> engine start");
    CHECK(gStopOrderValid == 1, "tun stopped before engine stopped");
    CHECK(flow.readArmCount == readArmsBeforeRestart, "no duplicate readPackets chain armed on restart");
    CHECK(gIpv6Flag == 0 && engine.ipv6Enabled == NO, "ipv6 updated to off on restart");
    CHECK(engine.revision == 3, "revision updated to 3");

    // Post-restart traffic accumulates monotonically onto pre-restart baseline (1000 / 2500)
    gMockUpload = 400;
    gMockDownload = 600;
    snap = [engine statusSnapshot];
    CHECK([snap[DingoIPCFieldUploaded] longLongValue] == 1400, "monotonic uploaded=1400");
    CHECK([snap[DingoIPCFieldDownloaded] longLongValue] == 3100, "monotonic downloaded=3100");

    // 8. Changed YAML (e.g. DNS nameservers) MUST restart so upstream reload never silently ignores DNS
    gForceReloadFail = 0;
    NSString *dnsChangedYAML =
        @"nameserver-marker: 9.9.9.9\n"
         "proxies:\n  - name: p1\n    type: direct\nrules:\n  - MATCH,p1\n";
    err = nil;
    restarted = NO;
    int reloadCallsBefore = gEngineReloadCalls;
    CHECK([engine reloadWithYAML:dnsChangedYAML revision:4 ipv6Enabled:NO restartedOut:&restarted error:&err],
          "changed YAML restart failed: %s", err.localizedDescription.UTF8String);
    CHECK(restarted == YES, "changed YAML performed safe in-place restart");
    CHECK(gEngineReloadCalls == reloadCallsBefore, "changed YAML bypassed partial hot reload");
    CHECK(strstr(gLastStartedConfig, "nameserver-marker: 9.9.9.9") != NULL,
          "new DNS config actually started by engine");
    CHECK(engine.revision == 4, "revision updated to 4");
    CHECK(flow.readArmCount == readArmsBeforeRestart, "single readPackets loop preserved");

    // 9. Changed YAML whose start fails MUST safely roll back to previous known-good YAML
    NSString *failingStartYAML =
        @"# FAIL_START\n"
         "proxies:\n  - name: p2\n    type: direct\nrules:\n  - MATCH,p2\n";
    err = nil;
    restarted = YES;
    CHECK(![engine reloadWithYAML:failingStartYAML revision:5 ipv6Enabled:YES restartedOut:&restarted error:&err],
          "failing restart must return NO");
    CHECK(err != nil, "error populated on rollback");
    CHECK(engine.isStarted, "engine remains started after safe rollback");
    CHECK(engine.revision == 4, "revision rolled back to 4");
    CHECK(engine.ipv6Enabled == NO && gIpv6Flag == 0, "ipv6 rolled back to NO");
    CHECK(strstr(gLastStartedConfig, "nameserver-marker: 9.9.9.9") != NULL,
          "previous known-good YAML restarted during rollback");

    // 10. Terminal stop cleans up effective-config.yaml & guards late ingress completions
    [engine stop];
    CHECK(!engine.isStarted, "engine stopped");
    CHECK(gStopOrderValid == 1, "tun stopped before engine on terminal stop");
    CHECK(access(effPath.fileSystemRepresentation, F_OK) != 0, "effective-config.yaml removed on stop");

    int ingestsAtStop = gIngestCount;
    [flow injectPacket:[NSData dataWithBytes:inPkt length:sizeof(inPkt)] protocol:AF_INET];
    CHECK(gIngestCount == ingestsAtStop, "stale ingress completion dropped after stop");

    // Idempotent second stop
    [engine stop];

    [[NSFileManager defaultManager] removeItemAtPath:tmpHome error:nil];
}

static void TestEngineDiagnosticsOptInReloadDisableAndRollback(void) {
    ResetMockFFI();
    NSString *tmpHome = [NSTemporaryDirectory() stringByAppendingPathComponent:
                         [NSString stringWithFormat:@"dingo-diag-test-%u", arc4random()]];
    MockPacketFlow *flow = [[MockPacketFlow alloc] init];
    DingoTunnelEngine *engine = [[DingoTunnelEngine alloc] initWithPacketFlow:flow homeDirectory:tmpHome];

    NSString *yamlV1 = @"proxies:\n  - name: p1\n    type: direct\nrules:\n  - MATCH,p1\n";
    NSString *yamlV2 = @"dns-v2: 1.1.1.1\nproxies:\n  - name: p1\n    type: direct\nrules:\n  - MATCH,p1\n";
    NSString *failStartYAML = @"# FAIL_START\nproxies:\n  - name: p2\n    type: direct\nrules:\n  - MATCH,p2\n";

    // 1. Start with diagnostics OFF: dingo_enable_diagnostics(0) called, never collects
    NSError *err = nil;
    CHECK([engine startWithYAML:yamlV1 revision:1 ipv6Enabled:NO diagnosticsEnabled:NO expiresAt:0 error:&err],
          "start failed");
    CHECK(gDiagEnabled == 0 && gDiagEnableCalls == 1, "diagnostics explicitly disabled at start");
    CHECK(gDiagRecentCalls == 0, "no recent diagnostics query at start");

    snprintf(gMockDiagPayload, sizeof(gMockDiagPayload),
             "{\"connections\":[{\"id\":\"c1\",\"startedAt\":1000,\"endedAt\":2000,\"domain\":\"example.com\",\"uploaded\":10,\"downloaded\":20,\"route\":[\"DIRECT\"],\"rule\":\"默认\",\"policy\":\"默认\",\"outbound\":\"直连\",\"network\":\"tcp\",\"status\":\"closed\",\"latencyMs\":18},{\"id\":\"c2\",\"startedAt\":2100,\"endedAt\":2105,\"domain\":\"ads.example.com\",\"uploaded\":0,\"downloaded\":0,\"route\":[\"REJECT\"],\"rule\":\"完整域名\",\"policy\":\"完整域名\",\"outbound\":\"拦截\",\"network\":\"udp\",\"status\":\"blocked\",\"latencyMs\":null}]}");
    snprintf(gMockFlowsPayload, sizeof(gMockFlowsPayload),
             "{\"activeTcp\":2,\"flows\":[{\"id\":\"f1\",\"startedAt\":1000,\"endedAt\":0,\"domain\":\"api.openai.com\",\"rule\":\"AI 服务\",\"policy\":\"PROXY\",\"outbound\":\"hk-01\",\"uploaded\":12,\"downloaded\":34,\"count\":1,\"network\":\"tcp\",\"status\":\"active\",\"latencyMs\":23}],\"partial\":false}");

    // 2. Status poll with diagnostics=NO must NOT toggle/call diagnostics, BUT MUST still collect local flows!
    NSDictionary *snap = [engine statusSnapshotWithDiagnostics:NO collectConnections:YES];
    CHECK(gDiagEnableCalls == 1, "no redundant enable call when still false");
    CHECK(gDiagRecentCalls == 0, "never calls dingo_recent_diagnostics while opted out");
    CHECK(gFlowsRecentCalls == 1, "local flows collected independently of diagnostics=NO");
    CHECK(gStringAllocCount == 1 && gStringFreeCount == 1, "freed flows CString with meow_string_free");
    CHECK([snap[DingoIPCFieldConnections] isEqualToArray:@[]], "empty connections when off");
    CHECK([snap[DingoIPCFieldActiveTcp] longLongValue] == 2, "activeTcp=2 returned");
    CHECK([snap[DingoIPCFieldPartial] boolValue] == NO, "partial=false returned");
    NSArray *flowsOff = snap[DingoIPCFieldFlows];
    CHECK(flowsOff.count == 1 &&
          [flowsOff[0][@"domain"] isEqualToString:@"api.openai.com"] &&
          [flowsOff[0][@"network"] isEqualToString:@"tcp"] &&
          [flowsOff[0][@"status"] isEqualToString:@"active"] &&
          [flowsOff[0][@"latencyMs"] longLongValue] == 23,
          "returned extended local flow while diagnostics OFF");

    // 3. Opt-in via status poll (OFF -> ON): toggles once, drains diagnostics + flows and frees via meow_string_free
    snprintf(gMockFlowsPayload, sizeof(gMockFlowsPayload),
             "{\"activeTcp\":3,\"flows\":[{\"id\":\"f2\",\"startedAt\":2000,\"endedAt\":2500,\"domain\":\"github.com\",\"rule\":\"默认\",\"policy\":\"默认\",\"outbound\":\"直连\",\"uploaded\":5,\"downloaded\":9,\"count\":1,\"network\":\"udp\",\"status\":\"timeout\",\"latencyMs\":null}],\"partial\":true}");
    snap = [engine statusSnapshotWithDiagnostics:YES collectConnections:YES];
    CHECK(gDiagEnabled == 1 && gDiagEnableCalls == 2, "enabled on OFF->ON change");
    CHECK(gDiagRecentCalls == 1, "collected recent diagnostics");
    CHECK(gFlowsRecentCalls == 2, "collected recent flows");
    CHECK(gStringAllocCount == 3 && gStringFreeCount == 3, "freed all CStrings with meow_string_free");
    NSArray *conns = snap[DingoIPCFieldConnections];
    CHECK(conns.count == 2 &&
          [conns[0][@"domain"] isEqualToString:@"example.com"] &&
          [conns[0][@"network"] isEqualToString:@"tcp"] &&
          [conns[0][@"status"] isEqualToString:@"closed"] &&
          [conns[0][@"latencyMs"] longLongValue] == 18 &&
          [conns[0][@"outbound"] isEqualToString:@"直连"] &&
          [conns[1][@"domain"] isEqualToString:@"ads.example.com"] &&
          [conns[1][@"network"] isEqualToString:@"udp"] &&
          [conns[1][@"status"] isEqualToString:@"blocked"] &&
          conns[1][@"latencyMs"] == [NSNull null] &&
          [conns[1][@"outbound"] isEqualToString:@"拦截"],
          "returned extended TCP/UDP diagnostic samples with int & null latencyMs");
    CHECK([snap[DingoIPCFieldActiveTcp] longLongValue] == 3, "activeTcp=3 returned");
    CHECK([snap[DingoIPCFieldPartial] boolValue] == YES, "partial=true propagated");
    NSArray *flowsOn = snap[DingoIPCFieldFlows];
    CHECK(flowsOn.count == 1 &&
          [flowsOn[0][@"outbound"] isEqualToString:@"直连"] &&
          [flowsOn[0][@"network"] isEqualToString:@"udp"] &&
          [flowsOn[0][@"status"] isEqualToString:@"timeout"] &&
          flowsOn[0][@"latencyMs"] == [NSNull null],
          "returned extended UDP flow row with null latencyMs");

    // 4. Repeated status poll while ON: no redundant enable call, still collects both
    snap = [engine statusSnapshotWithDiagnostics:YES collectConnections:YES];
    CHECK(gDiagEnableCalls == 2, "no redundant dingo_enable_diagnostics while unchanged ON");
    CHECK(gDiagRecentCalls == 2 && gFlowsRecentCalls == 3 && gStringFreeCount == 5, "collected and freed again");

    // 5. Status poll with collectConnections=NO: preserves enabled state, does NOT drain diagnostics OR flows
    snap = [engine statusSnapshotWithDiagnostics:YES collectConnections:NO];
    CHECK(gDiagEnableCalls == 2 && gDiagRecentCalls == 2 && gFlowsRecentCalls == 3,
          "collectConnections=NO does not drain diagnostics or flows");
    CHECK([snap[DingoIPCFieldConnections] isEqualToArray:@[]], "empty connections when collectConnections=NO");
    CHECK([snap[DingoIPCFieldFlows] isEqualToArray:@[]], "empty flows when collectConnections=NO");
    CHECK([snap[DingoIPCFieldActiveTcp] longLongValue] == 0 && [snap[DingoIPCFieldPartial] boolValue] == NO,
          "zero activeTcp/partial when collectConnections=NO");

    // 5b. NULL return from dingo_recent_flows fails safe with partial=true
    gForceNullFlows = 1;
    snap = [engine statusSnapshotWithDiagnostics:YES collectConnections:YES];
    gForceNullFlows = 0;
    CHECK([snap[DingoIPCFieldActiveTcp] longLongValue] == 0 &&
          [snap[DingoIPCFieldFlows] isEqualToArray:@[]] &&
          [snap[DingoIPCFieldPartial] boolValue] == YES,
          "NULL flows response degrades safely to partial=true");
    gDiagRecentCalls = 2; // restore counter baseline for assertion below

    // 6. Hot reload (unchanged YAML): upstream reload resets connection_notes, engine MUST re-enable
    BOOL restarted = NO;
    CHECK([engine reloadWithYAML:yamlV1 revision:2 ipv6Enabled:NO diagnosticsEnabled:YES expiresAt:0 restartedOut:&restarted error:&err],
          "hot reload failed");
    CHECK(restarted == NO, "hot reload path taken");
    CHECK(gDiagEnabled == 1 && gDiagEnableCalls == 3, "re-enabled diagnostics after hot reload");

    // 7. Changed YAML restart: MUST re-apply diagnostics after restart
    CHECK([engine reloadWithYAML:yamlV2 revision:3 ipv6Enabled:NO diagnosticsEnabled:YES expiresAt:0 restartedOut:&restarted error:&err],
          "restart reload failed");
    CHECK(restarted == YES, "changed YAML restarted");
    CHECK(gDiagEnabled == 1 && gDiagEnableCalls == 4, "re-enabled diagnostics after restart");

    // 8. Rollback on failed restart restores previous diagnostics state (YES)
    err = nil;
    CHECK(![engine reloadWithYAML:failStartYAML revision:4 ipv6Enabled:NO diagnosticsEnabled:NO expiresAt:0 restartedOut:&restarted error:&err],
          "expected restart failure + rollback");
    CHECK(engine.isStarted && engine.revision == 3, "rolled back to revision 3");
    CHECK(engine.diagnosticsEnabled == YES && gDiagEnabled == 1 && gDiagEnableCalls == 5,
          "restored previous diagnostics=YES on rollback");

    // 9. Opt-out via status poll (ON -> OFF): disables and does NOT collect
    snap = [engine statusSnapshotWithDiagnostics:NO collectConnections:YES];
    CHECK(gDiagEnabled == 0 && !engine.diagnosticsEnabled && gDiagEnableCalls == 6, "disabled on ON->OFF");
    CHECK(gDiagRecentCalls == 2, "never drains after opt-out");
    CHECK([snap[DingoIPCFieldConnections] isEqualToArray:@[]], "empty connections after opt-out");

    // 10. Double failure (new start + rollback both fail) forces diagnostics OFF and stops engine
    snap = [engine statusSnapshotWithDiagnostics:YES collectConnections:NO];
    CHECK(gDiagEnabled == 1, "re-enabled before double failure test");
    gFailNextEngineStarts = 2;
    err = nil;
    CHECK(![engine reloadWithYAML:yamlV1 revision:5 ipv6Enabled:NO diagnosticsEnabled:YES expiresAt:0 restartedOut:&restarted error:&err],
          "double failure must return NO");
    CHECK(!engine.isStarted, "engine stopped after double failure");
    CHECK(gDiagEnabled == 0 && !engine.diagnosticsEnabled, "diagnostics forced OFF on double failure");

    // 11. Restart and verify terminal stop forces diagnostics OFF BEFORE meow_engine_stop
    CHECK([engine startWithYAML:yamlV1 revision:6 ipv6Enabled:NO diagnosticsEnabled:YES expiresAt:0 error:&err],
          "restart succeeded");
    CHECK(gDiagEnabled == 1, "diagnostics on");
    gDiagEnabledAtEngineStop = -1;
    [engine stop];
    CHECK(gDiagEnabled == 0 && !engine.diagnosticsEnabled && gDiagEnabledAtEngineStop == 0,
          "terminal stop forces diagnostics OFF before meow_engine_stop");

    [[NSFileManager defaultManager] removeItemAtPath:tmpHome error:nil];
}

static void TestEngineExpirySchedulingRenewalAndAutoStop(void) {
    ResetMockFFI();
    NSString *tmpHome = [NSTemporaryDirectory() stringByAppendingPathComponent:
                         [NSString stringWithFormat:@"dingo-expiry-test-%u", arc4random()]];
    MockPacketFlow *flow = [[MockPacketFlow alloc] init];
    dispatch_queue_t q = dispatch_queue_create("net.xvv.dingo.test.expiry", DISPATCH_QUEUE_SERIAL);
    DingoTunnelEngine *engine = [[DingoTunnelEngine alloc] initWithPacketFlow:flow homeDirectory:tmpHome controlQueue:q];

    __block _Atomic int64_t fakeNow = 1700000000;
    engine.nowSecondsProvider = ^int64_t {
        return atomic_load(&fakeNow);
    };

    __block _Atomic int expiredCallbacks = 0;
    __block _Atomic int64_t expiredRev = 0;
    __block _Atomic int64_t expiredAtSeen = 0;
    engine.onExpired = ^(int64_t rev, int64_t expAt) {
        atomic_store(&expiredRev, rev);
        atomic_store(&expiredAtSeen, expAt);
        atomic_fetch_add(&expiredCallbacks, 1);
    };

    NSString *yaml = @"proxies:\n  - name: p1\n    type: direct\nrules:\n  - MATCH,p1\n";

    // 1. Start with already-expired timestamp rejected
    NSError *err = nil;
    CHECK(![engine startWithYAML:yaml revision:1 ipv6Enabled:NO diagnosticsEnabled:NO expiresAt:1700000000 error:&err],
          "start must reject expiresAt <= now");
    CHECK(!engine.isStarted && err != nil, "engine not started on expired config");

    // 2. Start with future expiry (now + 3600)
    err = nil;
    CHECK([engine startWithYAML:yaml revision:10 ipv6Enabled:NO diagnosticsEnabled:YES expiresAt:1700003600 error:&err],
          "start with future expiry failed");
    CHECK(engine.expiresAt == 1700003600, "expiresAt stored");

    // 3. Status renewal ignored when revision does NOT match (or is 0)
    CHECK(![engine renewExpiry:1700007200 forMatchingRevision:9], "mismatched revision ignored");
    CHECK(![engine renewExpiry:1700007200 forMatchingRevision:0], "zero revision ignored");
    CHECK(engine.expiresAt == 1700003600, "expiresAt unchanged on mismatch");

    // 4. Status renewal accepted when revision matches
    CHECK([engine renewExpiry:1700007200 forMatchingRevision:10], "matching revision renewed");
    CHECK(engine.expiresAt == 1700007200, "expiresAt updated to 1700007200");

    // 5. Reload with already-expired expiresAt rejected without disturbing running engine
    BOOL restarted = NO;
    err = nil;
    CHECK(![engine reloadWithYAML:yaml revision:11 ipv6Enabled:NO diagnosticsEnabled:YES expiresAt:1699999999 restartedOut:&restarted error:&err],
          "expired reload rejected");
    CHECK(engine.isStarted && engine.revision == 10 && engine.expiresAt == 1700007200,
          "running engine and expiry untouched on expired reload");

    // 6. Reload with new future expiresAt updates expiry
    err = nil;
    CHECK([engine reloadWithYAML:yaml revision:11 ipv6Enabled:NO diagnosticsEnabled:YES expiresAt:1700009000 restartedOut:&restarted error:&err],
          "reload with new expiry succeeded");
    CHECK(engine.revision == 11 && engine.expiresAt == 1700009000, "reload updated expiry");

    // 7. Simulated sleep/wake past expiry triggers automatic stop + diagnostics OFF + onExpired callback
    atomic_store(&fakeNow, 1700009005);
    [engine evaluateExpiryIfNeeded];
    dispatch_sync(q, ^{});
    CHECK(atomic_load(&expiredCallbacks) == 1, "onExpired fired once on wake past expiry");
    CHECK(atomic_load(&expiredRev) == 11 && atomic_load(&expiredAtSeen) == 1700009000,
          "onExpired reported revision 11 and expiresAt 1700009000");
    CHECK(!engine.isStarted && gDiagEnabled == 0, "engine stopped and diagnostics forced OFF on expiry");

    // 8. Real wall-clock dispatch_walltime timer fires automatically (even if app quits)
    DingoTunnelEngine *wallEngine = [[DingoTunnelEngine alloc] initWithPacketFlow:flow homeDirectory:tmpHome controlQueue:q];
    __block _Atomic BOOL wallExpired = NO;
    wallEngine.onExpired = ^(int64_t rev, int64_t expAt) {
        (void)rev; (void)expAt;
        atomic_store(&wallExpired, YES);
    };
    int64_t soonExpiry = (int64_t)time(NULL) + 1;
    err = nil;
    CHECK([wallEngine startWithYAML:yaml revision:20 ipv6Enabled:NO diagnosticsEnabled:YES expiresAt:soonExpiry error:&err],
          "wall-clock expiry start failed");
    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:3.0];
    while (!atomic_load(&wallExpired) && [[NSDate date] compare:deadline] == NSOrderedAscending) {
        usleep(20000);
    }
    CHECK(atomic_load(&wallExpired), "real wall-clock timer fired automatically without polling");
    CHECK(!wallEngine.isStarted && gDiagEnabled == 0, "wall-clock expiry stopped engine and disabled diagnostics");

    // 9. Stopping before expiry cancels timer so onExpired does NOT fire
    DingoTunnelEngine *cancelEngine = [[DingoTunnelEngine alloc] initWithPacketFlow:flow homeDirectory:tmpHome controlQueue:q];
    __block _Atomic BOOL cancelFired = NO;
    cancelEngine.onExpired = ^(int64_t rev, int64_t expAt) {
        (void)rev; (void)expAt;
        atomic_store(&cancelFired, YES);
    };
    CHECK([cancelEngine startWithYAML:yaml revision:21 ipv6Enabled:NO diagnosticsEnabled:NO expiresAt:((int64_t)time(NULL) + 1) error:&err],
          "cancel test start failed");
    [cancelEngine stop];
    usleep(1300000);
    CHECK(!atomic_load(&cancelFired), "stopped engine must not fire onExpired");

    [[NSFileManager defaultManager] removeItemAtPath:tmpHome error:nil];
}

static void TestHostCABIValidationAndLifecycle(void) {
    // 1. NULL pointer
    char *res = dingo_host_request(NULL);
    CHECK(res != NULL, "NULL input returns JSON");
    NSDictionary *d = [NSJSONSerialization JSONObjectWithData:[NSData dataWithBytes:res length:strlen(res)] options:0 error:nil];
    free(res);
    CHECK([d[DingoIPCFieldState] isEqualToString:DingoStateError], "NULL -> error state");
    CHECK([d[DingoIPCFieldError] isKindOfClass:[NSString class]] && [d[DingoIPCFieldError] length] > 0, "non-empty error");
    CHECK([d[DingoIPCFieldRevision] longLongValue] == 0, "revision 0");
    CHECK(d[DingoIPCFieldConnectedAt] == [NSNull null], "connectedAt null");

    // 2. Main-thread guard
    res = dingo_host_request("{\"action\":\"status\"}");
    d = [NSJSONSerialization JSONObjectWithData:[NSData dataWithBytes:res length:strlen(res)] options:0 error:nil];
    free(res);
    CHECK([d[DingoIPCFieldState] isEqualToString:DingoStateError], "main-thread rejected");
    CHECK([d[DingoIPCFieldError] containsString:@"main thread"], "clear main-thread error");

    // 3. Invalid JSON & unknown action on worker thread
    d = CallHostOnWorker("{not-json");
    CHECK([d[DingoIPCFieldState] isEqualToString:DingoStateError], "invalid json -> error");

    d = CallHostOnWorker("{\"action\":\"nonexistent\"}");
    CHECK([d[DingoIPCFieldState] isEqualToString:DingoStateError], "unknown action -> error");

    // 4. Connect/reload/status input validation including diagnostics & expiresAt
    d = CallHostOnWorker("{\"action\":\"connect\"}");
    CHECK([d[DingoIPCFieldState] isEqualToString:DingoStateError], "missing yaml -> error");

    d = CallHostOnWorker("{\"action\":\"connect\",\"yaml\":\"proxies: []\",\"revision\":0}");
    CHECK([d[DingoIPCFieldState] isEqualToString:DingoStateError], "revision 0 -> error");

    d = CallHostOnWorker("{\"action\":\"connect\",\"yaml\":\"proxies: []\",\"revision\":true}");
    CHECK([d[DingoIPCFieldState] isEqualToString:DingoStateError], "boolean revision -> error");

    d = CallHostOnWorker("{\"action\":\"connect\",\"yaml\":\"proxies: []\",\"revision\":1,\"diagnostics\":\"yes\"}");
    CHECK([d[DingoIPCFieldState] isEqualToString:DingoStateError], "non-bool diagnostics on connect -> error");

    d = CallHostOnWorker("{\"action\":\"connect\",\"yaml\":\"proxies: []\",\"revision\":1,\"expiresAt\":0}");
    CHECK([d[DingoIPCFieldState] isEqualToString:DingoStateError], "zero expiresAt on connect -> error");

    d = CallHostOnWorker("{\"action\":\"connect\",\"yaml\":\"proxies: []\",\"revision\":1,\"expiresAt\":1000}");
    CHECK([d[DingoIPCFieldState] isEqualToString:DingoStateError], "already-expired connect -> error");
    CHECK([d[DingoIPCFieldError] containsString:@"expired"], "clear expired error");

    d = CallHostOnWorker("{\"action\":\"reload\",\"yaml\":\"\",\"revision\":1}");
    CHECK([d[DingoIPCFieldState] isEqualToString:DingoStateError], "empty yaml on reload -> error");

    d = CallHostOnWorker("{\"action\":\"reload\",\"yaml\":\"proxies: []\",\"revision\":1,\"diagnostics\":1}");
    CHECK([d[DingoIPCFieldState] isEqualToString:DingoStateError], "non-bool diagnostics on reload -> error");

    d = CallHostOnWorker("{\"action\":\"status\",\"diagnostics\":\"true\"}");
    CHECK([d[DingoIPCFieldState] isEqualToString:DingoStateError], "non-bool diagnostics on status -> error");
    CHECK([d[DingoIPCFieldConnections] isEqualToArray:@[]], "status error still includes empty connections");
    CHECK([d[DingoIPCFieldActiveTcp] longLongValue] == 0, "status error includes activeTcp=0");
    CHECK([d[DingoIPCFieldFlows] isEqualToArray:@[]], "status error includes empty flows");
    CHECK([d[DingoIPCFieldPartial] boolValue] == NO, "status error includes partial=false");

    d = CallHostOnWorker("{\"action\":\"status\",\"expiresAt\":-5}");
    CHECK([d[DingoIPCFieldState] isEqualToString:DingoStateError], "negative expiresAt on status -> error");

    d = CallHostOnWorker("{\"action\":\"status\",\"revision\":true}");
    CHECK([d[DingoIPCFieldState] isEqualToString:DingoStateError], "bool revision on status -> error");

    // 5. Connect with valid diagnostics & future expiresAt fails cleanly at unpackaged pre-flight
    char futureConnect[256];
    snprintf(futureConnect, sizeof(futureConnect),
             "{\"action\":\"connect\",\"yaml\":\"proxies: []\",\"revision\":2,\"diagnostics\":true,\"expiresAt\":%lld}",
             (long long)((int64_t)time(NULL) + 3600));
    d = CallHostOnWorker(futureConnect);
    CHECK([d[DingoIPCFieldState] isEqualToString:DingoStateError], "unpackaged connect -> error");
    CHECK([d[DingoIPCFieldError] containsString:@"not embedded"], "clear missing sysext error");
    CHECK([d[DingoIPCFieldUploaded] longLongValue] == 0, "uploaded 0");
    CHECK([d[DingoIPCFieldDownloaded] longLongValue] == 0, "downloaded 0");
    CHECK(d[DingoIPCFieldConnectedAt] == [NSNull null], "connectedAt null");

    // 6. Status preserves recorded connect failure across 2s polls until disconnect clears it, includes empty connections
    d = CallHostOnWorker("{\"action\":\"status\",\"diagnostics\":true,\"revision\":2,\"expiresAt\":4102444800}");
    CHECK([d[DingoIPCFieldState] isEqualToString:DingoStateError], "status retains connect error");
    CHECK([d[DingoIPCFieldError] containsString:@"not embedded"], "error preserved");
    CHECK([d[DingoIPCFieldConnections] isEqualToArray:@[]], "status error returns empty connections");

    // 7. Disconnect clears error and returns clean disconnected snapshot
    d = CallHostOnWorker("{\"action\":\"disconnect\"}");
    CHECK([d[DingoIPCFieldState] isEqualToString:DingoStateDisconnected], "disconnect -> disconnected");
    CHECK(d[DingoIPCFieldError] == [NSNull null], "error cleared on disconnect");

    // 8. Subsequent status is clean disconnected with empty connections & flows
    d = CallHostOnWorker("{\"action\":\"status\"}");
    CHECK([d[DingoIPCFieldState] isEqualToString:DingoStateDisconnected], "clean status disconnected");
    CHECK(d[DingoIPCFieldError] == [NSNull null], "error null");
    CHECK([d[DingoIPCFieldConnections] isEqualToArray:@[]], "clean status includes empty connections array");
    CHECK([d[DingoIPCFieldActiveTcp] longLongValue] == 0, "clean status activeTcp=0");
    CHECK([d[DingoIPCFieldFlows] isEqualToArray:@[]], "clean status includes empty flows array");
    CHECK([d[DingoIPCFieldPartial] boolValue] == NO, "clean status partial=false");
}

@interface MockProviderSession : NSObject
@property (nonatomic, assign) NEVPNStatus status;
@property (nonatomic, strong, nullable) NSDate *connectedDate;
@property (nonatomic, strong, nullable) NSDictionary *replyPayload;
@property (nonatomic, assign) BOOL failSend;
@property (nonatomic, strong, nullable) NSDictionary *lastSentMessage;
- (BOOL)sendProviderMessage:(NSData *)messageData
                returnError:(NSError *_Nullable *_Nullable)error
            responseHandler:(nullable void (^)(NSData *_Nullable responseData))responseHandler;
@end

@implementation MockProviderSession
- (BOOL)sendProviderMessage:(NSData *)messageData
                returnError:(NSError *_Nullable *_Nullable)error
            responseHandler:(nullable void (^)(NSData *_Nullable responseData))responseHandler {
    self.lastSentMessage = [NSJSONSerialization JSONObjectWithData:messageData options:0 error:nil];
    if (self.failSend) {
        if (error) {
            *error = [NSError errorWithDomain:@"test" code:1 userInfo:@{NSLocalizedDescriptionKey: @"simulated XPC error"}];
        }
        return NO;
    }
    if (responseHandler) {
        NSData *data = self.replyPayload
            ? [NSJSONSerialization dataWithJSONObject:self.replyPayload options:0 error:nil]
            : nil;
        responseHandler(data);
    }
    return YES;
}
@end

@interface NSObject (DingoHostControllerTesting)
+ (instancetype)sharedController;
- (NSString *)snapshotFromConnectedSession:(id)session
                               diagnostics:(BOOL)diagnostics
                                  revision:(int64_t)reqRevision
                                 expiresAt:(int64_t)expiresAt
                        includeConnections:(BOOL)includeConnections
                            resourceSource:(NSDictionary *)resourceSource;
- (NSString *)sendReloadToSession:(id)session
                             yaml:(NSString *)yaml
                         revision:(int64_t)revision
                      diagnostics:(BOOL)diagnostics
                        expiresAt:(int64_t)expiresAt
                   resourceSource:(NSDictionary *)resourceSource;
@end

static void TestHostConnectedSessionForwardsFlowsAndPartial(void) {
    Class ctrlCls = NSClassFromString(@"DingoHostController");
    CHECK(ctrlCls != Nil, "DingoHostController class linked");
    id ctrl = [ctrlCls sharedController];

    MockProviderSession *session = [[MockProviderSession alloc] init];
    session.connectedDate = [NSDate dateWithTimeIntervalSince1970:1700000000.0];
    session.replyPayload = @{
        DingoIPCFieldState: DingoStateConnected,
        DingoIPCFieldUploaded: @1024,
        DingoIPCFieldDownloaded: @4096,
        DingoIPCFieldConnectedAt: @1700000000000,
        DingoIPCFieldRevision: @7,
        DingoIPCFieldConnections: @[
            @{
                @"id": @"diag-1",
                @"startedAt": @1700000001000,
                @"endedAt": @1700000002000,
                @"domain": @"diag.example.test",
                @"uploaded": @10,
                @"downloaded": @20,
                @"route": @[@"hk-01", @"PROXY"],
                @"rule": @"AI 服务",
                @"policy": @"PROXY",
                @"outbound": @"hk-01",
                @"network": @"tcp",
                @"status": @"failed",
                @"latencyMs": [NSNull null],
            },
        ],
        DingoIPCFieldActiveTcp: @4,
        DingoIPCFieldFlows: @[
            @{
                @"id": @"flow-1",
                @"startedAt": @1700000001000,
                @"endedAt": @0,
                @"domain": @"api.openai.com",
                @"rule": @"AI 服务",
                @"policy": @"PROXY",
                @"outbound": @"hk-01",
                @"uploaded": @100,
                @"downloaded": @200,
                @"count": @1,
                @"network": @"tcp",
                @"status": @"active",
                @"latencyMs": @14,
            },
            @{
                @"id": @"flow-2",
                @"startedAt": @1700000001500,
                @"endedAt": @1700000001600,
                @"domain": @"blocked.example.test",
                @"rule": @"完整域名",
                @"policy": @"完整域名",
                @"outbound": @"拦截",
                @"uploaded": @0,
                @"downloaded": @0,
                @"count": @1,
                @"network": @"udp",
                @"status": @"blocked",
                @"latencyMs": [NSNull null],
            },
            @"malformed-entry-filtered",
        ],
        DingoIPCFieldPartial: @YES,
    };

    // 1. Status with diagnostics=NO: strips connections, STILL forwards activeTcp, flows (filtered), partial!
    NSString *jsonOff = [ctrl snapshotFromConnectedSession:session
                                               diagnostics:NO
                                                  revision:7
                                                 expiresAt:0
                                        includeConnections:YES
                                            resourceSource:nil];
    NSDictionary *dOff = [NSJSONSerialization JSONObjectWithData:[jsonOff dataUsingEncoding:NSUTF8StringEncoding] options:0 error:nil];
    CHECK([dOff[DingoIPCFieldState] isEqualToString:DingoStateConnected], "state connected");
    CHECK([dOff[DingoIPCFieldConnections] isEqualToArray:@[]], "diagnostics=NO strips connections");
    CHECK([dOff[DingoIPCFieldActiveTcp] longLongValue] == 4, "activeTcp=4 forwarded with diagnostics=NO");
    CHECK([dOff[DingoIPCFieldPartial] boolValue] == YES, "partial=true forwarded with diagnostics=NO");
    NSArray *flowsOff = dOff[DingoIPCFieldFlows];
    CHECK(flowsOff.count == 2 &&
          [flowsOff[0][@"id"] isEqualToString:@"flow-1"] &&
          [flowsOff[0][@"network"] isEqualToString:@"tcp"] &&
          [flowsOff[0][@"status"] isEqualToString:@"active"] &&
          [flowsOff[0][@"latencyMs"] longLongValue] == 14 &&
          [flowsOff[1][@"id"] isEqualToString:@"flow-2"] &&
          [flowsOff[1][@"network"] isEqualToString:@"udp"] &&
          [flowsOff[1][@"status"] isEqualToString:@"blocked"] &&
          flowsOff[1][@"latencyMs"] == [NSNull null],
          "valid extended flow dicts forwarded and malformed dropped");

    // 2. Status with diagnostics=YES: forwards BOTH connections AND flows/activeTcp/partial
    NSString *jsonOn = [ctrl snapshotFromConnectedSession:session
                                              diagnostics:YES
                                                 revision:7
                                                expiresAt:0
                                       includeConnections:YES
                                           resourceSource:nil];
    NSDictionary *dOn = [NSJSONSerialization JSONObjectWithData:[jsonOn dataUsingEncoding:NSUTF8StringEncoding] options:0 error:nil];
    NSArray *connsOn = dOn[DingoIPCFieldConnections];
    CHECK(connsOn.count == 1 &&
          [connsOn[0][@"network"] isEqualToString:@"tcp"] &&
          [connsOn[0][@"status"] isEqualToString:@"failed"] &&
          connsOn[0][@"latencyMs"] == [NSNull null] &&
          [connsOn[0][@"rule"] isEqualToString:@"AI 服务"] &&
          [connsOn[0][@"policy"] isEqualToString:@"PROXY"] &&
          [connsOn[0][@"outbound"] isEqualToString:@"hk-01"],
          "diagnostics=YES forwards extended connections");
    CHECK([dOn[DingoIPCFieldActiveTcp] longLongValue] == 4, "activeTcp=4 forwarded");
    CHECK([(NSArray *)dOn[DingoIPCFieldFlows] count] == 2, "flows forwarded");

    // 3. IPC error while connected degrades gracefully with cached bytes + partial=true
    session.failSend = YES;
    NSString *jsonErr = [ctrl snapshotFromConnectedSession:session
                                               diagnostics:YES
                                                  revision:7
                                                 expiresAt:0
                                        includeConnections:YES
                                            resourceSource:nil];
    NSDictionary *dErr = [NSJSONSerialization JSONObjectWithData:[jsonErr dataUsingEncoding:NSUTF8StringEncoding] options:0 error:nil];
    CHECK([dErr[DingoIPCFieldState] isEqualToString:DingoStateConnected], "stays connected on transient IPC failure");
    CHECK([dErr[DingoIPCFieldUploaded] longLongValue] == 1024 && [dErr[DingoIPCFieldDownloaded] longLongValue] == 4096,
          "preserves cached byte totals on IPC failure");
    CHECK([dErr[DingoIPCFieldFlows] isEqualToArray:@[]] && [dErr[DingoIPCFieldActiveTcp] longLongValue] == 0,
          "empty flows on IPC failure");
    CHECK([dErr[DingoIPCFieldPartial] boolValue] == YES, "signals partial=true on connected IPC failure");
}

static void TestSharedProviderIPCCommandsAndLegacyReplies(void) {
    // 1. Shared builders match canonical wire contract vectors (macOS & iOS semantics).
    NSDictionary *macStatusDefault = DingoIPCStatusCommand(NO, nil, 7, 0);
    NSDictionary *expStatusDefault = @{
        DingoIPCCommandKey: DingoIPCCommandStatus,
        DingoIPCFieldDiagnostics: @NO,
    };
    CHECK([macStatusDefault isEqualToDictionary:expStatusDefault],
          "status omits collect/revision/expiresAt when collect=nil and expiresAt=0");

    NSDictionary *macStatusNoCollect = DingoIPCStatusCommand(YES, @NO, 7, 4102444800);
    NSDictionary *expStatusNoCollect = @{
        DingoIPCCommandKey: DingoIPCCommandStatus,
        DingoIPCFieldDiagnostics: @YES,
        DingoIPCFieldCollect: @NO,
        DingoIPCFieldRevision: @7,
        DingoIPCFieldExpiresAt: @4102444800,
    };
    CHECK([macStatusNoCollect isEqualToDictionary:expStatusNoCollect],
          "status includes collect=false and revision+expiresAt when expiresAt>0");

    NSDictionary *macStatusZeroRev = DingoIPCStatusCommand(YES, nil, 0, 4102444800);
    NSDictionary *expStatusZeroRev = @{
        DingoIPCCommandKey: DingoIPCCommandStatus,
        DingoIPCFieldDiagnostics: @YES,
        DingoIPCFieldExpiresAt: @4102444800,
    };
    CHECK([macStatusZeroRev isEqualToDictionary:expStatusZeroRev],
          "status omits revision when revision<=0");

    NSDictionary *reloadWithExp = DingoIPCReloadCommand(@"proxies: []", 8, YES, 4102444800);
    NSDictionary *expReloadWithExp = @{
        DingoIPCCommandKey: DingoIPCCommandReload,
        DingoIPCFieldYAML: @"proxies: []",
        DingoIPCFieldRevision: @8,
        DingoIPCFieldDiagnostics: @YES,
        DingoIPCFieldExpiresAt: @4102444800,
    };
    CHECK([reloadWithExp isEqualToDictionary:expReloadWithExp],
          "reload includes yaml/revision/diagnostics/expiresAt");

    NSDictionary *reloadNoExp = DingoIPCReloadCommand(@"proxies: []", 8, NO, 0);
    NSDictionary *expReloadNoExp = @{
        DingoIPCCommandKey: DingoIPCCommandReload,
        DingoIPCFieldYAML: @"proxies: []",
        DingoIPCFieldRevision: @8,
        DingoIPCFieldDiagnostics: @NO,
    };
    CHECK([reloadNoExp isEqualToDictionary:expReloadNoExp],
          "reload omits expiresAt when expiresAt<=0");

    // 2. DingoHostController sends shared wire format and stays compatible with legacy replies.
    Class ctrlCls = NSClassFromString(@"DingoHostController");
    CHECK(ctrlCls != Nil, "DingoHostController class linked");
    id ctrl = [ctrlCls sharedController];

    MockProviderSession *session = [[MockProviderSession alloc] init];
    session.status = NEVPNStatusConnected;
    session.connectedDate = [NSDate dateWithTimeIntervalSince1970:1700000000.0];
    // Legacy status reply without state/connections/activeTcp/flows/partial.
    session.replyPayload = @{
        DingoIPCFieldUploaded: @123,
        DingoIPCFieldDownloaded: @456,
        DingoIPCFieldRevision: @7,
    };

    NSString *legacyStatusJSON = [ctrl snapshotFromConnectedSession:session
                                                        diagnostics:NO
                                                           revision:7
                                                          expiresAt:0
                                                 includeConnections:YES
                                                     resourceSource:nil];
    CHECK([session.lastSentMessage isEqualToDictionary:macStatusDefault],
          "host status (includeConnections=YES) sends exact macOS default payload");
    NSDictionary *legacyStatus = [NSJSONSerialization JSONObjectWithData:[legacyStatusJSON dataUsingEncoding:NSUTF8StringEncoding] options:0 error:nil];
    CHECK([legacyStatus[DingoIPCFieldState] isEqualToString:DingoStateConnected] &&
          [legacyStatus[DingoIPCFieldUploaded] longLongValue] == 123 &&
          [legacyStatus[DingoIPCFieldDownloaded] longLongValue] == 456 &&
          [legacyStatus[DingoIPCFieldConnectedAt] longLongValue] == 1700000000000 &&
          [legacyStatus[DingoIPCFieldRevision] longLongValue] == 7 &&
          [legacyStatus[DingoIPCFieldConnections] isEqualToArray:@[]] &&
          [legacyStatus[DingoIPCFieldActiveTcp] longLongValue] == 0 &&
          [legacyStatus[DingoIPCFieldFlows] isEqualToArray:@[]] &&
          [legacyStatus[DingoIPCFieldPartial] boolValue] == NO &&
          legacyStatus[DingoIPCFieldError] == [NSNull null],
          "legacy status reply defaults missing fields cleanly");

    (void)[ctrl snapshotFromConnectedSession:session
                                 diagnostics:YES
                                    revision:7
                                   expiresAt:4102444800
                          includeConnections:NO
                              resourceSource:nil];
    CHECK([session.lastSentMessage isEqualToDictionary:macStatusNoCollect],
          "host status (includeConnections=NO) sends collect=false and renewal fields");

    NSDictionary *source = @{@"source": @"dingo", @"serverUrl": @"https://dingo.test", @"token": @"tok-1"};
    NSString *sourceJSON = [ctrl snapshotFromConnectedSession:session
                                                  diagnostics:NO
                                                     revision:0
                                                    expiresAt:0
                                           includeConnections:YES
                                               resourceSource:source];
    CHECK([session.lastSentMessage[DingoIPCFieldResourceSource] isEqualToDictionary:source] &&
          ![sourceJSON containsString:@"tok-1"], "resource source reaches the provider and no reply");
    (void)[ctrl sendReloadToSession:session
                               yaml:@"proxies: []"
                           revision:8
                        diagnostics:NO
                          expiresAt:0
                     resourceSource:source];
    CHECK([session.lastSentMessage[DingoIPCFieldResourceSource] isEqualToDictionary:source],
          "reload carries the resource source");
    session.failSend = YES;
    sourceJSON = [ctrl snapshotFromConnectedSession:session
                                        diagnostics:NO
                                           revision:0
                                          expiresAt:0
                                 includeConnections:YES
                                     resourceSource:source];
    session.failSend = NO;
    CHECK([sourceJSON containsString:@"resource source"], "an undelivered resource source is an error");

    // Reload: success + legacy minimal failure reply fallback.
    session.replyPayload = @{DingoIPCFieldOK: @YES, DingoIPCFieldRevision: @8};
    NSString *reloadOKJSON = [ctrl sendReloadToSession:session
                                                  yaml:@"proxies: []"
                                              revision:8
                                           diagnostics:YES
                                             expiresAt:4102444800
                                        resourceSource:nil];
    CHECK([session.lastSentMessage isEqualToDictionary:reloadWithExp],
          "host reload sends exact macOS reload payload with expiresAt");
    NSDictionary *reloadOK = [NSJSONSerialization JSONObjectWithData:[reloadOKJSON dataUsingEncoding:NSUTF8StringEncoding] options:0 error:nil];
    CHECK([reloadOK[DingoIPCFieldState] isEqualToString:DingoStateConnected] &&
          [reloadOK[DingoIPCFieldRevision] longLongValue] == 8 &&
          reloadOK[DingoIPCFieldError] == [NSNull null],
          "minimal ok=true reload reply succeeds with fallback connectedAt/state");

    session.replyPayload = @{DingoIPCFieldOK: @NO};
    NSString *reloadFailJSON = [ctrl sendReloadToSession:session
                                                    yaml:@"proxies: []"
                                                revision:8
                                             diagnostics:NO
                                               expiresAt:0
                                          resourceSource:nil];
    CHECK([session.lastSentMessage isEqualToDictionary:reloadNoExp],
          "host reload omits expiresAt when 0");
    NSDictionary *reloadFail = [NSJSONSerialization JSONObjectWithData:[reloadFailJSON dataUsingEncoding:NSUTF8StringEncoding] options:0 error:nil];
    CHECK([reloadFail[DingoIPCFieldState] isEqualToString:DingoStateConnected] &&
          [reloadFail[DingoIPCFieldError] isEqualToString:@"Configuration reload failed"],
          "minimal ok=false reload reply synthesizes default failure message");
}

int main(void) {
    @autoreleasepool {
        RUN_TEST(TestTunnelSettingsIPv4AndIPv6AndDNS);
        RUN_TEST(TestPacketWriterIPv4AndIPv6);
        RUN_TEST(TestTunnelEngineLifecycleReloadRestartAndSecurity);
        RUN_TEST(TestEngineDiagnosticsOptInReloadDisableAndRollback);
        RUN_TEST(TestEngineExpirySchedulingRenewalAndAutoStop);
        RUN_TEST(TestHostCABIValidationAndLifecycle);
        RUN_TEST(TestHostConnectedSessionForwardsFlowsAndPartial);
        RUN_TEST(TestSharedProviderIPCCommandsAndLegacyReplies);

        printf("\nSummary: %d tests run, %d failures\n", gTestsRun, gTestsFailed);
        return gTestsFailed == 0 ? 0 : 1;
    }
}
