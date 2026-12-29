#import <Foundation/Foundation.h>
#import <NetworkExtension/NetworkExtension.h>
#import <objc/runtime.h>
#import <stdatomic.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <sys/socket.h>
#import <time.h>
#import <unistd.h>

#import "../../Shared/DingoIOSIPC.h"
#import "../../../apple/Tunnel/DingoEngineFFI.h"
#import "../../../apple/Tunnel/DingoPacketWriter.h"
#import "../../../apple/Tunnel/DingoTunnelEngine.h"
#import "../DingoPacketTunnelProvider.h"
#import "../DingoTunnelControlBridge.h"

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

static BOOL WaitUntil(NSTimeInterval timeoutSec, BOOL (^cond)(void)) {
    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:timeoutSec];
    while ([deadline timeIntervalSinceNow] > 0) {
        if (cond()) {
            return YES;
        }
        usleep(10000);
    }
    return cond();
}

#pragma mark - Mock Engine FFI

static char gHomeDir[1024] = {0};
static char gLastError[512] = {0};
static int gEngineRunning = 0;
static int gEngineStarts = 0;
static int gEngineStops = 0;
static int gEngineReloads = 0;
static BOOL gFailNextEngineStart = NO;
static int gIpv6Flag = 0;
static int gDiagEnableCalls = 0;
static int gDiagEnabledTrueCalls = 0;
static int gDiagRecentCalls = 0;
static int gFlowsRecentCalls = 0;
static int gCloseTCPCalls = 0;
static int gHealthProbeCalls = 0;
static int gHealthProbeRC = 0;
static int gProbeTimeouts = 0;
static void (^gDuringProbe)(void);
static void *gWriteContext;
static MeowWritePacket gWriteCallback;
static int gIngestCalls;
static _Atomic int gLastNetworkKind = -99;
static int64_t gActiveTcpConns = 3;
static int64_t gTrafficUp = 1234;
static int64_t gTrafficDown = 5678;
static int gTcpFirstPayloadWaitMs = -1;
static int gUdpFirstReplyDeadlineMs = -1;
static int gTcpIdleTtlMs = -1;
static char gDiagJSON[2048] = "{\"connections\":[{\"host\":\"should-never-appear.example\"}]}";
static char gFlowsJSON[4096] =
    "{\"activeTcp\":3,\"flows\":[{\"id\":\"f1\",\"proto\":\"tcp\",\"host\":\"api.example.test\","
    "\"rule\":\"MATCH\",\"exit\":\"direct\",\"latencyMs\":18,\"up\":512,\"down\":2048}],"
    "\"partial\":false}";

static void ResetMockEngineFFI(void) {
    gHomeDir[0] = '\0';
    gLastError[0] = '\0';
    gEngineRunning = 0;
    gEngineStarts = 0;
    gEngineStops = 0;
    gEngineReloads = 0;
    gFailNextEngineStart = NO;
    gIpv6Flag = 0;
    gDiagEnableCalls = 0;
    gDiagEnabledTrueCalls = 0;
    gDiagRecentCalls = 0;
    gFlowsRecentCalls = 0;
    gCloseTCPCalls = 0;
    gHealthProbeCalls = 0;
    gHealthProbeRC = 0;
    gProbeTimeouts = 0;
    gDuringProbe = nil;
    gIngestCalls = 0;
    gLastNetworkKind = -99;
    gActiveTcpConns = 3;
    gTrafficUp = 1234;
    gTrafficDown = 5678;
    gTcpFirstPayloadWaitMs = -1;
    gUdpFirstReplyDeadlineMs = -1;
    gTcpIdleTtlMs = -1;
}

void meow_core_init(void) {}
void meow_core_log(int level, const char *msg) { (void)level; (void)msg; }
void meow_core_set_home_dir(const char *dir) {
    if (dir) snprintf(gHomeDir, sizeof(gHomeDir), "%s", dir);
}
const char *meow_core_last_error(void) { return gLastError; }
void meow_string_free(char *s) { free(s); }

// Last source given to the engine as "source|url|token"; empty while there is none.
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

// Echoes the revision the engine was asked to probe under.
static _Atomic int gProbeCalls = 0;
char *dingo_probe(const char *request, int64_t revision) {
    gProbeCalls++;
    char out[256];
    snprintf(out, sizeof(out), strstr(request, "\"busy\"") ? "{\"error\":\"busy\"}"
             : "{\"id\":\"p1\",\"results\":[{\"ok\":true,\"latencyMs\":%lld,\"checkedAt\":1}]}",
             (long long)revision);
    return strdup(out);
}

void dingo_enable_diagnostics(int enabled) {
    gDiagEnableCalls++;
    if (enabled) {
        gDiagEnabledTrueCalls++;
    }
}

// Non-zero replaces the private page with one of exactly this many bytes.
static size_t gControlPageBytes = 0;

char *dingo_ios_control_snapshot(bool live) {
    if (gControlPageBytes) {
        char *page = calloc(gControlPageBytes + 1, 1);
        memset(page, 'x', gControlPageBytes);
        return page;
    }
    return strdup(live ? gFlowsJSON : gDiagJSON);
}

char *dingo_recent_diagnostics(void) {
    gDiagRecentCalls++;
    return strdup(gDiagJSON);
}

char *dingo_recent_flows(void) {
    gFlowsRecentCalls++;
    return strdup(gFlowsJSON);
}

int meow_engine_validate_config(const char *yaml, int len) {
    if (!yaml || len <= 0 || strstr(yaml, "proxies:") == NULL) {
        snprintf(gLastError, sizeof(gLastError), "invalid yaml");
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
    (void)allow_lan;
    // Simulate upstream minting api-credentials.json in home dir.
    if (gHomeDir[0] != '\0') {
        char credsPath[1200];
        snprintf(credsPath, sizeof(credsPath), "%s/api-credentials.json", gHomeDir);
        FILE *cfp = fopen(credsPath, "wb");
        if (cfp) {
            fputs("{\"secret\":\"dummy\"}", cfp);
            fclose(cfp);
        }
    }
    char buf[4096];
    int n = snprintf(
        buf, sizeof(buf),
        "mixed-port: %d\n"
        "allow-lan: false\n"
        "bind-address: 127.0.0.1\n"
        "external-controller: 127.0.0.1:51999\n"
        "secret: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"
        "dns:\n"
        "  enable: true\n"
        "  listen: 127.0.0.1:%d\n"
        "  enhanced-mode: fake-ip\n"
        "%s\n",
        mixed_port, dns_port, source_yaml);
    if (out && out_cap > 0) {
        int copyLen = (n < out_cap - 1) ? n : (out_cap - 1);
        memcpy(out, buf, (size_t)copyLen);
        out[copyLen] = '\0';
    }
    return n;
}

int meow_engine_start(const char *config_path) {
    char content[8192] = {0};
    FILE *fp = fopen(config_path, "rb");
    if (fp) {
        size_t nr = fread(content, 1, sizeof(content) - 1, fp);
        content[nr] = '\0';
        fclose(fp);
    }
    if (gFailNextEngineStart || strstr(content, "FAIL_START") != NULL) {
        gFailNextEngineStart = NO;
        snprintf(gLastError, sizeof(gLastError), "simulated runtime start failure");
        return -1;
    }
    gEngineStarts++;
    gEngineRunning = 1;
    return 0;
}

void meow_engine_stop(void) { gEngineStops++; gEngineRunning = 0; }
int meow_engine_is_running(void) { return gEngineRunning; }
int meow_engine_reload(const char *config_path) {
    char content[8192] = {0};
    FILE *fp = fopen(config_path, "rb");
    if (fp) {
        size_t nr = fread(content, 1, sizeof(content) - 1, fp);
        content[nr] = '\0';
        fclose(fp);
    }
    if (strstr(content, "FAIL_RELOAD") != NULL || strstr(content, "FAIL_START") != NULL) {
        snprintf(gLastError, sizeof(gLastError), "simulated reload failure");
        return -1;
    }
    gEngineReloads++;
    return 0;
}
void meow_engine_traffic(int64_t *u, int64_t *d) {
    if (u) *u = gTrafficUp;
    if (d) *d = gTrafficDown;
}
int meow_engine_set_network_kind(int kind) { gLastNetworkKind = kind; return 0; }
void meow_traffic_set_time_zone(int32_t o, int64_t n, int32_t no) { (void)o; (void)n; (void)no; }
int meow_tun_set_block_http3(int e) { (void)e; return 0; }
int meow_tun_set_ipv6_enabled(int e) { gIpv6Flag = e; return 0; }
int64_t meow_active_tcp_conns(void) { return gActiveTcpConns; }
int meow_tun_close_all_tcp_flows(void) { gCloseTCPCalls++; return (int)gActiveTcpConns; }
int meow_tun_set_tcp_first_payload_wait_ms(int ms) { gTcpFirstPayloadWaitMs = ms; return 0; }
int meow_tun_set_udp_first_reply_deadline_ms(int ms) { gUdpFirstReplyDeadlineMs = ms; return 0; }
int meow_tun_set_tcp_idle_ttl_ms(int ms) { gTcpIdleTtlMs = ms; return 0; }
int meow_tun_start(void *ctx, MeowWritePacket cb) {
    gWriteContext = ctx;
    gWriteCallback = cb;
    return 0;
}
int meow_tun_ingest(const uint8_t *d, uintptr_t l) {
    gIngestCalls++;
    return l && d[0] ? 0 : -1;
}
void meow_tun_stop_blocking(void) {
    gWriteContext = NULL;
    gWriteCallback = NULL;
}
int meow_tun_health_probe(const char *s, const char *d, int t) {
    (void)s; (void)d; (void)t;
    gHealthProbeCalls++;
    if (gDuringProbe) gDuringProbe();
    if (gProbeTimeouts > 0) {
        gProbeTimeouts--;
        return -2;
    }
    return gHealthProbeRC;
}

#pragma mark - Mock Rust Control Plane FFI

struct DingoTunnelControl {
    DingoTunnelControlCallbacks callbacks;
    char app_group_dir[512];
    char app_bundle_id[256];
    char default_server_url[256];
    char default_server_key[256];
    char product_version[64];
    int magic;
};

static struct DingoTunnelControl *gLastControl = NULL;
static int gCtrlCreateCalls = 0;
static BOOL gCtrlCreateFails = NO;
static int gCtrlPrepareCalls = 0;
static int gCtrlStartCalls = 0;
static int32_t gCtrlStartRC = 0;
static void (^gCtrlStartHook)(void);
static uint64_t gCtrlStartRev = 0;
static uint64_t gCtrlStartExp = 0;
static _Atomic int gCtrlWakeCalls = 0;
static int gCtrlSyncCalls = 0;
static int gCtrlStopCalls = 0;
static _Atomic int gCtrlDestroyCalls = 0;
static int gCtrlStringFrees = 0;
static int gCtrlStartConfigFrees = 0;
static BOOL gCtrlStopSawEngineRunning = NO;
static DingoTunnelEngineStats gCtrlStopStats;
static BOOL gCtrlStopGotStats = NO;

static const char *gMockPrepareYAML = NULL;
static const char *gMockPrepareError = NULL;
static uint64_t gMockPrepareRev = 0;
static uint64_t gMockPrepareExp = 0;
static bool gMockPrepareDiag = false;
static BOOL gMockPrepareReturnNULL = NO;

static dispatch_semaphore_t gSyncEnteredSem = nil;
static dispatch_semaphore_t gSyncReleaseSem = nil;
static _Atomic int gSyncActiveCount = 0;
static BOOL gDestroyedWhileSyncActive = NO;

static void ResetMockControlFFI(void) {
    gLastControl = NULL;
    gCtrlCreateCalls = 0;
    gCtrlCreateFails = NO;
    gCtrlPrepareCalls = 0;
    gCtrlStartCalls = 0;
    gCtrlStartRC = 0;
    gCtrlStartHook = nil;
    gCtrlStartRev = 0;
    gCtrlStartExp = 0;
    gCtrlWakeCalls = 0;
    gCtrlSyncCalls = 0;
    gCtrlStopCalls = 0;
    gCtrlDestroyCalls = 0;
    gCtrlStringFrees = 0;
    gCtrlStartConfigFrees = 0;
    gCtrlStopSawEngineRunning = NO;
    memset(&gCtrlStopStats, 0, sizeof(gCtrlStopStats));
    gCtrlStopGotStats = NO;
    gMockPrepareYAML = NULL;
    gMockPrepareError = NULL;
    gMockPrepareRev = 0;
    gMockPrepareExp = 0;
    gMockPrepareDiag = false;
    gMockPrepareReturnNULL = NO;
    gSyncEnteredSem = nil;
    gSyncReleaseSem = nil;
    atomic_store(&gSyncActiveCount, 0);
    gDestroyedWhileSyncActive = NO;
}

DingoTunnelControl *dingo_tunnel_control_create(
    const DingoTunnelControlConfig *config,
    const DingoTunnelControlCallbacks *callbacks) {
    gCtrlCreateCalls++;
    if (gCtrlCreateFails || !config || !callbacks || !config->app_group_dir) {
        return NULL;
    }
    struct DingoTunnelControl *ctrl = calloc(1, sizeof(*ctrl));
    if (!ctrl) return NULL;
    ctrl->callbacks = *callbacks;
    ctrl->magic = 0x5150D160;
    snprintf(ctrl->app_group_dir, sizeof(ctrl->app_group_dir), "%s", config->app_group_dir);
    if (config->app_bundle_id) {
        snprintf(ctrl->app_bundle_id, sizeof(ctrl->app_bundle_id), "%s", config->app_bundle_id);
    }
    if (config->default_server_url) {
        snprintf(ctrl->default_server_url, sizeof(ctrl->default_server_url), "%s", config->default_server_url);
    }
    if (config->default_server_key) {
        snprintf(ctrl->default_server_key, sizeof(ctrl->default_server_key), "%s", config->default_server_key);
    }
    if (config->product_version) {
        snprintf(ctrl->product_version, sizeof(ctrl->product_version), "%s", config->product_version);
    }
    gLastControl = ctrl;
    return ctrl;
}

DingoTunnelStartConfig *dingo_tunnel_control_prepare_start_config(
    DingoTunnelControl *handle,
    bool force_refresh) {
    (void)handle;
    (void)force_refresh;
    gCtrlPrepareCalls++;
    if (gMockPrepareReturnNULL) {
        return NULL;
    }
    DingoTunnelStartConfig *cfg = calloc(1, sizeof(*cfg));
    if (gMockPrepareYAML) cfg->yaml = strdup(gMockPrepareYAML);
    if (gMockPrepareError) cfg->error = strdup(gMockPrepareError);
    cfg->revision = gMockPrepareRev;
    cfg->expires_at_secs = gMockPrepareExp;
    cfg->diagnostics = gMockPrepareDiag;
    return cfg;
}

bool dingo_tunnel_control_apply_resource_source(DingoTunnelControl *handle) {
    return handle->callbacks.on_resource_source(
        handle->callbacks.ctx, "dingo", "https://dingo.test", "tok-1");
}

void dingo_tunnel_control_free_start_config(DingoTunnelStartConfig *cfg) {
    if (!cfg) return;
    gCtrlStartConfigFrees++;
    free(cfg->yaml);
    free(cfg->error);
    free(cfg);
}

int32_t dingo_tunnel_control_start(
    DingoTunnelControl *handle,
    uint64_t active_revision,
    uint64_t active_expires_at_secs) {
    (void)handle;
    gCtrlStartCalls++;
    gCtrlStartRev = active_revision;
    gCtrlStartExp = active_expires_at_secs;
    if (gCtrlStartHook) {
        gCtrlStartHook();
    }
    return gCtrlStartRC;
}

void dingo_tunnel_control_notify_wake(DingoTunnelControl *handle) {
    (void)handle;
    gCtrlWakeCalls++;
}

char *dingo_tunnel_control_sync_now(DingoTunnelControl *handle) {
    gCtrlSyncCalls++;
    atomic_fetch_add(&gSyncActiveCount, 1);
    if (gSyncEnteredSem) {
        dispatch_semaphore_signal(gSyncEnteredSem);
    }
    if (gSyncReleaseSem) {
        dispatch_semaphore_wait(gSyncReleaseSem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)));
    }
    int magicOK = (handle && handle->magic == 0x5150D160);
    atomic_fetch_sub(&gSyncActiveCount, 1);
    if (!magicOK) {
        return strdup("{\"ok\":false,\"error\":\"corrupted handle\"}");
    }
    return strdup("{\"ok\":true,\"revision\":5,\"expiresAt\":9999999999}");
}

char *dingo_tunnel_control_sync_now_with_context(DingoTunnelControl *handle,
                                                 uint64_t request_id,
                                                 uint64_t session_epoch) {
    (void)handle;
    gCtrlSyncCalls++;
    atomic_fetch_add(&gSyncActiveCount, 1);
    if (gSyncEnteredSem) {
        dispatch_semaphore_signal(gSyncEnteredSem);
    }
    if (gSyncReleaseSem) {
        dispatch_semaphore_wait(gSyncReleaseSem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)));
    }
    char response[256];
    snprintf(response,
             sizeof(response),
             "{\"ok\":true,\"requestId\":%llu,\"sessionEpoch\":%llu,"
             "\"revision\":5,\"expiresAt\":9999999999}",
             (unsigned long long)request_id,
             (unsigned long long)session_epoch);
    atomic_fetch_sub(&gSyncActiveCount, 1);
    return strdup(response);
}

char *dingo_tunnel_control_status(DingoTunnelControl *handle, uint64_t request_id) {
    (void)handle;
    char response[256];
    snprintf(response,
             sizeof(response),
             "{\"ok\":true,\"requestId\":%llu,\"sessionEpoch\":7}",
             (unsigned long long)request_id);
    return strdup(response);
}

void dingo_tunnel_control_stop(DingoTunnelControl *handle) {
    gCtrlStopCalls++;
    if (gEngineRunning) {
        gCtrlStopSawEngineRunning = YES;
    }
    if (handle && handle->callbacks.get_stats) {
        gCtrlStopGotStats = handle->callbacks.get_stats(handle->callbacks.ctx, &gCtrlStopStats) ? YES : NO;
    }
}

void dingo_tunnel_control_destroy(DingoTunnelControl *handle) {
    if (atomic_load(&gSyncActiveCount) > 0) {
        gDestroyedWhileSyncActive = YES;
    }
    if (handle) {
        handle->callbacks.release_ctx(handle->callbacks.ctx);
        handle->magic = 0;
        if (gLastControl == handle) {
            gLastControl = NULL;
        }
        free(handle);
    }
    gCtrlDestroyCalls++;
}

void dingo_tunnel_control_free_string(char *s) {
    if (s) {
        gCtrlStringFrees++;
        free(s);
    }
}

// Provider policy FFI (dingo_provider_policy_*) is NOT mocked: scripts/test-ios-provider.sh
// links the production Rust static library for those symbols.

#pragma mark - Mock PacketFlow, Fake NWPath, and Provider Subclass

@interface MockIOSPacketFlow : NSObject <DingoPacketFlow>
@end
@implementation MockIOSPacketFlow
- (void)readPacketsWithCompletionHandler:(void (^)(NSArray<NSData *> *, NSArray<NSNumber *> *))h { (void)h; }
- (BOOL)writePackets:(NSArray<NSData *> *)p withProtocols:(NSArray<NSNumber *> *)pr { (void)p; (void)pr; return YES; }
@end

@interface BurstPacketFlow : NSObject <DingoPacketFlow>
@property (nonatomic, copy) void (^reader)(NSArray<NSData *> *, NSArray<NSNumber *> *);
@property (nonatomic, strong) dispatch_semaphore_t firstWrite;
@property (nonatomic, strong) dispatch_semaphore_t resumeWrite;
@property (nonatomic) NSUInteger calls;
@property (nonatomic) NSUInteger received;
@property (nonatomic) NSUInteger rejected;
@property (nonatomic) NSUInteger maxBatch;
@property (nonatomic) BOOL invalid;
@end

@implementation BurstPacketFlow
- (void)readPacketsWithCompletionHandler:(void (^)(NSArray<NSData *> *, NSArray<NSNumber *> *))handler {
    if (self.reader) self.invalid = YES;
    self.reader = handler;
}

- (BOOL)writePackets:(NSArray<NSData *> *)packets withProtocols:(NSArray<NSNumber *> *)protocols {
    self.calls++;
    if (self.calls == 1) {
        dispatch_semaphore_signal(self.firstWrite);
        if (dispatch_semaphore_wait(self.resumeWrite, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC))) {
            self.invalid = YES;
        }
    }
    self.maxBatch = MAX(self.maxBatch, packets.count);
    if (!packets.count || packets.count != protocols.count) {
        self.invalid = YES;
        return NO;
    }
    NSUInteger bytes = 0;
    for (NSUInteger i = 0; i < packets.count; i++) {
        NSData *packet = packets[i];
        bytes += packet.length;
        uint32_t sequence = 0;
        [packet getBytes:&sequence range:NSMakeRange(4, sizeof(sequence))];
        int family = sequence % 2 ? AF_INET6 : AF_INET;
        if (sequence != self.received || protocols[i].intValue != family) self.invalid = YES;
        self.received++;
    }
    if (bytes > 64 * 1024) self.invalid = YES;
    if (self.calls == 2) {
        self.rejected = packets.count;
        return NO;
    }
    return YES;
}
@end

static void TestMobilePacketBurstsAndBackpressure(void) {
    ResetMockEngineFFI();
    NSString *home = [NSTemporaryDirectory() stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
    BurstPacketFlow *flow = [[BurstPacketFlow alloc] init];
    flow.firstWrite = dispatch_semaphore_create(0);
    flow.resumeWrite = dispatch_semaphore_create(0);
    DingoTunnelEngine *engine = [[DingoTunnelEngine alloc] initWithPacketFlow:flow homeDirectory:home];
    engine.mobileMode = YES;
    engine.useExternalPathMonitor = YES;
    NSString *yaml = @"proxies: []\n";
    CHECK([engine startWithYAML:yaml revision:1 ipv6Enabled:YES error:nil], "mobile engine started");
    CHECK(gWriteCallback && gWriteContext && flow.reader, "both packet directions armed");
    DingoPacketWriter *writer = (__bridge DingoPacketWriter *)gWriteContext;

    // Stall the first write. Exactly one further batch can queue behind it.
    uint8_t first[1400] = {0x45};
    gWriteCallback(gWriteContext, first, sizeof(first));
    CHECK(dispatch_semaphore_wait(flow.firstWrite, dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC)) == 0,
          "a sparse packet flushes immediately");
    const uint32_t total = 100000;
    dispatch_semaphore_t full = dispatch_semaphore_create(0);
    dispatch_semaphore_t pastLimit = dispatch_semaphore_create(0);
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        uint8_t packet[9000] = {0};
        for (uint32_t i = 1; i < total; i++) {
            packet[0] = i % 2 ? 0x60 : 0x45;
            memcpy(packet + 4, &i, sizeof(i));
            gWriteCallback(gWriteContext, packet, i % 64 < 16 && i > 32 ? sizeof(packet) : 1400);
            if (i == 32) dispatch_semaphore_signal(full);
            if (i == 33) dispatch_semaphore_signal(pastLimit);
        }
        dispatch_semaphore_signal(done);
    });
    BOOL filled = dispatch_semaphore_wait(full, dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC)) == 0;
    BOOL blocked = dispatch_semaphore_wait(pastLimit, dispatch_time(DISPATCH_TIME_NOW, 10 * NSEC_PER_MSEC)) != 0;
    dispatch_semaphore_signal(flow.resumeWrite);
    CHECK(filled && blocked, "producer waits on a full batch");

    NSMutableArray *packets = [NSMutableArray array];
    NSMutableArray *protocols = [NSMutableArray array];
    for (int i = 0; i < 32; i++) {
        [packets addObject:[NSData dataWithBytes:first length:sizeof(first)]];
        [protocols addObject:@(AF_INET)];
    }
    for (int i = 0; i < 3125; i++) {
        CHECK(flow.reader, "ingress rearmed");
        void (^reader)(NSArray *, NSArray *) = flow.reader;
        flow.reader = nil;
        reader(packets, protocols);
    }
    CHECK(gIngestCalls == total && engine.ingressPackets == total, "single ingress chain");
    CHECK(dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 15 * NSEC_PER_SEC)) == 0,
          "producer completed after release");
    CHECK([engine restartCurrentConfigWithError:nil], "restart drains pending packets");
    CHECK(!flow.invalid && flow.received == total && flow.maxBatch == 32 && flow.rejected == 32,
          "ordered bounded batches preserve protocols, buffer ownership and failed batch");
    CHECK(writer.backpressureWaits > 0 && writer.failedWrites == 1 &&
          writer.egressPackets == (int64_t)(total - flow.rejected),
          "failed batch excluded from successes without duplicate delivery");
    printf("  simulated ingress=%d egress=%lu writeCalls=%lu peakBatch=%lu failedWrites=%lld\n",
           gIngestCalls, flow.received, flow.calls, flow.maxBatch, writer.failedWrites);
    void (^reader)(NSArray *, NSArray *) = flow.reader;
    flow.reader = nil;
    reader(@[[NSData data], [NSMutableData dataWithLength:20]], @[@(AF_INET), @(AF_INET)]);
    CHECK(gIngestCalls == total + 1 && engine.ingressPackets == total && flow.reader,
          "empty and rejected input excluded, ingress still rearmed");
    uint32_t tail = total;
    memcpy(first + 4, &tail, sizeof(tail));
    gWriteCallback(gWriteContext, first, sizeof(first));
    [engine stop];
    CHECK(flow.received == total + 1 && !flow.invalid, "stop flushed final packet");
    flow.reader(packets, protocols);
    CHECK(gIngestCalls == total + 1, "late read callback ignored");
    [[NSFileManager defaultManager] removeItemAtPath:home error:nil];
}

@interface FakeNWPath : NSObject
@property (nonatomic, assign) NWPathStatus status;
@property (nonatomic, copy) NSString *pathID;
- (instancetype)initWithStatus:(NWPathStatus)status pathID:(NSString *)pathID;
- (BOOL)isEqualToPath:(id)other;
@end

@implementation FakeNWPath
- (instancetype)initWithStatus:(NWPathStatus)status pathID:(NSString *)pathID {
    self = [super init];
    if (self) {
        _status = status;
        _pathID = [pathID copy];
    }
    return self;
}
- (BOOL)isEqualToPath:(id)other {
    if (![other isKindOfClass:[FakeNWPath class]]) return NO;
    FakeNWPath *o = (FakeNWPath *)other;
    return self.status == o.status && [self.pathID isEqualToString:o.pathID];
}
@end

@interface DingoPacketTunnelProvider (TestingHooks)
+ (void)setTraceObserver:(nullable void (^)(NSString *line, BOOL isError))observer;
- (nullable NSString *)engineHomeDirectory;
- (nullable NSString *)appGroupDirectory;
- (NSString *)canonicalAppBundleIdentifier;
- (nullable NSString *)embeddedServerURL;
- (nullable NSString *)embeddedServerKey;
- (nullable NSString *)productVersionString;
- (void)runSyncOnControlQueue:(void (^)(void))block;
- (void)handleDefaultPathChange:(nullable NWPath *)newPath;
- (void)handlePhysicalNetworkKindTransitionSatisfied:(BOOL)satisfied kind:(int)kind;
@end

@interface TestIOSPacketTunnelProvider : DingoPacketTunnelProvider
@property (nonatomic, strong) MockIOSPacketFlow *mockFlow;
@property (nonatomic, strong) NETunnelProviderProtocol *mockProtocol;
@property (nonatomic, copy) NSString *mockHomeDir;
@property (nonatomic, copy) NSString *mockGroupDir;
@property (nonatomic, copy, nullable) NSString *mockServerURL;
@property (nonatomic, copy, nullable) NSString *mockServerKey;
@property (nonatomic, copy, nullable) NSString *mockProductVersion;
@property (nonatomic, assign) BOOL testReasserting;
@property (nonatomic, strong) NSMutableArray<NSNumber *> *reassertingHistory;
@property (nonatomic, strong, nullable) FakeNWPath *mockDefaultPath;
@property (nonatomic, assign) int networkSettingsApplyCount;
@property (nonatomic, strong, nullable) NEPacketTunnelNetworkSettings *lastAppliedSettings;
@property (nonatomic, strong, nullable) NSError *nextNetworkSettingsError;
@property (nonatomic, assign) int ipv6FlagWhenSettingsApplied;
@property (nonatomic, assign) int cancelCount;
@property (nonatomic, strong, nullable) NSError *lastCancelError;
@end

@implementation TestIOSPacketTunnelProvider

- (instancetype)initWithHomeDir:(NSString *)homeDir groupDir:(NSString *)groupDir {
    self = [super init];
    if (self) {
        _mockFlow = [[MockIOSPacketFlow alloc] init];
        _mockProtocol = [[NETunnelProviderProtocol alloc] init];
        _mockProtocol.serverAddress = @"192.0.2.1";
        _mockHomeDir = [homeDir copy];
        _mockGroupDir = [groupDir copy];
        _reassertingHistory = [NSMutableArray array];
    }
    return self;
}

- (NEPacketTunnelFlow *)packetFlow { return (NEPacketTunnelFlow *)self.mockFlow; }
- (NEVPNProtocol *)protocolConfiguration { return self.mockProtocol; }
- (nullable NSString *)engineHomeDirectory { return self.mockHomeDir; }
- (nullable NSString *)appGroupDirectory { return self.mockGroupDir; }
- (NSString *)canonicalAppBundleIdentifier { return DingoIOSDefaultAppBundleID; }
- (nullable NSString *)embeddedServerURL { return self.mockServerURL; }
- (nullable NSString *)embeddedServerKey { return self.mockServerKey; }
- (nullable NSString *)productVersionString { return self.mockProductVersion; }

- (NWPath *)defaultPath {
    return (NWPath *)self.mockDefaultPath;
}

- (void)handlePhysicalNetworkKindTransitionSatisfied:(BOOL)satisfied kind:(int)kind {
    // Host network changes must not affect simulated handoffs.
    (void)satisfied;
    (void)kind;
}

- (void)simulateNetworkKind:(int)kind {
    [self runSyncOnControlQueue:^{
        [super handlePhysicalNetworkKindTransitionSatisfied:kind != MEOW_NETWORK_KIND_NONE kind:kind];
    }];
}

- (BOOL)reasserting {
    @synchronized (self) {
        return _testReasserting;
    }
}

- (void)setReasserting:(BOOL)reasserting {
    @synchronized (self) {
        _testReasserting = reasserting;
        [_reassertingHistory addObject:@(reasserting)];
    }
}

- (void)setTunnelNetworkSettings:(nullable NETunnelNetworkSettings *)tunnelNetworkSettings
               completionHandler:(nullable void (^)(NSError *_Nullable error))completionHandler {
    NSError *err = nil;
    @synchronized (self) {
        self.networkSettingsApplyCount++;
        self.ipv6FlagWhenSettingsApplied = gIpv6Flag;
        self.lastAppliedSettings = (NEPacketTunnelNetworkSettings *)tunnelNetworkSettings;
        err = self.nextNetworkSettingsError;
        self.nextNetworkSettingsError = nil;
    }
    if (completionHandler) completionHandler(err);
}

- (void)cancelTunnelWithError:(nullable NSError *)error {
    @synchronized (self) {
        self.cancelCount++;
        self.lastCancelError = error;
    }
}

@end

static id TestBypassNEProviderInit(id self, SEL _cmd) {
    (void)_cmd;
    return self;
}

static void InstallNEProviderTestInitBypass(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        Method m = class_getInstanceMethod([NEPacketTunnelProvider class], @selector(init));
        if (m) {
            method_setImplementation(m, (IMP)TestBypassNEProviderInit);
        }
    });
}

static NSError *StartProviderSync(DingoPacketTunnelProvider *provider, NSDictionary *options) {
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block NSError *outErr = nil;
    [provider startTunnelWithOptions:options completionHandler:^(NSError *err) {
        outErr = err;
        dispatch_semaphore_signal(sem);
    }];
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)));
    return outErr;
}

static void StopProviderSync(DingoPacketTunnelProvider *provider) {
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    [provider stopTunnelWithReason:NEProviderStopReasonUserInitiated completionHandler:^{
        dispatch_semaphore_signal(sem);
    }];
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)));
}

static NSDictionary *SendAppMessageSync(DingoPacketTunnelProvider *provider, NSDictionary *req) {
    NSData *reqData = [NSJSONSerialization dataWithJSONObject:req options:0 error:nil];
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block NSDictionary *resp = nil;
    [provider handleAppMessage:reqData completionHandler:^(NSData *respData) {
        if (respData) {
            resp = [NSJSONSerialization JSONObjectWithData:respData options:0 error:nil];
        }
        dispatch_semaphore_signal(sem);
    }];
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)));
    return resp;
}

#pragma mark - Tests

static void TestInlineStartLocalFlowsPrivacyAndStopOrder(void) {
    InstallNEProviderTestInitBypass();
    ResetMockEngineFFI();
    ResetMockControlFFI();

    NSString *base = [NSTemporaryDirectory() stringByAppendingPathComponent:
                      [NSString stringWithFormat:@"dingo-ios-test1-%u", arc4random()]];
    NSString *homeDir = [base stringByAppendingPathComponent:@"home"];
    NSString *groupDir = [base stringByAppendingPathComponent:@"group"];
    [[NSFileManager defaultManager] createDirectoryAtPath:groupDir withIntermediateDirectories:YES attributes:nil error:nil];

    TestIOSPacketTunnelProvider *provider = [[TestIOSPacketTunnelProvider alloc] initWithHomeDir:homeDir groupDir:groupDir];
    provider.mockServerURL = @"https://example.invalid";
    provider.mockServerKey = @"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    provider.mockProductVersion = @"1.6.1";
    provider.mockDefaultPath = [[FakeNWPath alloc] initWithStatus:NWPathStatusSatisfied pathID:@"wifi-1"];

    NSString *yamlV1 = @"proxies:\n  - name: p1\n    type: direct\nrules:\n  - MATCH,p1\n";
    int64_t futureExp = (int64_t)time(NULL) + 3600;

    NSError *err = StartProviderSync(provider, @{
        DingoTunnelOptionYAMLKey: yamlV1,
        DingoTunnelOptionRevisionKey: @5,
        DingoTunnelOptionDiagnosticsKey: @YES, // Must be ignored/forced OFF on iOS!
        DingoTunnelOptionExpiresAtKey: @(futureExp),
    });
    CHECK(err == nil, "inline start succeeded (err=%s)", err.localizedDescription.UTF8String ?: "none");
    CHECK(gCtrlCreateCalls == 1 && gLastControl != NULL, "control handle created");
    CHECK(strcmp(gLastControl->app_bundle_id, "net.xvv.dingo.ios") == 0, "canonical app bundle ID passed");
    CHECK(strcmp(gLastControl->default_server_url, "https://example.invalid") == 0, "embedded server URL forwarded");
    CHECK(strcmp(gLastControl->product_version, "1.6.1") == 0, "product version forwarded");
    CHECK(gCtrlPrepareCalls == 0, "prepare_start_config skipped when inline YAML provided");
    CHECK(strcmp(gResourceSource, "dingo|https://dingo.test|tok-1") == 0,
          "control plane supplied the resource source before the engine start");
    CHECK(gCtrlStartCalls == 1 && gCtrlStartRev == 5 && gCtrlStartExp == (uint64_t)futureExp,
          "dingo_tunnel_control_start called with revision and expiresAt");
    CHECK(gTcpFirstPayloadWaitMs == 1000 && gUdpFirstReplyDeadlineMs == 10000 && gTcpIdleTtlMs == 300000,
          "mobile tun2socks deadlines applied (%d, %d, %d)",
          gTcpFirstPayloadWaitMs, gUdpFirstReplyDeadlineMs, gTcpIdleTtlMs);
    CHECK(gDiagEnabledTrueCalls == 0, "app IPC cannot enable diagnostics");

    // Ephemeral config & API credentials must be unlinked immediately in mobileMode.
    NSString *effPath = [homeDir stringByAppendingPathComponent:@"effective-config.yaml"];
    NSString *credsPath = [homeDir stringByAppendingPathComponent:@"api-credentials.json"];
    CHECK(![[NSFileManager defaultManager] fileExistsAtPath:effPath], "effective-config.yaml unlinked in mobile mode");
    CHECK(![[NSFileManager defaultManager] fileExistsAtPath:credsPath], "api-credentials.json unlinked in mobile mode");

    // Local IPC status with collect:true MUST return real bounded local flows while keeping connections: [].
    NSDictionary *statusOn = SendAppMessageSync(provider, @{
        DingoIPCCommandKey: DingoIPCCommandStatus,
        DingoIPCFieldDiagnostics: @YES,
        DingoIPCFieldCollect: @YES,
        @"requestId": @77,
    });
    CHECK([statusOn[DingoIPCFieldOK] boolValue], "status ok=true");
    CHECK([statusOn[DingoIPCFieldState] isEqualToString:DingoStateConnected], "status state=connected");
    CHECK([statusOn[DingoIPCFieldRevision] longLongValue] == 5, "status revision=5");
    CHECK([statusOn[@"requestId"] unsignedLongLongValue] == 77 &&
          [statusOn[@"sessionEpoch"] unsignedLongLongValue] == 7,
          "status request id and session epoch");
    CHECK([statusOn[DingoIPCFieldUploaded] longLongValue] == 1234 &&
          [statusOn[DingoIPCFieldDownloaded] longLongValue] == 5678, "status traffic counters");
    CHECK([statusOn[DingoIPCFieldActiveTcp] longLongValue] == 3, "status activeTcp=3");
    NSArray *flows = statusOn[DingoIPCFieldFlows];
    CHECK([flows isKindOfClass:[NSArray class]] && flows.count == 1 &&
          [flows[0][@"host"] isEqualToString:@"api.example.test"] &&
          [flows[0][@"rule"] isEqualToString:@"MATCH"],
          "local IPC returns real local flow details when collect=true");
    NSArray *conns = statusOn[DingoIPCFieldConnections];
    CHECK([conns isKindOfClass:[NSArray class]] && conns.count == 0,
          "app IPC connections array stays empty");
    CHECK(gDiagRecentCalls == 0 && gDiagEnabledTrueCalls == 0,
          "dingo_recent_diagnostics never invoked on iOS");
    CHECK(gFlowsRecentCalls == 1, "dingo_recent_flows invoked once for collect=true");

    NSDictionary *traffic = SendAppMessageSync(provider, @{
        DingoIPCCommandKey: DingoIPCCommandTraffic, @"requestId": @78, @"sessionEpoch": @7,
    });
    CHECK([traffic[@"requestId"] isEqual:@78] && [traffic[@"sessionEpoch"] isEqual:@7] &&
          [traffic[DingoIPCFieldDownloaded] isEqual:@5678] && traffic[DingoIPCFieldSampledAt] &&
          !traffic[DingoIPCFieldFlows] && gFlowsRecentCalls == 1, "fresh aggregate counters only");
    NSDictionary *oldTraffic = SendAppMessageSync(provider, @{
        DingoIPCCommandKey: DingoIPCCommandTraffic, @"requestId": @79, @"sessionEpoch": @6,
    });
    CHECK(!oldTraffic[DingoIPCFieldSampledAt] && !oldTraffic[DingoIPCFieldDownloaded],
          "stale epoch cannot read traffic");

    // Local IPC status with collect:false skips flow draining.
    NSDictionary *statusNoCollect = SendAppMessageSync(provider, @{
        DingoIPCCommandKey: DingoIPCCommandStatus,
        DingoIPCFieldCollect: @NO,
    });
    CHECK([statusNoCollect[DingoIPCFieldOK] boolValue] &&
          [statusNoCollect[DingoIPCFieldFlows] isEqualToArray:@[]] &&
          [statusNoCollect[DingoIPCFieldConnections] isEqualToArray:@[]] &&
          gFlowsRecentCalls == 1,
          "collect=false skips dingo_recent_flows drain");

    // Rust internal get_stats callback is aggregate-only (never calls dingo_recent_flows or diagnostics).
    DingoTunnelEngineStats stats;
    memset(&stats, 0, sizeof(stats));
    bool gotStats = gLastControl->callbacks.get_stats(gLastControl->callbacks.ctx, &stats);
    CHECK(gotStats && stats.state == 2 && stats.uploaded == 1234 && stats.downloaded == 5678 &&
          stats.revision == 5 && stats.active_tcp == 3,
          "get_stats callback returns accurate aggregate stats");
    CHECK(gFlowsRecentCalls == 1 && gDiagRecentCalls == 0,
          "get_stats never touches flows or diagnostics");

    DingoTunnelControlCallbacks callbacks = gLastControl->callbacks;
    uint8_t page[4096];
    CHECK(callbacks.control_snapshot(callbacks.ctx, stats.session_epoch, false, page, sizeof(page)) ==
          strlen(gDiagJSON) && memcmp(page, gDiagJSON, strlen(gDiagJSON)) == 0, "private diagnostics");
    CHECK(callbacks.control_snapshot(callbacks.ctx, stats.session_epoch, true, page, sizeof(page)) ==
          strlen(gFlowsJSON) && memcmp(page, gFlowsJSON, strlen(gFlowsJSON)) == 0, "private watch");
    CHECK(callbacks.control_snapshot(callbacks.ctx, stats.session_epoch + 1, true, page, sizeof(page)) == 0,
          "stale session cannot collect");
    CHECK(callbacks.control_snapshot(callbacks.ctx, stats.session_epoch, false, page, 1) == 0,
          "oversized page dropped");

    // Pages above 64 KiB reach the control worker whole, up to its 192 KiB budget plus envelope.
    static uint8_t largePage[192 * 1024 + 1024];
    size_t pageSizes[] = {64 * 1024 + 1, sizeof(largePage), sizeof(largePage) + 1};
    for (size_t i = 0; i < 3; i++) {
        gControlPageBytes = pageSizes[i];
        memset(largePage, 0, sizeof(largePage));
        size_t copied = callbacks.control_snapshot(callbacks.ctx, stats.session_epoch, true,
                                                   largePage, sizeof(largePage));
        BOOL fits = pageSizes[i] <= sizeof(largePage);
        CHECK(copied == (fits ? pageSizes[i] : 0) &&
              (!fits || (largePage[0] == 'x' && largePage[copied - 1] == 'x')),
              "large private page is whole or dropped");
    }
    gControlPageBytes = 0;

    // IPC sync forwards to Rust control and frees returned string.
    // Probe: through app IPC, and from the control worker under the running epoch only.
    NSDictionary *probe = SendAppMessageSync(provider, @{
        DingoIPCCommandKey: DingoIPCCommandProbe,
        DingoIPCFieldProbe: @{@"id": @"p1", @"kind": @"health"},
    });
    CHECK([probe[DingoIPCFieldOK] boolValue] && [probe[DingoIPCFieldProbeResult][@"id"] isEqual:@"p1"],
          "probe IPC returns the engine's rows");
    const char *probeRequest = "{\"id\":\"p1\",\"revision\":1,\"kind\":\"health\"}";
    uint8_t probeOut[512];
    int probesBefore = gProbeCalls;
    size_t probeLen = callbacks.control_probe(callbacks.ctx, stats.session_epoch,
        (const uint8_t *)probeRequest, strlen(probeRequest), probeOut, sizeof(probeOut));
    CHECK(probeLen > 0 && memcmp(probeOut, "{\"id\":\"p1\"", 10) == 0 && gProbeCalls == probesBefore + 1,
          "control probe reaches the engine");
    CHECK(callbacks.control_probe(callbacks.ctx, stats.session_epoch + 1, (const uint8_t *)probeRequest,
                                  strlen(probeRequest), probeOut, sizeof(probeOut)) == 0 &&
          gProbeCalls == probesBefore + 1, "control probe rejects a stale epoch");
    CHECK(callbacks.control_probe(callbacks.ctx, stats.session_epoch, (const uint8_t *)probeRequest,
                                  strlen(probeRequest), probeOut, 4) == 0, "control probe never truncates");

    NSDictionary *syncResp = SendAppMessageSync(provider, @{DingoIPCCommandKey: DingoIPCCommandSync});
    CHECK([syncResp[DingoIPCFieldOK] boolValue] && [syncResp[DingoIPCFieldRevision] longLongValue] == 5 &&
          gCtrlSyncCalls == 1 && gCtrlStringFrees == 3,
          "sync IPC calls the structured control API and frees status results");

    // Stop MUST stop Rust control BEFORE stopping engine so final get_stats sees running engine.
    StopProviderSync(provider);
    CHECK(gCtrlStopCalls == 1 && gEngineStops >= 1 && WaitUntil(2, ^BOOL { return gCtrlDestroyCalls == 1; }),
          "control & engine stopped after sync released its handle");
    CHECK(gCtrlStopSawEngineRunning && gCtrlStopGotStats && gCtrlStopStats.uploaded == 1234,
          "control stopped before engine teardown so final aggregate stats were readable");

    [[NSFileManager defaultManager] removeItemAtPath:base error:nil];
}

static void TestSettingsOnDemandPrepareStartConfig(void) {
    InstallNEProviderTestInitBypass();
    ResetMockEngineFFI();
    ResetMockControlFFI();

    NSString *base = [NSTemporaryDirectory() stringByAppendingPathComponent:
                      [NSString stringWithFormat:@"dingo-ios-test2-%u", arc4random()]];
    NSString *homeDir = [base stringByAppendingPathComponent:@"home"];
    NSString *groupDir = [base stringByAppendingPathComponent:@"group"];
    [[NSFileManager defaultManager] createDirectoryAtPath:groupDir withIntermediateDirectories:YES attributes:nil error:nil];

    TestIOSPacketTunnelProvider *provider = [[TestIOSPacketTunnelProvider alloc] initWithHomeDir:homeDir groupDir:groupDir];

    // Case A: prepare_start_config returns error.
    gMockPrepareError = "Signed configuration signature invalid";
    NSError *errA = StartProviderSync(provider, nil);
    // ARC can release the local control handle after calling completion.
    CHECK(errA != nil && errA.code == 3003 && gCtrlPrepareCalls == 1 &&
          gCtrlStartConfigFrees == 1 && WaitUntil(2, ^BOOL { return gCtrlDestroyCalls == 1; }) && gEngineStarts == 0,
          "Settings start rejects invalid signed config cleanly (code=%ld)", (long)errA.code);

    // Case B: prepare_start_config returns already-expired config.
    ResetMockEngineFFI();
    ResetMockControlFFI();
    gMockPrepareYAML = "proxies:\n  - name: p1\n    type: direct\nrules:\n  - MATCH,p1\n";
    gMockPrepareRev = 9;
    gMockPrepareExp = 1000;
    NSError *errB = StartProviderSync(provider, nil);
    CHECK(errB != nil && errB.code == 3010 && gEngineStarts == 0 &&
          WaitUntil(2, ^BOOL { return gCtrlDestroyCalls == 1; }),
          "Settings start rejects expired config before starting engine");

    // Case C: prepare_start_config returns valid config.
    ResetMockEngineFFI();
    ResetMockControlFFI();
    int64_t futureExp = (int64_t)time(NULL) + 7200;
    gMockPrepareYAML = "proxies:\n  - name: p1\n    type: direct\nrules:\n  - MATCH,p1\n";
    gMockPrepareRev = 11;
    gMockPrepareExp = (uint64_t)futureExp;
    gMockPrepareDiag = true; // Must still stay disabled on iOS!
    NSError *errC = StartProviderSync(provider, nil);
    CHECK(errC == nil && gCtrlPrepareCalls == 1 && gCtrlStartConfigFrees == 1 &&
          gCtrlStartCalls == 1 && gCtrlStartRev == 11 && gCtrlStartExp == (uint64_t)futureExp &&
          gDiagEnabledTrueCalls == 0,
          "Settings start succeeds with verified Rust config and IPC diagnostics forced OFF");

    StopProviderSync(provider);
    [[NSFileManager defaultManager] removeItemAtPath:base error:nil];
}

static void TestControlReloadIPv6RenewAndTerminate(void) {
    InstallNEProviderTestInitBypass();
    ResetMockEngineFFI();
    ResetMockControlFFI();

    NSString *base = [NSTemporaryDirectory() stringByAppendingPathComponent:
                      [NSString stringWithFormat:@"dingo-ios-test3-%u", arc4random()]];
    NSString *homeDir = [base stringByAppendingPathComponent:@"home"];
    NSString *groupDir = [base stringByAppendingPathComponent:@"group"];
    [[NSFileManager defaultManager] createDirectoryAtPath:groupDir withIntermediateDirectories:YES attributes:nil error:nil];

    TestIOSPacketTunnelProvider *provider = [[TestIOSPacketTunnelProvider alloc] initWithHomeDir:homeDir groupDir:groupDir];
    int64_t futureExp = (int64_t)time(NULL) + 3600;
    NSString *yamlV1 = @"proxies:\n  - name: p1\n    type: direct\nrules:\n  - MATCH,p1\n";

    CHECK(StartProviderSync(provider, @{
        DingoTunnelOptionYAMLKey: yamlV1,
        DingoTunnelOptionRevisionKey: @1,
        DingoTunnelOptionExpiresAtKey: @(futureExp),
    }) == nil, "start succeeded");
    CHECK(gLastControl != NULL, "control active");

    // 1. Live reload via Rust callback turning IPv6 ON: tun2socks IPv6 stays 0 during OS update, then 1.
    const char *yamlV2 = "ipv6: true\nproxies:\n  - name: p1\n    type: direct\nrules:\n  - MATCH,p1\n";
    char errBuf[256] = {0};
    int32_t rc = gLastControl->callbacks.on_reload_config(
        gLastControl->callbacks.ctx,
        yamlV2,
        12,
        (uint64_t)(futureExp + 1800),
        true, // diagnostics=true must be ignored on iOS
        errBuf,
        sizeof(errBuf));
    CHECK(rc == 0, "on_reload_config succeeded (err=%s)", errBuf);
    CHECK(provider.ipv6FlagWhenSettingsApplied == 0 && gIpv6Flag == 1,
          "IPv6 enabled on engine only AFTER OS settings updated (%d -> %d)",
          provider.ipv6FlagWhenSettingsApplied, gIpv6Flag);
    CHECK(provider.reasserting == NO && provider.reassertingHistory.count >= 2 &&
          [provider.reassertingHistory[0] boolValue] == YES &&
          [provider.reassertingHistory.lastObject boolValue] == NO,
          "reasserting toggled YES then NO around live reload");
    CHECK(gDiagEnabledTrueCalls == 0, "IPC diagnostics stayed OFF after reload");
    CHECK(![[NSFileManager defaultManager] fileExistsAtPath:[homeDir stringByAppendingPathComponent:@"effective-config.yaml"]],
          "effective-config.yaml unlinked after reload");

    // 2. Expiry renewal matches revision only.
    bool wrongRev = gLastControl->callbacks.on_renew_expiry(gLastControl->callbacks.ctx, 99, (uint64_t)(futureExp + 5000));
    bool rightRev = gLastControl->callbacks.on_renew_expiry(gLastControl->callbacks.ctx, 12, (uint64_t)(futureExp + 5000));
    CHECK(!wrongRev && rightRev, "on_renew_expiry enforces matching revision");

    // 3. Session revocation callback stops engine, cleans control, cancels tunnel with code 3011.
    gLastControl->callbacks.on_terminate_tunnel(gLastControl->callbacks.ctx, 1, "Session revoked by admin");
    BOOL cancelled = WaitUntil(3.0, ^BOOL { return provider.cancelCount == 1 && gCtrlDestroyCalls == 1; });
    CHECK(cancelled && provider.lastCancelError.code == 3011 &&
          [provider.lastCancelError.localizedDescription isEqualToString:@"Session revoked by admin"] &&
          gEngineRunning == 0,
          "on_terminate_tunnel(revoked) stopped engine, destroyed control, and cancelled tunnel with code 3011");

    [[NSFileManager defaultManager] removeItemAtPath:base error:nil];
}

static void TestPathChangesRecoveryWakeAndMemoryPressure(void) {
    InstallNEProviderTestInitBypass();
    ResetMockEngineFFI();
    ResetMockControlFFI();

    NSString *base = [NSTemporaryDirectory() stringByAppendingPathComponent:
                      [NSString stringWithFormat:@"dingo-ios-test4-%u", arc4random()]];
    NSString *homeDir = [base stringByAppendingPathComponent:@"home"];
    NSString *groupDir = [base stringByAppendingPathComponent:@"group"];
    [[NSFileManager defaultManager] createDirectoryAtPath:groupDir withIntermediateDirectories:YES attributes:nil error:nil];

    TestIOSPacketTunnelProvider *provider = [[TestIOSPacketTunnelProvider alloc] initWithHomeDir:homeDir groupDir:groupDir];
    provider.mockDefaultPath = [[FakeNWPath alloc] initWithStatus:NWPathStatusSatisfied pathID:@"wifi-1"];
    int64_t futureExp = (int64_t)time(NULL) + 3600;
    NSString *yamlV1 = @"proxies:\n  - name: p1\n    type: direct\nrules:\n  - MATCH,p1\n";

    CHECK(StartProviderSync(provider, @{
        DingoTunnelOptionYAMLKey: yamlV1,
        DingoTunnelOptionRevisionKey: @2,
        DingoTunnelOptionExpiresAtKey: @(futureExp),
    }) == nil, "start succeeded");

    [provider simulateNetworkKind:MEOW_NETWORK_KIND_WIFI_ETHERNET];
    // 1. Underlying path unsatisfied -> reasserting=YES, network kind NONE, state=connecting.
    FakeNWPath *offlinePath = [[FakeNWPath alloc] initWithStatus:NWPathStatusUnsatisfied pathID:@"none"];
    provider.mockDefaultPath = offlinePath;
    [provider handleDefaultPathChange:(NWPath *)offlinePath];
    CHECK(WaitUntil(2.0, ^BOOL { return provider.reasserting == YES && gLastNetworkKind == MEOW_NETWORK_KIND_NONE; }),
          "unsatisfied path sets reasserting=YES and network kind NONE");

    DingoTunnelEngineStats stats;
    memset(&stats, 0, sizeof(stats));
    CHECK(gLastControl->callbacks.get_stats(gLastControl->callbacks.ctx, &stats) && stats.state == 1,
          "get_stats reflects reasserting as connecting (state=1)");
    NSDictionary *reassertSnap = SendAppMessageSync(provider, @{
        DingoIPCCommandKey: DingoIPCCommandStatus,
        DingoIPCFieldCollect: @NO,
    });
    CHECK([reassertSnap[DingoIPCFieldState] isEqualToString:DingoStateConnecting],
          "status IPC reflects reasserting as connecting");

    // 2. A brief outage and one lost probe on the same interface.
    int startsBefore = gEngineStarts;
    [provider simulateNetworkKind:MEOW_NETWORK_KIND_NONE];
    [provider simulateNetworkKind:MEOW_NETWORK_KIND_WIFI_ETHERNET];
    gProbeTimeouts = 1;
    provider.mockDefaultPath = [[FakeNWPath alloc] initWithStatus:NWPathStatusSatisfied pathID:@"wifi-1"];
    [provider handleDefaultPathChange:(NWPath *)provider.mockDefaultPath];
    CHECK(WaitUntil(2.0, ^BOOL { return provider.reasserting == NO && gCtrlWakeCalls == 1; }),
          "restored path clears reasserting and notifies control wake");
    CHECK(gCloseTCPCalls == 0 && gHealthProbeCalls == 2 && gEngineStarts == startsBefore,
          "one timeout on recovery preserves flows and engine");

    // 3. Satisfied KVO metadata change, followed by both observers reporting one handoff.
    FakeNWPath *wifi2Path = [[FakeNWPath alloc] initWithStatus:NWPathStatusSatisfied pathID:@"wifi-2"];
    provider.mockDefaultPath = wifi2Path;
    [provider handleDefaultPathChange:(NWPath *)wifi2Path];
    CHECK(WaitUntil(2.0, ^BOOL { return gCtrlWakeCalls == 2; }), "metadata change checked");
    CHECK(!provider.reasserting && gCloseTCPCalls == 0 && gEngineStarts == startsBefore,
          "satisfied path change alone preserves connections");
    [provider simulateNetworkKind:MEOW_NETWORK_KIND_CELLULAR];
    [provider simulateNetworkKind:MEOW_NETWORK_KIND_CELLULAR];
    FakeNWPath *cellPath = [[FakeNWPath alloc] initWithStatus:NWPathStatusSatisfied pathID:@"cell-1"];
    [provider handleDefaultPathChange:(NWPath *)cellPath];
    CHECK(WaitUntil(2.0, ^BOOL { return gCtrlWakeCalls == 4; }) && gCloseTCPCalls == 1,
          "one confirmed handoff sheds stale connections exactly once");

    int probesBefore = gHealthProbeCalls;
    gProbeTimeouts = 2;
    [provider handleDefaultPathChange:(NWPath *)wifi2Path];
    CHECK(WaitUntil(3.0, ^BOOL { return gCtrlWakeCalls == 5 && gEngineStarts == startsBefore + 1 && !provider.reasserting; }),
          "failed health probe on path change triggered recovery restart and cleared reasserting");
    CHECK(provider.cancelCount == 0 && gCtrlWakeCalls == 5 && gHealthProbeCalls == probesBefore + 2,
          "two timeouts trigger one recovery without cancelling");

    // 4. Sleep / Wake lifecycle.
    gHealthProbeRC = 0;
    dispatch_semaphore_t sleepSem = dispatch_semaphore_create(0);
    [provider sleepWithCompletionHandler:^{
        dispatch_semaphore_signal(sleepSem);
    }];
    CHECK(dispatch_semaphore_wait(sleepSem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC))) == 0,
          "sleep completion fired");
    CHECK(gEngineRunning == 1, "engine preserved across sleep");
    [provider wake];
    CHECK(WaitUntil(2.0, ^BOOL { return gCtrlWakeCalls == 6; }),
          "wake notified control plane and checked data path");

    // A path loss during a failing probe invalidates the result before recovery.
    int startsAfterRecovery = gEngineStarts;
    gHealthProbeRC = -1;
    gDuringProbe = ^{
        [provider handleDefaultPathChange:(NWPath *)offlinePath];
    };
    [provider handleDefaultPathChange:(NWPath *)cellPath];
    CHECK(WaitUntil(2, ^BOOL { return provider.reasserting && gLastNetworkKind == MEOW_NETWORK_KIND_NONE; }),
          "path loss won over stale probe");
    gDuringProbe = nil;
    gHealthProbeRC = 0;
    [provider handleDefaultPathChange:(NWPath *)cellPath];
    CHECK(WaitUntil(2, ^BOOL { return gCtrlWakeCalls == 7; }) && gEngineStarts == startsAfterRecovery,
          "stale probe did not restart engine");

    // 5. Memory pressure shedding threshold on DingoTunnelEngine directly.
    DingoTunnelEngine *eng = [[DingoTunnelEngine alloc] initWithPacketFlow:provider.packetFlow
                                                             homeDirectory:homeDir
                                                              controlQueue:dispatch_get_global_queue(QOS_CLASS_UTILITY, 0)];
    eng.mobileMode = YES;
    CHECK([eng startWithYAML:yamlV1 revision:3 ipv6Enabled:NO diagnosticsEnabled:NO expiresAt:futureExp error:nil],
          "standalone mobile engine started");
    int closesBefore = gCloseTCPCalls;
    gActiveTcpConns = 10;
    [eng handleMemoryPressureCritical:YES];
    CHECK(gCloseTCPCalls == closesBefore, "critical pressure below threshold does not abort flows");
    gActiveTcpConns = 120;
    [eng handleMemoryPressureCritical:NO];
    CHECK(gCloseTCPCalls == closesBefore, "non-critical warn pressure does not abort flows");
    [eng handleMemoryPressureCritical:YES];
    CHECK(gCloseTCPCalls == closesBefore + 1, "critical pressure above threshold sheds TCP flows");
    [eng stop];

    StopProviderSync(provider);
    [[NSFileManager defaultManager] removeItemAtPath:base error:nil];
}

static void TestValidateReloadRollbackAndConcurrentSyncStop(void) {
    InstallNEProviderTestInitBypass();
    ResetMockEngineFFI();
    ResetMockControlFFI();

    NSString *base = [NSTemporaryDirectory() stringByAppendingPathComponent:
                      [NSString stringWithFormat:@"dingo-ios-test5-%u", arc4random()]];
    NSString *homeDir = [base stringByAppendingPathComponent:@"home"];
    NSString *groupDir = [base stringByAppendingPathComponent:@"group"];
    [[NSFileManager defaultManager] createDirectoryAtPath:groupDir withIntermediateDirectories:YES attributes:nil error:nil];

    TestIOSPacketTunnelProvider *provider = [[TestIOSPacketTunnelProvider alloc] initWithHomeDir:homeDir groupDir:groupDir];
    int64_t futureExp = (int64_t)time(NULL) + 3600;
    NSString *yamlV1 = @"proxies:\n  - name: p1\n    type: direct\nrules:\n  - MATCH,p1\n";

    // Validate IPC
    NSDictionary *valOK = SendAppMessageSync(provider, @{DingoIPCCommandKey: DingoIPCCommandValidate, DingoIPCFieldYAML: yamlV1});
    NSDictionary *valBad = SendAppMessageSync(provider, @{DingoIPCCommandKey: DingoIPCCommandValidate, DingoIPCFieldYAML: @"broken"});
    CHECK([valOK[DingoIPCFieldOK] boolValue] && ![valBad[DingoIPCFieldOK] boolValue], "validate IPC checks YAML");

    CHECK(StartProviderSync(provider, @{
        DingoTunnelOptionYAMLKey: yamlV1,
        DingoTunnelOptionRevisionKey: @7,
        DingoTunnelOptionExpiresAtKey: @(futureExp),
    }) == nil, "start succeeded");

    // Failed reload rolls back cleanly and keeps tunnel connected at revision 7.
    NSString *yamlBadReload = @"# FAIL_START\nproxies:\n  - name: p2\n    type: direct\nrules:\n  - MATCH,p2\n";
    NSDictionary *reloadFail = SendAppMessageSync(provider, @{
        DingoIPCCommandKey: DingoIPCCommandReload,
        DingoIPCFieldYAML: yamlBadReload,
        DingoIPCFieldRevision: @8,
        DingoIPCFieldExpiresAt: @(futureExp),
    });
    CHECK(![reloadFail[DingoIPCFieldOK] boolValue] &&
          [reloadFail[DingoIPCFieldState] isEqualToString:DingoStateConnected] &&
          [reloadFail[DingoIPCFieldRevision] longLongValue] == 7 &&
          provider.reasserting == NO,
          "failed reload rolled back to revision 7 and stayed connected");

    // Concurrent sync_now + stopTunnelWithReason: must not deadlock or UAF the control handle!
    gSyncEnteredSem = dispatch_semaphore_create(0);
    gSyncReleaseSem = dispatch_semaphore_create(0);

    NSData *syncReq = [NSJSONSerialization dataWithJSONObject:@{DingoIPCCommandKey: DingoIPCCommandSync} options:0 error:nil];
    dispatch_semaphore_t syncDoneSem = dispatch_semaphore_create(0);
    __block NSDictionary *syncReply = nil;
    [provider handleAppMessage:syncReq completionHandler:^(NSData *respData) {
        if (respData) {
            syncReply = [NSJSONSerialization JSONObjectWithData:respData options:0 error:nil];
        }
        dispatch_semaphore_signal(syncDoneSem);
    }];

    // Wait until sync_now is actively running on _syncQueue.
    CHECK(dispatch_semaphore_wait(gSyncEnteredSem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC))) == 0,
          "sync_now entered");

    // Stop the tunnel while sync_now is still in flight.
    StopProviderSync(provider);
    CHECK(gCtrlStopCalls == 1 && gCtrlDestroyCalls == 0 && !gDestroyedWhileSyncActive,
          "control stopped promptly without destroying handle while sync_now is in flight");

    // Now let sync_now complete and verify handle is destroyed cleanly right after.
    dispatch_semaphore_signal(gSyncReleaseSem);
    CHECK(dispatch_semaphore_wait(syncDoneSem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC))) == 0,
          "in-flight sync completed");
    CHECK([syncReply[DingoIPCFieldOK] boolValue], "in-flight sync saw valid live handle");
    CHECK(WaitUntil(2.0, ^BOOL { return gCtrlDestroyCalls == 1; }) && !gDestroyedWhileSyncActive,
          "control handle destroyed cleanly after sync_now released its reference (no UAF)");

    [[NSFileManager defaultManager] removeItemAtPath:base error:nil];
}

static void WriteSharedSessionEpochFile(NSString *groupDir, uint64_t epoch) {
    NSString *runtimeDir = [groupDir stringByAppendingPathComponent:@"runtime"];
    [[NSFileManager defaultManager] createDirectoryAtPath:runtimeDir
                              withIntermediateDirectories:YES
                                               attributes:nil
                                                    error:nil];
    NSString *path = [runtimeDir stringByAppendingPathComponent:@"session-epoch.json"];
    NSString *json = [NSString stringWithFormat:
        @"{\"version\":1,\"epoch\":%llu,\"scopeFingerprint\":\"scope-test\",\"account\":\"alice@private.example\",\"signedIn\":true,\"revoked\":false,\"updatedAtMs\":1000}",
        (unsigned long long)epoch];
    [json writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
}

static void TestContractCorrelationStaleGuardAndRedactedTrace(void) {
    InstallNEProviderTestInitBypass();
    ResetMockEngineFFI();
    ResetMockControlFFI();

    NSMutableArray<NSString *> *traceLines = [NSMutableArray array];
    [DingoPacketTunnelProvider setTraceObserver:^(NSString *line, BOOL isError) {
        (void)isError;
        @synchronized (traceLines) {
            [traceLines addObject:line];
        }
    }];

    NSString *base = [NSTemporaryDirectory() stringByAppendingPathComponent:
                      [NSString stringWithFormat:@"dingo-ios-test6-%u", arc4random()]];
    NSString *homeDir = [base stringByAppendingPathComponent:@"home"];
    NSString *groupDir = [base stringByAppendingPathComponent:@"group"];
    [[NSFileManager defaultManager] createDirectoryAtPath:groupDir withIntermediateDirectories:YES attributes:nil error:nil];
    WriteSharedSessionEpochFile(groupDir, 7);

    TestIOSPacketTunnelProvider *provider = [[TestIOSPacketTunnelProvider alloc] initWithHomeDir:homeDir groupDir:groupDir];
    provider.mockServerURL = @"https://secret.example.invalid/token=TOPSECRET";
    provider.mockServerKey = @"SECRET_SERVER_KEY_BASE64";
    provider.mockDefaultPath = [[FakeNWPath alloc] initWithStatus:NWPathStatusSatisfied pathID:@"wifi-1"];

    int64_t futureExp = (int64_t)time(NULL) + 3600;
    NSString *yamlV1 = @"proxies:\n  - name: secret-node-v1\n    type: direct\nrules:\n  - MATCH,secret-node-v1\n";

    // 1. Inline start with matching requestId & sessionEpoch=7 succeeds.
    NSError *startErr = StartProviderSync(provider, @{
        DingoTunnelOptionYAMLKey: yamlV1,
        DingoTunnelOptionRevisionKey: @5,
        DingoTunnelOptionExpiresAtKey: @(futureExp),
        DingoIOSTunnelOptionRequestIDKey: @50,
        DingoIOSTunnelOptionSessionEpochKey: @7,
    });
    CHECK(startErr == nil, "start with matching epoch=7 succeeded");

    // get_stats populates shared session_epoch=7.
    DingoTunnelEngineStats stats;
    memset(&stats, 0, sizeof(stats));
    CHECK(gLastControl->callbacks.get_stats(gLastControl->callbacks.ctx, &stats) &&
          stats.session_epoch == 7,
          "get_stats reports shared session_epoch=7 (got=%llu)",
          (unsigned long long)stats.session_epoch);

    // Matching status IPC returns requestId=51, sessionEpoch=7, errorKind=null, and local flows.
    NSDictionary *statusOK = SendAppMessageSync(provider, @{
        DingoIPCCommandKey: DingoIPCCommandStatus,
        DingoIPCFieldCollect: @YES,
        DingoIOSIPCFieldRequestID: @51,
        DingoIOSIPCFieldSessionEpoch: @7,
    });
    CHECK([statusOK[DingoIPCFieldOK] boolValue] &&
          [statusOK[DingoIOSIPCFieldRequestID] unsignedLongLongValue] == 51 &&
          [statusOK[DingoIOSIPCFieldSessionEpoch] unsignedLongLongValue] == 7 &&
          statusOK[DingoIOSIPCFieldErrorKind] == [NSNull null] &&
          [(NSArray *)statusOK[DingoIPCFieldFlows] count] == 1 &&
          [(NSArray *)statusOK[DingoIPCFieldConnections] count] == 0,
          "matching status preserves requestId, sessionEpoch, errorKind=null, and local flows");

    // Steady-state unchanged status poll produces zero extra trace lines (low noise).
    NSUInteger traceBeforeSteady = traceLines.count;
    NSDictionary *statusSteady = SendAppMessageSync(provider, @{
        DingoIPCCommandKey: DingoIPCCommandStatus,
        DingoIPCFieldCollect: @NO,
        DingoIOSIPCFieldRequestID: @52,
        DingoIOSIPCFieldSessionEpoch: @7,
    });
    CHECK([statusSteady[DingoIPCFieldOK] boolValue] && traceLines.count == traceBeforeSteady,
          "steady-state status poll is low-noise (before=%lu after=%lu)",
          (unsigned long)traceBeforeSteady, (unsigned long)traceLines.count);

    // 2. Advance shared persistent session-epoch.json to epoch=8.
    WriteSharedSessionEpochFile(groupDir, 8);
    int reloadsBefore = gEngineReloads;
    int startsBefore = gEngineStarts;
    int stopsBefore = gEngineStops;
    int flowsBefore = gFlowsRecentCalls;
    int syncsBefore = gCtrlSyncCalls;

    // Stale reload (epoch=7) MUST be rejected BEFORE applying YAML or disturbing connection!
    NSString *staleYAML = @"proxies:\n  - name: stale-secret-node\n    type: direct\nrules:\n  - MATCH,stale-secret-node\n";
    NSDictionary *staleReload = SendAppMessageSync(provider, @{
        DingoIPCCommandKey: DingoIPCCommandReload,
        DingoIPCFieldYAML: staleYAML,
        DingoIPCFieldRevision: @99,
        DingoIPCFieldExpiresAt: @(futureExp + 100),
        DingoIOSIPCFieldRequestID: @53,
        DingoIOSIPCFieldSessionEpoch: @7,
    });
    CHECK(![staleReload[DingoIPCFieldOK] boolValue] &&
          [staleReload[DingoIOSIPCFieldRequestID] unsignedLongLongValue] == 53 &&
          [staleReload[DingoIOSIPCFieldSessionEpoch] unsignedLongLongValue] == 8 &&
          [staleReload[DingoIOSIPCFieldErrorKind] isEqualToString:DingoIOSErrorKindStaleSession] &&
          [staleReload[DingoIPCFieldState] isEqualToString:DingoStateConnected] &&
          [staleReload[DingoIPCFieldRevision] longLongValue] == 5 &&
          gEngineReloads == reloadsBefore && gEngineStarts == startsBefore,
          "stale reload rejected as staleSession without applying YAML or disrupting tunnel");

    // Stale status (epoch=7) MUST NOT drain local flows or renew expiry!
    NSDictionary *staleStatus = SendAppMessageSync(provider, @{
        DingoIPCCommandKey: DingoIPCCommandStatus,
        DingoIPCFieldCollect: @YES,
        DingoIPCFieldRevision: @5,
        DingoIPCFieldExpiresAt: @(futureExp + 5000),
        DingoIOSIPCFieldRequestID: @54,
        DingoIOSIPCFieldSessionEpoch: @7,
    });
    CHECK(![staleStatus[DingoIPCFieldOK] boolValue] &&
          [staleStatus[DingoIOSIPCFieldRequestID] unsignedLongLongValue] == 54 &&
          [staleStatus[DingoIOSIPCFieldSessionEpoch] unsignedLongLongValue] == 8 &&
          [staleStatus[DingoIOSIPCFieldErrorKind] isEqualToString:DingoIOSErrorKindStaleSession] &&
          [staleStatus[DingoIPCFieldState] isEqualToString:DingoStateConnected] &&
          gFlowsRecentCalls == flowsBefore,
          "stale status rejected as staleSession without draining flows");

    // Stale sync (epoch=7) MUST be rejected BEFORE invoking Rust network sync!
    NSDictionary *staleSync = SendAppMessageSync(provider, @{
        DingoIPCCommandKey: DingoIPCCommandSync,
        DingoIOSIPCFieldRequestID: @55,
        DingoIOSIPCFieldSessionEpoch: @7,
    });
    CHECK(![staleSync[DingoIPCFieldOK] boolValue] &&
          [staleSync[DingoIOSIPCFieldRequestID] unsignedLongLongValue] == 55 &&
          [staleSync[DingoIOSIPCFieldSessionEpoch] unsignedLongLongValue] == 8 &&
          [staleSync[DingoIOSIPCFieldErrorKind] isEqualToString:DingoIOSErrorKindStaleSession] &&
          gCtrlSyncCalls == syncsBefore,
          "stale sync rejected as staleSession before calling control sync");

    // Stale validate (epoch=7) rejected as staleSession.
    NSDictionary *staleVal = SendAppMessageSync(provider, @{
        DingoIPCCommandKey: DingoIPCCommandValidate,
        DingoIPCFieldYAML: yamlV1,
        DingoIOSIPCFieldRequestID: @56,
        DingoIOSIPCFieldSessionEpoch: @7,
    });
    CHECK(![staleVal[DingoIPCFieldOK] boolValue] &&
          [staleVal[DingoIOSIPCFieldErrorKind] isEqualToString:DingoIOSErrorKindStaleSession],
          "stale validate rejected as staleSession");

    // Stale startTunnelWithOptions (epoch=7) MUST NOT stop existing engine or apply YAML!
    NSError *staleStartErr = StartProviderSync(provider, @{
        DingoTunnelOptionYAMLKey: staleYAML,
        DingoTunnelOptionRevisionKey: @100,
        DingoTunnelOptionExpiresAtKey: @(futureExp),
        DingoIOSTunnelOptionRequestIDKey: @57,
        DingoIOSTunnelOptionSessionEpochKey: @7,
    });
    CHECK(staleStartErr != nil && staleStartErr.code == 3012 &&
          gEngineStops == stopsBefore && gEngineStarts == startsBefore && gEngineRunning == 1,
          "stale startTunnel rejected with code 3012 without tearing down active tunnel");

    // Invalid requestId=0 or negative sessionEpoch rejected as invalidRequest.
    NSDictionary *badReqId = SendAppMessageSync(provider, @{
        DingoIPCCommandKey: DingoIPCCommandStatus,
        DingoIOSIPCFieldRequestID: @0,
    });
    CHECK(![badReqId[DingoIPCFieldOK] boolValue] &&
          [badReqId[DingoIOSIPCFieldErrorKind] isEqualToString:DingoIOSErrorKindInvalidRequest],
          "requestId=0 rejected as invalidRequest");

    NSDictionary *badEpoch = SendAppMessageSync(provider, @{
        DingoIPCCommandKey: DingoIPCCommandStatus,
        DingoIOSIPCFieldRequestID: @58,
        DingoIOSIPCFieldSessionEpoch: @(-1),
    });
    CHECK(![badEpoch[DingoIPCFieldOK] boolValue] &&
          [badEpoch[DingoIOSIPCFieldErrorKind] isEqualToString:DingoIOSErrorKindInvalidRequest],
          "negative sessionEpoch rejected as invalidRequest");

    // 3. Fresh reload at epoch=8 succeeds and returns requestId=59, sessionEpoch=8, errorKind=null.
    NSString *yamlV2 = @"proxies:\n  - name: fresh-node-v2\n    type: direct\nrules:\n  - MATCH,fresh-node-v2\n";
    NSDictionary *freshReload = SendAppMessageSync(provider, @{
        DingoIPCCommandKey: DingoIPCCommandReload,
        DingoIPCFieldYAML: yamlV2,
        DingoIPCFieldRevision: @6,
        DingoIPCFieldExpiresAt: @(futureExp + 200),
        DingoIOSIPCFieldRequestID: @59,
        DingoIOSIPCFieldSessionEpoch: @8,
    });
    CHECK([freshReload[DingoIPCFieldOK] boolValue] &&
          [freshReload[DingoIOSIPCFieldRequestID] unsignedLongLongValue] == 59 &&
          [freshReload[DingoIOSIPCFieldSessionEpoch] unsignedLongLongValue] == 8 &&
          freshReload[DingoIOSIPCFieldErrorKind] == [NSNull null] &&
          [freshReload[DingoIPCFieldRevision] longLongValue] == 6,
          "fresh epoch=8 reload applied cleanly");

    // Legacy reload omitting requestId & sessionEpoch remains compatible.
    NSDictionary *legacyReload = SendAppMessageSync(provider, @{
        DingoIPCCommandKey: DingoIPCCommandReload,
        DingoIPCFieldYAML: yamlV2,
        DingoIPCFieldRevision: @7,
        DingoIPCFieldExpiresAt: @(futureExp + 300),
    });
    CHECK([legacyReload[DingoIPCFieldOK] boolValue] &&
          [legacyReload[DingoIOSIPCFieldRequestID] unsignedLongLongValue] > 0 &&
          [legacyReload[DingoIOSIPCFieldSessionEpoch] unsignedLongLongValue] == 8,
          "legacy reload omitting requestId/sessionEpoch remains compatible");

    // Trigger one health-probe timeout trace to verify timeout classification.
    gProbeTimeouts = 1;
    FakeNWPath *wifi2 = [[FakeNWPath alloc] initWithStatus:NWPathStatusSatisfied pathID:@"wifi-2"];
    provider.mockDefaultPath = wifi2;
    [provider handleDefaultPathChange:(NWPath *)wifi2];
    CHECK(WaitUntil(2.0, ^BOOL { return gCtrlWakeCalls == 1; }), "probe timeout recovered");

    StopProviderSync(provider);
    [DingoPacketTunnelProvider setTraceObserver:nil];

    // 4. Verify redacted provider traces contain required metadata and ZERO sensitive strings.
    BOOL sawStartTransition = NO;
    BOOL sawStaleReload = NO;
    BOOL sawHealthTimeout = NO;
    for (NSString *line in traceLines) {
        if ([line containsString:@"src=provider.start.inline"] &&
            [line containsString:@"state=connecting->connected"]) {
            sawStartTransition = YES;
        }
        if ([line containsString:@"src=provider.ipc.reload"] &&
            [line containsString:@"reqId=53"] &&
            [line containsString:@"reqEpoch=7"] &&
            [line containsString:@"curEpoch=8"] &&
            [line containsString:@"errKind=staleSession"]) {
            sawStaleReload = YES;
        }
        if ([line containsString:@"timeout=healthProbe"] &&
            [line containsString:@"errKind=network"]) {
            sawHealthTimeout = YES;
        }
        CHECK(![line containsString:@"secret-node"], "trace leaked YAML node: %s", line.UTF8String);
        CHECK(![line containsString:@"stale-secret"], "trace leaked stale YAML: %s", line.UTF8String);
        CHECK(![line containsString:@"TOPSECRET"], "trace leaked URL token: %s", line.UTF8String);
        CHECK(![line containsString:@"SECRET_SERVER_KEY"], "trace leaked server key: %s", line.UTF8String);
        CHECK(![line containsString:@"alice@private"], "trace leaked account: %s", line.UTF8String);
        CHECK(![line containsString:@"https://"], "trace leaked URL: %s", line.UTF8String);
    }
    CHECK(sawStartTransition && sawStaleReload && sawHealthTimeout,
          "provider trace captured state transition (%d), stale reload (%d), and probe timeout (%d)",
          sawStartTransition, sawStaleReload, sawHealthTimeout);

    [[NSFileManager defaultManager] removeItemAtPath:base error:nil];
}

static void TestStartFailsClosedWithoutWatchingControlPlane(void) {
    InstallNEProviderTestInitBypass();
    ResetMockEngineFFI();
    ResetMockControlFFI();

    NSString *base = [NSTemporaryDirectory() stringByAppendingPathComponent:
                      [NSString stringWithFormat:@"dingo-ios-test7-%u", arc4random()]];
    NSString *groupDir = [base stringByAppendingPathComponent:@"group"];
    [[NSFileManager defaultManager] createDirectoryAtPath:groupDir withIntermediateDirectories:YES attributes:nil error:nil];
    WriteSharedSessionEpochFile(groupDir, 7);

    TestIOSPacketTunnelProvider *provider =
        [[TestIOSPacketTunnelProvider alloc] initWithHomeDir:[base stringByAppendingPathComponent:@"home"]
                                                    groupDir:groupDir];
    provider.mockServerURL = @"https://example.invalid";
    provider.mockServerKey = @"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    provider.mockDefaultPath = [[FakeNWPath alloc] initWithStatus:NWPathStatusSatisfied pathID:@"wifi-1"];

    NSString *yaml = @"proxies:\n  - name: p1\n    type: direct\nrules:\n  - MATCH,p1\n";
    NSDictionary *options = @{
        DingoTunnelOptionYAMLKey: yaml,
        DingoTunnelOptionRevisionKey: @5,
        DingoTunnelOptionExpiresAtKey: @((int64_t)time(NULL) + 3600),
        DingoIOSTunnelOptionRequestIDKey: @60,
        DingoIOSTunnelOptionSessionEpochKey: @7,
    };

    // Even a valid inline configuration needs a live session monitor.
    gCtrlCreateFails = YES;
    NSError *creationError = StartProviderSync(provider, options);
    CHECK(creationError.code == 3020 && gCtrlCreateCalls == 1 && gCtrlStartCalls == 0 &&
          provider.networkSettingsApplyCount == 0 && gEngineStarts == 0,
          "missing control handle must fail before applying network settings or starting the engine");
    ResetMockControlFFI();

    // 1. Control plane refuses to start (e.g. signed out meanwhile): never stay up unwatched.
    gCtrlStartRC = -1;
    NSError *err = StartProviderSync(provider, options);
    CHECK(err != nil && err.code == 3020 && [err.domain isEqualToString:DingoTunnelErrorDomain],
          "failed control start fails the tunnel start (code=%ld)", (long)err.code);
    CHECK(gCtrlStartCalls == 1 && gEngineStops >= 1 &&
          WaitUntil(2, ^BOOL { return gCtrlDestroyCalls == 1; }),
          "engine stopped and control handle destroyed (stops=%d)", gEngineStops);
    NSDictionary *down = SendAppMessageSync(provider, @{
        DingoIPCCommandKey: DingoIPCCommandStatus,
        DingoIOSIPCFieldRequestID: @61,
        DingoIOSIPCFieldSessionEpoch: @7,
    });
    CHECK(![down[DingoIPCFieldState] isEqualToString:DingoStateConnected], "status is not connected after abort");

    // 2. The session changes while the engine is starting: the new epoch must not inherit the tunnel.
    ResetMockEngineFFI();
    ResetMockControlFFI();
    gCtrlStartHook = ^{ WriteSharedSessionEpochFile(groupDir, 8); };
    err = StartProviderSync(provider, options);
    CHECK(err != nil && err.code == 3012, "epoch change during startup is stale (code=%ld)", (long)err.code);
    CHECK(gEngineStops >= 1 && WaitUntil(2, ^BOOL { return gCtrlDestroyCalls == 1; }),
          "stale startup tears the tunnel down");

    // 3. A healthy start reports the epoch it runs under even after the file advances,
    //    so Rust can still attribute final counters to the retiring session.
    ResetMockEngineFFI();
    ResetMockControlFFI();
    WriteSharedSessionEpochFile(groupDir, 8);
    NSMutableDictionary *okOptions = [options mutableCopy];
    okOptions[DingoIOSTunnelOptionSessionEpochKey] = @8;
    err = StartProviderSync(provider, okOptions);
    CHECK(err == nil, "healthy start succeeds (err=%s)", err.localizedDescription.UTF8String ?: "none");
    WriteSharedSessionEpochFile(groupDir, 9);
    DingoTunnelEngineStats stats;
    memset(&stats, 0, sizeof(stats));
    CHECK(gLastControl->callbacks.get_stats(gLastControl->callbacks.ctx, &stats) && stats.session_epoch == 8,
          "get_stats keeps the start epoch (got=%llu)", (unsigned long long)stats.session_epoch);
    StopProviderSync(provider);
    [[NSFileManager defaultManager] removeItemAtPath:base error:nil];
}

static void TestPolicyConfigExpiryIPv6RollbackAndRecoveryCancel(void) {
    InstallNEProviderTestInitBypass();
    ResetMockEngineFFI();
    ResetMockControlFFI();

    NSString *base = [NSTemporaryDirectory() stringByAppendingPathComponent:
                      [NSString stringWithFormat:@"dingo-ios-test8-%u", arc4random()]];
    NSString *homeDir = [base stringByAppendingPathComponent:@"home"];
    NSString *groupDir = [base stringByAppendingPathComponent:@"group"];
    [[NSFileManager defaultManager] createDirectoryAtPath:groupDir withIntermediateDirectories:YES attributes:nil error:nil];

    TestIOSPacketTunnelProvider *provider = [[TestIOSPacketTunnelProvider alloc] initWithHomeDir:homeDir groupDir:groupDir];
    provider.mockDefaultPath = [[FakeNWPath alloc] initWithStatus:NWPathStatusSatisfied pathID:@"wifi-1"];
    int64_t futureExp = (int64_t)time(NULL) + 3600;
    NSString *yamlV4 = @"proxies:\n  - name: p1\n    type: direct\nrules:\n  - MATCH,p1\n";
    NSString *yamlV6 = @"ipv6: true\nproxies:\n  - name: p1\n    type: direct\nrules:\n  - MATCH,p1\n";

    // 1. Start routes through policy plan_start_config.
    CHECK(StartProviderSync(provider, @{
        DingoTunnelOptionYAMLKey: yamlV4,
        DingoTunnelOptionRevisionKey: @1,
        DingoTunnelOptionExpiresAtKey: @(futureExp),
    }) == nil, "start succeeded");

    // 2. Expired reload rejected by policy via IPC and control callback.
    NSDictionary *expReload = SendAppMessageSync(provider, @{
        DingoIPCCommandKey: DingoIPCCommandReload,
        DingoIPCFieldYAML: yamlV6,
        DingoIPCFieldRevision: @2,
        DingoIPCFieldExpiresAt: @1000,
    });
    CHECK(![expReload[DingoIPCFieldOK] boolValue] &&
          [expReload[DingoIOSIPCFieldErrorKind] isEqualToString:DingoIOSErrorKindExpired],
          "expired IPC reload rejected via policy");
    char errBuf[256] = {0};
    int32_t expRC = gLastControl->callbacks.on_reload_config(
        gLastControl->callbacks.ctx, yamlV6.UTF8String, 2, 1000, false, errBuf, sizeof(errBuf));
    CHECK(expRC != 0 && gIpv6Flag == 0, "expired control reload rejected without touching IPv6");

    // 3. OS network settings failure when enabling IPv6 keeps engine IPv6 OFF and tunnel connected.
    provider.nextNetworkSettingsError = [NSError errorWithDomain:@"TestNet" code:42 userInfo:nil];
    int32_t v6FailRC = gLastControl->callbacks.on_reload_config(
        gLastControl->callbacks.ctx, yamlV6.UTF8String, 3, (uint64_t)futureExp, false, errBuf, sizeof(errBuf));
    CHECK(v6FailRC == 0 && provider.ipv6FlagWhenSettingsApplied == 0 && gIpv6Flag == 0 &&
          !provider.reasserting && provider.cancelCount == 0,
          "failed IPv6 OS settings update kept engine IPv6 off and tunnel healthy");

    // 4. Subsequent IPv6 ON succeeds, then IPv6 ON -> OFF disables engine IPv6 BEFORE OS settings update.
    int32_t v6OnRC = gLastControl->callbacks.on_reload_config(
        gLastControl->callbacks.ctx, yamlV6.UTF8String, 4, (uint64_t)futureExp, false, errBuf, sizeof(errBuf));
    CHECK(v6OnRC == 0 && provider.ipv6FlagWhenSettingsApplied == 0 && gIpv6Flag == 1,
          "IPv6 ON enables engine IPv6 only after OS settings succeed");
    int32_t v6OffRC = gLastControl->callbacks.on_reload_config(
        gLastControl->callbacks.ctx, yamlV4.UTF8String, 5, (uint64_t)futureExp, false, errBuf, sizeof(errBuf));
    CHECK(v6OffRC == 0 && provider.ipv6FlagWhenSettingsApplied == 0 && gIpv6Flag == 0,
          "IPv6 OFF disables engine IPv6 before OS settings update");

    // A failed restart must propagate the engine start error through cancellation.
    gHealthProbeRC = -1;
    gFailNextEngineStart = YES;
    FakeNWPath *wifi2 = [[FakeNWPath alloc] initWithStatus:NWPathStatusSatisfied pathID:@"wifi-2"];
    provider.mockDefaultPath = wifi2;
    [provider handleDefaultPathChange:(NWPath *)wifi2];
    CHECK(WaitUntil(3.0, ^BOOL { return provider.cancelCount == 1 && gCtrlDestroyCalls == 1; }),
          "failed recovery restart cancelled tunnel and cleaned up control");
    CHECK(provider.lastCancelError.code == 2040 &&
          gEngineRunning == 0 && !provider.reasserting,
          "recovery failure routed through policy and tore down cleanly");

    [[NSFileManager defaultManager] removeItemAtPath:base error:nil];
}

int main(void) {
    @autoreleasepool {
        RUN_TEST(TestMobilePacketBurstsAndBackpressure);
        RUN_TEST(TestInlineStartLocalFlowsPrivacyAndStopOrder);
        RUN_TEST(TestSettingsOnDemandPrepareStartConfig);
        RUN_TEST(TestControlReloadIPv6RenewAndTerminate);
        RUN_TEST(TestPathChangesRecoveryWakeAndMemoryPressure);
        RUN_TEST(TestValidateReloadRollbackAndConcurrentSyncStop);
        RUN_TEST(TestContractCorrelationStaleGuardAndRedactedTrace);
        RUN_TEST(TestStartFailsClosedWithoutWatchingControlPlane);
        RUN_TEST(TestPolicyConfigExpiryIPv6RollbackAndRecoveryCancel);
        printf("DingoIOSProviderTests: %d run, %d failed\n", gTestsRun, gTestsFailed);
        return gTestsFailed == 0 ? 0 : 1;
    }
}
