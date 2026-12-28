#import <Foundation/Foundation.h>
#import <NetworkExtension/NetworkExtension.h>
#import <objc/runtime.h>
#import <stdatomic.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <time.h>
#import <unistd.h>

#import "../DingoIPC.h"
#import "../TunnelExtension/DingoEngineFFI.h"
#import "../TunnelExtension/DingoPacketTunnelProvider.h"
#import "../TunnelExtension/DingoPacketWriter.h"
#import "../TunnelExtension/DingoTunnelEngine.h"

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

#pragma mark - Mock Engine FFI

static char gHomeDir[1024] = {0};
static char gLastError[512] = {0};
static int gEngineRunning = 0;
static int gEngineStarts = 0;
static int gEngineStops = 0;
static int gEngineReloads = 0;
static int gIpv6Flag = 0;
static int gDiagEnabled = 0;
static int gDiagEnableCalls = 0;
static int gDiagRecentCalls = 0;
static int gFlowsRecentCalls = 0;
static int gStringFrees = 0;
static char gDiagJSON[2048] = "{\"connections\":[]}";
static char gFlowsJSON[2048] = "{\"activeTcp\":0,\"flows\":[],\"partial\":false}";

static void ResetMockFFI(void) {
    gHomeDir[0] = '\0';
    gLastError[0] = '\0';
    gEngineRunning = 0;
    gEngineStarts = 0;
    gEngineStops = 0;
    gEngineReloads = 0;
    gIpv6Flag = 0;
    gDiagEnabled = 0;
    gDiagEnableCalls = 0;
    gDiagRecentCalls = 0;
    gFlowsRecentCalls = 0;
    gStringFrees = 0;
    snprintf(gDiagJSON, sizeof(gDiagJSON), "{\"connections\":[]}");
    snprintf(gFlowsJSON, sizeof(gFlowsJSON), "{\"activeTcp\":0,\"flows\":[],\"partial\":false}");
}

void meow_core_init(void) {}
void meow_core_log(int level, const char *msg) { (void)level; (void)msg; }
void meow_core_set_home_dir(const char *dir) {
    if (dir) snprintf(gHomeDir, sizeof(gHomeDir), "%s", dir);
}
const char *meow_core_last_error(void) { return gLastError; }
void meow_string_free(char *s) { if (s) { gStringFrees++; free(s); } }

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
    gDiagEnabled = enabled ? 1 : 0;
}

char *dingo_recent_diagnostics(void) {
    gDiagRecentCalls++;
    return strdup(gDiagEnabled ? gDiagJSON : "{\"connections\":[]}");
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
    if (strstr(content, "FAIL_START") != NULL) {
        snprintf(gLastError, sizeof(gLastError), "simulated runtime start failure");
        return -1;
    }
    gEngineStarts++;
    gEngineRunning = 1;
    return 0;
}

void meow_engine_stop(void) { gEngineStops++; gEngineRunning = 0; }
int meow_engine_is_running(void) { return gEngineRunning; }
int meow_engine_reload(const char *config_path) { (void)config_path; gEngineReloads++; gDiagEnabled = 0; return 0; }
void meow_engine_traffic(int64_t *u, int64_t *d) { if (u) *u = 123; if (d) *d = 456; }
int meow_engine_set_network_kind(int kind) { (void)kind; return 0; }
void meow_traffic_set_time_zone(int32_t o, int64_t n, int32_t no) { (void)o; (void)n; (void)no; }
int meow_tun_set_block_http3(int e) { (void)e; return 0; }
int meow_tun_set_ipv6_enabled(int e) { gIpv6Flag = e; return 0; }
int64_t meow_active_tcp_conns(void) { return 0; }
int meow_tun_close_all_tcp_flows(void) { return 0; }
int meow_tun_set_tcp_first_payload_wait_ms(int ms) { (void)ms; return 0; }
int meow_tun_set_udp_first_reply_deadline_ms(int ms) { (void)ms; return 0; }
int meow_tun_set_tcp_idle_ttl_ms(int ms) { (void)ms; return 0; }
int meow_tun_start(void *ctx, MeowWritePacket cb) { (void)ctx; (void)cb; return 0; }
int meow_tun_ingest(const uint8_t *d, uintptr_t l) { (void)d; (void)l; return 0; }
void meow_tun_stop_blocking(void) {}
int meow_tun_health_probe(const char *s, const char *d, int t) { (void)s; (void)d; (void)t; return 0; }

#pragma mark - Mock PacketFlow & Provider Subclass

@interface MockProviderPacketFlow : NSObject <DingoPacketFlow>
@end
@implementation MockProviderPacketFlow
- (void)readPacketsWithCompletionHandler:(void (^)(NSArray<NSData *> *, NSArray<NSNumber *> *))h { (void)h; }
- (BOOL)writePackets:(NSArray<NSData *> *)p withProtocols:(NSArray<NSNumber *> *)pr { (void)p; (void)pr; return YES; }
@end

@interface DingoPacketTunnelProvider (Testing)
- (nullable NSString *)engineHomeDirectory;
@end

@interface TestPacketTunnelProvider : DingoPacketTunnelProvider
@property (nonatomic, strong) MockProviderPacketFlow *mockFlow;
@property (nonatomic, strong) NETunnelProviderProtocol *mockProtocol;
@property (nonatomic, copy) NSString *mockHomeDir;
@property (nonatomic, assign) BOOL failNextNetworkSettings;
@property (nonatomic, assign) int networkSettingsApplyCount;
@property (nonatomic, strong, nullable) NEPacketTunnelNetworkSettings *lastAppliedSettings;
@property (nonatomic, assign) int ipv6FlagWhenSettingsApplied;
@property (nonatomic, assign) int cancelCount;
@property (nonatomic, strong, nullable) NSError *lastCancelError;
@end

@implementation TestPacketTunnelProvider
- (instancetype)initWithHomeDir:(NSString *)homeDir {
    self = [super init];
    if (self) {
        _mockFlow = [[MockProviderPacketFlow alloc] init];
        _mockProtocol = [[NETunnelProviderProtocol alloc] init];
        _mockProtocol.serverAddress = @"192.0.2.1";
        _mockHomeDir = [homeDir copy];
    }
    return self;
}

- (NEPacketTunnelFlow *)packetFlow {
    return (NEPacketTunnelFlow *)self.mockFlow;
}

- (NEVPNProtocol *)protocolConfiguration {
    return self.mockProtocol;
}

- (nullable NSString *)engineHomeDirectory {
    return self.mockHomeDir;
}

- (void)setTunnelNetworkSettings:(nullable NETunnelNetworkSettings *)tunnelNetworkSettings
               completionHandler:(nullable void (^)(NSError *_Nullable error))completionHandler {
    @synchronized (self) {
        self.networkSettingsApplyCount++;
        self.ipv6FlagWhenSettingsApplied = gIpv6Flag;
        if (self.failNextNetworkSettings) {
            self.failNextNetworkSettings = NO;
            NSError *err = [NSError errorWithDomain:@"test" code:1 userInfo:@{NSLocalizedDescriptionKey: @"settings failed"}];
            if (completionHandler) completionHandler(err);
            return;
        }
        self.lastAppliedSettings = (NEPacketTunnelNetworkSettings *)tunnelNetworkSettings;
    }
    if (completionHandler) completionHandler(nil);
}

- (void)cancelTunnelWithError:(nullable NSError *)error {
    @synchronized (self) {
        self.cancelCount++;
        self.lastCancelError = error;
    }
}
@end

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

static void TestProviderDiagnosticsIPv6ReloadAndExpiry(void) {
    InstallNEProviderTestInitBypass();
    ResetMockFFI();
    NSString *tmpHome = [NSTemporaryDirectory() stringByAppendingPathComponent:
                         [NSString stringWithFormat:@"dingo-provider-test-%u", arc4random()]];
    TestPacketTunnelProvider *provider = [[TestPacketTunnelProvider alloc] initWithHomeDir:tmpHome];
    CHECK(provider != nil, "provider instantiated for unit test");

    NSString *yamlV1 = @"proxies:\n  - name: p1\n    type: direct\nrules:\n  - MATCH,p1\n";
    NSString *yamlV2IPv6 = @"ipv6: true\nproxies:\n  - name: p1\n    type: direct\nrules:\n  - MATCH,p1\n";
    NSString *yamlFail = @"# FAIL_START\nproxies:\n  - name: p2\n    type: direct\nrules:\n  - MATCH,p2\n";

    // 0. Status before start (nil engine) returns disconnected with empty flows/connections
    NSDictionary *pre = SendAppMessageSync(provider, DingoIPCStatusCommand(NO, nil, 0, 0));
    CHECK([pre[DingoIPCFieldOK] boolValue] && [pre[DingoIPCFieldActiveTcp] longLongValue] == 0 &&
          [pre[DingoIPCFieldFlows] isEqualToArray:@[]] && [pre[DingoIPCFieldPartial] boolValue] == NO,
          "nil-engine status includes zeroed flow fields");

    // 1. Start with already-expired expiresAt rejected before touching network settings
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block NSError *startErr = nil;
    [provider startTunnelWithOptions:@{
        DingoTunnelOptionYAMLKey: yamlV1,
        DingoTunnelOptionRevisionKey: @1,
        DingoTunnelOptionDiagnosticsKey: @NO,
        DingoTunnelOptionExpiresAtKey: @1000,
    } completionHandler:^(NSError *err) {
        startErr = err;
        dispatch_semaphore_signal(sem);
    }];
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)));
    CHECK(startErr != nil && provider.networkSettingsApplyCount == 0, "expired start rejected early");

    // 2. Clean start with diagnostics=NO and future expiresAt
    int64_t exp1 = (int64_t)time(NULL) + 60;
    startErr = nil;
    [provider startTunnelWithOptions:@{
        DingoTunnelOptionYAMLKey: yamlV1,
        DingoTunnelOptionRevisionKey: @1,
        DingoTunnelOptionDiagnosticsKey: @NO,
        DingoTunnelOptionExpiresAtKey: @(exp1),
        DingoTunnelOptionResourceSourceKey:
            @{@"source": @"dingo", @"serverUrl": @"https://dingo.test", @"token": @"tok-1"},
    } completionHandler:^(NSError *err) {
        startErr = err;
        dispatch_semaphore_signal(sem);
    }];
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)));
    CHECK(startErr == nil, "start succeeded");
    CHECK(strcmp(gResourceSource, "dingo|https://dingo.test|tok-1") == 0, "resource source set at start");
    NSMutableDictionary *sourceCmd = DingoIPCStatusCommand(NO, @NO, 0, 0);
    sourceCmd[DingoIPCFieldResourceSource] = @{@"source": @"direct"};
    NSDictionary *sourceReply = SendAppMessageSync(provider, sourceCmd);
    CHECK(strcmp(gResourceSource, "direct||") == 0 && sourceReply[DingoIPCFieldError] == [NSNull null],
          "status replaced the source of the running engine");
    sourceCmd[DingoIPCFieldResourceSource] = @{@"source": @"other", @"token": @"tok-2"};
    sourceReply = SendAppMessageSync(provider, sourceCmd);
    CHECK([sourceReply[DingoIPCFieldState] isEqualToString:DingoStateConnected] &&
          [sourceReply[DingoIPCFieldError] isEqualToString:@"invalid resource source"] &&
          ![sourceReply.description containsString:@"tok-"],
          "a rejected source is reported without hiding the running tunnel");
    [DingoTunnelEngine setResourceSource:@{@"source": @"direct"} error:NULL];
    CHECK(gDiagEnabled == 0 && gIpv6Flag == 0, "started with diagnostics off & ipv6 off");
    CHECK(provider.lastAppliedSettings.IPv6Settings == nil, "OS IPv6 off");

    // 3. Status IPC with diagnostics=NO still delivers local flows; collect=NO drains neither; then collect=YES drains both
    snprintf(gDiagJSON, sizeof(gDiagJSON),
             "{\"connections\":[{\"id\":\"u1\",\"startedAt\":10,\"endedAt\":20,\"domain\":\"dingo.test\",\"uploaded\":5,\"downloaded\":9,\"route\":[\"DIRECT\"],\"rule\":\"默认\",\"policy\":\"默认\",\"outbound\":\"直连\",\"network\":\"tcp\",\"status\":\"closed\",\"latencyMs\":7}]}");
    snprintf(gFlowsJSON, sizeof(gFlowsJSON),
             "{\"activeTcp\":2,\"flows\":[{\"id\":\"f1\",\"startedAt\":10,\"endedAt\":0,\"domain\":\"dingo.test\",\"rule\":\"默认\",\"policy\":\"默认\",\"outbound\":\"直连\",\"uploaded\":5,\"downloaded\":9,\"count\":1,\"network\":\"tcp\",\"status\":\"active\",\"latencyMs\":7}],\"partial\":false}");
    NSDictionary *r = SendAppMessageSync(provider, DingoIPCStatusCommand(NO, nil, 0, 0));
    CHECK([r[DingoIPCFieldOK] boolValue] && gDiagEnabled == 0 && gDiagRecentCalls == 0,
          "diagnostics stayed OFF and unpolled");
    CHECK([(NSArray *)r[DingoIPCFieldConnections] count] == 0, "empty diagnostics connections when OFF");
    NSArray *flows1 = r[DingoIPCFieldFlows];
    CHECK([r[DingoIPCFieldActiveTcp] longLongValue] == 2 && flows1.count == 1 &&
          [flows1[0][@"network"] isEqualToString:@"tcp"] &&
          [flows1[0][@"status"] isEqualToString:@"active"] &&
          [flows1[0][@"latencyMs"] longLongValue] == 7 &&
          [r[DingoIPCFieldPartial] boolValue] == NO && gFlowsRecentCalls == 1 && gStringFrees == 1,
          "status delivered extended local flows independently of diagnostics=NO");

    r = SendAppMessageSync(provider, DingoIPCStatusCommand(YES, @NO, 0, 0));
    CHECK([r[DingoIPCFieldOK] boolValue] && gDiagEnabled == 1, "status toggled diagnostics ON");
    CHECK([(NSArray *)r[DingoIPCFieldConnections] count] == 0 && gDiagRecentCalls == 0 &&
          [(NSArray *)r[DingoIPCFieldFlows] count] == 0 && gFlowsRecentCalls == 1,
          "collect=NO did not drain diagnostics or flows");

    r = SendAppMessageSync(provider, @{DingoIPCCommandKey: DingoIPCCommandTraffic});
    CHECK([r[DingoIPCFieldOK] boolValue] && [r[DingoIPCFieldUploaded] longLongValue] == 123 &&
          [r[DingoIPCFieldDownloaded] longLongValue] == 456 && r[DingoIPCFieldSampledAt] &&
          !r[DingoIPCFieldFlows] && !r[DingoIPCFieldConnections] && gDiagEnabled == 1 &&
          gDiagRecentCalls == 0 && gFlowsRecentCalls == 1, "traffic only reads counters");

    r = SendAppMessageSync(provider, @{DingoIPCCommandKey: DingoIPCCommandProbe,
                                       DingoIPCFieldProbe: @{@"id": @"p1", @"kind": @"health"}});
    CHECK([r[DingoIPCFieldOK] boolValue] && [r[DingoIPCFieldProbeResult][@"id"] isEqual:@"p1"] &&
          [r[DingoIPCFieldProbeResult][@"results"][0][@"ok"] boolValue] && gProbeCalls == 1,
          "probe returns the engine's rows");
    CHECK([DingoProbeReplyJSON(r, @"timeout") containsString:@"probeResult"] &&
          [DingoProbeReplyJSON(nil, @"timeout") containsString:@"\"timeout\""] &&
          [DingoProbeReplyJSON(@{DingoIPCFieldOK: @NO, DingoIPCFieldError: @"Unknown IPC command 'probe'"},
                               @"timeout") containsString:@"\"unsupported\""],
          "host maps probe replies");
    r = SendAppMessageSync(provider, @{DingoIPCCommandKey: DingoIPCCommandProbe,
                                       DingoIPCFieldProbe: @{@"id": @"busy"}});
    CHECK(![r[DingoIPCFieldOK] boolValue] && [r[DingoIPCFieldError] isEqual:@"busy"], "probe error word");
    r = SendAppMessageSync(provider, @{DingoIPCCommandKey: DingoIPCCommandProbe});
    CHECK([r[DingoIPCFieldError] isEqual:@"failed"] && gProbeCalls == 2, "probe needs a request");

    snprintf(gFlowsJSON, sizeof(gFlowsJSON),
             "{\"activeTcp\":3,\"flows\":[{\"id\":\"f2\",\"startedAt\":15,\"endedAt\":25,\"domain\":\"dingo.test\",\"rule\":\"AI 服务\",\"policy\":\"PROXY\",\"outbound\":\"hk-01\",\"uploaded\":15,\"downloaded\":29,\"count\":1,\"network\":\"udp\",\"status\":\"blocked\",\"latencyMs\":null}],\"partial\":true}");
    r = SendAppMessageSync(provider, DingoIPCStatusCommand(YES, @YES, 0, 0));
    CHECK([r[DingoIPCFieldOK] boolValue] && gDiagEnabled == 1, "status stayed ON");
    NSArray *conns2 = r[DingoIPCFieldConnections];
    NSArray *flows2 = r[DingoIPCFieldFlows];
    CHECK(conns2.count == 1 &&
          [conns2[0][@"network"] isEqualToString:@"tcp"] &&
          [conns2[0][@"status"] isEqualToString:@"closed"] &&
          [conns2[0][@"latencyMs"] longLongValue] == 7 &&
          [conns2[0][@"outbound"] isEqualToString:@"直连"],
          "status returned extended connections");
    CHECK([r[DingoIPCFieldActiveTcp] longLongValue] == 3 && flows2.count == 1 &&
          [flows2[0][@"network"] isEqualToString:@"udp"] &&
          [flows2[0][@"status"] isEqualToString:@"blocked"] &&
          flows2[0][@"latencyMs"] == [NSNull null] &&
          [r[DingoIPCFieldPartial] boolValue] == YES,
          "status returned extended flows/activeTcp/partial alongside connections");
    // One flows page, two probe answers, then diagnostics and flows.
    CHECK(gStringFrees == 5, "freed all CStrings");

    // 4. Reload enabling IPv6 when setTunnelNetworkSettings FAILS keeps tun ipv6=0 (no black-hole)
    provider.failNextNetworkSettings = YES;
    r = SendAppMessageSync(provider, DingoIPCReloadCommand(yamlV2IPv6, 2, YES, 0));
    CHECK([r[DingoIPCFieldOK] boolValue] && [r[DingoIPCFieldRestarted] boolValue], "changed YAML restarted");
    CHECK(gIpv6Flag == 0, "tun ipv6 stayed 0 when OS v6 route update failed");
    CHECK(gDiagEnabled == 1, "diagnostics stayed ON after reload");

    // 5. Next reload with IPv6 succeeds: OS routes applied BEFORE enabling tun ipv6=1
    r = SendAppMessageSync(provider, DingoIPCReloadCommand(yamlV2IPv6, 3, YES, 0));
    CHECK([r[DingoIPCFieldOK] boolValue], "second reload succeeded");
    CHECK(provider.ipv6FlagWhenSettingsApplied == 0, "tun ipv6 was still 0 while installing OS v6 routes");
    CHECK(gIpv6Flag == 1 && provider.lastAppliedSettings.IPv6Settings != nil,
          "tun ipv6 enabled only AFTER OS v6 routes succeeded");

    // 5b. Reload turning IPv6 OFF disables tun ipv6 BEFORE removing OS v6 routes
    r = SendAppMessageSync(provider, DingoIPCReloadCommand(yamlV1, 4, YES, 0));
    CHECK([r[DingoIPCFieldOK] boolValue] && [r[DingoIPCFieldRestarted] boolValue], "ipv6-off reload restarted");
    CHECK(provider.ipv6FlagWhenSettingsApplied == 0, "tun ipv6 disabled BEFORE removing OS v6 routes");
    CHECK(gIpv6Flag == 0 && provider.lastAppliedSettings.IPv6Settings == nil, "OS v6 routes removed");

    // 6. Reload with failing runtime start rolls back safely without cancelling tunnel
    r = SendAppMessageSync(provider, DingoIPCReloadCommand(yamlFail, 5, NO, 0));
    CHECK(![r[DingoIPCFieldOK] boolValue], "failing reload returned ok=false");
    CHECK([r[DingoIPCFieldState] isEqualToString:DingoStateConnected], "stayed connected after rollback");
    CHECK([r[DingoIPCFieldRevision] longLongValue] == 4, "revision remained 4 after rollback");
    CHECK(provider.cancelCount == 0, "tunnel NOT cancelled after successful rollback");
    CHECK(gDiagEnabled == 1, "diagnostics state preserved across rollback");

    // 7. Status expiry renewal: mismatched revision ignored; matching past expiry cancels tunnel automatically
    r = SendAppMessageSync(provider, DingoIPCStatusCommand(YES, nil, 999, 1000));
    usleep(100000);
    CHECK(provider.cancelCount == 0 && gEngineRunning == 1, "mismatched revision expiry ignored");

    // Renew with matching revision=4 to expiresAt = now + 1 (fires automatically without further IPC)
    int64_t soonExp = (int64_t)time(NULL) + 1;
    r = SendAppMessageSync(provider, DingoIPCStatusCommand(YES, nil, 4, soonExp));
    CHECK([r[DingoIPCFieldOK] boolValue], "status renewal ok");

    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:3.0];
    while (provider.cancelCount == 0 && [[NSDate date] compare:deadline] == NSOrderedAscending) {
        usleep(20000);
    }
    CHECK(provider.cancelCount == 1, "tunnel cancelled automatically on expiry");
    CHECK(provider.lastCancelError != nil && [provider.lastCancelError.localizedDescription containsString:@"expired"],
          "expiry cancel error reported");
    CHECK(gEngineRunning == 0 && gDiagEnabled == 0, "engine stopped and diagnostics forced OFF on expiry");
    CHECK(gResourceSource[0] == '\0', "stopping the engine forgot its resource source");
    SendAppMessageSync(provider, sourceCmd);
    sourceCmd[DingoIPCFieldResourceSource] = @{@"source": @"direct"};
    SendAppMessageSync(provider, sourceCmd);
    CHECK(gResourceSource[0] == '\0', "a stopped tunnel keeps no resource source");

    // 8. Stop when engine already nil still forces diagnostics OFF cleanly
    gDiagEnabled = 1;
    [provider stopTunnelWithReason:NEProviderStopReasonUserInitiated completionHandler:^{
        dispatch_semaphore_signal(sem);
    }];
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)));
    CHECK(gDiagEnabled == 0, "stopTunnel forced diagnostics OFF even with nil engine");

    [[NSFileManager defaultManager] removeItemAtPath:tmpHome error:nil];
}

int main(void) {
    @autoreleasepool {
        RUN_TEST(TestProviderDiagnosticsIPv6ReloadAndExpiry);
        printf("\nSummary: %d tests run, %d failures\n", gTestsRun, gTestsFailed);
        return gTestsFailed == 0 ? 0 : 1;
    }
}
