#import "DingoTunnelEngine.h"
#import "DingoEngineFFI.h"
#import "../DingoIPC.h"

#import <Network/Network.h>
#import <TargetConditionals.h>
#import <arpa/inet.h>
#import <errno.h>
#import <fcntl.h>
#import <mach/mach.h>
#import <malloc/malloc.h>
#import <netinet/in.h>
#import <os/log.h>
#import <stdatomic.h>
#import <stdlib.h>
#import <string.h>
#import <sys/socket.h>
#import <sys/stat.h>
#import <time.h>
#import <unistd.h>

static const int kMobileTCPFirstPayloadWaitMs = 1000;
static const int kMobileUDPFirstReplyDeadlineMs = 10000;
static const int kMobileTCPIdleTTLMs = 300000;
static const int64_t kCriticalMemoryShedTCPThreshold = 32;

NS_ASSUME_NONNULL_BEGIN

static os_log_t DingoEngineLog(void) {
    static os_log_t log = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
#if TARGET_OS_IPHONE
        log = os_log_create("net.xvv.dingo.ios.tunnel", "engine");
#else
        log = os_log_create("net.xvv.dingo.tunnel", "engine");
#endif
    });
    return log;
}

static NSString *_Nullable DingoLastRustError(void) {
    const char *p = meow_core_last_error();
    if (!p || p[0] == '\0') {
        return nil;
    }
    return [NSString stringWithUTF8String:p];
}

static NSError *DingoMakeError(NSInteger code, NSString *_Nullable message) {
    return [NSError errorWithDomain:DingoTunnelErrorDomain
                               code:code
                           userInfo:@{NSLocalizedDescriptionKey: message ?: @"Tunnel engine error"}];
}

static void DingoPushSystemTimeZone(void) {
    NSTimeZone *zone = [NSTimeZone systemTimeZone];
    NSDate *now = [NSDate date];
    NSDate *next = [zone nextDaylightSavingTimeTransitionAfterDate:now];
    int64_t nextAt = next ? (int64_t)next.timeIntervalSince1970 : 0;
    int32_t nextOffset = next
        ? (int32_t)[zone secondsFromGMTForDate:[next dateByAddingTimeInterval:1]]
        : 0;
    meow_traffic_set_time_zone((int32_t)[zone secondsFromGMTForDate:now], nextAt, nextOffset);
}

static int DingoNetworkKindForPath(nw_path_t path) {
    if (nw_path_get_status(path) != nw_path_status_satisfied) {
        return MEOW_NETWORK_KIND_NONE;
    }
    if (nw_path_uses_interface_type(path, nw_interface_type_wifi)) {
        return MEOW_NETWORK_KIND_WIFI_ETHERNET;
    }
    if (nw_path_uses_interface_type(path, nw_interface_type_wired)) {
        return MEOW_NETWORK_KIND_ETHERNET;
    }
    if (nw_path_uses_interface_type(path, nw_interface_type_cellular)) {
        return MEOW_NETWORK_KIND_CELLULAR;
    }
    return MEOW_NETWORK_KIND_OTHER;
}

static uint64_t DingoCurrentPhysFootprintMB(void) {
    task_vm_info_data_t info;
    memset(&info, 0, sizeof(info));
    mach_msg_type_number_t count = TASK_VM_INFO_COUNT;
    if (task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)&info, &count) == KERN_SUCCESS) {
        return (uint64_t)(info.phys_footprint / (1024ULL * 1024ULL));
    }
    return 0;
}

static int DingoAllocateLoopbackTCPPort(int fallbackPort) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return fallbackPort;
    }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;

    int chosen = fallbackPort;
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
        socklen_t len = sizeof(addr);
        if (getsockname(fd, (struct sockaddr *)&addr, &len) == 0) {
            int p = (int)ntohs(addr.sin_port);
            if (p >= 1024 && p <= 65535) {
                chosen = p;
            }
        }
    }
    close(fd);
    return chosen;
}

static int DingoAllocateLoopbackDNSPortExcluding(int excludedPort, int fallbackPort) {
    for (int attempt = 0; attempt < 16; attempt++) {
        int udpFD = socket(AF_INET, SOCK_DGRAM, 0);
        if (udpFD < 0) {
            break;
        }
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;

        int candidate = 0;
        if (bind(udpFD, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
            socklen_t len = sizeof(addr);
            if (getsockname(udpFD, (struct sockaddr *)&addr, &len) == 0) {
                candidate = (int)ntohs(addr.sin_port);
            }
        }

        BOOL tcpOK = NO;
        if (candidate >= 1024 && candidate <= 65535 && candidate != excludedPort) {
            int tcpFD = socket(AF_INET, SOCK_STREAM, 0);
            if (tcpFD >= 0) {
                struct sockaddr_in tcpAddr = addr;
                tcpAddr.sin_port = htons((uint16_t)candidate);
                if (bind(tcpFD, (struct sockaddr *)&tcpAddr, sizeof(tcpAddr)) == 0) {
                    tcpOK = YES;
                }
                close(tcpFD);
            }
        }

        close(udpFD);
        if (tcpOK) {
            return candidate;
        }
    }
    return (fallbackPort != excludedPort) ? fallbackPort : (fallbackPort + 1);
}

static BOOL DingoEnsurePrivateDirectory(NSString *dirPath, NSError *_Nullable *_Nullable error) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSDictionary *attrs = @{NSFilePosixPermissions: @(0700)};
    if (![fm createDirectoryAtPath:dirPath withIntermediateDirectories:YES attributes:attrs error:error]) {
        return NO;
    }
    chmod(dirPath.fileSystemRepresentation, 0700);
    return YES;
}

static BOOL DingoWritePrivateFileAtomically(NSString *content, NSString *dstPath, NSError *_Nullable *_Nullable error) {
    NSData *data = [content dataUsingEncoding:NSUTF8StringEncoding];
    if (!data) {
        if (error) *error = DingoMakeError(2001, @"Failed to encode configuration as UTF-8");
        return NO;
    }

    NSString *tmpPath = [dstPath stringByAppendingFormat:@".tmp.%d.%u", getpid(), arc4random()];
    const char *tmpFS = tmpPath.fileSystemRepresentation;
    const char *dstFS = dstPath.fileSystemRepresentation;

    int fd = open(tmpFS, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        if (error) {
            *error = DingoMakeError(2002, [NSString stringWithFormat:@"Failed to create config file (%s)", strerror(errno)]);
        }
        return NO;
    }

    (void)fchmod(fd, 0600);

    const uint8_t *bytes = (const uint8_t *)data.bytes;
    size_t remaining = (size_t)data.length;
    while (remaining > 0) {
        ssize_t written = write(fd, bytes, remaining);
        if (written < 0) {
            if (errno == EINTR) continue;
            int saved = errno;
            close(fd);
            unlink(tmpFS);
            if (error) {
                *error = DingoMakeError(2003, [NSString stringWithFormat:@"Failed to write config file (%s)", strerror(saved)]);
            }
            return NO;
        }
        bytes += written;
        remaining -= (size_t)written;
    }

    if (close(fd) != 0) {
        int saved = errno;
        unlink(tmpFS);
        if (error) {
            *error = DingoMakeError(2004, [NSString stringWithFormat:@"Failed to close config file (%s)", strerror(saved)]);
        }
        return NO;
    }

    if (rename(tmpFS, dstFS) != 0) {
        int saved = errno;
        unlink(tmpFS);
        if (error) {
            *error = DingoMakeError(2005, [NSString stringWithFormat:@"Failed to commit config file (%s)", strerror(saved)]);
        }
        return NO;
    }
    chmod(dstFS, 0600);
    return YES;
}

static BOOL DingoVerifyPatchedConfigSecurity(NSString *patchedYAML, NSError *_Nullable *_Nullable error) {
    BOOL sawAllowLanFalse = NO;
    BOOL sawLoopbackBind = NO;
    BOOL sawLoopbackController = NO;
    BOOL sawNonEmptySecret = NO;
    BOOL sawFakeIPMode = NO;
    BOOL inDNSSection = NO;
    NSUInteger dnsIndent = 0;

    NSArray<NSString *> *lines = [patchedYAML componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]];
    for (NSString *rawLine in lines) {
        NSString *line = [rawLine stringByTrimmingCharactersInSet:[NSCharacterSet characterSetWithCharactersInString:@"\r"]];
        NSString *trimmed = [line stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        if (trimmed.length == 0 || [trimmed hasPrefix:@"#"]) {
            continue;
        }

        NSUInteger indent = 0;
        while (indent < line.length && [line characterAtIndex:indent] == ' ') {
            indent++;
        }

        // Top-level keys have zero leading spaces.
        BOOL isTopLevel = (indent == 0 && ![line hasPrefix:@"\t"]);
        if (isTopLevel) {
            inDNSSection = NO;
            if ([trimmed hasPrefix:@"dns:"]) {
                NSString *rhs = [[trimmed substringFromIndex:4]
                    stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
                if (rhs.length == 0 || [rhs hasPrefix:@"#"]) {
                    inDNSSection = YES;
                    dnsIndent = 0;
                }
            } else if ([trimmed hasPrefix:@"allow-lan:"]) {
                NSString *v = [[[trimmed substringFromIndex:10]
                    stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]] lowercaseString];
                if (![v isEqualToString:@"false"]) {
                    if (error) *error = DingoMakeError(2010, @"Patched config violates loopback-only policy (allow-lan is not false)");
                    return NO;
                }
                sawAllowLanFalse = YES;
            } else if ([trimmed hasPrefix:@"bind-address:"]) {
                NSString *v = [[trimmed substringFromIndex:13]
                    stringByTrimmingCharactersInSet:[NSCharacterSet characterSetWithCharactersInString:@" \t\"'"]];
                if (![v isEqualToString:@"127.0.0.1"]) {
                    if (error) *error = DingoMakeError(2011, @"Patched config violates loopback-only bind-address");
                    return NO;
                }
                sawLoopbackBind = YES;
            } else if ([trimmed hasPrefix:@"external-controller:"]) {
                NSString *v = [[trimmed substringFromIndex:20]
                    stringByTrimmingCharactersInSet:[NSCharacterSet characterSetWithCharactersInString:@" \t\"'"]];
                if (![v hasPrefix:@"127.0.0.1:"]) {
                    if (error) *error = DingoMakeError(2012, @"Patched config external-controller is not loopback-only");
                    return NO;
                }
                sawLoopbackController = YES;
            } else if ([trimmed hasPrefix:@"secret:"]) {
                NSString *v = [[trimmed substringFromIndex:7]
                    stringByTrimmingCharactersInSet:[NSCharacterSet characterSetWithCharactersInString:@" \t\"'"]];
                if (v.length >= 16) {
                    sawNonEmptySecret = YES;
                }
            }
        } else if (inDNSSection) {
            if (dnsIndent == 0) {
                dnsIndent = indent;
            }
            if (indent == dnsIndent) {
                if ([trimmed hasPrefix:@"enhanced-mode:"]) {
                    NSString *v = [[[trimmed substringFromIndex:14]
                        stringByTrimmingCharactersInSet:[NSCharacterSet characterSetWithCharactersInString:@" \t\"'"]] lowercaseString];
                    if ([v isEqualToString:@"fake-ip"]) {
                        sawFakeIPMode = YES;
                    }
                } else if ([trimmed hasPrefix:@"listen:"]) {
                    NSString *v = [[trimmed substringFromIndex:7]
                        stringByTrimmingCharactersInSet:[NSCharacterSet characterSetWithCharactersInString:@" \t\"'"]];
                    if (![v hasPrefix:@"127.0.0.1:"]) {
                        if (error) *error = DingoMakeError(2013, @"Patched config DNS listener is not loopback-only");
                        return NO;
                    }
                }
            }
        }
    }

    if (!sawAllowLanFalse || !sawLoopbackBind || !sawLoopbackController || !sawNonEmptySecret || !sawFakeIPMode) {
        if (error) {
            *error = DingoMakeError(2014, @"Patched config missing required Fake-IP or loopback-only listener hardening");
        }
        return NO;
    }
    return YES;
}

@implementation DingoTunnelEngine {
    id<DingoPacketFlow> _flow;
    NSString *_homeDir;
    dispatch_queue_t _expiryQueue;
    NSObject *_diagnosticsLock;

    DingoPacketWriter *_writer;
    void *_writerCtx; // CFBridgingRetain'd DingoPacketWriter * passed to Rust

    BOOL _started;
    BOOL _tunStarted;
    BOOL _ipv6Enabled;
    BOOL _mobileMode;
    BOOL _useExternalPathMonitor;
    int _mixedPort;
    int _dnsPort;
    int64_t _revision;
    int64_t _expiresAtSec;
    int64_t _connectedAtMs;
    int64_t _baseUploaded;
    int64_t _baseDownloaded;
    NSString *_activeSourceYAML;

    // Synchronized via @synchronized(_diagnosticsLock); always lock _diagnosticsLock before self.
    BOOL _diagnosticsEnabled;
    BOOL _restarting;

    // Synchronized via @synchronized(self)
    dispatch_source_t _expiryTimer;
    uint64_t _expiryGeneration;

    _Atomic BOOL _ingressRunning;
    _Atomic uint64_t _ingressEpoch;
    _Atomic int64_t _ingressPackets;
    _Atomic uint64_t _ingressErrorBatches;

    nw_path_monitor_t _pathMonitor;
    int _lastObservedNetworkKind;
    BOOL _lastObservedSatisfied;
    BOOL _hasObservedPath;
    id _timeZoneObserver;
}

#pragma mark - Init

- (instancetype)initWithPacketFlow:(id<DingoPacketFlow>)flow {
    return [self initWithPacketFlow:flow homeDirectory:nil controlQueue:nil];
}

- (instancetype)initWithPacketFlow:(id<DingoPacketFlow>)flow
                     homeDirectory:(nullable NSString *)homeDirectory {
    return [self initWithPacketFlow:flow homeDirectory:homeDirectory controlQueue:nil];
}

- (instancetype)initWithPacketFlow:(id<DingoPacketFlow>)flow
                     homeDirectory:(nullable NSString *)homeDirectory
                      controlQueue:(nullable dispatch_queue_t)controlQueue {
    self = [super init];
    if (self) {
        _flow = flow;
        _homeDir = homeDirectory.length > 0 ? [homeDirectory copy] : [DingoTunnelEngine defaultHomeDirectory];
        _expiryQueue = controlQueue ?: dispatch_queue_create("net.xvv.dingo.tunnel.expiry", DISPATCH_QUEUE_SERIAL);
        _diagnosticsLock = [[NSObject alloc] init];
#if TARGET_OS_IPHONE
        _mobileMode = YES;
#else
        _mobileMode = NO;
#endif
        _lastObservedNetworkKind = MEOW_NETWORK_KIND_NONE;
        _lastObservedSatisfied = NO;
        _hasObservedPath = NO;
        atomic_init(&_ingressRunning, NO);
        atomic_init(&_ingressEpoch, 0);
        atomic_init(&_ingressPackets, 0);
        atomic_init(&_ingressErrorBatches, 0);
    }
    return self;
}

- (void)dealloc {
    if (_expiryTimer) {
        dispatch_source_cancel(_expiryTimer);
        _expiryTimer = nil;
    }
    if (_writerCtx) {
        CFBridgingRelease(_writerCtx);
        _writerCtx = NULL;
    }
}

+ (NSString *)defaultHomeDirectory {
    NSString *extID = [NSBundle mainBundle].bundleIdentifier;
    if (extID.length == 0) {
#if TARGET_OS_IPHONE
        extID = DingoIOSDefaultTunnelBundleID;
#else
        extID = DingoDefaultTunnelBundleID;
#endif
    }
#if TARGET_OS_IPHONE
    return [NSTemporaryDirectory() stringByAppendingPathComponent:extID];
#else
    NSArray<NSURL *> *urls = [[NSFileManager defaultManager]
        URLsForDirectory:NSApplicationSupportDirectory
               inDomains:NSUserDomainMask];
    NSURL *base = urls.firstObject;
    if (base.path.length > 0) {
        return [base.path stringByAppendingPathComponent:extID];
    }
    return [NSTemporaryDirectory() stringByAppendingPathComponent:extID];
#endif
}

- (NSString *)effectiveConfigPath {
    return [_homeDir stringByAppendingPathComponent:@"effective-config.yaml"];
}

- (NSString *)reloadConfigPath {
    return [_homeDir stringByAppendingPathComponent:@"reload-config.yaml"];
}

- (NSString *)apiCredentialsPath {
    return [_homeDir stringByAppendingPathComponent:@"api-credentials.json"];
}

- (void)removeEphemeralConfigFiles {
    unlink([self effectiveConfigPath].fileSystemRepresentation);
    unlink([self reloadConfigPath].fileSystemRepresentation);
    unlink([self apiCredentialsPath].fileSystemRepresentation);
}

#pragma mark - Properties

- (BOOL)isStarted {
    @synchronized (self) {
        return _started;
    }
}

- (BOOL)ipv6Enabled {
    @synchronized (self) {
        return _ipv6Enabled;
    }
}

- (BOOL)diagnosticsEnabled {
    @synchronized (_diagnosticsLock) {
        return _diagnosticsEnabled;
    }
}

- (int64_t)revision {
    @synchronized (self) {
        return _revision;
    }
}

- (int64_t)expiresAt {
    @synchronized (self) {
        return _expiresAtSec;
    }
}

- (int64_t)connectedAtMs {
    @synchronized (self) {
        return _connectedAtMs;
    }
}

- (int)mixedPort {
    @synchronized (self) {
        return _mixedPort;
    }
}

- (int)dnsPort {
    @synchronized (self) {
        return _dnsPort;
    }
}

- (BOOL)mobileMode {
    @synchronized (self) {
        return _mobileMode;
    }
}

- (void)setMobileMode:(BOOL)mobileMode {
    @synchronized (self) {
        _mobileMode = mobileMode;
    }
}

- (BOOL)useExternalPathMonitor {
    @synchronized (self) {
        return _useExternalPathMonitor;
    }
}

- (void)setUseExternalPathMonitor:(BOOL)useExternalPathMonitor {
    @synchronized (self) {
        _useExternalPathMonitor = useExternalPathMonitor;
    }
}

- (int64_t)ingressPackets {
    return atomic_load_explicit(&_ingressPackets, memory_order_relaxed);
}

- (int64_t)egressPackets {
    DingoPacketWriter *w = nil;
    @synchronized (self) {
        w = _writer;
    }
    return w ? w.egressPackets : 0;
}

#pragma mark - Validation & Patching

+ (BOOL)validateYAML:(NSString *)yaml error:(NSError *_Nullable *_Nullable)error {
    if (![yaml isKindOfClass:[NSString class]] || yaml.length == 0) {
        if (error) *error = DingoMakeError(2020, @"Configuration YAML is empty");
        return NO;
    }
    const char *utf8 = yaml.UTF8String;
    if (!utf8) {
        if (error) *error = DingoMakeError(2021, @"Configuration YAML is not valid UTF-8");
        return NO;
    }
    size_t len = strlen(utf8);
    if (len == 0 || len > (size_t)INT_MAX) {
        if (error) *error = DingoMakeError(2022, @"Configuration YAML length out of bounds");
        return NO;
    }
    int rc = meow_engine_validate_config(utf8, (int)len);
    if (rc != 0) {
        NSString *msg = DingoLastRustError() ?: @"Configuration validation failed";
        if (error) *error = DingoMakeError(2023, msg);
        return NO;
    }
    return YES;
}

+ (BOOL)setResourceSource:(nullable id)resource error:(NSError *_Nullable *_Nullable)error {
    NSDictionary *fields = [resource isKindOfClass:[NSDictionary class]] ? resource : @{};
    const char *(^text)(NSString *) = ^const char *(NSString *key) {
        id value = fields[key];
        return [value isKindOfClass:[NSString class]] ? [(NSString *)value UTF8String] : NULL;
    };
    if (dingo_set_resource_source(text(@"source"), text(@"serverUrl"), text(@"token")) != 0) {
        if (error) *error = DingoMakeError(2024, DingoLastRustError() ?: @"Invalid engine resource source");
        return NO;
    }
    return YES;
}

- (nullable NSString *)patchAndValidateYAML:(NSString *)sourceYAML
                                  mixedPort:(int)mixedPort
                                    dnsPort:(int)dnsPort
                             rotateAPICreds:(BOOL)rotateAPICreds
                                      error:(NSError *_Nullable *_Nullable)error {
    if (![sourceYAML isKindOfClass:[NSString class]] || sourceYAML.length == 0) {
        if (error) *error = DingoMakeError(2030, @"Configuration YAML is empty");
        return nil;
    }

    if (!DingoEnsurePrivateDirectory(_homeDir, error)) {
        return nil;
    }
    // Create <home>/meow for optional GeoIP DB resolution under $XDG_CONFIG_HOME.
    (void)DingoEnsurePrivateDirectory([_homeDir stringByAppendingPathComponent:@"meow"], nil);

    // Must initialize and set home dir BEFORE meow_patch_config so
    // api-credentials.json is minted inside our private home directory.
    meow_core_init();
    meow_core_set_home_dir(_homeDir.fileSystemRepresentation);

    if (rotateAPICreds) {
        unlink([self apiCredentialsPath].fileSystemRepresentation);
    }

    const char *src = sourceYAML.UTF8String;
    if (!src) {
        if (error) *error = DingoMakeError(2031, @"Configuration YAML is not valid UTF-8");
        return nil;
    }

    // Always force allow_lan = 0 (loopback 127.0.0.1 only).
    int needed = meow_patch_config(src, mixedPort, 0, dnsPort, NULL, 0);
    if (needed < 0) {
        NSString *msg = DingoLastRustError() ?: @"Failed to patch configuration YAML";
        if (error) *error = DingoMakeError(2032, msg);
        return nil;
    }

    size_t cap = (size_t)needed + 1U;
    char *buf = (char *)malloc(cap);
    if (!buf) {
        if (error) *error = DingoMakeError(2033, @"Out of memory patching configuration YAML");
        return nil;
    }

    int written = meow_patch_config(src, mixedPort, 0, dnsPort, buf, (int)cap);
    if (written < 0) {
        free(buf);
        NSString *msg = DingoLastRustError() ?: @"Failed to serialize patched configuration YAML";
        if (error) *error = DingoMakeError(2034, msg);
        return nil;
    }
    buf[cap - 1] = '\0';

    // Lock down minted API credentials file immediately (and unlink in mobile mode).
    if (self.mobileMode) {
        unlink([self apiCredentialsPath].fileSystemRepresentation);
    } else {
        chmod([self apiCredentialsPath].fileSystemRepresentation, 0600);
    }

    NSString *patched = [NSString stringWithUTF8String:buf];
    free(buf);
    if (!patched || patched.length == 0) {
        if (error) *error = DingoMakeError(2035, @"Patched configuration YAML is empty or invalid UTF-8");
        return nil;
    }

    if (!DingoVerifyPatchedConfigSecurity(patched, error)) {
        return nil;
    }

    if (![DingoTunnelEngine validateYAML:patched error:error]) {
        return nil;
    }

    return patched;
}

#pragma mark - Expiry Scheduling

- (int64_t)currentUnixSecondsLocked {
    return _nowSecondsProvider ? _nowSecondsProvider() : (int64_t)time(NULL);
}

- (int64_t)currentUnixSeconds {
    @synchronized (self) {
        return [self currentUnixSecondsLocked];
    }
}

- (void)cancelExpiryTimerLocked {
    _expiryGeneration++;
    if (_expiryTimer) {
        dispatch_source_cancel(_expiryTimer);
        _expiryTimer = nil;
    }
}

- (void)armExpiryTimerLockedWithNow:(int64_t)nowSec {
    [self cancelExpiryTimerLocked];
    if (!_started || _expiresAtSec <= 0) {
        return;
    }

    uint64_t gen = _expiryGeneration;
    int64_t delta = _expiresAtSec - nowSec;
    dispatch_time_t fireTime;
    if (delta <= 0) {
        fireTime = dispatch_time(DISPATCH_TIME_NOW, 0);
    } else {
        static const int64_t kMaxTimerSpanSec = 365 * 86400;
        int64_t clampedDelta = delta > kMaxTimerSpanSec ? kMaxTimerSpanSec : delta;
        if (_nowSecondsProvider != nil) {
            fireTime = dispatch_time(DISPATCH_TIME_NOW, clampedDelta * (int64_t)NSEC_PER_SEC);
        } else {
            struct timespec ts;
            ts.tv_sec = (time_t)(nowSec + clampedDelta);
            ts.tv_nsec = 0;
            fireTime = dispatch_walltime(&ts, 0);
        }
    }

    dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, _expiryQueue);
    uint64_t leeway = (uint64_t)(0.1 * (double)NSEC_PER_SEC);
    dispatch_source_set_timer(timer, fireTime, DISPATCH_TIME_FOREVER, leeway);
    __weak __typeof__(self) weak = self;
    dispatch_source_set_event_handler(timer, ^{
        __strong __typeof__(weak) self = weak;
        if (!self) return;
        [self handleExpiryCheckForGeneration:gen enforceGeneration:YES];
    });
    _expiryTimer = timer;
    dispatch_resume(timer);
}

- (void)handleExpiryCheckForGeneration:(uint64_t)gen enforceGeneration:(BOOL)enforceGen {
    int64_t expiredRev = 0;
    int64_t expiredAt = 0;
    void (^expiredCB)(int64_t, int64_t) = nil;
    @synchronized (self) {
        if (!_started || _expiresAtSec <= 0) {
            return;
        }
        if (enforceGen && gen != _expiryGeneration) {
            return;
        }
        int64_t nowSec = [self currentUnixSecondsLocked];
        if (nowSec < _expiresAtSec) {
            [self armExpiryTimerLockedWithNow:nowSec];
            return;
        }
        expiredRev = _revision;
        expiredAt = _expiresAtSec;
        expiredCB = _onExpired;
    }

    os_log_info(DingoEngineLog(),
                "Configuration expired (revision=%lld, expiresAt=%lld); stopping tunnel engine",
                expiredRev, expiredAt);
    meow_core_log(1, "Dingo: configuration expired, stopping tunnel");
    [self stop];
    if (expiredCB) {
        expiredCB(expiredRev, expiredAt);
    }
}

- (BOOL)renewExpiry:(int64_t)expiresAt forMatchingRevision:(int64_t)revision {
    if (expiresAt <= 0 || revision <= 0) {
        return NO;
    }
    @synchronized (self) {
        if (!_started || _revision != revision) {
            return NO;
        }
        int64_t nowSec = [self currentUnixSecondsLocked];
        if (_expiresAtSec == expiresAt) {
            if (nowSec >= _expiresAtSec) {
                [self armExpiryTimerLockedWithNow:nowSec];
            }
            return YES;
        }
        _expiresAtSec = expiresAt;
        [self armExpiryTimerLockedWithNow:nowSec];
        os_log_info(DingoEngineLog(),
                    "Renewed tunnel expiry (revision=%lld, expiresAt=%lld)",
                    revision, expiresAt);
        return YES;
    }
}

- (void)evaluateExpiryIfNeeded {
    __weak __typeof__(self) weak = self;
    dispatch_async(_expiryQueue, ^{
        __strong __typeof__(weak) self = weak;
        if (!self) return;
        [self handleExpiryCheckForGeneration:0 enforceGeneration:NO];
    });
}

- (void)applyIPv6Enabled:(BOOL)ipv6Enabled {
    @synchronized (self) {
        if (!_started) {
            return;
        }
        _ipv6Enabled = ipv6Enabled;
    }
    meow_tun_set_ipv6_enabled(ipv6Enabled ? 1 : 0);
}

- (void)updateNetworkKind:(int)kind {
    meow_engine_set_network_kind(kind);
}

- (int)closeAllTCPFlows {
    if (!self.isStarted) {
        return 0;
    }
    return meow_tun_close_all_tcp_flows();
}

- (void)handleMemoryPressureCritical:(BOOL)critical {
    int aborted = 0;
    int64_t activeTcp = 0;
    @synchronized (_diagnosticsLock) {
        if (!_restarting && self.isStarted) {
            activeTcp = meow_active_tcp_conns();
            if (critical && activeTcp > kCriticalMemoryShedTCPThreshold) {
                aborted = meow_tun_close_all_tcp_flows();
            }
        }
    }
    malloc_zone_pressure_relief(NULL, 0);
    os_log(DingoEngineLog(),
           "Memory pressure handled (critical=%d, activeTcp=%lld, abortedTcp=%d)",
           critical ? 1 : 0, activeTcp, aborted);
    [self logPacketPressure];
}

- (void)logPacketPressure {
    DingoPacketWriter *writer;
    @synchronized (self) {
        writer = _writer;
    }
    os_log(DingoEngineLog(),
           "Tunnel pressure footprintMB=%llu writeWaits=%lld failedWrites=%lld ingressErrorBatches=%llu",
           DingoCurrentPhysFootprintMB(), writer.backpressureWaits, writer.failedWrites,
           atomic_load_explicit(&_ingressErrorBatches, memory_order_relaxed));
}

#pragma mark - Start / Runtime Helpers

- (void)stopTunAndDrainWriter {
    // Quiesce Rust callbacks first. No pending batch may cross a restart
    // or outlive the packet flow on terminal stop.
    meow_tun_stop_blocking();
    [_writer drain];
    _tunStarted = NO;
}

- (void)releaseWriterContextLocked {
    if (_writerCtx) {
        CFBridgingRelease(_writerCtx);
        _writerCtx = NULL;
    }
    _writer = nil;
}

- (BOOL)startRuntimeWithPatchedYAML:(NSString *)patchedYAML
                        ipv6Enabled:(BOOL)ipv6Enabled
                              error:(NSError *_Nullable *_Nullable)error {
    DingoPushSystemTimeZone();

    NSString *effectivePath = [self effectiveConfigPath];
    if (!DingoWritePrivateFileAtomically(patchedYAML, effectivePath, error)) {
        return NO;
    }

    int rc = meow_engine_start(effectivePath.fileSystemRepresentation);
    if (self.mobileMode) {
        // meow_engine_start parses the file synchronously; unlink immediately on
        // mobile so zero plaintext config lingers on disk if jetsam kills the NE.
        [self removeEphemeralConfigFiles];
    }
    if (rc != 0) {
        NSString *msg = DingoLastRustError() ?: @"meow engine start failed";
        unlink(effectivePath.fileSystemRepresentation);
        if (error) *error = DingoMakeError(2040, msg);
        return NO;
    }

    // Apply tun2socks protocol flags and bounded mobile settings before meow_tun_start.
    meow_tun_set_block_http3(0);
    meow_tun_set_ipv6_enabled(ipv6Enabled ? 1 : 0);
    if (self.mobileMode) {
        meow_tun_set_tcp_first_payload_wait_ms(kMobileTCPFirstPayloadWaitMs);
        meow_tun_set_udp_first_reply_deadline_ms(kMobileUDPFirstReplyDeadlineMs);
        meow_tun_set_tcp_idle_ttl_ms(kMobileTCPIdleTTLMs);
    }

    rc = meow_tun_start(_writerCtx, DingoPacketWriterCallback);
    if (rc != 0) {
        NSString *msg = DingoLastRustError() ?: @"tun2socks start failed";
        meow_engine_stop();
        unlink(effectivePath.fileSystemRepresentation);
        if (error) *error = DingoMakeError(2041, msg);
        return NO;
    }

    _tunStarted = YES;
    return YES;
}

- (BOOL)startWithYAML:(NSString *)yaml
             revision:(int64_t)revision
          ipv6Enabled:(BOOL)ipv6Enabled
                error:(NSError *_Nullable *_Nullable)error {
    return [self startWithYAML:yaml
                      revision:revision
                   ipv6Enabled:ipv6Enabled
            diagnosticsEnabled:NO
                     expiresAt:0
                         error:error];
}

- (BOOL)startWithYAML:(NSString *)yaml
             revision:(int64_t)revision
          ipv6Enabled:(BOOL)ipv6Enabled
   diagnosticsEnabled:(BOOL)diagnosticsEnabled
            expiresAt:(int64_t)expiresAt
                error:(NSError *_Nullable *_Nullable)error {
    if (self.isStarted) {
        return YES;
    }

    BOOL effectiveDiag = self.mobileMode ? NO : diagnosticsEnabled;

    if (expiresAt > 0 && expiresAt <= [self currentUnixSeconds]) {
        if (error) *error = DingoMakeError(2036, @"VPN configuration has expired.");
        return NO;
    }

    int mixedPort = DingoAllocateLoopbackTCPPort(17890);
    int dnsPort = DingoAllocateLoopbackDNSPortExcluding(mixedPort, 11053);

    NSString *patchedYAML = [self patchAndValidateYAML:yaml
                                             mixedPort:mixedPort
                                               dnsPort:dnsPort
                                        rotateAPICreds:YES
                                                 error:error];
    if (!patchedYAML) {
        dingo_clear_resource_source();
        return NO;
    }

    os_log_info(DingoEngineLog(), "Starting meow engine");

    DingoPacketWriter *writer = [[DingoPacketWriter alloc] initWithFlow:_flow batched:self.mobileMode];
    @synchronized (self) {
        _writer = writer;
        _writerCtx = (void *)CFBridgingRetain(writer);
    }

    if (![self startRuntimeWithPatchedYAML:patchedYAML ipv6Enabled:ipv6Enabled error:error]) {
        dingo_clear_resource_source();
        @synchronized (_diagnosticsLock) {
            _diagnosticsEnabled = NO;
            dingo_enable_diagnostics(0);
            @synchronized (self) {
                [self releaseWriterContextLocked];
            }
        }
        return NO;
    }

    int64_t nowMs = (int64_t)llround([[NSDate date] timeIntervalSince1970] * 1000.0);
    @synchronized (_diagnosticsLock) {
        @synchronized (self) {
            _started = YES;
            _ipv6Enabled = ipv6Enabled;
            _mixedPort = mixedPort;
            _dnsPort = dnsPort;
            _revision = revision;
            _connectedAtMs = nowMs;
            _baseUploaded = 0;
            _baseDownloaded = 0;
            _activeSourceYAML = [yaml copy];
            _expiresAtSec = expiresAt > 0 ? expiresAt : 0;
            if (_expiresAtSec > 0) {
                [self armExpiryTimerLockedWithNow:[self currentUnixSecondsLocked]];
            }
        }
        _diagnosticsEnabled = effectiveDiag;
        dingo_enable_diagnostics(effectiveDiag ? 1 : 0);
    }

    [self startIngressLoop];
    [self startPathMonitor];
    [self startTimeZoneObserver];
    meow_core_log(2, "Dingo: tunnel engine started");
    return YES;
}

#pragma mark - Reload vs Restart

- (BOOL)reloadWithYAML:(NSString *)yaml
              revision:(int64_t)revision
           ipv6Enabled:(BOOL)ipv6Enabled
          restartedOut:(nullable BOOL *)restartedOut
                 error:(NSError *_Nullable *_Nullable)error {
    return [self reloadWithYAML:yaml
                       revision:revision
                    ipv6Enabled:ipv6Enabled
             diagnosticsEnabled:self.diagnosticsEnabled
                      expiresAt:0
                   restartedOut:restartedOut
                          error:error];
}

- (BOOL)reloadWithYAML:(NSString *)yaml
              revision:(int64_t)revision
           ipv6Enabled:(BOOL)ipv6Enabled
    diagnosticsEnabled:(BOOL)diagnosticsEnabled
             expiresAt:(int64_t)expiresAt
          restartedOut:(nullable BOOL *)restartedOut
                 error:(NSError *_Nullable *_Nullable)error {
    if (restartedOut) {
        *restartedOut = NO;
    }
    if (!self.isStarted) {
        if (error) *error = DingoMakeError(2050, @"Tunnel engine is not running");
        return NO;
    }

    BOOL isMobile = self.mobileMode;
    BOOL effectiveDiag = isMobile ? NO : diagnosticsEnabled;

    if (expiresAt > 0 && expiresAt <= [self currentUnixSeconds]) {
        if (error) *error = DingoMakeError(2053, @"VPN configuration has expired.");
        [self evaluateExpiryIfNeeded];
        return NO;
    }

    int curMixed = 0, curDNS = 0;
    int64_t prevRevision = 0;
    BOOL prevIPv6 = NO;
    NSString *prevSourceYAML = nil;
    @synchronized (self) {
        curMixed = _mixedPort;
        curDNS = _dnsPort;
        prevRevision = _revision;
        prevIPv6 = _ipv6Enabled;
        prevSourceYAML = _activeSourceYAML;
    }

    BOOL prevDiagnostics = NO;
    @synchronized (_diagnosticsLock) {
        prevDiagnostics = _diagnosticsEnabled;
    }

    // Upstream `meow_engine_reload` only swaps mode/proxies/rules/providers and
    // deliberately ignores DNS/hosts/sniffer/IPv6/listener settings. When YAML
    // changes, perform a validated in-place restart (with rollback on failure)
    // so changed settings are never silently ignored.
    BOOL yamlChanged = (!prevSourceYAML || ![yaml isEqualToString:prevSourceYAML]);

    if (!yamlChanged) {
        NSString *patchedYAML = [self patchAndValidateYAML:yaml
                                                 mixedPort:curMixed
                                                   dnsPort:curDNS
                                            rotateAPICreds:NO
                                                     error:error];
        if (!patchedYAML) {
            os_log_error(DingoEngineLog(), "Reload rejected: config validation failed (revision=%lld)", revision);
            return NO;
        }

        NSString *reloadPath = [self reloadConfigPath];
        if (!DingoWritePrivateFileAtomically(patchedYAML, reloadPath, error)) {
            return NO;
        }

        os_log_info(DingoEngineLog(), "Attempting hot reload (revision=%lld, ipv6=%d, diag=%d)",
                    revision, ipv6Enabled ? 1 : 0, effectiveDiag ? 1 : 0);
        int rc = meow_engine_reload(reloadPath.fileSystemRepresentation);
        if (rc == 0) {
            if (isMobile) {
                [self removeEphemeralConfigFiles];
            } else if (rename(reloadPath.fileSystemRepresentation, [self effectiveConfigPath].fileSystemRepresentation) != 0) {
                unlink(reloadPath.fileSystemRepresentation);
            }
            meow_tun_set_ipv6_enabled(ipv6Enabled ? 1 : 0);
            @synchronized (_diagnosticsLock) {
                @synchronized (self) {
                    _revision = revision;
                    _ipv6Enabled = ipv6Enabled;
                    if (expiresAt > 0) {
                        _expiresAtSec = expiresAt;
                        [self armExpiryTimerLockedWithNow:[self currentUnixSecondsLocked]];
                    }
                }
                // Upstream `meow_engine_reload` resets connection_notes from YAML;
                // always re-apply diagnostics state after reload.
                _diagnosticsEnabled = effectiveDiag;
                dingo_enable_diagnostics(effectiveDiag ? 1 : 0);
            }
            meow_core_log(2, "Dingo: hot reload completed");
            os_log_info(DingoEngineLog(), "Hot reload succeeded (revision=%lld)", revision);
            return YES;
        }

        unlink(reloadPath.fileSystemRepresentation);
        os_log_error(DingoEngineLog(), "Hot reload failed, attempting in-place restart");
        meow_core_log(1, "Dingo: hot reload failed, falling back to in-place restart");
    } else {
        os_log_info(DingoEngineLog(),
                    "YAML changed on reload (revision=%lld); performing validated in-place restart",
                    revision);
    }

    // Validate & patch new YAML on fresh ports BEFORE touching the running engine
    // so broken configs never disturb an active healthy tunnel.
    int newMixed = DingoAllocateLoopbackTCPPort(17890);
    int newDNS = DingoAllocateLoopbackDNSPortExcluding(newMixed, 11053);
    NSString *restartYAML = [self patchAndValidateYAML:yaml
                                             mixedPort:newMixed
                                               dnsPort:newDNS
                                        rotateAPICreds:NO
                                                 error:error];
    if (!restartYAML) {
        os_log_error(DingoEngineLog(), "Reload rejected: new YAML validation failed (revision=%lld)", revision);
        return NO;
    }

    // Accumulate pre-restart traffic so session byte counters stay monotonic.
    int64_t up = 0, down = 0;
    meow_engine_traffic(&up, &down);
    @synchronized (_diagnosticsLock) {
        @synchronized (self) {
            if (up > 0) _baseUploaded += up;
            if (down > 0) _baseDownloaded += down;
        }
        _restarting = YES;
    }

    if (_tunStarted) {
        [self stopTunAndDrainWriter];
    }
    meow_engine_stop();

    NSError *newStartErr = nil;
    if ([self startRuntimeWithPatchedYAML:restartYAML ipv6Enabled:ipv6Enabled error:&newStartErr]) {
        // Do NOT re-arm startIngressLoop: the single NEPacketTunnelFlow readPackets
        // chain stayed armed across the in-place restart (one-read-at-a-time contract).
        @synchronized (_diagnosticsLock) {
            @synchronized (self) {
                _mixedPort = newMixed;
                _dnsPort = newDNS;
                _revision = revision;
                _ipv6Enabled = ipv6Enabled;
                _activeSourceYAML = [yaml copy];
                if (expiresAt > 0) {
                    _expiresAtSec = expiresAt;
                    [self armExpiryTimerLockedWithNow:[self currentUnixSecondsLocked]];
                }
            }
            _restarting = NO;
            _diagnosticsEnabled = effectiveDiag;
            dingo_enable_diagnostics(effectiveDiag ? 1 : 0);
        }
        if (restartedOut) {
            *restartedOut = YES;
        }
        meow_core_log(2, "Dingo: in-place engine restart completed");
        os_log_info(DingoEngineLog(), "In-place engine restart succeeded (revision=%lld)", revision);
        return YES;
    }

    // New config failed to start after validation: attempt safe rollback to previous known-good config.
    os_log_error(DingoEngineLog(), "In-place restart failed (code=%ld), rolling back",
                 (long)newStartErr.code);
    meow_core_log(1, "Dingo: restart failed, rolling back to previous config");

    BOOL rolledBack = NO;
    int rbMixed = DingoAllocateLoopbackTCPPort(17890);
    int rbDNS = DingoAllocateLoopbackDNSPortExcluding(rbMixed, 11053);
    NSError *rbErr = nil;
    if (prevSourceYAML.length > 0) {
        NSString *rollbackYAML = [self patchAndValidateYAML:prevSourceYAML
                                                  mixedPort:rbMixed
                                                    dnsPort:rbDNS
                                             rotateAPICreds:NO
                                                      error:&rbErr];
        if (rollbackYAML && [self startRuntimeWithPatchedYAML:rollbackYAML ipv6Enabled:prevIPv6 error:&rbErr]) {
            rolledBack = YES;
        }
    }

    if (rolledBack) {
        BOOL rbDiag = isMobile ? NO : prevDiagnostics;
        @synchronized (_diagnosticsLock) {
            @synchronized (self) {
                _mixedPort = rbMixed;
                _dnsPort = rbDNS;
                _revision = prevRevision;
                _ipv6Enabled = prevIPv6;
                _activeSourceYAML = prevSourceYAML;
            }
            _restarting = NO;
            _diagnosticsEnabled = rbDiag;
            dingo_enable_diagnostics(rbDiag ? 1 : 0);
        }
        os_log_info(DingoEngineLog(), "Rollback to revision=%lld succeeded", prevRevision);
        if (error) {
            *error = newStartErr ?: DingoMakeError(2051, @"Reload restart failed; previous configuration restored");
        }
        return NO;
    }

    // Rollback also failed: tear down cleanly so provider cancels tunnel.
    os_log_error(DingoEngineLog(), "Rollback failed (code=%ld), stopping engine", (long)rbErr.code);
    atomic_store_explicit(&_ingressRunning, NO, memory_order_relaxed);
    atomic_fetch_add_explicit(&_ingressEpoch, 1, memory_order_relaxed);
    [self stopPathMonitor];
    [self stopTimeZoneObserver];
    @synchronized (_diagnosticsLock) {
        @synchronized (self) {
            [self cancelExpiryTimerLocked];
            _expiresAtSec = 0;
            _activeSourceYAML = nil;
            [self releaseWriterContextLocked];
            _started = NO;
        }
        _restarting = NO;
        _diagnosticsEnabled = NO;
        dingo_enable_diagnostics(0);
    }
    if (error) {
        *error = newStartErr ?: rbErr ?: DingoMakeError(2052, @"Reload restart and rollback failed");
    }
    return NO;
}

- (BOOL)restartCurrentConfigWithError:(NSError *_Nullable *_Nullable)error {
    NSString *activeYAML = nil;
    int64_t rev = 0;
    BOOL ipv6 = NO;
    BOOL diag = NO;
    int64_t expAt = 0;
    @synchronized (_diagnosticsLock) {
        diag = _diagnosticsEnabled;
        @synchronized (self) {
            if (!_started || _activeSourceYAML.length == 0) {
                if (error) *error = DingoMakeError(2055, @"Tunnel engine is not running");
                return NO;
            }
            activeYAML = _activeSourceYAML;
            rev = _revision;
            ipv6 = _ipv6Enabled;
            expAt = _expiresAtSec;
        }
    }

    int newMixed = DingoAllocateLoopbackTCPPort(17890);
    int newDNS = DingoAllocateLoopbackDNSPortExcluding(newMixed, 11053);
    NSString *restartYAML = [self patchAndValidateYAML:activeYAML
                                             mixedPort:newMixed
                                               dnsPort:newDNS
                                        rotateAPICreds:NO
                                                 error:error];
    if (!restartYAML) {
        return NO;
    }

    int64_t up = 0, down = 0;
    meow_engine_traffic(&up, &down);
    @synchronized (_diagnosticsLock) {
        @synchronized (self) {
            if (up > 0) _baseUploaded += up;
            if (down > 0) _baseDownloaded += down;
        }
        _restarting = YES;
    }

    if (_tunStarted) {
        [self stopTunAndDrainWriter];
    }
    meow_engine_stop();

    NSError *startErr = nil;
    if ([self startRuntimeWithPatchedYAML:restartYAML ipv6Enabled:ipv6 error:&startErr]) {
        BOOL effectiveDiag = self.mobileMode ? NO : diag;
        @synchronized (_diagnosticsLock) {
            @synchronized (self) {
                _mixedPort = newMixed;
                _dnsPort = newDNS;
                _revision = rev;
                _ipv6Enabled = ipv6;
                if (expAt > 0) {
                    _expiresAtSec = expAt;
                    [self armExpiryTimerLockedWithNow:[self currentUnixSecondsLocked]];
                }
            }
            _restarting = NO;
            _diagnosticsEnabled = effectiveDiag;
            dingo_enable_diagnostics(effectiveDiag ? 1 : 0);
        }
        os_log_info(DingoEngineLog(), "In-place recovery restart succeeded (revision=%lld)", rev);
        return YES;
    }

    atomic_store_explicit(&_ingressRunning, NO, memory_order_relaxed);
    atomic_fetch_add_explicit(&_ingressEpoch, 1, memory_order_relaxed);
    [self stopPathMonitor];
    [self stopTimeZoneObserver];
    @synchronized (_diagnosticsLock) {
        @synchronized (self) {
            [self cancelExpiryTimerLocked];
            _expiresAtSec = 0;
            _activeSourceYAML = nil;
            [self releaseWriterContextLocked];
            _started = NO;
        }
        _restarting = NO;
        _diagnosticsEnabled = NO;
        dingo_enable_diagnostics(0);
    }
    if (error) {
        *error = startErr ?: DingoMakeError(2056, @"Recovery restart failed");
    }
    return NO;
}

#pragma mark - Stop

- (void)stop {
    BOOL wasStarted = NO;
    @synchronized (_diagnosticsLock) {
        @synchronized (self) {
            wasStarted = _started;
            _started = NO;
            [self cancelExpiryTimerLocked];
            _expiresAtSec = 0;
            _activeSourceYAML = nil;
        }
        _restarting = NO;
        _diagnosticsEnabled = NO;
        // Always force diagnostics OFF before stopping the engine so
        // tunnel.set_connection_notes(false) runs while the tunnel exists.
        dingo_enable_diagnostics(0);
    }
    if (!wasStarted && !_tunStarted && !_writerCtx) {
        return;
    }

    os_log_info(DingoEngineLog(), "Stopping meow tunnel engine");
    dingo_clear_resource_source();

    atomic_store_explicit(&_ingressRunning, NO, memory_order_relaxed);
    atomic_fetch_add_explicit(&_ingressEpoch, 1, memory_order_relaxed);

    [self stopPathMonitor];
    [self stopTimeZoneObserver];

    [self stopTunAndDrainWriter];
    meow_engine_stop();

    @synchronized (self) {
        [self releaseWriterContextLocked];
    }

    [self removeEphemeralConfigFiles];
}

#pragma mark - Status & Diagnostics

- (NSArray<NSDictionary<NSString *, id> *> *)drainRecentDiagnosticsLocked {
    char *raw = dingo_recent_diagnostics();
    if (!raw) {
        return @[];
    }
    NSData *data = [NSData dataWithBytes:raw length:strlen(raw)];
    meow_string_free(raw);
    if (data.length == 0) {
        return @[];
    }

    NSError *jsonErr = nil;
    id parsed = [NSJSONSerialization JSONObjectWithData:data options:0 error:&jsonErr];
    if (![parsed isKindOfClass:[NSDictionary class]]) {
        return @[];
    }
    id connsObj = ((NSDictionary *)parsed)[DingoIPCFieldConnections];
    if (![connsObj isKindOfClass:[NSArray class]]) {
        return @[];
    }

    NSMutableArray<NSDictionary<NSString *, id> *> *out =
        [NSMutableArray arrayWithCapacity:[(NSArray *)connsObj count]];
    for (id item in (NSArray *)connsObj) {
        if ([item isKindOfClass:[NSDictionary class]]) {
            [out addObject:(NSDictionary<NSString *, id> *)item];
        }
    }
    return out;
}

static BOOL DingoEngineIsJSONBoolean(id _Nullable obj) {
    if (![obj isKindOfClass:[NSNumber class]]) {
        return NO;
    }
    return CFGetTypeID((__bridge CFTypeRef)obj) == CFBooleanGetTypeID();
}

static int64_t DingoEngineExtractNonNegativeInt64(id _Nullable obj) {
    if (![obj isKindOfClass:[NSNumber class]] || DingoEngineIsJSONBoolean(obj)) {
        return 0;
    }
    int64_t val = [(NSNumber *)obj longLongValue];
    return val > 0 ? val : 0;
}

- (void)drainRecentFlowsLockedIntoActiveTcp:(int64_t *)outActiveTcp
                                      flows:(NSArray<NSDictionary<NSString *, id> *> *_Nonnull __autoreleasing *_Nonnull)outFlows
                                    partial:(BOOL *)outPartial {
    *outActiveTcp = 0;
    *outFlows = @[];
    *outPartial = NO;

    char *raw = dingo_recent_flows();
    if (!raw) {
        *outPartial = YES;
        return;
    }
    NSData *data = [NSData dataWithBytes:raw length:strlen(raw)];
    meow_string_free(raw);
    if (data.length == 0) {
        *outPartial = YES;
        return;
    }

    NSError *jsonErr = nil;
    id parsed = [NSJSONSerialization JSONObjectWithData:data options:0 error:&jsonErr];
    if (![parsed isKindOfClass:[NSDictionary class]]) {
        *outPartial = YES;
        return;
    }
    NSDictionary *dict = (NSDictionary *)parsed;
    *outActiveTcp = DingoEngineExtractNonNegativeInt64(dict[DingoIPCFieldActiveTcp]);
    id partialObj = dict[DingoIPCFieldPartial];
    if (DingoEngineIsJSONBoolean(partialObj)) {
        *outPartial = [(NSNumber *)partialObj boolValue];
    }

    id flowsObj = dict[DingoIPCFieldFlows];
    if (![flowsObj isKindOfClass:[NSArray class]]) {
        return;
    }
    NSMutableArray<NSDictionary<NSString *, id> *> *out =
        [NSMutableArray arrayWithCapacity:[(NSArray *)flowsObj count]];
    for (id item in (NSArray *)flowsObj) {
        if ([item isKindOfClass:[NSDictionary class]]) {
            [out addObject:(NSDictionary<NSString *, id> *)item];
        }
    }
    *outFlows = out;
}

- (BOOL)readStatsWithState:(uint8_t *_Nullable)outState
                  uploaded:(uint64_t *_Nullable)outUploaded
                downloaded:(uint64_t *_Nullable)outDownloaded
             connectedAtMs:(uint64_t *_Nullable)outConnectedAtMs
                  revision:(uint64_t *_Nullable)outRevision
                 activeTcp:(uint64_t *_Nullable)outActiveTcp {
    BOOL running = NO;
    BOOL restarting = NO;
    int64_t baseUp = 0, baseDown = 0, connAt = 0, rev = 0;
    @synchronized (_diagnosticsLock) {
        restarting = _restarting;
        @synchronized (self) {
            running = _started;
            baseUp = _baseUploaded;
            baseDown = _baseDownloaded;
            connAt = _connectedAtMs;
            rev = _revision;
        }
    }

    int64_t up = 0, down = 0;
    int64_t active = 0;
    if (running && !restarting) {
        meow_engine_traffic(&up, &down);
        if (outActiveTcp) active = meow_active_tcp_conns();
    }
    int64_t totalUp = baseUp + (up > 0 ? up : 0);
    int64_t totalDown = baseDown + (down > 0 ? down : 0);

    if (outState) {
        *outState = running ? (restarting ? 1 : 2) : 0;
    }
    if (outUploaded) {
        *outUploaded = totalUp > 0 ? (uint64_t)totalUp : 0;
    }
    if (outDownloaded) {
        *outDownloaded = totalDown > 0 ? (uint64_t)totalDown : 0;
    }
    if (outConnectedAtMs) {
        *outConnectedAtMs = (running && connAt > 0) ? (uint64_t)connAt : 0;
    }
    if (outRevision) {
        *outRevision = (running && rev > 0) ? (uint64_t)rev : 0;
    }
    if (outActiveTcp) {
        *outActiveTcp = active > 0 ? (uint64_t)active : 0;
    }
    return running;
}

- (NSDictionary<NSString *, id> *)trafficSnapshot {
    uint8_t state = 0;
    uint64_t up = 0, down = 0, connectedAt = 0;
    [self readStatsWithState:&state uploaded:&up downloaded:&down
               connectedAtMs:&connectedAt revision:NULL activeTcp:NULL];
    if (state != 2 || connectedAt == 0) {
        return @{DingoIPCFieldOK: @NO, DingoIPCFieldState: DingoStateDisconnected};
    }
    return @{
        DingoIPCFieldOK: @YES,
        DingoIPCFieldState: DingoStateConnected,
        DingoIPCFieldUploaded: @(up),
        DingoIPCFieldDownloaded: @(down),
        DingoIPCFieldConnectedAt: @(connectedAt),
        DingoIPCFieldSampledAt: @((uint64_t)(NSProcessInfo.processInfo.systemUptime * 1000)),
    };
}

- (NSDictionary<NSString *, id> *)statusSnapshot {
    BOOL running = NO;
    BOOL restarting = NO;
    int64_t baseUp = 0, baseDown = 0, connAt = 0, rev = 0;
    @synchronized (_diagnosticsLock) {
        restarting = _restarting;
        @synchronized (self) {
            running = _started;
            baseUp = _baseUploaded;
            baseDown = _baseDownloaded;
            connAt = _connectedAtMs;
            rev = _revision;
        }
    }

    int64_t up = 0, down = 0;
    if (running && !restarting) {
        meow_engine_traffic(&up, &down);
    }
    int64_t totalUp = baseUp + (up > 0 ? up : 0);
    int64_t totalDown = baseDown + (down > 0 ? down : 0);

    return @{
        DingoIPCFieldState: running ? DingoStateConnected : DingoStateDisconnected,
        DingoIPCFieldUploaded: @(totalUp),
        DingoIPCFieldDownloaded: @(totalDown),
        DingoIPCFieldConnectedAt: (running && connAt > 0) ? @(connAt) : [NSNull null],
        DingoIPCFieldError: [NSNull null],
        DingoIPCFieldRevision: @(running && rev > 0 ? rev : 0),
    };
}

- (NSDictionary<NSString *, id> *)statusSnapshotWithDiagnostics:(BOOL)diagnosticsEnabled
                                             collectConnections:(BOOL)collectConnections {
    BOOL running = NO;
    BOOL restarting = NO;
    BOOL isMobile = self.mobileMode;
    int64_t baseUp = 0, baseDown = 0, connAt = 0, rev = 0;
    NSArray<NSDictionary<NSString *, id> *> *connections = @[];
    int64_t activeTcp = 0;
    NSArray<NSDictionary<NSString *, id> *> *flows = @[];
    BOOL partial = NO;

    @synchronized (_diagnosticsLock) {
        restarting = _restarting;
        @synchronized (self) {
            running = _started;
            baseUp = _baseUploaded;
            baseDown = _baseDownloaded;
            connAt = _connectedAtMs;
            rev = _revision;
        }

        if (isMobile) {
            if (_diagnosticsEnabled) {
                _diagnosticsEnabled = NO;
                dingo_enable_diagnostics(0);
            }
            if (running && !restarting) {
                if (collectConnections) {
                    [self drainRecentFlowsLockedIntoActiveTcp:&activeTcp
                                                        flows:&flows
                                                      partial:&partial];
                } else {
                    int64_t rawActive = meow_active_tcp_conns();
                    activeTcp = rawActive > 0 ? rawActive : 0;
                }
            } else if (running && restarting && collectConnections) {
                partial = YES;
            }
        } else if (running && !restarting) {
            if (_diagnosticsEnabled != diagnosticsEnabled) {
                _diagnosticsEnabled = diagnosticsEnabled;
                dingo_enable_diagnostics(diagnosticsEnabled ? 1 : 0);
            }
            if (diagnosticsEnabled && collectConnections) {
                connections = [self drainRecentDiagnosticsLocked];
            }
            if (collectConnections) {
                [self drainRecentFlowsLockedIntoActiveTcp:&activeTcp
                                                    flows:&flows
                                                  partial:&partial];
            }
        } else if (running && restarting) {
            if (collectConnections) {
                partial = YES;
            }
        } else if (!running && _diagnosticsEnabled) {
            _diagnosticsEnabled = NO;
            dingo_enable_diagnostics(0);
        }
    }

    int64_t up = 0, down = 0;
    if (running && !restarting) {
        meow_engine_traffic(&up, &down);
    }
    int64_t totalUp = baseUp + (up > 0 ? up : 0);
    int64_t totalDown = baseDown + (down > 0 ? down : 0);

    return @{
        DingoIPCFieldState: running ? DingoStateConnected : DingoStateDisconnected,
        DingoIPCFieldUploaded: @(totalUp),
        DingoIPCFieldDownloaded: @(totalDown),
        DingoIPCFieldConnectedAt: (running && connAt > 0) ? @(connAt) : [NSNull null],
        DingoIPCFieldError: [NSNull null],
        DingoIPCFieldRevision: @(running && rev > 0 ? rev : 0),
        DingoIPCFieldConnections: connections,
        DingoIPCFieldActiveTcp: @(activeTcp),
        DingoIPCFieldFlows: flows,
        DingoIPCFieldPartial: @(partial),
    };
}

- (NSData *)probeWithRequest:(NSData *)request {
    int64_t revision = 0;
    BOOL ready = NO;
    @synchronized (_diagnosticsLock) {
        BOOL restarting = _restarting;
        @synchronized (self) {
            ready = _started && !restarting;
            revision = _revision;
        }
    }
    NSString *json = [[NSString alloc] initWithData:request encoding:NSUTF8StringEncoding];
    char *raw = ready && json ? dingo_probe(json.UTF8String, revision) : NULL;
    if (!raw) {
        return [ready ? @"{\"error\":\"failed\"}" : @"{\"error\":\"inactive\"}"
            dataUsingEncoding:NSUTF8StringEncoding];
    }
    NSData *answer = [NSData dataWithBytes:raw length:strlen(raw)];
    meow_string_free(raw);
    return answer;
}

- (int)runHealthProbeWithTimeoutMs:(int)timeoutMs {
    if (!self.isStarted) {
        return -1;
    }
    int result = meow_tun_health_probe(DingoTunnelClientIPv4Address.UTF8String,
                                       DingoTunnelDNSServerIPv4Address.UTF8String,
                                       timeoutMs);
    if (result != 0) [self logPacketPressure];
    return result;
}

#pragma mark - Packet Ingress Loop

- (void)startIngressLoop {
    atomic_store_explicit(&_ingressRunning, YES, memory_order_relaxed);
    [self readNextPackets];
}

- (void)readNextPackets {
    if (!atomic_load_explicit(&_ingressRunning, memory_order_relaxed)) {
        return;
    }
    uint64_t epoch = atomic_load_explicit(&_ingressEpoch, memory_order_relaxed);
    __weak __typeof__(self) weak = self;
    [_flow readPacketsWithCompletionHandler:^(NSArray<NSData *> *packets,
                                              NSArray<NSNumber *> *protocols) {
        (void)protocols;
        @autoreleasepool {
            __strong __typeof__(weak) self = weak;
            if (!self) return;
            if (!atomic_load_explicit(&self->_ingressRunning, memory_order_relaxed)) return;
            if (atomic_load_explicit(&self->_ingressEpoch, memory_order_relaxed) != epoch) return;

            // Keep a single outstanding read. A zero result can include
            // backpressure drops inside Rust, so this counts submissions only.
            int64_t submitted = 0;
            BOOL failed = NO;
            for (NSData *pkt in packets) {
                if (pkt.length == 0) continue;
                if (meow_tun_ingest(pkt.bytes, pkt.length) == 0) {
                    submitted++;
                } else {
                    failed = YES;
                }
            }
            atomic_fetch_add_explicit(&self->_ingressPackets, submitted, memory_order_relaxed);
            if (failed) {
                uint64_t errors = atomic_fetch_add_explicit(&self->_ingressErrorBatches, 1,
                                                            memory_order_relaxed) + 1;
                if ((errors & (errors - 1)) == 0) {
                    os_log_error(DingoEngineLog(), "Ingress batches with FFI errors=%llu", errors);
                }
            }
            [self readNextPackets];
        }
    }];
}

#pragma mark - Network Path Monitor

- (void)startPathMonitor {
    if (self.useExternalPathMonitor || _pathMonitor) {
        return;
    }
    nw_path_monitor_t monitor = nw_path_monitor_create();
    if (self.mobileMode) {
        // Prohibit virtual utun ("other") so we track physical Wi-Fi/Cellular/Wired transitions.
        nw_path_monitor_prohibit_interface_type(monitor, nw_interface_type_other);
    }
    nw_path_monitor_set_queue(monitor,
                              dispatch_queue_create("net.xvv.dingo.tunnel.path", DISPATCH_QUEUE_SERIAL));
    __weak __typeof__(self) weak = self;
    __weak nw_path_monitor_t weakMonitor = monitor;
    nw_path_monitor_set_update_handler(monitor, ^(nw_path_t path) {
        BOOL satisfied = (nw_path_get_status(path) == nw_path_status_satisfied);
        int kind = DingoNetworkKindForPath(path);

        __strong __typeof__(weak) self = weak;
        if (!self) return;
        void (^cb)(BOOL, int) = nil;
        @synchronized (self) {
            if (!self->_pathMonitor || self->_pathMonitor != weakMonitor) return;
            cb = self->_onNetworkPathChanged;
            if (!cb) {
                meow_engine_set_network_kind(kind);
                return;
            }
            if (self->_hasObservedPath && self->_lastObservedSatisfied == satisfied &&
                self->_lastObservedNetworkKind == kind) return;
            self->_hasObservedPath = YES;
            self->_lastObservedSatisfied = satisfied;
            self->_lastObservedNetworkKind = kind;
        }
        cb(satisfied, kind);
    });
    @synchronized (self) {
        _pathMonitor = monitor;
    }
    nw_path_monitor_start(monitor);
}

- (void)stopPathMonitor {
    if (!_pathMonitor) {
        return;
    }
    nw_path_monitor_t monitor = _pathMonitor;
    @synchronized (self) {
        _pathMonitor = nil;
        _hasObservedPath = NO;
        _lastObservedSatisfied = NO;
        _lastObservedNetworkKind = MEOW_NETWORK_KIND_NONE;
    }
    nw_path_monitor_cancel(monitor);
    meow_engine_set_network_kind(MEOW_NETWORK_KIND_NONE);
}

#pragma mark - Time Zone Observer

- (void)startTimeZoneObserver {
    if (_timeZoneObserver) {
        return;
    }
    _timeZoneObserver = [[NSNotificationCenter defaultCenter]
        addObserverForName:NSSystemTimeZoneDidChangeNotification
                    object:nil
                     queue:nil
                usingBlock:^(NSNotification *note) {
        (void)note;
        [NSTimeZone resetSystemTimeZone];
        DingoPushSystemTimeZone();
    }];
}

- (void)stopTimeZoneObserver {
    if (!_timeZoneObserver) {
        return;
    }
    [[NSNotificationCenter defaultCenter] removeObserver:_timeZoneObserver];
    _timeZoneObserver = nil;
}

@end

NS_ASSUME_NONNULL_END
