#import <Foundation/Foundation.h>
#import "DingoPacketWriter.h"

NS_ASSUME_NONNULL_BEGIN

/**
 * Manages the meow-ios-ffi Rust engine + tun2socks lifecycle inside the macOS
 * Network Extension process.
 *
 * Caller must serialize lifecycle calls (`start*`, `reload*`, `stop`) on a
 * single serial control queue. `statusSnapshot*` and `renewExpiry:*` are safe
 * to call from any thread.
 */
@interface DingoTunnelEngine : NSObject

@property (nonatomic, readonly, getter=isStarted) BOOL started;
@property (nonatomic, readonly) BOOL ipv6Enabled;
@property (nonatomic, readonly) BOOL diagnosticsEnabled;
@property (nonatomic, readonly) int64_t revision;
@property (nonatomic, readonly) int64_t expiresAt;
@property (nonatomic, readonly) int64_t connectedAtMs;
@property (nonatomic, readonly) int mixedPort;
@property (nonatomic, readonly) int dnsPort;
@property (nonatomic, readonly) int64_t ingressPackets;
@property (nonatomic, readonly) int64_t egressPackets;

/**
 * Invoked on the engine's control queue after the tunnel stops itself due to
 * reaching `expiresAt`. Providers should cancel the tunnel from this callback.
 */
@property (nonatomic, copy, nullable) void (^onExpired)(int64_t revision, int64_t expiresAt);

/**
 * Optional wall-clock override (Unix seconds) for deterministic unit tests.
 * Production leaves this nil and uses `time(NULL)` + `dispatch_walltime`.
 */
@property (nonatomic, copy, nullable) int64_t (^nowSecondsProvider)(void);

- (instancetype)initWithPacketFlow:(id<DingoPacketFlow>)flow
                     homeDirectory:(nullable NSString *)homeDirectory
                      controlQueue:(nullable dispatch_queue_t)controlQueue NS_DESIGNATED_INITIALIZER;
- (instancetype)initWithPacketFlow:(id<DingoPacketFlow>)flow
                     homeDirectory:(nullable NSString *)homeDirectory;
- (instancetype)initWithPacketFlow:(id<DingoPacketFlow>)flow;
- (instancetype)init NS_UNAVAILABLE;

/**
 * Validates raw Clash/meow YAML with `meow_engine_validate_config`.
 * Does not alter any running engine.
 */
+ (BOOL)validateYAML:(NSString *)yaml error:(NSError *_Nullable *_Nullable)error;

/**
 * Patches YAML for loopback-only Fake-IP operation, validates it, starts the
 * meow engine + tun2socks bridge, applies opt-in diagnostics state, schedules
 * optional expiry (`expiresAt` Unix seconds, 0 = none), and starts packet ingress.
 */
- (BOOL)startWithYAML:(NSString *)yaml
             revision:(int64_t)revision
          ipv6Enabled:(BOOL)ipv6Enabled
   diagnosticsEnabled:(BOOL)diagnosticsEnabled
            expiresAt:(int64_t)expiresAt
                error:(NSError *_Nullable *_Nullable)error;

- (BOOL)startWithYAML:(NSString *)yaml
             revision:(int64_t)revision
          ipv6Enabled:(BOOL)ipv6Enabled
                error:(NSError *_Nullable *_Nullable)error;

/**
 * Applies a validated YAML update to the running engine.
 *
 * - Validates and patches the new YAML BEFORE disturbing the running engine.
 * - When YAML is unchanged, attempts zero-downtime hot reload via
 *   `meow_engine_reload` (re-applying diagnostics afterwards).
 * - When YAML changed (so DNS/hosts/sniffer/IPv6/etc. are never silently
 *   ignored by upstream hot reload) or if hot reload fails, performs an
 *   in-place engine restart with automatic rollback to the previous known-good
 *   configuration on start failure, preserving monotonic traffic counters and
 *   the single packet read loop.
 * - Updates optional expiry (`expiresAt > 0`; `0` preserves existing deadline).
 *
 * On failure, inspect `self.isStarted`: if YES, the previous config is still
 * running safely (either untouched or rolled back); if NO, both restart and
 * rollback failed and the tunnel must cancel.
 */
- (BOOL)reloadWithYAML:(NSString *)yaml
              revision:(int64_t)revision
           ipv6Enabled:(BOOL)ipv6Enabled
    diagnosticsEnabled:(BOOL)diagnosticsEnabled
             expiresAt:(int64_t)expiresAt
          restartedOut:(nullable BOOL *)restartedOut
                 error:(NSError *_Nullable *_Nullable)error;

- (BOOL)reloadWithYAML:(NSString *)yaml
              revision:(int64_t)revision
           ipv6Enabled:(BOOL)ipv6Enabled
          restartedOut:(nullable BOOL *)restartedOut
                 error:(NSError *_Nullable *_Nullable)error;

/**
 * Synchronizes `meow_tun_set_ipv6_enabled` and `self.ipv6Enabled` with OS
 * tunnel network settings (e.g. after `setTunnelNetworkSettings:` succeeds).
 */
- (void)applyIPv6Enabled:(BOOL)ipv6Enabled;

/**
 * Renews or updates the active expiry deadline (`expiresAt` Unix seconds) ONLY
 * when `revision > 0` matches the currently running engine revision.
 * Returns YES if accepted for the matching revision, NO if ignored.
 */
- (BOOL)renewExpiry:(int64_t)expiresAt forMatchingRevision:(int64_t)revision;

/**
 * Asynchronously evaluates wall-clock expiry on the control queue (e.g. on
 * macOS wake) and stops the tunnel immediately if `expiresAt` has passed.
 */
- (void)evaluateExpiryIfNeeded;

/**
 * Terminal stop: cancels expiry timer, forces diagnostics OFF, stops packet
 * ingress, path monitoring, tun2socks (blocking until egress loop drains),
 * engine, releases writer context, and removes ephemeral config files. Idempotent.
 */
- (void)stop;

/**
 * Returns a Snapshot-compatible status dictionary without altering diagnostics:
 *   {state, uploaded, downloaded, connectedAt, revision, error}
 */
- (NSDictionary<NSString *, id> *)statusSnapshot;

/**
 * Applies diagnostics opt-in state on change, collects up to 32 newly ended
 * TCP/UDP connection diagnostic samples when `diagnosticsEnabled && collectConnections`,
 * collects bounded local TCP/UDP flow statistics (`activeTcp`, `flows`, `partial`)
 * whenever `collectConnections` is YES (independent of diagnostics/reporting),
 * and returns a Snapshot-compatible dictionary.
 */
- (NSDictionary<NSString *, id> *)statusSnapshotWithDiagnostics:(BOOL)diagnosticsEnabled
                                             collectConnections:(BOOL)collectConnections;

/**
 * Active in-TUN DNS health probe via `meow_tun_health_probe`.
 * Returns 0 on success, negative error code otherwise.
 */
- (int)runHealthProbeWithTimeoutMs:(int)timeoutMs;

@end

NS_ASSUME_NONNULL_END
