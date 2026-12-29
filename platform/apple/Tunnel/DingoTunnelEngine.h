#ifndef DINGO_TUNNEL_ENGINE_H
#define DINGO_TUNNEL_ENGINE_H

#import <Foundation/Foundation.h>
#import <stdint.h>
#import "DingoPacketWriter.h"

NS_ASSUME_NONNULL_BEGIN

/**
 * Manages the meow-ios-ffi Rust engine + tun2socks lifecycle inside Apple
 * (macOS and iOS) Network Extension processes.
 *
 * Caller must serialize lifecycle calls (`start*`, `reload*`, `restart*`, `stop`)
 * on a single serial control queue. `statusSnapshot*`, `readStatsWithState:...`,
 * `probeWithRequest:`, `renewExpiry:*`, `updateNetworkKind:`, `closeAllTCPFlows`, and
 * `handleMemoryPressureCritical:` are safe to call from any thread.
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
 * Mobile hardening mode (defaults to YES on iOS, NO on macOS).
 * When enabled:
 *   - Remote connection diagnostic samples are permanently disabled
 *     (connections = [], dingo_enable_diagnostics(0)).
 *   - Local on-demand flow statistics (`flows`, `activeTcp`, `partial`) remain
 *     available strictly via local IPC when `collectConnections == YES`, while
 *     internal control heartbeats (`readStatsWithState:...`) stay aggregate-only.
 *   - Bounded mobile tun2socks idle/wait deadlines are configured before start.
 *   - Ephemeral patched config & API credential files are unlinked immediately
 *     after meow_engine_start / meow_engine_reload completes.
 *   - Internal path monitor prohibits nw_interface_type_other to track physical
 *     interfaces outside utun.
 *   - Sensitive error details/paths are omitted from unified os_log output.
 */
@property (nonatomic, assign) BOOL mobileMode;

/**
 * When YES, the caller drives `updateNetworkKind:` externally (e.g. from
 * NEProvider.defaultPath KVO) and the engine skips spawning its own
 * nw_path_monitor_t.
 */
@property (nonatomic, assign) BOOL useExternalPathMonitor;

/**
 * Invoked on the engine's control queue after the tunnel stops itself due to
 * reaching `expiresAt`. Providers should cancel the tunnel from this callback.
 */
@property (nonatomic, copy, nullable) void (^onExpired)(int64_t revision, int64_t expiresAt);

/**
 * Optional callback on the path monitor queue. When set, the provider
 * owns updateNetworkKind: so it can reconcile physical and default paths.
 */
@property (nonatomic, copy, nullable) void (^onNetworkPathChanged)(BOOL satisfied, int networkKind);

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
 * Selects where the engine's next rule-set and geodata downloads come from. `resource` is
 * `{source, serverUrl?, token?}`; anything else is an error and leaves no source. Set it before
 * validating or starting. Process-wide; `stop` and a failed start forget it. Any thread.
 */
+ (BOOL)setResourceSource:(nullable id)resource error:(NSError *_Nullable *_Nullable)error;

/**
 * Patches YAML for loopback-only Fake-IP operation, validates it, starts the
 * meow engine + tun2socks bridge, applies opt-in diagnostics state (forced OFF
 * in mobileMode), schedules optional expiry (`expiresAt` Unix seconds, 0 = none),
 * and starts packet ingress.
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
 *   `meow_engine_reload` (re-applying diagnostics afterwards on desktop).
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
 * Performs an in-place engine restart of the currently active configuration
 * (e.g., if a post-wake/path-change health probe detects a wedged data path),
 * preserving monotonic traffic counters and the single packet read loop.
 * Must be called on the serial control queue.
 */
- (BOOL)restartCurrentConfigWithError:(NSError *_Nullable *_Nullable)error;

/**
 * Synchronizes `meow_tun_set_ipv6_enabled` and `self.ipv6Enabled` with OS
 * tunnel network settings (e.g. after `setTunnelNetworkSettings:` succeeds).
 */
- (void)applyIPv6Enabled:(BOOL)ipv6Enabled;

/**
 * Reports the current underlying physical network kind (`MEOW_NETWORK_KIND_*`)
 * to the engine.
 */
- (void)updateNetworkKind:(int)kind;

/**
 * Renews or updates the active expiry deadline (`expiresAt` Unix seconds) ONLY
 * when `revision > 0` matches the currently running engine revision.
 * Returns YES if accepted for the matching revision, NO if ignored.
 */
- (BOOL)renewExpiry:(int64_t)expiresAt forMatchingRevision:(int64_t)revision;

/**
 * Asynchronously evaluates wall-clock expiry on the control queue (e.g. on
 * sleep/wake or path change) and stops the tunnel immediately if `expiresAt`
 * has passed.
 */
- (void)evaluateExpiryIfNeeded;

/**
 * Aborts all in-flight TCP flows tracked by tun2socks without restarting the
 * engine or TUN (useful on physical network handoff or critical memory pressure).
 * Returns the number of flows aborted.
 */
- (int)closeAllTCPFlows;

/**
 * Responds to OS memory pressure notifications by relieving malloc zones and,
 * on critical pressure under high active flow count, shedding stale/excess
 * in-flight TCP flows to stay below iOS PacketTunnel jetsam limits.
 */
- (void)handleMemoryPressureCritical:(BOOL)critical;

/**
 * Terminal stop: cancels expiry timer, forces diagnostics OFF, stops packet
 * ingress, path monitoring, tun2socks (blocking until egress loop drains),
 * engine, releases writer context, and removes ephemeral config files. Idempotent.
 */
- (void)stop;

/**
 * Fast, non-blocking aggregate stats reader suitable for `DingoTunnelControl`'s
 * `get_stats` callback (no JSON serialization, no flow/connection sampling).
 * `state`: 0 = disconnected, 1 = connecting, 2 = connected, 3 = disconnecting, 4 = error.
 */
- (BOOL)readStatsWithState:(uint8_t *_Nullable)outState
                  uploaded:(uint64_t *_Nullable)outUploaded
                downloaded:(uint64_t *_Nullable)outDownloaded
             connectedAtMs:(uint64_t *_Nullable)outConnectedAtMs
                  revision:(uint64_t *_Nullable)outRevision
                 activeTcp:(uint64_t *_Nullable)outActiveTcp;

/**
 * Returns a Snapshot-compatible status dictionary without altering diagnostics:
 *   {state, uploaded, downloaded, connectedAt, revision, error}
 */
- (NSDictionary<NSString *, id> *)statusSnapshot;

/// Live counters only. No collection, renewal or diagnostic state changes.
- (NSDictionary<NSString *, id> *)trafficSnapshot;

/**
 * Applies diagnostics opt-in state on change (always OFF in mobileMode), collects
 * up to 32 newly ended TCP/UDP remote diagnostic samples when desktop
 * `diagnosticsEnabled && collectConnections` (always `connections: []` in
 * mobileMode), collects real bounded local TCP/UDP flow statistics whenever
 * `collectConnections` is YES (both macOS and iOS local IPC on demand), and
 * returns a Snapshot-compatible dictionary.
 */
- (NSDictionary<NSString *, id> *)statusSnapshotWithDiagnostics:(BOOL)diagnosticsEnabled
                                             collectConnections:(BOOL)collectConnections;

/**
 * Run one fixed diagnostic. `request` is {"id","revision","kind","node"?} as JSON; the answer is
 * {"id","results"} or {"error"} as JSON. Blocks for up to 47 s, or until the engine stops, so
 * call it on a concurrent queue and hold no lock.
 */
- (NSData *)probeWithRequest:(NSData *)request;

/**
 * Active in-TUN DNS health probe via `meow_tun_health_probe`.
 * Returns 0 on success, negative error code otherwise.
 */
- (int)runHealthProbeWithTimeoutMs:(int)timeoutMs;

@end

NS_ASSUME_NONNULL_END

#endif /* DINGO_TUNNEL_ENGINE_H */
