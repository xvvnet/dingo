// Compile-time guard for the public Apple C ABI that Rust links against. Compiled (never
// linked) for every iOS SDK by verify-ios-host.sh with -Werror, so a header change that
// breaks an enum value, struct layout or function signature fails the build.

#import <stddef.h>
#import <stdint.h>

#import "DingoHostBridge.h"
#import "DingoIOSIPC.h"
#import "DingoSharedKeychain.h"
#import "dingo_tunnel_control.h"

_Static_assert(DINGO_TUNNEL_ERROR_NONE == 0, "DingoTunnelErrorKind");
_Static_assert(DINGO_TUNNEL_ERROR_INVALID_REQUEST == 1, "DingoTunnelErrorKind");
_Static_assert(DINGO_TUNNEL_ERROR_UNCONFIGURED == 2, "DingoTunnelErrorKind");
_Static_assert(DINGO_TUNNEL_ERROR_UNAUTHORIZED == 3, "DingoTunnelErrorKind");
_Static_assert(DINGO_TUNNEL_ERROR_REVOKED == 4, "DingoTunnelErrorKind");
_Static_assert(DINGO_TUNNEL_ERROR_EXPIRED == 5, "DingoTunnelErrorKind");
_Static_assert(DINGO_TUNNEL_ERROR_STALE_SESSION == 6, "DingoTunnelErrorKind");
_Static_assert(DINGO_TUNNEL_ERROR_CANCELLED == 7, "DingoTunnelErrorKind");
_Static_assert(DINGO_TUNNEL_ERROR_NETWORK == 8, "DingoTunnelErrorKind");
_Static_assert(DINGO_TUNNEL_ERROR_SERVER == 9, "DingoTunnelErrorKind");
_Static_assert(DINGO_TUNNEL_ERROR_ENGINE == 10, "DingoTunnelErrorKind");
_Static_assert(DINGO_TUNNEL_ERROR_INTERNAL == 11, "DingoTunnelErrorKind");

_Static_assert(offsetof(DingoTunnelEngineStats, state) == 0, "DingoTunnelEngineStats.state");
_Static_assert(offsetof(DingoTunnelEngineStats, uploaded) == 8, "DingoTunnelEngineStats.uploaded");
_Static_assert(offsetof(DingoTunnelEngineStats, downloaded) == 16, "DingoTunnelEngineStats.downloaded");
_Static_assert(offsetof(DingoTunnelEngineStats, connected_at_ms) == 24, "DingoTunnelEngineStats.connected_at_ms");
_Static_assert(offsetof(DingoTunnelEngineStats, revision) == 32, "DingoTunnelEngineStats.revision");
_Static_assert(offsetof(DingoTunnelEngineStats, active_tcp) == 40, "DingoTunnelEngineStats.active_tcp");
_Static_assert(offsetof(DingoTunnelEngineStats, session_epoch) == 48, "DingoTunnelEngineStats.session_epoch");
_Static_assert(sizeof(DingoTunnelEngineStats) == 56, "DingoTunnelEngineStats size");

// Exact signatures of the exported host symbols (assignment fails on any mismatch).
__attribute__((unused)) static char *(*const kHostRequest)(const char *) = &dingo_host_request;
__attribute__((unused)) static void (*const kHostFree)(char *) = &dingo_host_free;
__attribute__((unused)) static char *(*const kAppGroupDir)(void) = &dingo_ios_app_group_dir;
