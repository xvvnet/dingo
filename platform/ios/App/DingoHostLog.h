#import <Foundation/Foundation.h>
#import <os/log.h>
#import <stdint.h>

#import "DingoHostInternal.h"

NS_ASSUME_NONNULL_BEGIN

// Fixed timeout classifications emitted by redacted host traces.
#define DingoHostTimeoutNone DingoIOSTimeoutKindNone
static NSString *const DingoHostTimeoutManagerLoad     = @"managerLoad";
static NSString *const DingoHostTimeoutManagerSave     = @"managerSave";
static NSString *const DingoHostTimeoutManagerReload   = @"managerReload";
static NSString *const DingoHostTimeoutTunnelStart     = @"tunnelStart";
static NSString *const DingoHostTimeoutTunnelStop      = @"tunnelStop";
static NSString *const DingoHostTimeoutProviderStatus  = @"providerStatus";
static NSString *const DingoHostTimeoutProviderReload  = @"providerReload";
static NSString *const DingoHostTimeoutDisconnectError = @"disconnectError";

/// Shared `net.xvv.dingo.ios` / `host` log handle.
DINGO_HOST_INTERNAL os_log_t DingoHostLog(void);

/// Maps a host/NE NSError to a fixed redacted timeout classification (`none` if not a timeout).
DINGO_HOST_INTERNAL NSString *DingoHostTimeoutKindForError(NSError *_Nullable error,
                                                           NSString *_Nullable providerTimeoutKind);

/// Emits a low-noise redacted trace event via `os_log` (and notifies any test observer).
DINGO_HOST_INTERNAL void DingoHostEmitTrace(BOOL isError,
                                            NSString *source,
                                            uint64_t requestId,
                                            uint64_t reqEpoch,
                                            uint64_t curEpoch,
                                            uint64_t opGen,
                                            NSString *_Nullable fromState,
                                            NSString *_Nullable toState,
                                            NSString *_Nullable timeoutKind,
                                            NSString *_Nullable errorKind,
                                            NSString *outcome,
                                            int64_t revision,
                                            long errorCode);

/// Optional observer hook for unit tests (pass nil to clear).
typedef void (^DingoHostTraceObserver)(NSString *line, BOOL isError);
DINGO_HOST_INTERNAL void DingoHostSetTraceObserver(DingoHostTraceObserver _Nullable observer);

NS_ASSUME_NONNULL_END
