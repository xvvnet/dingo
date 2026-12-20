#import <Foundation/Foundation.h>
#import <os/log.h>

#import "DingoHostInternal.h"

NS_ASSUME_NONNULL_BEGIN

/// Shared `net.xvv.dingo.ios` / `host` log handle.
DINGO_HOST_INTERNAL os_log_t DingoHostLog(void);

NS_ASSUME_NONNULL_END
