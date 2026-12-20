#import "DingoHostLog.h"

#import <dispatch/dispatch.h>

os_log_t DingoHostLog(void) {
    static os_log_t log = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        log = os_log_create("net.xvv.dingo.ios", "host");
    });
    return log;
}
