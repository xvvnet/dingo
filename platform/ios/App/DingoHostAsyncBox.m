#import "DingoHostAsyncBox.h"

#import <dispatch/dispatch.h>

@implementation DingoHostAsyncBox {
    dispatch_semaphore_t _sem;
    BOOL _completed;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        _sem = dispatch_semaphore_create(0);
    }
    return self;
}

- (void)completeWithValue:(nullable id)value error:(nullable NSError *)error {
    @synchronized (self) {
        if (_completed) {
            return;
        }
        _completed = YES;
        self.value = value;
        self.error = error;
    }
    dispatch_semaphore_signal(_sem);
}

- (BOOL)waitWithTimeout:(NSTimeInterval)seconds {
    dispatch_time_t deadline = dispatch_time(DISPATCH_TIME_NOW, (int64_t)(seconds * (double)NSEC_PER_SEC));
    return dispatch_semaphore_wait(_sem, deadline) == 0;
}

@end
