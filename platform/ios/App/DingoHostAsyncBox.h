#import <Foundation/Foundation.h>

#import "DingoHostInternal.h"

NS_ASSUME_NONNULL_BEGIN

/// One-shot completion box used to turn NetworkExtension callbacks into bounded
/// synchronous waits for the Rust worker thread.
DINGO_HOST_INTERNAL
@interface DingoHostAsyncBox : NSObject
@property (nonatomic, strong, nullable) id value;
@property (nonatomic, strong, nullable) NSError *error;

/// First completion wins; later calls are ignored.
- (void)completeWithValue:(nullable id)value error:(nullable NSError *)error;
/// Returns YES when completed before the timeout.
- (BOOL)waitWithTimeout:(NSTimeInterval)seconds;
@end

NS_ASSUME_NONNULL_END
