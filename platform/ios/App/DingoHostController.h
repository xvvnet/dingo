#import <Foundation/Foundation.h>

#import "DingoHostInternal.h"

NS_ASSUME_NONNULL_BEGIN

/// Owns connection state (session epoch / connect-attempt generation, last
/// observed counters and error) and routes validated host requests to the
/// NetworkExtension coordinator and the provider IPC.
DINGO_HOST_INTERNAL
@interface DingoHostController : NSObject
+ (instancetype)sharedController;

/// Entry used by `dingo_host_request`. Never call from the main thread; always
/// returns a snapshot JSON string (errors are encoded as `state: "error"`).
- (NSString *)handleRequestJSON:(NSString *)jsonString;
@end

NS_ASSUME_NONNULL_END
