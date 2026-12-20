#import <Foundation/Foundation.h>
#import <stdint.h>

#import "DingoHostInternal.h"

@class DingoHostRequest;

NS_ASSUME_NONNULL_BEGIN

/// Owns connection state (local operation generation, observed shared persistent
/// session epoch, last observed counters and error) and routes validated host
/// requests to the NetworkExtension coordinator and the provider IPC.
DINGO_HOST_INTERNAL
@interface DingoHostController : NSObject
+ (instancetype)sharedController;

/// Optional override used by unit tests to supply the shared persistent
/// `sessionEpoch` without an App Group entitlement. When nil, reads from
/// `<appGroupDir>/runtime/session-epoch.json`.
@property (nonatomic, copy, nullable) uint64_t (^sharedSessionEpochReader)(void);

/// Entry used by `dingo_host_request`. Never call from the main thread; always
/// returns a snapshot JSON string (errors are encoded as `state: "error"`).
- (NSString *)handleRequestJSON:(NSString *)jsonString;

/// Internal reply processors exposed for Foundation/macOS unit tests so reply
/// correlation, stale rejection, counter protection, and redacted tracing can
/// be verified without a live NetworkExtension session.
- (NSString *)applyStatusProviderReply:(nullable NSDictionary *)replyDict
                              ipcError:(nullable NSError *)ipcErr
                 fallbackConnectedAtMs:(int64_t)fallbackConnectedAtMs
                   includeStatusFields:(BOOL)includeStatusFields
                               request:(DingoHostRequest *)request
                         sentRequestId:(uint64_t)sentRequestId
                          currentEpoch:(uint64_t)currentEpoch;

- (NSString *)applyReloadProviderReply:(nullable NSDictionary *)replyDict
                              ipcError:(nullable NSError *)ipcErr
                      sessionConnected:(BOOL)sessionConnected
                 fallbackConnectedAtMs:(int64_t)fallbackConnectedAtMs
                               request:(DingoHostRequest *)request
                         sentRequestId:(uint64_t)sentRequestId
                          currentEpoch:(uint64_t)currentEpoch;

/// Exposed for unit-test assertions that local operation generation never
/// collides with or leaks into shared persistent `sessionEpoch`.
- (uint64_t)currentOperationGeneration;
- (uint64_t)currentSharedSessionEpoch;
@end

NS_ASSUME_NONNULL_END
