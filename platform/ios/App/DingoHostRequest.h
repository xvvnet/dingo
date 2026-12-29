#import <Foundation/Foundation.h>
#import <stdint.h>

#import "DingoHostInternal.h"

NS_ASSUME_NONNULL_BEGIN

typedef NS_ENUM(NSUInteger, DingoHostAction) {
    DingoHostActionStatus = 0,
    DingoHostActionConnect,
    DingoHostActionReload,
    DingoHostActionDisconnect,
    DingoHostActionTraffic,
    DingoHostActionProbe,
};

/// Validated form of the JSON request Rust passes to `dingo_host_request`.
///
/// Parsing is Foundation-only. Validation order and the error strings are part
/// of the host contract (they surface to the UI), so keep them stable.
DINGO_HOST_INTERNAL
@interface DingoHostRequest : NSObject
@property (nonatomic, readonly) DingoHostAction action;
/// Correlation ID from Rust (0 when omitted by legacy callers).
@property (nonatomic, readonly) uint64_t requestId;
/// Shared persistent auth session epoch from Rust (0 = unknown/omitted).
/// Strictly distinct from DingoHostController's local operation generation.
@property (nonatomic, readonly) uint64_t sessionEpoch;
/// connect/reload only.
@property (nonatomic, readonly, copy, nullable) NSString *yaml;
/// connect/reload: positive. status: optional (0 when absent).
@property (nonatomic, readonly) int64_t revision;
/// 0 when absent.
@property (nonatomic, readonly) int64_t expiresAt;
/// probe only: the request the engine validates.
@property (nonatomic, readonly, copy, nullable) NSDictionary<NSString *, id> *probe;

/// Returns nil and sets `errorResponse` to a ready-to-return error snapshot JSON when invalid.
+ (nullable instancetype)requestFromJSONString:(NSString *)jsonString
                                 errorResponse:(NSString *_Nullable *_Nonnull)errorResponse;
@end

NS_ASSUME_NONNULL_END
