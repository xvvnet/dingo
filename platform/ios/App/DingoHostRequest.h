#import <Foundation/Foundation.h>

#import "DingoHostInternal.h"

NS_ASSUME_NONNULL_BEGIN

typedef NS_ENUM(NSUInteger, DingoHostAction) {
    DingoHostActionStatus = 0,
    DingoHostActionConnect,
    DingoHostActionReload,
    DingoHostActionDisconnect,
};

/// Validated form of the JSON request Rust passes to `dingo_host_request`.
///
/// Parsing is Foundation-only. Validation order and the error strings are part
/// of the host contract (they surface to the UI), so keep them stable.
DINGO_HOST_INTERNAL
@interface DingoHostRequest : NSObject
@property (nonatomic, readonly) DingoHostAction action;
/// connect/reload only.
@property (nonatomic, readonly, copy, nullable) NSString *yaml;
/// connect/reload: positive. status: optional (0 when absent).
@property (nonatomic, readonly) int64_t revision;
/// 0 when absent.
@property (nonatomic, readonly) int64_t expiresAt;

/// Returns nil and sets `errorResponse` to a ready-to-return error snapshot JSON when invalid.
+ (nullable instancetype)requestFromJSONString:(NSString *)jsonString
                                 errorResponse:(NSString *_Nullable *_Nonnull)errorResponse;
@end

NS_ASSUME_NONNULL_END
