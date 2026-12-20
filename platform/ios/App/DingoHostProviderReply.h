#import <Foundation/Foundation.h>

#import "DingoHostInternal.h"

NS_ASSUME_NONNULL_BEGIN

/// Typed view over a Packet Tunnel provider IPC reply (`status` / `reload`).
/// Foundation-only so reply handling can be tested without NetworkExtension.
DINGO_HOST_INTERNAL
@interface DingoHostProviderReply : NSObject
@property (nonatomic, readonly) int64_t uploaded;
@property (nonatomic, readonly) int64_t downloaded;
@property (nonatomic, readonly) int64_t connectedAtMs;
@property (nonatomic, readonly) int64_t revision;
@property (nonatomic, readonly) int64_t activeTcp;
@property (nonatomic, readonly, copy) NSString *state;
@property (nonatomic, readonly, copy, nullable) NSString *errorMessage;
/// `reload` only: provider `ok` flag.
@property (nonatomic, readonly) BOOL ok;
/// `status` with status fields only: bounded flow rows.
@property (nonatomic, readonly, copy, nullable) NSArray *flows;
@property (nonatomic, readonly) BOOL partial;

/// `fallbackConnectedAtMs` is used when the reply carries no positive `connectedAt`.
+ (instancetype)statusReplyFromDictionary:(NSDictionary *)reply
                    fallbackConnectedAtMs:(int64_t)fallbackConnectedAtMs
                      includeStatusFields:(BOOL)includeStatusFields;

+ (instancetype)reloadReplyFromDictionary:(NSDictionary *)reply
                     fallbackConnectedAtMs:(int64_t)fallbackConnectedAtMs;
@end

NS_ASSUME_NONNULL_END
