#import <Foundation/Foundation.h>
#import <NetworkExtension/NetworkExtension.h>
#import <stdint.h>

#import "DingoHostInternal.h"

NS_ASSUME_NONNULL_BEGIN

/// Packet Tunnel provider IPC (`sendProviderMessage`) for the foreground app.
DINGO_HOST_INTERNAL
@interface DingoHostProviderIPC : NSObject

/// `status` command. Revision is only forwarded together with `expiresAt`.
/// `requestId` is forwarded when non-zero; `sessionEpoch` is always forwarded (0 = unknown).
+ (NSDictionary *)statusCommandWithRevision:(int64_t)revision
                                  expiresAt:(int64_t)expiresAt
                        includeStatusFields:(BOOL)includeStatusFields
                                  requestId:(uint64_t)requestId
                               sessionEpoch:(uint64_t)sessionEpoch;

+ (NSDictionary *)reloadCommandWithYAML:(NSString *)yaml
                               revision:(int64_t)revision
                              expiresAt:(int64_t)expiresAt
                              requestId:(uint64_t)requestId
                           sessionEpoch:(uint64_t)sessionEpoch;

/// Sends one JSON command and waits (bounded) for a JSON-object reply capped at
/// kMaxProviderReplyBytes. Error codes 1020-1025 are stable.
+ (nullable NSDictionary *)sendJSON:(NSDictionary *)payload
                          toSession:(NETunnelProviderSession *)session
                            timeout:(NSTimeInterval)timeout
                              error:(NSError *_Nullable *_Nullable)errorOut;
@end

NS_ASSUME_NONNULL_END
