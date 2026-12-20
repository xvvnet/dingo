#import <Foundation/Foundation.h>
#import <NetworkExtension/NetworkExtension.h>

#import "DingoHostInternal.h"

NS_ASSUME_NONNULL_BEGIN

/// Packet Tunnel provider IPC (`sendProviderMessage`) for the foreground app.
DINGO_HOST_INTERNAL
@interface DingoHostProviderIPC : NSObject

/// `status` command. Revision is only forwarded together with `expiresAt`.
+ (NSDictionary *)statusCommandWithRevision:(int64_t)revision
                                  expiresAt:(int64_t)expiresAt
                        includeStatusFields:(BOOL)includeStatusFields;

+ (NSDictionary *)reloadCommandWithYAML:(NSString *)yaml
                               revision:(int64_t)revision
                              expiresAt:(int64_t)expiresAt;

/// Sends one JSON command and waits (bounded) for a JSON-object reply capped at
/// kMaxProviderReplyBytes. Error codes 1020-1025 are stable.
+ (nullable NSDictionary *)sendJSON:(NSDictionary *)payload
                          toSession:(NETunnelProviderSession *)session
                            timeout:(NSTimeInterval)timeout
                              error:(NSError *_Nullable *_Nullable)errorOut;
@end

NS_ASSUME_NONNULL_END
