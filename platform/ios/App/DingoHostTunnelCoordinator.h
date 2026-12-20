#import <Foundation/Foundation.h>
#import <NetworkExtension/NetworkExtension.h>
#import <stdint.h>

#import "DingoHostInternal.h"

NS_ASSUME_NONNULL_BEGIN

typedef NS_ENUM(NSUInteger, DingoConnectObservation) {
    DingoConnectObservationWaiting = 0,
    DingoConnectObservationActive = 1,
    DingoConnectObservationConnected = 2,
    DingoConnectObservationFailed = 3,
};

/// Maps an NE/VPN error to the user-facing message surfaced through the host contract.
DINGO_HOST_INTERNAL NSString *DingoHostFormatNEError(NSError *_Nullable error, NSString *context);
/// NEVPNStatus -> canonical snapshot state string.
DINGO_HOST_INTERNAL NSString *DingoHostStateStringForVPNStatus(NEVPNStatus status);

/// Stateless NetworkExtension helpers: manager discovery/configuration and bounded
/// waits on `NETunnelProviderSession`. Local operation generation and shared
/// session epoch bookkeeping live in DingoHostController, never here.
DINGO_HOST_INTERNAL
@interface DingoHostTunnelCoordinator : NSObject

+ (NSString *)tunnelExtensionBundleIdentifier;
+ (BOOL)hasEmbeddedTunnelExtension;
+ (nullable NSString *)appGroupDirectory;

/// Returns nil with `error` unset when no manager exists for the extension.
+ (nullable NETunnelProviderManager *)loadManagerForExtension:(NSString *)extBundleID
                                                      timeout:(NSTimeInterval)timeout
                                                        error:(NSError *_Nullable *_Nullable)errorOut;

+ (BOOL)configureAndSaveManager:(NETunnelProviderManager *)manager
                    extensionID:(NSString *)extBundleID
                          error:(NSError *_Nullable *_Nullable)errorOut;

+ (NEVPNStatus)waitForSession:(NETunnelProviderSession *)session
                   untilMatch:(BOOL (^)(NEVPNStatus status))predicate
                      timeout:(NSTimeInterval)timeout;

/// Waits until the session is Disconnected/Invalid (or the timeout elapses).
+ (void)waitForDisconnected:(NETunnelProviderSession *)session timeout:(NSTimeInterval)timeout;

+ (DingoConnectObservation)waitForConnectOutcome:(NETunnelProviderSession *)session
                                didObserveActive:(BOOL *_Nullable)outObservedActive
                                         timeout:(NSTimeInterval)timeout;

+ (nullable NSString *)lastDisconnectErrorStringForConnection:(NEVPNConnection *)connection;

/// In-memory start options passed to `startTunnelWithOptions:` (never persisted).
+ (NSDictionary<NSString *, NSObject *> *)startOptionsWithYAML:(NSString *)yaml
                                                      revision:(int64_t)revision
                                                     expiresAt:(int64_t)expiresAt
                                                     requestId:(uint64_t)requestId
                                                  sessionEpoch:(uint64_t)sessionEpoch;

@end

NS_ASSUME_NONNULL_END
