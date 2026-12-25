// Connect attempts that outlive the connect call, driven through a scripted
// NetworkExtension session. Only the coordinator's system calls are replaced.
#import <NetworkExtension/NetworkExtension.h>
#import <objc/runtime.h>

#import "DingoHostController.h"
#import "DingoHostTunnelCoordinator.h"

@interface DingoFakeSession : NSObject
@property (atomic) NEVPNStatus status;
@end

@implementation DingoFakeSession
- (BOOL)startTunnelWithOptions:(NSDictionary *)options andReturnError:(NSError **)error {
    (void)options;
    (void)error;
    return YES;
}
@end

@interface DingoFakeManager : NSObject
@property (nonatomic, strong) DingoFakeSession *connection;
@end

@implementation DingoFakeManager
- (BOOL)isEnabled {
    return YES;
}
@end

static void Replace(SEL selector, id block) {
    Method method = class_getClassMethod([DingoHostTunnelCoordinator class], selector);
    method_setImplementation(method, imp_implementationWithBlock(block));
}

static NSDictionary *Send(DingoHostController *controller, NSString *json) {
    __block NSString *result = nil;
    NSThread *thread = [[NSThread alloc] initWithBlock:^{
        result = [controller handleRequestJSON:json];
    }];
    [thread start];
    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:5];
    while (!thread.isFinished && deadline.timeIntervalSinceNow > 0) {
        [NSThread sleepForTimeInterval:0.001];
    }
    NSData *data = [result dataUsingEncoding:NSUTF8StringEncoding];
    return data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : @{};
}

int DingoRunConnectAttemptTests(void);

int DingoRunConnectAttemptTests(void) {
    __block int failures = 0;
#define EXPECT(cond)                                                        \
    do {                                                                    \
        if (!(cond)) {                                                      \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            failures++;                                                     \
        }                                                                   \
    } while (0)

    DingoFakeSession *session = [[DingoFakeSession alloc] init];
    DingoFakeManager *manager = [[DingoFakeManager alloc] init];
    manager.connection = session;

    __block DingoConnectObservation outcome = DingoConnectObservationActive;
    __block NSError *disconnect = nil;
    __block void (^duringReason)(void) = nil;
    Replace(@selector(hasEmbeddedTunnelExtension), ^BOOL(id cls) {
        (void)cls;
        return YES;
    });
    Replace(@selector(loadManagerForExtension:timeout:error:),
            ^id(id cls, NSString *bundle, NSTimeInterval timeout, NSError **error) {
        (void)cls, (void)bundle, (void)timeout, (void)error;
        return manager;
    });
    Replace(@selector(configureAndSaveManager:extensionID:error:),
            ^BOOL(id cls, id saved, NSString *bundle, NSError **error) {
        (void)cls, (void)saved, (void)bundle, (void)error;
        return YES;
    });
    Replace(@selector(waitForConnectOutcome:didObserveActive:timeout:),
            ^DingoConnectObservation(id cls, id waited, BOOL *observed, NSTimeInterval timeout) {
        (void)cls, (void)waited, (void)timeout;
        if (observed) *observed = outcome != DingoConnectObservationWaiting;
        return outcome;
    });
    Replace(@selector(lastDisconnectErrorForConnection:), ^NSError *(id cls, id connection) {
        (void)cls, (void)connection;
        void (^hook)(void) = duringReason;
        duringReason = nil;
        if (hook) hook();
        return disconnect;
    });

    DingoHostController *controller = [[DingoHostController alloc] init];
    controller.sharedSessionEpochReader = ^uint64_t {
        return 0;
    };
    NSString *connect = @"{\"action\":\"connect\",\"yaml\":\"mixed-port: 7890\",\"revision\":3}";
    NSString *status = @"{\"action\":\"status\"}";
    NSString *reason = @"engine start failed: stage=start resource=geoip reason=file-missing";
    NSError *engineError =
        [NSError errorWithDomain:DingoTunnelErrorDomain
                            code:2040
                        userInfo:@{NSLocalizedDescriptionKey: reason}];

    // Still connecting when the connect call returns, then fails later.
    session.status = NEVPNStatusDisconnected;
    EXPECT([Send(controller, connect)[@"state"] isEqual:@"connecting"]);
    session.status = NEVPNStatusConnecting;
    EXPECT([Send(controller, status)[@"state"] isEqual:@"connecting"]);
    session.status = NEVPNStatusDisconnected;
    disconnect = engineError;
    for (int poll = 0; poll < 2; poll++) {
        NSDictionary *failed = Send(controller, status);
        EXPECT([failed[@"state"] isEqual:@"error"]);
        EXPECT([failed[@"error"] containsString:reason]);
        EXPECT([failed[@"errorKind"] isEqual:@"engine"]);
    }

    // The failure is reported even when no poll saw Connecting, with or without a reason.
    disconnect = nil;
    EXPECT([Send(controller, connect)[@"state"] isEqual:@"connecting"]);
    NSDictionary *unexplained = Send(controller, status);
    EXPECT([unexplained[@"state"] isEqual:@"error"]);
    EXPECT([unexplained[@"error"] containsString:@"failed to start"]);

    // A status that began before a newer connect must not fail that attempt.
    EXPECT([Send(controller, connect)[@"state"] isEqual:@"connecting"]);
    duringReason = ^{
        EXPECT([Send(controller, connect)[@"state"] isEqual:@"connecting"]);
    };
    disconnect = engineError;
    NSDictionary *superseded = Send(controller, status);
    EXPECT([superseded[@"state"] isEqual:@"connecting"]);
    session.status = NEVPNStatusConnecting;
    EXPECT([Send(controller, status)[@"state"] isEqual:@"connecting"]);

    // Disconnecting by hand ends the attempt without an error.
    session.status = NEVPNStatusDisconnected;
    EXPECT([Send(controller, @"{\"action\":\"disconnect\"}")[@"state"] isEqual:@"disconnected"]);
    EXPECT([Send(controller, status)[@"state"] isEqual:@"disconnected"]);

    // The initial Disconnected, before the connect call has an outcome, is not a failure.
    outcome = DingoConnectObservationWaiting;
    NSDictionary *timedOut = Send(controller, connect);
    EXPECT([timedOut[@"state"] isEqual:@"error"]);
    EXPECT([timedOut[@"errorKind"] isEqual:@"network"]);
#undef EXPECT
    return failures;
}
