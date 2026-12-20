// Host bridge checks for the iOS ObjC host split. Built and run on macOS by
// verify-ios-host.sh; covers request validation, HostResponse wire contract
// (requestId / sessionEpoch / errorKind), shared-epoch vs local opGen separation,
// stale-session guards, IPC command/reply correlation, and redacted tracing.

#import <Foundation/Foundation.h>
#import <dispatch/dispatch.h>
#import <stdio.h>
#import <stdlib.h>
#import <time.h>
#import <unistd.h>

#import "DingoHostCodec.h"
#import "DingoHostController.h"
#import "DingoHostLog.h"
#import "DingoHostProviderIPC.h"
#import "DingoHostProviderReply.h"
#import "DingoHostRequest.h"
#import "DingoHostTunnelCoordinator.h"

static int gFailures = 0;

#define CHECK(cond)                                                                  \
    do {                                                                             \
        if (!(cond)) {                                                               \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);          \
            gFailures++;                                                             \
        }                                                                            \
    } while (0)

static NSDictionary *Decode(NSString *json) {
    id obj = [NSJSONSerialization JSONObjectWithData:[json dataUsingEncoding:NSUTF8StringEncoding]
                                             options:0
                                               error:nil];
    return [obj isKindOfClass:[NSDictionary class]] ? obj : @{};
}

/// Parses `json`; returns the error snapshot dictionary or nil when the request was accepted.
static NSDictionary *RejectedSnapshot(NSString *json, DingoHostRequest *_Nullable *_Nullable out) {
    NSString *errorResponse = nil;
    DingoHostRequest *req = [DingoHostRequest requestFromJSONString:json errorResponse:&errorResponse];
    if (out) {
        *out = req;
    }
    return req ? nil : Decode(errorResponse);
}

static NSString *RunControllerOnWorker(DingoHostController *controller, NSString *json) {
    __block NSString *result = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        result = [controller handleRequestJSON:json];
        dispatch_semaphore_signal(sem);
    });
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)));
    return result;
}

static void TestRequestValidation(void) {
    NSDictionary *err = RejectedSnapshot(@"not json", NULL);
    CHECK([err[@"state"] isEqualToString:@"error"]);
    CHECK([err[@"requestId"] isEqual:@0] && [err[@"sessionEpoch"] isEqual:@0]);
    CHECK([err[@"errorKind"] isEqualToString:@"invalidRequest"]);
    CHECK(err[@"flows"] == nil);

    err = RejectedSnapshot(@"[1]", NULL);
    CHECK([err[@"error"] isEqualToString:@"Request must be a JSON object"] ||
          [err[@"error"] length] > 0);
    CHECK([err[@"errorKind"] isEqualToString:@"invalidRequest"]);

    err = RejectedSnapshot(@"{}", NULL);
    CHECK([err[@"error"] isEqualToString:@"Missing or invalid 'action' field"]);
    CHECK([err[@"errorKind"] isEqualToString:@"invalidRequest"]);

    err = RejectedSnapshot(@"{\"action\":\"nope\",\"requestId\":19,\"sessionEpoch\":4}", NULL);
    CHECK([err[@"error"] isEqualToString:@"Unsupported host action: nope"]);
    CHECK([err[@"requestId"] isEqual:@19] && [err[@"sessionEpoch"] isEqual:@4]);
    CHECK([err[@"errorKind"] isEqualToString:@"invalidRequest"]);

    // Invalid requestId / sessionEpoch shapes are rejected with invalidRequest.
    err = RejectedSnapshot(@"{\"action\":\"status\",\"requestId\":0,\"sessionEpoch\":3}", NULL);
    CHECK([err[@"error"] isEqualToString:@"Invalid 'requestId' field"]);
    CHECK([err[@"requestId"] isEqual:@0] && [err[@"sessionEpoch"] isEqual:@3]);
    CHECK([err[@"errorKind"] isEqualToString:@"invalidRequest"]);
    CHECK([err[@"flows"] isEqual:@[]]);

    err = RejectedSnapshot(@"{\"action\":\"connect\",\"requestId\":true}", NULL);
    CHECK([err[@"errorKind"] isEqualToString:@"invalidRequest"]);
    err = RejectedSnapshot(@"{\"action\":\"connect\",\"requestId\":-2}", NULL);
    CHECK([err[@"errorKind"] isEqualToString:@"invalidRequest"]);
    err = RejectedSnapshot(@"{\"action\":\"connect\",\"requestId\":1.5}", NULL);
    CHECK([err[@"errorKind"] isEqualToString:@"invalidRequest"]);
    err = RejectedSnapshot(@"{\"action\":\"status\",\"requestId\":5,\"sessionEpoch\":-1}", NULL);
    CHECK([err[@"error"] isEqualToString:@"Invalid 'sessionEpoch' field"]);
    CHECK([err[@"requestId"] isEqual:@5] && [err[@"sessionEpoch"] isEqual:@0]);
    CHECK([err[@"errorKind"] isEqualToString:@"invalidRequest"]);
    err = RejectedSnapshot(@"{\"action\":\"status\",\"requestId\":5,\"sessionEpoch\":false}", NULL);
    CHECK([err[@"errorKind"] isEqualToString:@"invalidRequest"]);
    err = RejectedSnapshot(@"{\"action\":\"status\",\"requestId\":5,\"sessionEpoch\":2.5}", NULL);
    CHECK([err[@"errorKind"] isEqualToString:@"invalidRequest"]);

    // status errors carry the status-field shape; others do not.
    err = RejectedSnapshot(@"{\"action\":\"status\",\"diagnostics\":1,\"requestId\":43,\"sessionEpoch\":8}", NULL);
    CHECK([err[@"error"] isEqualToString:@"Invalid 'diagnostics' for status"]);
    CHECK([err[@"requestId"] isEqual:@43] && [err[@"sessionEpoch"] isEqual:@8]);
    CHECK([err[@"errorKind"] isEqualToString:@"invalidRequest"]);
    CHECK([err[@"flows"] isEqual:@[]] && [err[@"connections"] isEqual:@[]]);
    err = RejectedSnapshot(@"{\"action\":\"status\",\"revision\":-1}", NULL);
    CHECK([err[@"error"] isEqualToString:@"Invalid 'revision' for status"]);
    err = RejectedSnapshot(@"{\"action\":\"status\",\"expiresAt\":0}", NULL);
    CHECK([err[@"error"] isEqualToString:@"Invalid 'expiresAt' for status"]);

    err = RejectedSnapshot(@"{\"action\":\"connect\"}", NULL);
    CHECK([err[@"error"] isEqualToString:@"Missing or empty 'yaml' for connect"]);
    CHECK([err[@"errorKind"] isEqualToString:@"invalidRequest"]);
    CHECK(err[@"flows"] == nil);
    err = RejectedSnapshot(@"{\"action\":\"reload\",\"yaml\":\"a: 1\"}", NULL);
    CHECK([err[@"error"] isEqualToString:@"Missing or invalid positive 'revision' for reload"]);
    err = RejectedSnapshot(@"{\"action\":\"connect\",\"yaml\":\"a\",\"revision\":0}", NULL);
    CHECK([err[@"error"] isEqualToString:@"Missing or invalid positive 'revision' for connect"]);
    err = RejectedSnapshot(@"{\"action\":\"connect\",\"yaml\":\"a\",\"revision\":true}", NULL);
    CHECK([err[@"error"] isEqualToString:@"Missing or invalid positive 'revision' for connect"]);
    err = RejectedSnapshot(@"{\"action\":\"connect\",\"yaml\":\"a\",\"revision\":1,\"diagnostics\":\"x\"}", NULL);
    CHECK([err[@"error"] isEqualToString:@"Invalid 'diagnostics' for connect"]);
    err = RejectedSnapshot(@"{\"action\":\"connect\",\"yaml\":\"a\",\"revision\":1,\"expiresAt\":-5}", NULL);
    CHECK([err[@"error"] isEqualToString:@"Invalid 'expiresAt' for connect"]);
    err = RejectedSnapshot(@"{\"action\":\"connect\",\"yaml\":\"a\",\"revision\":1,\"expiresAt\":1,\"requestId\":42,\"sessionEpoch\":7}", NULL);
    CHECK([err[@"error"] isEqualToString:@"VPN configuration has expired. Please sync to renew."]);
    CHECK([err[@"requestId"] isEqual:@42] && [err[@"sessionEpoch"] isEqual:@7]);
    CHECK([err[@"errorKind"] isEqualToString:@"expired"]);

    NSMutableString *huge = [NSMutableString stringWithCapacity:kMaxYAMLBytes + 8];
    [huge appendString:@"{\"action\":\"connect\",\"revision\":1,\"yaml\":\""];
    for (NSUInteger i = 0; i < kMaxYAMLBytes + 1; i++) {
        [huge appendString:@"a"];
    }
    [huge appendString:@"\"}"];
    err = RejectedSnapshot(huge, NULL);
    CHECK([err[@"error"] isEqualToString:@"Configuration YAML exceeds size limit"]);
    CHECK([err[@"errorKind"] isEqualToString:@"invalidRequest"]);
}

static void TestRequestAcceptance(void) {
    DingoHostRequest *req = nil;
    // Legacy message omitting requestId & sessionEpoch remains compatible.
    CHECK(RejectedSnapshot(@"{\"action\":\"status\"}", &req) == nil);
    CHECK(req.action == DingoHostActionStatus && req.revision == 0 && req.expiresAt == 0);
    CHECK(req.requestId == 0 && req.sessionEpoch == 0);

    // Explicit requestId and sessionEpoch (including 0 = unknown).
    CHECK(RejectedSnapshot(@"{\"action\":\"status\",\"requestId\":101,\"sessionEpoch\":0,\"revision\":7,\"expiresAt\":4102444800,\"diagnostics\":false}", &req) == nil);
    CHECK(req.action == DingoHostActionStatus && req.requestId == 101 && req.sessionEpoch == 0);
    CHECK(req.revision == 7 && req.expiresAt == 4102444800LL);

    NSString *connect = [NSString stringWithFormat:
        @"{\"action\":\"connect\",\"requestId\":202,\"sessionEpoch\":9,\"yaml\":\"port: 1\",\"revision\":3,\"expiresAt\":%lld}",
        (long long)time(NULL) + 3600];
    CHECK(RejectedSnapshot(connect, &req) == nil);
    CHECK(req.action == DingoHostActionConnect && req.requestId == 202 && req.sessionEpoch == 9);
    CHECK(req.revision == 3 && [req.yaml isEqualToString:@"port: 1"] && req.expiresAt > 0);

    CHECK(RejectedSnapshot(@"{\"action\":\"reload\",\"requestId\":303,\"sessionEpoch\":10,\"yaml\":\"x\",\"revision\":9}", &req) == nil);
    CHECK(req.action == DingoHostActionReload && req.requestId == 303 && req.sessionEpoch == 10);
    CHECK(req.revision == 9 && req.expiresAt == 0);

    CHECK(RejectedSnapshot(@"{\"action\":\"disconnect\",\"requestId\":404,\"sessionEpoch\":11}", &req) == nil);
    CHECK(req.action == DingoHostActionDisconnect && req.requestId == 404 && req.sessionEpoch == 11 && req.yaml == nil);
}

static void TestCodecAndSharedEpochFile(void) {
    CHECK(DingoHostIsJSONBoolean(@YES) && !DingoHostIsJSONBoolean(@1) && !DingoHostIsJSONBoolean(@"x"));

    int64_t v = -1;
    CHECK(DingoHostExtractNonNegativeInt64(@5, &v) && v == 5);
    CHECK(!DingoHostExtractNonNegativeInt64(@YES, &v));
    CHECK(!DingoHostExtractNonNegativeInt64(@(-1), &v));
    CHECK(!DingoHostExtractNonNegativeInt64(@(1.5), &v));
    CHECK(DingoHostExtractOptionalPositiveInt64([NSNull null], &v) && v == 0);
    CHECK(!DingoHostExtractOptionalPositiveInt64(@0, &v));

    uint64_t uv = 99;
    CHECK(DingoHostExtractUnsignedInt64(@0, &uv) && uv == 0);
    CHECK(DingoHostExtractUnsignedInt64(@(9007199254740993ULL), &uv) && uv == 9007199254740993ULL);
    CHECK(!DingoHostExtractUnsignedInt64(@(-1), &uv));
    CHECK(!DingoHostExtractUnsignedInt64(@YES, &uv));
    CHECK(!DingoHostExtractUnsignedInt64(@(2.5), &uv));
    CHECK(!DingoHostExtractUnsignedInt64(@"7", &uv));

    BOOL b = YES;
    CHECK(DingoHostExtractOptionalBool(nil, NO, &b) && !b);
    CHECK(!DingoHostExtractOptionalBool(@1, NO, &b));

    CHECK(DingoHostUnixMsFromDate(nil) == 0);
    CHECK(DingoHostUnixMsFromDate([NSDate dateWithTimeIntervalSince1970:1.5]) == 1500);

    // Unknown state collapses to error; negatives clamp; top-level contract fields always present.
    NSDictionary *snap = Decode(DingoHostSerializeStatusSnapshotWithContext(
        0, 0, @"weird", -1, -2, 0, nil, nil, -3, NO, 0, nil, NO));
    CHECK([snap[@"state"] isEqualToString:@"error"]);
    CHECK([snap[@"requestId"] isEqual:@0] && [snap[@"sessionEpoch"] isEqual:@0]);
    // No structural kind and no message: nothing to classify (the Rust core classifies free text).
    CHECK(snap[@"errorKind"] == [NSNull null]);
    CHECK([snap[@"uploaded"] isEqual:@0] && [snap[@"downloaded"] isEqual:@0] && [snap[@"revision"] isEqual:@0]);
    CHECK(snap[@"connectedAt"] == [NSNull null] && snap[@"error"] == [NSNull null]);
    CHECK(snap[@"flows"] == nil && snap[@"connections"] == nil);

    // Unknown errorKind is never passed through raw (would break Rust enum serde).
    snap = Decode(DingoHostSerializeStatusSnapshotWithContext(
        77, 12, DingoStateConnected, 10, 20, 1234, nil, @"notARealEnum", 4, YES, 2, @[@{@"id": @"f1"}], NO));
    CHECK([snap[@"requestId"] isEqual:@77] && [snap[@"sessionEpoch"] isEqual:@12]);
    CHECK(snap[@"errorKind"] == [NSNull null]);
    CHECK([snap[@"state"] isEqualToString:@"connected"]);
    CHECK([snap[@"uploaded"] isEqual:@10] && [snap[@"downloaded"] isEqual:@20]);
    CHECK([snap[@"connectedAt"] isEqual:@1234] && [snap[@"revision"] isEqual:@4]);
    CHECK([snap[@"connections"] isEqual:@[]] && [(NSArray *)snap[@"flows"] count] == 1);
    CHECK([snap[@"activeTcp"] isEqual:@2] && [snap[@"partial"] isEqual:@NO]);

    snap = Decode(DingoHostSerializeErrorSnapshotWithContext(88, 13, @"boom", DingoIOSErrorKindStaleSession, NO));
    CHECK([snap[@"requestId"] isEqual:@88] && [snap[@"sessionEpoch"] isEqual:@13]);
    CHECK([snap[@"state"] isEqualToString:@"error"] && [snap[@"error"] isEqualToString:@"boom"]);
    CHECK([snap[@"errorKind"] isEqualToString:@"staleSession"]);

    // Flow bounding: row cap and non-object / non-JSON rows are dropped.
    NSMutableArray *rows = [NSMutableArray array];
    for (NSUInteger i = 0; i < kMaxStatusFlowRows + 5; i++) {
        [rows addObject:@{@"id": @(i)}];
    }
    [rows insertObject:@"not-a-row" atIndex:0];
    BOOL truncated = NO;
    NSArray *kept = DingoHostFilterBoundedFlowRows(rows, &truncated);
    CHECK(kept.count == kMaxStatusFlowRows && truncated);
    kept = DingoHostFilterBoundedFlowRows(@[@{@"a": @1}], &truncated);
    CHECK(kept.count == 1 && !truncated);
    CHECK(DingoHostFilterBoundedFlowRows(@"nope", &truncated).count == 0 && !truncated);

    // Shared App Group session-epoch.json reader: regular file, version check, symlink & size rejection.
    NSString *tmpRoot = [NSTemporaryDirectory() stringByAppendingPathComponent:
                         [NSString stringWithFormat:@"dingo-host-epoch-%u", arc4random()]];
    NSString *runtimeDir = [tmpRoot stringByAppendingPathComponent:@"runtime"];
    NSString *epochPath = [runtimeDir stringByAppendingPathComponent:@"session-epoch.json"];
    [[NSFileManager defaultManager] createDirectoryAtPath:runtimeDir withIntermediateDirectories:YES attributes:nil error:nil];
    CHECK(DingoIOSReadSessionEpoch(tmpRoot) == 0);

    [@"{\"version\":1,\"epoch\":9,\"scopeFingerprint\":\"s\",\"signedIn\":true,\"revoked\":false,\"updatedAtMs\":1}"
        writeToFile:epochPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
    CHECK(DingoIOSReadSessionEpoch(tmpRoot) == 9);

    [@"{\"version\":2,\"epoch\":99}" writeToFile:epochPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
    CHECK(DingoIOSReadSessionEpoch(tmpRoot) == 0);

    // Symlink must be rejected (O_NOFOLLOW).
    NSString *decoyPath = [tmpRoot stringByAppendingPathComponent:@"decoy.json"];
    [@"{\"version\":1,\"epoch\":42}" writeToFile:decoyPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [[NSFileManager defaultManager] removeItemAtPath:epochPath error:nil];
    CHECK(symlink(decoyPath.fileSystemRepresentation, epochPath.fileSystemRepresentation) == 0);
    CHECK(DingoIOSReadSessionEpoch(tmpRoot) == 0);
    [[NSFileManager defaultManager] removeItemAtPath:tmpRoot error:nil];
}

static void TestProviderIPCAndStartOptions(void) {
    NSDictionary *statusCmd = [DingoHostProviderIPC statusCommandWithRevision:7
                                                                    expiresAt:4102444800
                                                          includeStatusFields:YES
                                                                    requestId:501
                                                                 sessionEpoch:9];
    CHECK([statusCmd[DingoIPCCommandKey] isEqualToString:DingoIPCCommandStatus]);
    CHECK([statusCmd[DingoIOSIPCFieldRequestID] isEqual:@501]);
    CHECK([statusCmd[DingoIOSIPCFieldSessionEpoch] isEqual:@9]);
    CHECK([statusCmd[DingoIPCFieldCollect] isEqual:@YES]);
    CHECK([statusCmd[DingoIPCFieldDiagnostics] isEqual:@NO]);
    CHECK([statusCmd[DingoIPCFieldRevision] isEqual:@7] && [statusCmd[DingoIPCFieldExpiresAt] isEqual:@4102444800]);

    // requestId is omitted when unknown (0); sessionEpoch is always sent (0 = unknown).
    NSDictionary *anonStatus = [DingoHostProviderIPC statusCommandWithRevision:0
                                                                     expiresAt:0
                                                           includeStatusFields:NO
                                                                     requestId:0
                                                                  sessionEpoch:0];
    CHECK(anonStatus[DingoIOSIPCFieldRequestID] == nil);
    CHECK([anonStatus[DingoIOSIPCFieldSessionEpoch] isEqual:@0]);

    NSDictionary *reloadCmd = [DingoHostProviderIPC reloadCommandWithYAML:@"proxies: []"
                                                                 revision:8
                                                                expiresAt:4102444800
                                                                requestId:502
                                                             sessionEpoch:10];
    CHECK([reloadCmd[DingoIPCCommandKey] isEqualToString:DingoIPCCommandReload]);
    CHECK([reloadCmd[DingoIOSIPCFieldRequestID] isEqual:@502]);
    CHECK([reloadCmd[DingoIOSIPCFieldSessionEpoch] isEqual:@10]);
    CHECK([reloadCmd[DingoIPCFieldDiagnostics] isEqual:@NO]);
    CHECK([reloadCmd[DingoIPCFieldRevision] isEqual:@8]);

    NSDictionary *startOpts = [DingoHostTunnelCoordinator startOptionsWithYAML:@"proxies: []"
                                                                      revision:11
                                                                     expiresAt:4102444800
                                                                     requestId:503
                                                                  sessionEpoch:12];
    CHECK([startOpts[DingoIOSTunnelOptionRequestIDKey] isEqual:@503]);
    CHECK([startOpts[DingoIOSTunnelOptionSessionEpochKey] isEqual:@12]);
    CHECK([startOpts[DingoTunnelOptionRevisionKey] isEqual:@11]);
    CHECK([startOpts[DingoTunnelOptionDiagnosticsKey] isEqual:@NO]);
}

static void TestProviderReplyAndCorrelation(void) {
    NSDictionary *raw = @{
        @"requestId": @77, @"sessionEpoch": @9, @"errorKind": [NSNull null],
        @"state": @"connected", @"uploaded": @11, @"downloaded": @22, @"connectedAt": @999,
        @"revision": @6, @"activeTcp": @3, @"partial": @YES, @"flows": @[@{@"k": @"v"}],
    };
    DingoHostProviderReply *r = [DingoHostProviderReply statusReplyFromDictionary:raw
                                                            fallbackConnectedAtMs:55
                                                              includeStatusFields:YES];
    CHECK(r.hasRequestId && r.requestId == 77);
    CHECK(r.hasSessionEpoch && r.sessionEpoch == 9);
    CHECK(r.errorKind == nil);
    CHECK(r.uploaded == 11 && r.downloaded == 22 && r.connectedAtMs == 999 && r.revision == 6);
    CHECK(r.activeTcp == 3 && r.partial && r.flows.count == 1 && r.errorMessage == nil);

    NSString *reason = nil;
    CHECK([r matchesExpectedRequestId:77 expectedSessionEpoch:9 currentSessionEpoch:9 mismatchDescription:&reason]);
    CHECK(![r matchesExpectedRequestId:78 expectedSessionEpoch:9 currentSessionEpoch:9 mismatchDescription:&reason]);
    CHECK(![r matchesExpectedRequestId:77 expectedSessionEpoch:10 currentSessionEpoch:10 mismatchDescription:&reason]);
    CHECK(![r matchesExpectedRequestId:77 expectedSessionEpoch:8 currentSessionEpoch:8 mismatchDescription:&reason]);
    CHECK(![r matchesExpectedRequestId:77 expectedSessionEpoch:0 currentSessionEpoch:10 mismatchDescription:&reason]);
    CHECK([r matchesExpectedRequestId:77 expectedSessionEpoch:0 currentSessionEpoch:9 mismatchDescription:&reason]);

    // Without status fields the flows/partial inputs are ignored.
    r = [DingoHostProviderReply statusReplyFromDictionary:raw fallbackConnectedAtMs:55 includeStatusFields:NO];
    CHECK(r.flows == nil && !r.partial && r.activeTcp == 0);

    // Legacy reply without requestId/sessionEpoch is accepted cleanly.
    r = [DingoHostProviderReply statusReplyFromDictionary:@{@"flows": @"bad", @"connectedAt": @0, @"error": @"e"}
                                    fallbackConnectedAtMs:55
                                      includeStatusFields:YES];
    CHECK(!r.hasRequestId && !r.hasSessionEpoch);
    CHECK([r matchesExpectedRequestId:77 expectedSessionEpoch:9 currentSessionEpoch:9 mismatchDescription:&reason]);
    CHECK(r.connectedAtMs == 55 && [r.state isEqualToString:@"connected"]);
    CHECK(r.partial && r.flows.count == 0 && [r.errorMessage isEqualToString:@"e"]);

    // Provider-signaled staleSession is always rejected by correlation guard.
    r = [DingoHostProviderReply reloadReplyFromDictionary:@{
        @"ok": @NO, @"requestId": @80, @"sessionEpoch": @9, @"errorKind": @"staleSession",
        @"error": @"Stale session epoch.", @"state": @"connected"
    } fallbackConnectedAtMs:77];
    CHECK(![r matchesExpectedRequestId:80 expectedSessionEpoch:9 currentSessionEpoch:9 mismatchDescription:&reason]);

    // Reload: ok flag, default failure message, negative counters ignored, unknown errorKind dropped.
    r = [DingoHostProviderReply reloadReplyFromDictionary:@{@"ok": @YES, @"revision": @8, @"uploaded": @(-1), @"errorKind": @"bogus"}
                                    fallbackConnectedAtMs:77];
    CHECK(r.ok && r.revision == 8 && r.uploaded == 0 && r.connectedAtMs == 77 && r.errorMessage == nil && r.errorKind == nil);
    r = [DingoHostProviderReply reloadReplyFromDictionary:@{@"state": @"error"} fallbackConnectedAtMs:0];
    CHECK(!r.ok && [r.state isEqualToString:@"error"]);
    CHECK([r.errorMessage isEqualToString:@"Configuration reload failed"]);
    r = [DingoHostProviderReply reloadReplyFromDictionary:@{@"ok": @NO, @"error": @"bad yaml"} fallbackConnectedAtMs:0];
    CHECK(!r.ok && [r.errorMessage isEqualToString:@"bad yaml"]);
}

static void TestControllerEpochGuardReplyProtectionAndRedactedTrace(void) {
    NSMutableArray<NSString *> *traceLines = [NSMutableArray array];
    DingoHostSetTraceObserver(^(NSString *line, BOOL isError) {
        (void)isError;
        @synchronized (traceLines) {
            [traceLines addObject:line];
        }
    });

    DingoHostController *controller = [[DingoHostController alloc] init];
    __block uint64_t mockSharedEpoch = 0;
    controller.sharedSessionEpochReader = ^uint64_t {
        return mockSharedEpoch;
    };

    // 1. Local _operationGeneration increments on connect/disconnect, NEVER polluting HostResponse.sessionEpoch.
    NSString *resp1 = RunControllerOnWorker(controller, @"{\"action\":\"disconnect\",\"requestId\":1,\"sessionEpoch\":0}");
    NSDictionary *d1 = Decode(resp1);
    CHECK([d1[@"requestId"] isEqual:@1] && [d1[@"sessionEpoch"] isEqual:@0]);
    CHECK([controller currentOperationGeneration] == 1 && [controller currentSharedSessionEpoch] == 0);

    NSString *secretYAML = @"proxies:\n  - name: secret-node\n    server: https://secret.example.invalid/token=TOPSECRET\n    password: alice@private.example\n";
    NSString *connectJSON = [NSString stringWithFormat:
        @"{\"action\":\"connect\",\"requestId\":2,\"sessionEpoch\":0,\"yaml\":\"%@\",\"revision\":4}",
        [[secretYAML stringByReplacingOccurrencesOfString:@"\n" withString:@"\\n"]
            stringByReplacingOccurrencesOfString:@"\"" withString:@"\\\""]];
    NSString *resp2 = RunControllerOnWorker(controller, connectJSON);
    NSDictionary *d2 = Decode(resp2);
    CHECK([d2[@"requestId"] isEqual:@2] && [d2[@"sessionEpoch"] isEqual:@0]);
    CHECK([d2[@"errorKind"] isEqualToString:@"unconfigured"]);
    CHECK([controller currentOperationGeneration] == 2 && [controller currentSharedSessionEpoch] == 0);

    // 2. Establish active connected state at shared epoch 5 with local flows.
    mockSharedEpoch = 5;
    NSString *errResp = nil;
    DingoHostRequest *statusReq5 = [DingoHostRequest requestFromJSONString:
        @"{\"action\":\"status\",\"requestId\":10,\"sessionEpoch\":5}" errorResponse:&errResp];
    CHECK(statusReq5 != nil);
    NSString *liveSnapJSON = [controller applyStatusProviderReply:@{
        @"requestId": @10,
        @"sessionEpoch": @5,
        @"state": @"connected",
        @"uploaded": @100,
        @"downloaded": @200,
        @"connectedAt": @1700000000000LL,
        @"revision": @12,
        @"activeTcp": @2,
        @"flows": @[@{@"id": @"f1", @"host": @"api.example.test"}],
        @"partial": @NO,
    } ipcError:nil fallbackConnectedAtMs:1700000000000LL includeStatusFields:YES
      request:statusReq5 sentRequestId:10 currentEpoch:5];
    NSDictionary *liveSnap = Decode(liveSnapJSON);
    CHECK([liveSnap[@"requestId"] isEqual:@10] && [liveSnap[@"sessionEpoch"] isEqual:@5]);
    CHECK(liveSnap[@"errorKind"] == [NSNull null]);
    CHECK([liveSnap[@"state"] isEqualToString:@"connected"] && [liveSnap[@"revision"] isEqual:@12]);
    CHECK([(NSArray *)liveSnap[@"flows"] count] == 1 && [liveSnap[@"connections"] isEqual:@[]]);

    // Steady-state unchanged status poll should emit ZERO new trace lines (low noise).
    NSUInteger traceCountBeforeSteadyPoll = traceLines.count;
    DingoHostRequest *statusReq11 = [DingoHostRequest requestFromJSONString:
        @"{\"action\":\"status\",\"requestId\":11,\"sessionEpoch\":5}" errorResponse:&errResp];
    (void)[controller applyStatusProviderReply:@{
        @"requestId": @11, @"sessionEpoch": @5, @"state": @"connected",
        @"uploaded": @150, @"downloaded": @250, @"connectedAt": @1700000000000LL,
        @"revision": @12, @"activeTcp": @2, @"flows": @[], @"partial": @NO,
    } ipcError:nil fallbackConnectedAtMs:1700000000000LL includeStatusFields:YES
      request:statusReq11 sentRequestId:11 currentEpoch:5];
    CHECK(traceLines.count == traceCountBeforeSteadyPoll);

    // 3. Shared epoch advances to 6: stale requests for ALL 4 actions rejected BEFORE side effects!
    mockSharedEpoch = 6;
    uint64_t opGenBeforeStale = [controller currentOperationGeneration];

    NSDictionary *staleConnect = Decode(RunControllerOnWorker(controller,
        @"{\"action\":\"connect\",\"requestId\":101,\"sessionEpoch\":5,\"yaml\":\"proxies: []\",\"revision\":99}"));
    CHECK([staleConnect[@"requestId"] isEqual:@101] && [staleConnect[@"sessionEpoch"] isEqual:@6]);
    CHECK([staleConnect[@"errorKind"] isEqualToString:@"staleSession"]);
    CHECK([staleConnect[@"state"] isEqualToString:@"connected"] && [staleConnect[@"revision"] isEqual:@12]);

    NSDictionary *staleReload = Decode(RunControllerOnWorker(controller,
        @"{\"action\":\"reload\",\"requestId\":102,\"sessionEpoch\":5,\"yaml\":\"proxies: []\",\"revision\":99}"));
    CHECK([staleReload[@"requestId"] isEqual:@102] && [staleReload[@"sessionEpoch"] isEqual:@6]);
    CHECK([staleReload[@"errorKind"] isEqualToString:@"staleSession"]);
    CHECK([staleReload[@"state"] isEqualToString:@"connected"] && [staleReload[@"revision"] isEqual:@12]);

    NSDictionary *staleDisconnect = Decode(RunControllerOnWorker(controller,
        @"{\"action\":\"disconnect\",\"requestId\":103,\"sessionEpoch\":5}"));
    CHECK([staleDisconnect[@"requestId"] isEqual:@103] && [staleDisconnect[@"sessionEpoch"] isEqual:@6]);
    CHECK([staleDisconnect[@"errorKind"] isEqualToString:@"staleSession"]);
    CHECK([staleDisconnect[@"state"] isEqualToString:@"connected"] && [staleDisconnect[@"revision"] isEqual:@12]);

    NSDictionary *staleStatus = Decode(RunControllerOnWorker(controller,
        @"{\"action\":\"status\",\"requestId\":104,\"sessionEpoch\":5}"));
    CHECK([staleStatus[@"requestId"] isEqual:@104] && [staleStatus[@"sessionEpoch"] isEqual:@6]);
    CHECK([staleStatus[@"errorKind"] isEqualToString:@"staleSession"]);
    CHECK([staleStatus[@"state"] isEqualToString:@"connected"] && [staleStatus[@"revision"] isEqual:@12]);
    CHECK([staleStatus[@"flows"] isEqual:@[]] && [staleStatus[@"partial"] isEqual:@YES]);

    // Stale requests must NOT mutate local operation generation or cached counters.
    CHECK([controller currentOperationGeneration] == opGenBeforeStale);

    // 4. Stale / mismatched provider replies must NOT overwrite connected counters or revision.
    DingoHostRequest *statusReq200 = [DingoHostRequest requestFromJSONString:
        @"{\"action\":\"status\",\"requestId\":200,\"sessionEpoch\":6}" errorResponse:&errResp];
    NSDictionary *badIdStatus = Decode([controller applyStatusProviderReply:@{
        @"requestId": @199, @"sessionEpoch": @6, @"state": @"error",
        @"uploaded": @99999, @"downloaded": @99999, @"revision": @88, @"error": @"wrong reply",
    } ipcError:nil fallbackConnectedAtMs:1700000000000LL includeStatusFields:YES
      request:statusReq200 sentRequestId:200 currentEpoch:6]);
    CHECK([badIdStatus[@"requestId"] isEqual:@200] && [badIdStatus[@"sessionEpoch"] isEqual:@6]);
    CHECK([badIdStatus[@"errorKind"] isEqualToString:@"staleSession"]);
    CHECK([badIdStatus[@"state"] isEqualToString:@"connected"]);
    CHECK([badIdStatus[@"uploaded"] isEqual:@150] && [badIdStatus[@"downloaded"] isEqual:@250] && [badIdStatus[@"revision"] isEqual:@12]);

    DingoHostRequest *reloadReq201 = [DingoHostRequest requestFromJSONString:
        @"{\"action\":\"reload\",\"requestId\":201,\"sessionEpoch\":6,\"yaml\":\"proxies: []\",\"revision\":15}" errorResponse:&errResp];
    NSDictionary *staleEpochReload = Decode([controller applyReloadProviderReply:@{
        @"ok": @YES, @"requestId": @201, @"sessionEpoch": @5, @"state": @"error",
        @"uploaded": @77777, @"downloaded": @77777, @"revision": @15,
    } ipcError:nil sessionConnected:YES fallbackConnectedAtMs:1700000000000LL
      request:reloadReq201 sentRequestId:201 currentEpoch:6]);
    CHECK([staleEpochReload[@"requestId"] isEqual:@201] && [staleEpochReload[@"sessionEpoch"] isEqual:@6]);
    CHECK([staleEpochReload[@"errorKind"] isEqualToString:@"staleSession"]);
    CHECK([staleEpochReload[@"state"] isEqualToString:@"connected"] && [staleEpochReload[@"revision"] isEqual:@12]);

    // 5. Provider IPC timeout classification (providerStatus / providerReload) + zero private leakage.
    NSError *timeoutErr = [NSError errorWithDomain:DingoIOSHostErrorDomain
                                              code:1022
                                          userInfo:@{NSLocalizedDescriptionKey: @"Timed out waiting on dingo://setup?key=SUPERSECRET"}];
    NSDictionary *statusTimeout = Decode([controller applyStatusProviderReply:nil
                                                                     ipcError:timeoutErr
                                                        fallbackConnectedAtMs:1700000000000LL
                                                          includeStatusFields:YES
                                                                      request:statusReq200
                                                                sentRequestId:200
                                                                 currentEpoch:6]);
    CHECK([statusTimeout[@"state"] isEqualToString:@"connected"] && [statusTimeout[@"partial"] isEqual:@YES]);

    NSDictionary *reloadTimeout = Decode([controller applyReloadProviderReply:nil
                                                                     ipcError:timeoutErr
                                                             sessionConnected:YES
                                                        fallbackConnectedAtMs:1700000000000LL
                                                                      request:reloadReq201
                                                                sentRequestId:201
                                                                 currentEpoch:6]);
    CHECK([reloadTimeout[@"state"] isEqualToString:@"connected"]);
    CHECK([reloadTimeout[@"errorKind"] isEqualToString:@"network"]);

    DingoHostSetTraceObserver(nil);

    BOOL sawTransition = NO;
    BOOL sawStaleTrace = NO;
    BOOL sawStatusTimeout = NO;
    BOOL sawReloadTimeout = NO;
    for (NSString *line in traceLines) {
        if ([line containsString:@"state=disconnected->connected"] ||
            [line containsString:@"state=error->connected"]) {
            sawTransition = YES;
        }
        if ([line containsString:@"errKind=staleSession"] && [line containsString:@"outcome=stale"]) {
            sawStaleTrace = YES;
        }
        if ([line containsString:@"timeout=providerStatus"] && [line containsString:@"errKind=network"]) {
            sawStatusTimeout = YES;
        }
        if ([line containsString:@"timeout=providerReload"] && [line containsString:@"errKind=network"]) {
            sawReloadTimeout = YES;
        }
        CHECK(![line containsString:@"secret-node"]);
        CHECK(![line containsString:@"TOPSECRET"]);
        CHECK(![line containsString:@"SUPERSECRET"]);
        CHECK(![line containsString:@"alice@private"]);
        CHECK(![line containsString:@"https://"]);
        CHECK(![line containsString:@"dingo://"]);
    }
    CHECK(sawTransition && sawStaleTrace && sawStatusTimeout && sawReloadTimeout);
}

static void TestSharedStructuralErrorKindAndTraceFormat(void) {
    // Classification is structural only: domain + code, never message text.
    CHECK(DingoIOSErrorKindForError(nil) == nil);
    CHECK([DingoIOSErrorKindForError([NSError errorWithDomain:DingoIOSHostErrorDomain code:1010 userInfo:nil])
           isEqualToString:DingoIOSErrorKindNetwork]);
    CHECK([DingoIOSErrorKindForError([NSError errorWithDomain:DingoIOSHostErrorDomain code:1026 userInfo:nil])
           isEqualToString:DingoIOSErrorKindStaleSession]);
    CHECK([DingoIOSErrorKindForError([NSError errorWithDomain:DingoTunnelErrorDomain code:3011 userInfo:nil])
           isEqualToString:DingoIOSErrorKindRevoked]);
    CHECK([DingoIOSErrorKindForError([NSError errorWithDomain:@"NEVPNErrorDomain" code:5 userInfo:nil])
           isEqualToString:DingoIOSErrorKindUnauthorized]);
    CHECK(DingoIOSErrorKindForError([NSError errorWithDomain:DingoIOSHostErrorDomain code:9999 userInfo:nil]) == nil);
    NSError *textOnly = [NSError errorWithDomain:@"Unknown" code:1
                                        userInfo:@{NSLocalizedDescriptionKey: @"connection timed out, session revoked"}];
    CHECK(DingoIOSErrorKindForError(textOnly) == nil);

    // Error messages without an explicit kind reach Rust unclassified (Rust owns free text).
    NSDictionary *snap = Decode(DingoHostSerializeErrorSnapshotWithContext(
        5, 3, @"connection timed out", nil, NO));
    CHECK(snap[@"errorKind"] == [NSNull null] && [snap[@"error"] isEqualToString:@"connection timed out"]);

    // Fixed-field redacted trace line: unknown tokens collapse, error text never appears.
    NSString *line = DingoIOSFormatTraceLine(@"host.connect", 7, 3, 4, 9,
                                             DingoStateConnected, DingoStateDisconnected,
                                             @"https://secret.example/token", @"notAKind",
                                             @"alice@example.com", -5, 12);
    CHECK([line containsString:@"src=host.connect"] && [line containsString:@"reqId=7"]);
    CHECK([line containsString:@"reqEpoch=3"] && [line containsString:@"curEpoch=4"] && [line containsString:@"gen=9"]);
    CHECK([line containsString:@"state=connected->disconnected"] && [line containsString:@"timeout=none"]);
    CHECK([line containsString:@"errKind=none"] && [line containsString:@"outcome=unknown"]);
    CHECK([line containsString:@"rev=0"] && [line containsString:@"code=12"]);
    CHECK(![line containsString:@"secret"] && ![line containsString:@"alice"] && ![line containsString:@"https"]);
}

int main(void) {
    @autoreleasepool {
        TestRequestValidation();
        TestRequestAcceptance();
        TestCodecAndSharedEpochFile();
        TestProviderIPCAndStartOptions();
        TestProviderReplyAndCorrelation();
        TestSharedStructuralErrorKindAndTraceFormat();
        TestControllerEpochGuardReplyProtectionAndRedactedTrace();
    }
    if (gFailures != 0) {
        fprintf(stderr, "%d host bridge check(s) failed\n", gFailures);
        return 1;
    }
    printf("DingoHostBridge contract, epoch guard, and redacted trace checks PASSED.\n");
    return 0;
}
