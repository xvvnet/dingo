// Host bridge checks for the iOS ObjC host split. Built and run on macOS by
// verify-ios-host.sh, which passes crates/dingo-core/tests/fixtures/host_protocol_contract.json
// as argv[1]. That fixture is shared with the Rust test (host_protocol_contract.rs and
// apple_provider_ipc_contract.rs), so the real DingoHostRequest / DingoHostCodec parse exactly
// the vectors Rust serializes and DingoIPC.h / DingoHostProviderIPC / DingoHostProviderReply
// produce and read the provider IPC vectors Rust checks against HostRequest/HostResponse.
// Also covers shared-epoch vs local opGen separation, stale-session guards, IPC
// command/reply correlation, and redacted tracing.

#import <Foundation/Foundation.h>
#import <dispatch/dispatch.h>
#import <stdio.h>
#import <stdlib.h>
#import <time.h>
#import <unistd.h>

#import "dingo_tunnel_control.h"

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

static NSDictionary *gFixture;

static NSString *JSONString(id obj) {
    NSData *data = [NSJSONSerialization dataWithJSONObject:obj options:NSJSONWritingSortedKeys error:nil];
    return [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
}

#define CHECK_CASE(cond, name)                                                       \
    do {                                                                             \
        if (!(cond)) {                                                               \
            fprintf(stderr, "FAIL %s:%d: [%s] %s\n", __FILE__, __LINE__,             \
                    [(name) UTF8String], #cond);                                     \
            gFailures++;                                                             \
        }                                                                            \
    } while (0)

/// Absent / null fixture numbers read as 0.
static long long LL(id v) {
    return [v isKindOfClass:[NSNumber class]] ? [v longLongValue] : 0;
}

static BOOL IsZeroValue(id v) {
    return v == [NSNull null] || [v isEqual:@0];
}

/// Every key of `expected` must match `actual`; keys only `actual` has must be zero/null
/// defaults (older fixtures predate requestId / sessionEpoch / errorKind).
static void CheckSnapshot(NSString *name, NSDictionary *actual, NSDictionary *expected, BOOL exactKeys) {
    for (NSString *key in expected) {
        if ([key isEqualToString:@"error"] && expected[key] == [NSNull null] && exactKeys) {
            CHECK_CASE([actual[key] isKindOfClass:[NSString class]] && [actual[key] length] > 0, name);
        } else {
            CHECK_CASE([actual[key] isEqual:expected[key]], ([NSString stringWithFormat:@"%@.%@", name, key]));
        }
    }
    for (NSString *key in actual) {
        if (expected[key] == nil) {
            CHECK_CASE(!exactKeys && IsZeroValue(actual[key]), ([NSString stringWithFormat:@"%@ extra %@", name, key]));
        }
    }
}

static void TestFixtureRequests(void) {
    NSDictionary *byWire = @{@"status": @(DingoHostActionStatus),
                             @"traffic": @(DingoHostActionTraffic),
                             @"probe": @(DingoHostActionProbe),
                             @"connect": @(DingoHostActionConnect),
                             @"reload": @(DingoHostActionReload),
                             @"disconnect": @(DingoHostActionDisconnect)};
    // Enum values are persisted nowhere but mirrored by the ObjC dispatcher; keep them stable.
    CHECK(DingoHostActionStatus == 0 && DingoHostActionConnect == 1 &&
          DingoHostActionReload == 2 && DingoHostActionDisconnect == 3);
    CHECK([[NSSet setWithArray:gFixture[@"actions"]] isEqualToSet:[NSSet setWithArray:byWire.allKeys]]);

    // Valid requests (legacy without ids, and correlated): fields round-trip exactly.
    NSMutableSet *covered = [NSMutableSet set];
    NSDictionary *requests = gFixture[@"requests"];
    for (NSString *name in requests) {
        NSDictionary *want = requests[name];
        DingoHostRequest *req = nil;
        NSDictionary *err = RejectedSnapshot(JSONString(want), &req);
        CHECK_CASE(err == nil && req != nil, name);
        if (!req) {
            continue;
        }
        [covered addObject:want[@"action"]];
        CHECK_CASE(req.action == (DingoHostAction)[byWire[want[@"action"]] unsignedIntegerValue], name);
        CHECK_CASE(req.requestId == [want[@"requestId"] unsignedLongLongValue], name);
        CHECK_CASE(req.sessionEpoch == [want[@"sessionEpoch"] unsignedLongLongValue], name);
        CHECK_CASE(req.revision == [want[@"revision"] longLongValue], name);
        CHECK_CASE(req.expiresAt == [want[@"expiresAt"] longLongValue], name);
        CHECK_CASE(req.probe == want[@"probe"] || [req.probe isEqual:want[@"probe"]], name);
        CHECK_CASE((req.yaml == nil && want[@"yaml"] == nil) || [req.yaml isEqualToString:want[@"yaml"]], name);
    }
    CHECK([covered isEqualToSet:[NSSet setWithArray:gFixture[@"actions"]]]);

    // Unknown actions / non-string action values.
    for (NSString *bad in gFixture[@"invalidActions"]) {
        NSDictionary *err = RejectedSnapshot(JSONString(@{@"action": bad}), NULL);
        CHECK_CASE([err[@"error"] isEqualToString:[@"Unsupported host action: " stringByAppendingString:bad]], bad);
        CHECK_CASE([err[@"errorKind"] isEqualToString:DingoIOSErrorKindInvalidRequest], bad);
    }
    for (NSDictionary *payload in gFixture[@"invalidActionPayloads"]) {
        NSDictionary *err = RejectedSnapshot(JSONString(payload), NULL);
        CHECK_CASE([err[@"error"] isEqualToString:@"Missing or invalid 'action' field"], JSONString(payload));
        CHECK_CASE([err[@"errorKind"] isEqualToString:DingoIOSErrorKindInvalidRequest], JSONString(payload));
    }

    // Invalid requests: the error snapshot must equal the vector Rust decodes as HostResponse.
    for (NSDictionary *c in gFixture[@"invalidRequests"]) {
        NSString *name = c[@"name"];
        NSDictionary *err = RejectedSnapshot(c[@"raw"] ?: JSONString(c[@"request"]), NULL);
        CHECK_CASE(err.count > 0, name);
        CheckSnapshot(name, err, c[@"response"], YES);
    }

    // Oversized YAML (generated: too large for the fixture).
    NSMutableString *huge = [NSMutableString stringWithCapacity:kMaxYAMLBytes + 64];
    [huge appendString:@"{\"action\":\"connect\",\"revision\":1,\"yaml\":\""];
    [huge appendString:[@"" stringByPaddingToLength:kMaxYAMLBytes + 1 withString:@"a" startingAtIndex:0]];
    [huge appendString:@"\"}"];
    NSDictionary *err = RejectedSnapshot(huge, NULL);
    CHECK([err[@"error"] isEqualToString:@"Configuration YAML exceeds size limit"]);
    CHECK([err[@"errorKind"] isEqualToString:DingoIOSErrorKindInvalidRequest]);
}

static void TestFixtureResponsesAndErrorKinds(void) {
    // Current Apple serialization must be a zero-default superset of every fixture response
    // that Rust decodes, including legacy replies from builds without requestId/errorKind.
    for (NSString *name in @[@"legacyMinimalDisconnected", @"legacyAppleNonStatusConnected",
                             @"legacyAppleErrorWithoutMetadata", @"correlatedStaleSessionError",
                             @"correlatedRevokedError"]) {
        NSDictionary *want = gFixture[@"responses"][name];
        NSString *error = [want[@"error"] isKindOfClass:[NSString class]] ? want[@"error"] : nil;
        NSString *kind = [want[@"errorKind"] isKindOfClass:[NSString class]] ? want[@"errorKind"] : nil;
        NSString *json = DingoHostSerializeSimpleSnapshotWithContext(
            (uint64_t)LL(want[@"requestId"]), (uint64_t)LL(want[@"sessionEpoch"]), want[@"state"],
            LL(want[@"uploaded"]), LL(want[@"downloaded"]), LL(want[@"connectedAt"]), error, kind,
            LL(want[@"revision"]), NO);
        CheckSnapshot(name, Decode(json), want, NO);
    }

    NSArray *states = @[DingoStateDisconnected, DingoStateConnecting, DingoStateConnected,
                        DingoStateDisconnecting, DingoStateError];
    CHECK([gFixture[@"states"] isEqualToArray:states]);

    // errorKind wire strings and DingoTunnelErrorKind C codes line up with the fixture.
    NSArray *abi = @[
        @[@(DINGO_TUNNEL_ERROR_INVALID_REQUEST), DingoIOSErrorKindInvalidRequest],
        @[@(DINGO_TUNNEL_ERROR_UNCONFIGURED), DingoIOSErrorKindUnconfigured],
        @[@(DINGO_TUNNEL_ERROR_UNAUTHORIZED), DingoIOSErrorKindUnauthorized],
        @[@(DINGO_TUNNEL_ERROR_REVOKED), DingoIOSErrorKindRevoked],
        @[@(DINGO_TUNNEL_ERROR_EXPIRED), DingoIOSErrorKindExpired],
        @[@(DINGO_TUNNEL_ERROR_STALE_SESSION), DingoIOSErrorKindStaleSession],
        @[@(DINGO_TUNNEL_ERROR_CANCELLED), DingoIOSErrorKindCancelled],
        @[@(DINGO_TUNNEL_ERROR_NETWORK), DingoIOSErrorKindNetwork],
        @[@(DINGO_TUNNEL_ERROR_SERVER), DingoIOSErrorKindServer],
        @[@(DINGO_TUNNEL_ERROR_ENGINE), DingoIOSErrorKindEngine],
        @[@(DINGO_TUNNEL_ERROR_INTERNAL), DingoIOSErrorKindInternal],
    ];
    NSArray *kinds = gFixture[@"errorKinds"];
    CHECK(kinds.count == abi.count);
    for (NSUInteger i = 0; i < MIN(kinds.count, abi.count); i++) {
        NSString *wire = kinds[i][@"wire"];
        CHECK_CASE([kinds[i][@"cCode"] isEqual:abi[i][0]] && [wire isEqualToString:abi[i][1]], wire);
        CHECK_CASE([DingoIOSNormalizeErrorKind(wire) isEqualToString:wire], wire);
        NSDictionary *snap = Decode(DingoHostSerializeErrorSnapshotWithContext(
            500 + i, 10, kinds[i][@"sampleMessage"], wire, NO));
        CHECK_CASE([snap[@"errorKind"] isEqualToString:wire] && [snap[@"requestId"] isEqual:@(500 + i)] &&
                   [snap[@"sessionEpoch"] isEqual:@10] && [snap[@"state"] isEqualToString:@"error"], wire);
    }

    // Wire keys shared with serde camelCase.
    CHECK([DingoIOSIPCFieldRequestID isEqualToString:@"requestId"]);
    CHECK([DingoIOSIPCFieldSessionEpoch isEqualToString:@"sessionEpoch"]);
    CHECK([DingoIOSIPCFieldErrorKind isEqualToString:@"errorKind"]);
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

/// Every `providerCommands` vector must be produced byte-for-byte (sorted-key JSON, so
/// bool vs number matters) by the production builder it names.
static void TestFixtureProviderCommands(void) {
    NSArray<NSDictionary *> *vectors = gFixture[@"providerCommands"];
    CHECK(vectors.count == 9);
    for (NSDictionary *v in vectors) {
        NSString *name = v[@"name"];
        NSString *builder = v[@"builder"];
        NSDictionary *a = v[@"args"];
        int64_t revision = LL(a[@"revision"]);
        int64_t expiresAt = LL(a[@"expiresAt"]);
        uint64_t requestId = (uint64_t)LL(a[@"requestId"]);
        uint64_t sessionEpoch = (uint64_t)LL(a[@"sessionEpoch"]);
        NSDictionary *actual = nil;
        if ([builder isEqualToString:@"DingoIPCStatusCommand"]) {
            actual = DingoIPCStatusCommand([a[@"diagnostics"] boolValue], a[@"collect"], revision, expiresAt);
        } else if ([builder isEqualToString:@"DingoIPCReloadCommand"]) {
            actual = DingoIPCReloadCommand(a[@"yaml"], revision, [a[@"diagnostics"] boolValue], expiresAt);
        } else if ([builder isEqualToString:@"DingoHostProviderIPC.status"]) {
            actual = [DingoHostProviderIPC statusCommandWithRevision:revision
                                                           expiresAt:expiresAt
                                                 includeStatusFields:[a[@"includeStatusFields"] boolValue]
                                                           requestId:requestId
                                                        sessionEpoch:sessionEpoch];
        } else if ([builder isEqualToString:@"DingoHostProviderIPC.reload"]) {
            actual = [DingoHostProviderIPC reloadCommandWithYAML:a[@"yaml"]
                                                        revision:revision
                                                       expiresAt:expiresAt
                                                       requestId:requestId
                                                    sessionEpoch:sessionEpoch];
        }
        CHECK_CASE(actual != nil && [JSONString(actual) isEqualToString:JSONString(v[@"wire"])], name);
    }
}

/// Every `providerReplies` vector is parsed by the production reply type and must carry the
/// fixture's ControlPlaneStatus meaning, including whether the correlation guard accepts it.
static void TestFixtureProviderReplies(void) {
    CHECK([gFixture[@"providerReplies"] count] == 3);
    for (NSDictionary *c in gFixture[@"providerReplies"]) {
        NSString *name = c[@"name"];
        NSDictionary *raw = c[@"reply"];
        NSDictionary *e = c[@"expect"];
        BOOL isStatus = [c[@"kind"] isEqualToString:@"status"];
        DingoHostProviderReply *r = isStatus
            ? [DingoHostProviderReply statusReplyFromDictionary:raw fallbackConnectedAtMs:0 includeStatusFields:YES]
            : [DingoHostProviderReply reloadReplyFromDictionary:raw fallbackConnectedAtMs:0];
        CHECK_CASE(r.requestId == (uint64_t)LL(e[@"requestId"]), name);
        CHECK_CASE(r.sessionEpoch == (uint64_t)LL(e[@"sessionEpoch"]), name);
        CHECK_CASE([r.state isEqualToString:e[@"state"]], name);
        CHECK_CASE(r.uploaded == LL(e[@"uploaded"]) && r.downloaded == LL(e[@"downloaded"]), name);
        CHECK_CASE(r.connectedAtMs == LL(e[@"connectedAt"]) && r.revision == LL(e[@"revision"]), name);
        CHECK_CASE(e[@"error"] == [NSNull null] ? r.errorMessage == nil : [r.errorMessage isEqualToString:e[@"error"]], name);
        CHECK_CASE(e[@"errorKind"] == nil ? r.errorKind == nil : [r.errorKind isEqualToString:e[@"errorKind"]], name);
        if (!isStatus) {
            CHECK_CASE(r.ok == [raw[@"ok"] boolValue], name);
        }
        NSString *reason = nil;
        uint64_t epoch = (uint64_t)LL(e[@"sessionEpoch"]);
        CHECK_CASE([r matchesExpectedRequestId:(uint64_t)LL(e[@"requestId"])
                          expectedSessionEpoch:epoch
                           currentSessionEpoch:epoch
                           mismatchDescription:&reason] == [c[@"accepted"] boolValue], name);
    }
}

/// `errorKindNormalization` vectors: the app normalizer and the provider reply type must keep
/// exactly the kinds Rust `ControlErrorKind::from_wire` accepts and drop everything else.
static void TestFixtureErrorKindNormalization(void) {
    NSArray<NSDictionary *> *cases = gFixture[@"errorKindNormalization"];
    CHECK(cases.count == 7);
    for (NSDictionary *c in cases) {
        NSString *name = c[@"name"];
        id kind = c[@"kind"];
        NSString *expected = [kind isKindOfClass:[NSString class]] ? kind : nil;
        NSString *actual = DingoIOSNormalizeErrorKind(c[@"raw"]);
        CHECK_CASE(expected ? [actual isEqualToString:expected] : actual == nil, name);
        DingoHostProviderReply *r = [DingoHostProviderReply
            statusReplyFromDictionary:@{@"state": @"error", @"errorKind": c[@"raw"]}
                fallbackConnectedAtMs:0
                  includeStatusFields:NO];
        CHECK_CASE(expected ? [r.errorKind isEqualToString:expected] : r.errorKind == nil, name);
    }
}

/// `flowBounds` vectors: generated rows must be capped (and flagged partial) exactly like the
/// Rust `HostResponse::bound_flows`.
static void TestFixtureFlowBounds(void) {
    NSDictionary *bounds = gFixture[@"flowBounds"];
    CHECK((NSUInteger)LL(bounds[@"maxRows"]) == kMaxStatusFlowRows);
    for (NSDictionary *c in bounds[@"cases"]) {
        NSString *name = c[@"name"];
        NSMutableArray *rows = [NSMutableArray array];
        for (long long i = 0; i < LL(c[@"count"]); i++) {
            [rows addObject:@{@"id": [NSString stringWithFormat:@"flow-%lld", i],
                              @"domain": [NSString stringWithFormat:@"host%lld.example.com", i],
                              @"startedAt": @1700000000000LL, @"uploaded": @1, @"downloaded": @2}];
        }
        DingoHostProviderReply *r = [DingoHostProviderReply
            statusReplyFromDictionary:@{@"state": @"connected", @"flows": rows, @"partial": c[@"replyPartial"]}
                fallbackConnectedAtMs:0
                  includeStatusFields:YES];
        CHECK_CASE((long long)r.flows.count == LL(c[@"keep"]), name);
        CHECK_CASE(r.partial == [c[@"partial"] boolValue], name);
        CHECK_CASE(r.flows.count > 0 && [r.flows[0][@"id"] isEqualToString:@"flow-0"], name);
    }
}

/// `providerCorrelation` vectors: the app's reply guard must accept/reject exactly like the
/// Rust `HostResponse::answers`.
static void TestFixtureProviderCorrelation(void) {
    NSArray<NSDictionary *> *cases = gFixture[@"providerCorrelation"];
    CHECK(cases.count == 7);
    for (NSDictionary *c in cases) {
        NSString *name = c[@"name"];
        NSMutableDictionary *reply = [c[@"reply"] mutableCopy];
        reply[@"state"] = @"connected";
        DingoHostProviderReply *r = [DingoHostProviderReply statusReplyFromDictionary:reply
                                                                fallbackConnectedAtMs:0
                                                                  includeStatusFields:NO];
        uint64_t epoch = (uint64_t)LL(c[@"expect"][@"sessionEpoch"]);
        NSString *reason = nil;
        CHECK_CASE([r matchesExpectedRequestId:(uint64_t)LL(c[@"expect"][@"requestId"])
                          expectedSessionEpoch:epoch
                           currentSessionEpoch:epoch
                           mismatchDescription:&reason] == [c[@"accepted"] boolValue], name);
    }
}

static void TestProviderIPCAndStartOptions(void) {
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

int DingoRunConnectAttemptTests(void);

int main(int argc, char **argv) {
    @autoreleasepool {
        NSData *fixtureData = argc > 1 ? [NSData dataWithContentsOfFile:@(argv[1])] : nil;
        id fixture = fixtureData ? [NSJSONSerialization JSONObjectWithData:fixtureData options:0 error:nil] : nil;
        if (![fixture isKindOfClass:[NSDictionary class]]) {
            fprintf(stderr, "usage: %s <host_protocol_contract.json>\n", argv[0]);
            return 2;
        }
        gFixture = fixture;
        TestFixtureRequests();
        TestFixtureResponsesAndErrorKinds();
        TestCodecAndSharedEpochFile();
        TestFixtureProviderCommands();
        TestFixtureProviderReplies();
        TestFixtureErrorKindNormalization();
        TestFixtureFlowBounds();
        TestFixtureProviderCorrelation();
        TestProviderIPCAndStartOptions();
        TestProviderReplyAndCorrelation();
        TestSharedStructuralErrorKindAndTraceFormat();
        TestControllerEpochGuardReplyProtectionAndRedactedTrace();
        gFailures += DingoRunConnectAttemptTests(); // Replaces coordinator methods: keep last.
    }
    if (gFailures != 0) {
        fprintf(stderr, "%d host bridge check(s) failed\n", gFailures);
        return 1;
    }
    printf("DingoHostBridge contract, epoch guard, and redacted trace checks PASSED.\n");
    return 0;
}
