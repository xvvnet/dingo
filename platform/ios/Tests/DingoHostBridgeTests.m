// Foundation-only checks for the iOS host bridge split. Built and run on macOS by
// verify-ios-host.sh; covers request validation, snapshot wire format and provider
// reply parsing. NetworkExtension paths need a signed device (see verify script notes).

#import <Foundation/Foundation.h>
#import <stdio.h>
#import <stdlib.h>
#import <time.h>

#import "DingoHostCodec.h"
#import "DingoHostProviderReply.h"
#import "DingoHostRequest.h"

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

static void TestRequestValidation(void) {
    NSDictionary *err = RejectedSnapshot(@"not json", NULL);
    CHECK([err[@"state"] isEqualToString:@"error"]);
    CHECK(err[@"flows"] == nil);

    err = RejectedSnapshot(@"[1]", NULL);
    CHECK([err[@"error"] isEqualToString:@"Request must be a JSON object"] ||
          [err[@"error"] length] > 0);

    err = RejectedSnapshot(@"{}", NULL);
    CHECK([err[@"error"] isEqualToString:@"Missing or invalid 'action' field"]);

    err = RejectedSnapshot(@"{\"action\":\"nope\"}", NULL);
    CHECK([err[@"error"] isEqualToString:@"Unsupported host action: nope"]);

    // status errors carry the status-field shape; others do not.
    err = RejectedSnapshot(@"{\"action\":\"status\",\"diagnostics\":1}", NULL);
    CHECK([err[@"error"] isEqualToString:@"Invalid 'diagnostics' for status"]);
    CHECK([err[@"flows"] isEqual:@[]] && [err[@"connections"] isEqual:@[]]);
    err = RejectedSnapshot(@"{\"action\":\"status\",\"revision\":-1}", NULL);
    CHECK([err[@"error"] isEqualToString:@"Invalid 'revision' for status"]);
    err = RejectedSnapshot(@"{\"action\":\"status\",\"expiresAt\":0}", NULL);
    CHECK([err[@"error"] isEqualToString:@"Invalid 'expiresAt' for status"]);

    err = RejectedSnapshot(@"{\"action\":\"connect\"}", NULL);
    CHECK([err[@"error"] isEqualToString:@"Missing or empty 'yaml' for connect"]);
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
    err = RejectedSnapshot(@"{\"action\":\"connect\",\"yaml\":\"a\",\"revision\":1,\"expiresAt\":1}", NULL);
    CHECK([err[@"error"] isEqualToString:@"VPN configuration has expired. Please sync to renew."]);

    NSMutableString *huge = [NSMutableString stringWithCapacity:kMaxYAMLBytes + 8];
    [huge appendString:@"{\"action\":\"connect\",\"revision\":1,\"yaml\":\""];
    for (NSUInteger i = 0; i < kMaxYAMLBytes + 1; i++) {
        [huge appendString:@"a"];
    }
    [huge appendString:@"\"}"];
    err = RejectedSnapshot(huge, NULL);
    CHECK([err[@"error"] isEqualToString:@"Configuration YAML exceeds size limit"]);
}

static void TestRequestAcceptance(void) {
    DingoHostRequest *req = nil;
    CHECK(RejectedSnapshot(@"{\"action\":\"status\"}", &req) == nil);
    CHECK(req.action == DingoHostActionStatus && req.revision == 0 && req.expiresAt == 0);

    CHECK(RejectedSnapshot(@"{\"action\":\"status\",\"revision\":7,\"expiresAt\":4102444800,\"diagnostics\":false}", &req) == nil);
    CHECK(req.action == DingoHostActionStatus && req.revision == 7 && req.expiresAt == 4102444800LL);

    NSString *connect = [NSString stringWithFormat:
        @"{\"action\":\"connect\",\"yaml\":\"port: 1\",\"revision\":3,\"expiresAt\":%lld}",
        (long long)time(NULL) + 3600];
    CHECK(RejectedSnapshot(connect, &req) == nil);
    CHECK(req.action == DingoHostActionConnect && req.revision == 3 && [req.yaml isEqualToString:@"port: 1"]);
    CHECK(req.expiresAt > 0);

    CHECK(RejectedSnapshot(@"{\"action\":\"reload\",\"yaml\":\"x\",\"revision\":9}", &req) == nil);
    CHECK(req.action == DingoHostActionReload && req.revision == 9 && req.expiresAt == 0);

    CHECK(RejectedSnapshot(@"{\"action\":\"disconnect\"}", &req) == nil);
    CHECK(req.action == DingoHostActionDisconnect && req.yaml == nil);
}

static void TestCodec(void) {
    CHECK(DingoHostIsJSONBoolean(@YES) && !DingoHostIsJSONBoolean(@1) && !DingoHostIsJSONBoolean(@"x"));

    int64_t v = -1;
    CHECK(DingoHostExtractNonNegativeInt64(@5, &v) && v == 5);
    CHECK(!DingoHostExtractNonNegativeInt64(@YES, &v));
    CHECK(!DingoHostExtractNonNegativeInt64(@(-1), &v));
    CHECK(DingoHostExtractOptionalPositiveInt64([NSNull null], &v) && v == 0);
    CHECK(!DingoHostExtractOptionalPositiveInt64(@0, &v));

    BOOL b = YES;
    CHECK(DingoHostExtractOptionalBool(nil, NO, &b) && !b);
    CHECK(!DingoHostExtractOptionalBool(@1, NO, &b));

    CHECK(DingoHostUnixMsFromDate(nil) == 0);
    CHECK(DingoHostUnixMsFromDate([NSDate dateWithTimeIntervalSince1970:1.5]) == 1500);

    // Unknown state collapses to error; negatives clamp; null fields.
    NSDictionary *snap = Decode(DingoHostSerializeStatusSnapshot(@"weird", -1, -2, 0, nil, -3, NO, 0, nil, NO));
    CHECK([snap[@"state"] isEqualToString:@"error"]);
    CHECK([snap[@"uploaded"] isEqual:@0] && [snap[@"downloaded"] isEqual:@0] && [snap[@"revision"] isEqual:@0]);
    CHECK(snap[@"connectedAt"] == [NSNull null] && snap[@"error"] == [NSNull null]);
    CHECK(snap[@"flows"] == nil && snap[@"connections"] == nil);

    snap = Decode(DingoHostSerializeSimpleSnapshot(DingoStateConnected, 10, 20, 1234, nil, 4, YES));
    CHECK([snap[@"state"] isEqualToString:@"connected"]);
    CHECK([snap[@"uploaded"] isEqual:@10] && [snap[@"downloaded"] isEqual:@20]);
    CHECK([snap[@"connectedAt"] isEqual:@1234] && [snap[@"revision"] isEqual:@4]);
    CHECK([snap[@"connections"] isEqual:@[]] && [snap[@"flows"] isEqual:@[]]);
    CHECK([snap[@"activeTcp"] isEqual:@0] && [snap[@"partial"] isEqual:@NO]);

    snap = Decode(DingoHostSerializeErrorSnapshot(@"boom", NO));
    CHECK([snap[@"state"] isEqualToString:@"error"] && [snap[@"error"] isEqualToString:@"boom"]);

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
}

static void TestProviderReply(void) {
    NSDictionary *raw = @{
        @"state": @"connected", @"uploaded": @11, @"downloaded": @22, @"connectedAt": @999,
        @"revision": @6, @"activeTcp": @3, @"partial": @YES, @"flows": @[@{@"k": @"v"}],
    };
    DingoHostProviderReply *r = [DingoHostProviderReply statusReplyFromDictionary:raw
                                                            fallbackConnectedAtMs:55
                                                              includeStatusFields:YES];
    CHECK(r.uploaded == 11 && r.downloaded == 22 && r.connectedAtMs == 999 && r.revision == 6);
    CHECK(r.activeTcp == 3 && r.partial && r.flows.count == 1 && r.errorMessage == nil);

    // Without status fields the flows/partial inputs are ignored.
    r = [DingoHostProviderReply statusReplyFromDictionary:raw fallbackConnectedAtMs:55 includeStatusFields:NO];
    CHECK(r.flows == nil && !r.partial && r.activeTcp == 0);

    // Fallbacks and defaults; malformed flows mark the reply partial.
    r = [DingoHostProviderReply statusReplyFromDictionary:@{@"flows": @"bad", @"connectedAt": @0, @"error": @"e"}
                                    fallbackConnectedAtMs:55
                                      includeStatusFields:YES];
    CHECK(r.connectedAtMs == 55 && [r.state isEqualToString:@"connected"]);
    CHECK(r.partial && r.flows.count == 0 && [r.errorMessage isEqualToString:@"e"]);

    // Reload: ok flag, default failure message, negative counters ignored.
    r = [DingoHostProviderReply reloadReplyFromDictionary:@{@"ok": @YES, @"revision": @8, @"uploaded": @(-1)}
                                    fallbackConnectedAtMs:77];
    CHECK(r.ok && r.revision == 8 && r.uploaded == 0 && r.connectedAtMs == 77 && r.errorMessage == nil);
    r = [DingoHostProviderReply reloadReplyFromDictionary:@{@"state": @"error"} fallbackConnectedAtMs:0];
    CHECK(!r.ok && [r.state isEqualToString:@"error"]);
    CHECK([r.errorMessage isEqualToString:@"Configuration reload failed"]);
    r = [DingoHostProviderReply reloadReplyFromDictionary:@{@"ok": @NO, @"error": @"bad yaml"} fallbackConnectedAtMs:0];
    CHECK(!r.ok && [r.errorMessage isEqualToString:@"bad yaml"]);
}

int main(void) {
    @autoreleasepool {
        TestRequestValidation();
        TestRequestAcceptance();
        TestCodec();
        TestProviderReply();
    }
    if (gFailures != 0) {
        fprintf(stderr, "%d host bridge check(s) failed\n", gFailures);
        return 1;
    }
    printf("DingoHostBridge Foundation checks PASSED.\n");
    return 0;
}
