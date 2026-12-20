// C ABI entry point for the Rust host (`crates/dingo-core/src/host.rs`).
//
// This file intentionally contains no tunnel logic. The implementation is split into:
//   DingoHostRequest         - JSON request parsing/validation (Foundation only)
//   DingoHostController      - connection state, operation generation, shared epoch guard
//   DingoHostTunnelCoordinator - NetworkExtension manager/session helpers
//   DingoHostProviderIPC / DingoHostProviderReply - Packet Tunnel IPC
//   DingoHostCodec           - JSON helpers and snapshot wire format
//   DingoHostLog             - low-noise redacted tracing
// `dingo_host_request` is the only exported symbol; keep its name and contract.

#import "DingoHostBridge.h"

#import "DingoHostCodec.h"
#import "DingoHostController.h"

#import <Foundation/Foundation.h>
#import <string.h>

char *dingo_host_request(const char *json) {
    @autoreleasepool {
        NSString *response = nil;
        if (!json) {
            response = DingoHostSerializeErrorSnapshotWithContext(
                0, 0, @"Request JSON pointer is NULL", DingoIOSErrorKindInvalidRequest, NO);
        } else {
            NSString *input = [NSString stringWithUTF8String:json];
            if (!input) {
                response = DingoHostSerializeErrorSnapshotWithContext(
                    0, 0, @"Request is not valid UTF-8", DingoIOSErrorKindInvalidRequest, NO);
            } else {
                response = [[DingoHostController sharedController] handleRequestJSON:input];
            }
        }
        const char *utf8 = response.UTF8String;
        if (!utf8) {
            utf8 = "{\"requestId\":0,\"sessionEpoch\":0,\"state\":\"error\",\"uploaded\":0,\"downloaded\":0,\"connectedAt\":null,\"error\":\"UTF-8 encode failure\",\"errorKind\":\"internal\",\"revision\":0}";
        }
        return strdup(utf8);
    }
}
