#import "DingoHostProviderIPC.h"

#import "DingoHostAsyncBox.h"

static void DingoAttachIOSProviderContext(NSMutableDictionary<NSString *, id> *cmd,
                                          uint64_t requestId,
                                          uint64_t sessionEpoch) {
    cmd[DingoIOSIPCFieldSessionEpoch] = @(sessionEpoch);
    if (requestId > 0) {
        cmd[DingoIOSIPCFieldRequestID] = @(requestId);
    }
}

@implementation DingoHostProviderIPC

+ (NSDictionary *)statusCommandWithRevision:(int64_t)revision
                                  expiresAt:(int64_t)expiresAt
                        includeStatusFields:(BOOL)includeStatusFields
                                  requestId:(uint64_t)requestId
                               sessionEpoch:(uint64_t)sessionEpoch {
    NSMutableDictionary<NSString *, id> *cmd = DingoIPCStatusCommand(NO,
                                                                     @(includeStatusFields),
                                                                     revision,
                                                                     expiresAt);
    DingoAttachIOSProviderContext(cmd, requestId, sessionEpoch);
    return cmd;
}

+ (NSDictionary *)reloadCommandWithYAML:(NSString *)yaml
                               revision:(int64_t)revision
                              expiresAt:(int64_t)expiresAt
                              requestId:(uint64_t)requestId
                           sessionEpoch:(uint64_t)sessionEpoch {
    NSMutableDictionary<NSString *, id> *cmd = DingoIPCReloadCommand(yaml,
                                                                     revision,
                                                                     NO,
                                                                     expiresAt);
    DingoAttachIOSProviderContext(cmd, requestId, sessionEpoch);
    return cmd;
}

+ (nullable NSDictionary *)sendJSON:(NSDictionary *)payload
                          toSession:(NETunnelProviderSession *)session
                            timeout:(NSTimeInterval)timeout
                              error:(NSError *_Nullable *_Nullable)errorOut {
    NSError *jsonErr = nil;
    NSData *reqData = [NSJSONSerialization dataWithJSONObject:payload options:0 error:&jsonErr];
    if (!reqData || jsonErr) {
        if (errorOut) {
            *errorOut = jsonErr ?: [NSError errorWithDomain:DingoIOSHostErrorDomain
                                                       code:1020
                                                   userInfo:@{NSLocalizedDescriptionKey: @"Failed to encode provider IPC message"}];
        }
        return nil;
    }

    DingoHostAsyncBox *box = [[DingoHostAsyncBox alloc] init];
    NSError *sendErr = nil;
    BOOL queued = [session sendProviderMessage:reqData
                                   returnError:&sendErr
                               responseHandler:^(NSData *responseData) {
        [box completeWithValue:responseData error:nil];
    }];

    if (!queued || sendErr) {
        if (errorOut) {
            *errorOut = sendErr ?: [NSError errorWithDomain:DingoIOSHostErrorDomain
                                                       code:1021
                                                   userInfo:@{NSLocalizedDescriptionKey: @"Failed to send IPC message to tunnel extension"}];
        }
        return nil;
    }

    if (![box waitWithTimeout:timeout]) {
        if (errorOut) {
            *errorOut = [NSError errorWithDomain:DingoIOSHostErrorDomain
                                            code:1022
                                        userInfo:@{NSLocalizedDescriptionKey: @"Timed out waiting for tunnel extension response"}];
        }
        return nil;
    }

    NSData *respData = (NSData *)box.value;
    if (![respData isKindOfClass:[NSData class]] || respData.length == 0) {
        if (errorOut) {
            *errorOut = [NSError errorWithDomain:DingoIOSHostErrorDomain
                                            code:1023
                                        userInfo:@{NSLocalizedDescriptionKey: @"Empty response from tunnel extension"}];
        }
        return nil;
    }
    if (respData.length > kMaxProviderReplyBytes) {
        if (errorOut) {
            *errorOut = [NSError errorWithDomain:DingoIOSHostErrorDomain
                                            code:1025
                                        userInfo:@{NSLocalizedDescriptionKey: @"Tunnel extension response exceeds IPC size limit"}];
        }
        return nil;
    }

    NSError *respErr = nil;
    id parsed = [NSJSONSerialization JSONObjectWithData:respData options:0 error:&respErr];
    if (![parsed isKindOfClass:[NSDictionary class]]) {
        if (errorOut) {
            *errorOut = respErr ?: [NSError errorWithDomain:DingoIOSHostErrorDomain
                                                       code:1024
                                                   userInfo:@{NSLocalizedDescriptionKey: @"Malformed JSON response from tunnel extension"}];
        }
        return nil;
    }

    return (NSDictionary *)parsed;
}

@end
