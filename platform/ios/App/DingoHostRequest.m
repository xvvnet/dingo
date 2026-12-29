#import "DingoHostRequest.h"

#import "DingoHostCodec.h"

#import <time.h>

@interface DingoHostRequest ()
@property (nonatomic, readwrite, copy, nullable) NSDictionary<NSString *, id> *probe;
- (instancetype)initWithAction:(DingoHostAction)action
                     requestId:(uint64_t)requestId
                  sessionEpoch:(uint64_t)sessionEpoch
                          yaml:(nullable NSString *)yaml
                      revision:(int64_t)revision
                     expiresAt:(int64_t)expiresAt NS_DESIGNATED_INITIALIZER;
@end

@implementation DingoHostRequest

- (instancetype)init {
    return [self initWithAction:DingoHostActionDisconnect
                      requestId:0
                   sessionEpoch:0
                           yaml:nil
                       revision:0
                      expiresAt:0];
}

- (instancetype)initWithAction:(DingoHostAction)action
                     requestId:(uint64_t)requestId
                  sessionEpoch:(uint64_t)sessionEpoch
                          yaml:(nullable NSString *)yaml
                      revision:(int64_t)revision
                     expiresAt:(int64_t)expiresAt {
    self = [super init];
    if (self) {
        _action = action;
        _requestId = requestId;
        _sessionEpoch = sessionEpoch;
        _yaml = [yaml copy];
        _revision = revision;
        _expiresAt = expiresAt;
    }
    return self;
}

+ (nullable instancetype)requestFromJSONString:(NSString *)jsonString
                                 errorResponse:(NSString *_Nullable *_Nonnull)errorResponse {
    NSData *data = [jsonString dataUsingEncoding:NSUTF8StringEncoding];
    if (!data) {
        *errorResponse = DingoHostSerializeErrorSnapshotWithContext(
            0, 0, @"Invalid UTF-8 request JSON", DingoIOSErrorKindInvalidRequest, NO);
        return nil;
    }

    NSError *parseErr = nil;
    id parsed = [NSJSONSerialization JSONObjectWithData:data options:0 error:&parseErr];
    if (![parsed isKindOfClass:[NSDictionary class]]) {
        *errorResponse = DingoHostSerializeErrorSnapshotWithContext(
            0,
            0,
            parseErr.localizedDescription ?: @"Request must be a JSON object",
            DingoIOSErrorKindInvalidRequest,
            NO);
        return nil;
    }

    NSDictionary *req = (NSDictionary *)parsed;
    id actionObj = req[DingoIPCFieldAction];
    BOOL isStatusAction = [actionObj isKindOfClass:[NSString class]] &&
                          [(NSString *)actionObj isEqualToString:@"status"];

    uint64_t requestId = 0;
    uint64_t sessionEpoch = 0;
    BOOL validRequestId = DingoHostExtractOptionalPositiveUnsignedInt64(
        req[DingoIOSIPCFieldRequestID], &requestId);
    BOOL validSessionEpoch = DingoHostExtractOptionalUnsignedInt64(
        req[DingoIOSIPCFieldSessionEpoch], &sessionEpoch);

    if (!validRequestId) {
        *errorResponse = DingoHostSerializeErrorSnapshotWithContext(
            0,
            validSessionEpoch ? sessionEpoch : 0,
            @"Invalid 'requestId' field",
            DingoIOSErrorKindInvalidRequest,
            isStatusAction);
        return nil;
    }
    if (!validSessionEpoch) {
        *errorResponse = DingoHostSerializeErrorSnapshotWithContext(
            requestId,
            0,
            @"Invalid 'sessionEpoch' field",
            DingoIOSErrorKindInvalidRequest,
            isStatusAction);
        return nil;
    }

    if (![actionObj isKindOfClass:[NSString class]]) {
        *errorResponse = DingoHostSerializeErrorSnapshotWithContext(
            requestId,
            sessionEpoch,
            @"Missing or invalid 'action' field",
            DingoIOSErrorKindInvalidRequest,
            NO);
        return nil;
    }
    NSString *action = (NSString *)actionObj;

    if ([action isEqualToString:DingoIPCCommandTraffic]) {
        return [[self alloc] initWithAction:DingoHostActionTraffic
                                  requestId:requestId
                               sessionEpoch:sessionEpoch
                                       yaml:nil
                                   revision:0
                                  expiresAt:0];
    }

    if ([action isEqualToString:DingoIPCCommandProbe]) {
        id probe = req[DingoIPCFieldProbe];
        if (![probe isKindOfClass:[NSDictionary class]]) {
            *errorResponse = DingoHostSerializeErrorSnapshotWithContext(
                requestId, sessionEpoch, @"Missing or invalid 'probe' field", DingoIOSErrorKindInvalidRequest, NO);
            return nil;
        }
        DingoHostRequest *request = [[self alloc] initWithAction:DingoHostActionProbe
                                                       requestId:requestId
                                                    sessionEpoch:sessionEpoch
                                                            yaml:nil
                                                        revision:0
                                                       expiresAt:0];
        request.probe = probe;
        return request;
    }

    if ([action isEqualToString:@"status"]) {
        // Remote diagnostics uploads are disabled on iOS (never forwarded as true),
        // while bounded local flows are returned via local IPC (`collect: true`)
        // for on-device foreground inspection. Still validate request field types
        // to mirror macOS DingoHost.m.
        BOOL ignoredDiagnostics = NO;
        if (!DingoHostExtractOptionalBool(req[DingoIPCFieldDiagnostics], NO, &ignoredDiagnostics)) {
            *errorResponse = DingoHostSerializeErrorSnapshotWithContext(
                requestId, sessionEpoch, @"Invalid 'diagnostics' for status", DingoIOSErrorKindInvalidRequest, YES);
            return nil;
        }

        int64_t reqRevision = 0;
        if (req[DingoIPCFieldRevision] != nil && req[DingoIPCFieldRevision] != [NSNull null]) {
            if (!DingoHostExtractNonNegativeInt64(req[DingoIPCFieldRevision], &reqRevision)) {
                *errorResponse = DingoHostSerializeErrorSnapshotWithContext(
                    requestId, sessionEpoch, @"Invalid 'revision' for status", DingoIOSErrorKindInvalidRequest, YES);
                return nil;
            }
        }
        int64_t expiresAt = 0;
        if (!DingoHostExtractOptionalPositiveInt64(req[DingoIPCFieldExpiresAt], &expiresAt)) {
            *errorResponse = DingoHostSerializeErrorSnapshotWithContext(
                requestId, sessionEpoch, @"Invalid 'expiresAt' for status", DingoIOSErrorKindInvalidRequest, YES);
            return nil;
        }
        return [[self alloc] initWithAction:DingoHostActionStatus
                                  requestId:requestId
                               sessionEpoch:sessionEpoch
                                       yaml:nil
                                   revision:reqRevision
                                  expiresAt:expiresAt];
    }

    if ([action isEqualToString:@"connect"] || [action isEqualToString:@"reload"]) {
        id yamlObj = req[DingoIPCFieldYAML];
        if (![yamlObj isKindOfClass:[NSString class]] || [(NSString *)yamlObj length] == 0) {
            *errorResponse = DingoHostSerializeErrorSnapshotWithContext(
                requestId,
                sessionEpoch,
                [NSString stringWithFormat:@"Missing or empty 'yaml' for %@", action],
                DingoIOSErrorKindInvalidRequest,
                NO);
            return nil;
        }
        NSString *yaml = (NSString *)yamlObj;
        if ([yaml lengthOfBytesUsingEncoding:NSUTF8StringEncoding] > kMaxYAMLBytes) {
            *errorResponse = DingoHostSerializeErrorSnapshotWithContext(
                requestId,
                sessionEpoch,
                @"Configuration YAML exceeds size limit",
                DingoIOSErrorKindInvalidRequest,
                NO);
            return nil;
        }

        int64_t revision = 0;
        if (!DingoHostExtractNonNegativeInt64(req[DingoIPCFieldRevision], &revision) || revision <= 0) {
            *errorResponse = DingoHostSerializeErrorSnapshotWithContext(
                requestId,
                sessionEpoch,
                [NSString stringWithFormat:@"Missing or invalid positive 'revision' for %@", action],
                DingoIOSErrorKindInvalidRequest,
                NO);
            return nil;
        }

        BOOL ignoredDiagnostics = NO;
        if (!DingoHostExtractOptionalBool(req[DingoIPCFieldDiagnostics], NO, &ignoredDiagnostics)) {
            *errorResponse = DingoHostSerializeErrorSnapshotWithContext(
                requestId,
                sessionEpoch,
                [NSString stringWithFormat:@"Invalid 'diagnostics' for %@", action],
                DingoIOSErrorKindInvalidRequest,
                NO);
            return nil;
        }

        int64_t expiresAt = 0;
        if (!DingoHostExtractOptionalPositiveInt64(req[DingoIPCFieldExpiresAt], &expiresAt)) {
            *errorResponse = DingoHostSerializeErrorSnapshotWithContext(
                requestId,
                sessionEpoch,
                [NSString stringWithFormat:@"Invalid 'expiresAt' for %@", action],
                DingoIOSErrorKindInvalidRequest,
                NO);
            return nil;
        }
        if (expiresAt > 0 && expiresAt <= (int64_t)time(NULL)) {
            *errorResponse = DingoHostSerializeErrorSnapshotWithContext(
                requestId,
                sessionEpoch,
                @"VPN configuration has expired. Please sync to renew.",
                DingoIOSErrorKindExpired,
                NO);
            return nil;
        }

        DingoHostAction kind = [action isEqualToString:@"connect"] ? DingoHostActionConnect
                                                                   : DingoHostActionReload;
        return [[self alloc] initWithAction:kind
                                  requestId:requestId
                               sessionEpoch:sessionEpoch
                                       yaml:yaml
                                   revision:revision
                                  expiresAt:expiresAt];
    }

    if ([action isEqualToString:@"disconnect"]) {
        return [[self alloc] initWithAction:DingoHostActionDisconnect
                                  requestId:requestId
                               sessionEpoch:sessionEpoch
                                       yaml:nil
                                   revision:0
                                  expiresAt:0];
    }

    *errorResponse = DingoHostSerializeErrorSnapshotWithContext(
        requestId,
        sessionEpoch,
        [NSString stringWithFormat:@"Unsupported host action: %@", action],
        DingoIOSErrorKindInvalidRequest,
        NO);
    return nil;
}

@end
