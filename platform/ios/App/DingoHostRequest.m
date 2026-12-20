#import "DingoHostRequest.h"

#import "DingoHostCodec.h"

#import <time.h>

@interface DingoHostRequest ()
- (instancetype)initWithAction:(DingoHostAction)action
                          yaml:(nullable NSString *)yaml
                      revision:(int64_t)revision
                     expiresAt:(int64_t)expiresAt NS_DESIGNATED_INITIALIZER;
@end

@implementation DingoHostRequest

- (instancetype)init {
    return [self initWithAction:DingoHostActionDisconnect yaml:nil revision:0 expiresAt:0];
}

- (instancetype)initWithAction:(DingoHostAction)action
                          yaml:(nullable NSString *)yaml
                      revision:(int64_t)revision
                     expiresAt:(int64_t)expiresAt {
    self = [super init];
    if (self) {
        _action = action;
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
        *errorResponse = DingoHostSerializeErrorSnapshot(@"Invalid UTF-8 request JSON", NO);
        return nil;
    }

    NSError *parseErr = nil;
    id parsed = [NSJSONSerialization JSONObjectWithData:data options:0 error:&parseErr];
    if (![parsed isKindOfClass:[NSDictionary class]]) {
        *errorResponse = DingoHostSerializeErrorSnapshot(
            parseErr.localizedDescription ?: @"Request must be a JSON object", NO);
        return nil;
    }

    NSDictionary *req = (NSDictionary *)parsed;
    id actionObj = req[DingoIPCFieldAction];
    if (![actionObj isKindOfClass:[NSString class]]) {
        *errorResponse = DingoHostSerializeErrorSnapshot(@"Missing or invalid 'action' field", NO);
        return nil;
    }
    NSString *action = (NSString *)actionObj;

    if ([action isEqualToString:@"status"]) {
        // Remote diagnostics uploads are disabled on iOS (never forwarded as true),
        // while bounded local flows are returned via local IPC (`collect: true`)
        // for on-device foreground inspection. Still validate request field types
        // to mirror macOS DingoHost.m.
        BOOL ignoredDiagnostics = NO;
        if (!DingoHostExtractOptionalBool(req[DingoIPCFieldDiagnostics], NO, &ignoredDiagnostics)) {
            *errorResponse = DingoHostSerializeErrorSnapshot(@"Invalid 'diagnostics' for status", YES);
            return nil;
        }

        int64_t reqRevision = 0;
        if (req[DingoIPCFieldRevision] != nil && req[DingoIPCFieldRevision] != [NSNull null]) {
            if (!DingoHostExtractNonNegativeInt64(req[DingoIPCFieldRevision], &reqRevision)) {
                *errorResponse = DingoHostSerializeErrorSnapshot(@"Invalid 'revision' for status", YES);
                return nil;
            }
        }
        int64_t expiresAt = 0;
        if (!DingoHostExtractOptionalPositiveInt64(req[DingoIPCFieldExpiresAt], &expiresAt)) {
            *errorResponse = DingoHostSerializeErrorSnapshot(@"Invalid 'expiresAt' for status", YES);
            return nil;
        }
        return [[self alloc] initWithAction:DingoHostActionStatus
                                       yaml:nil
                                   revision:reqRevision
                                  expiresAt:expiresAt];
    }

    if ([action isEqualToString:@"connect"] || [action isEqualToString:@"reload"]) {
        id yamlObj = req[DingoIPCFieldYAML];
        if (![yamlObj isKindOfClass:[NSString class]] || [(NSString *)yamlObj length] == 0) {
            *errorResponse = DingoHostSerializeErrorSnapshot(
                [NSString stringWithFormat:@"Missing or empty 'yaml' for %@", action], NO);
            return nil;
        }
        NSString *yaml = (NSString *)yamlObj;
        if ([yaml lengthOfBytesUsingEncoding:NSUTF8StringEncoding] > kMaxYAMLBytes) {
            *errorResponse = DingoHostSerializeErrorSnapshot(@"Configuration YAML exceeds size limit", NO);
            return nil;
        }

        int64_t revision = 0;
        if (!DingoHostExtractNonNegativeInt64(req[DingoIPCFieldRevision], &revision) || revision <= 0) {
            *errorResponse = DingoHostSerializeErrorSnapshot(
                [NSString stringWithFormat:@"Missing or invalid positive 'revision' for %@", action], NO);
            return nil;
        }

        BOOL ignoredDiagnostics = NO;
        if (!DingoHostExtractOptionalBool(req[DingoIPCFieldDiagnostics], NO, &ignoredDiagnostics)) {
            *errorResponse = DingoHostSerializeErrorSnapshot(
                [NSString stringWithFormat:@"Invalid 'diagnostics' for %@", action], NO);
            return nil;
        }

        int64_t expiresAt = 0;
        if (!DingoHostExtractOptionalPositiveInt64(req[DingoIPCFieldExpiresAt], &expiresAt)) {
            *errorResponse = DingoHostSerializeErrorSnapshot(
                [NSString stringWithFormat:@"Invalid 'expiresAt' for %@", action], NO);
            return nil;
        }
        if (expiresAt > 0 && expiresAt <= (int64_t)time(NULL)) {
            *errorResponse = DingoHostSerializeErrorSnapshot(
                @"VPN configuration has expired. Please sync to renew.", NO);
            return nil;
        }

        DingoHostAction kind = [action isEqualToString:@"connect"] ? DingoHostActionConnect
                                                                    : DingoHostActionReload;
        return [[self alloc] initWithAction:kind yaml:yaml revision:revision expiresAt:expiresAt];
    }

    if ([action isEqualToString:@"disconnect"]) {
        return [[self alloc] initWithAction:DingoHostActionDisconnect yaml:nil revision:0 expiresAt:0];
    }

    *errorResponse = DingoHostSerializeErrorSnapshot(
        [NSString stringWithFormat:@"Unsupported host action: %@", action], NO);
    return nil;
}

@end
