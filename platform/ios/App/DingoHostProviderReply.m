#import "DingoHostProviderReply.h"

#import "DingoHostCodec.h"

@interface DingoHostProviderReply ()
@property (nonatomic, readwrite) int64_t uploaded;
@property (nonatomic, readwrite) int64_t downloaded;
@property (nonatomic, readwrite) int64_t connectedAtMs;
@property (nonatomic, readwrite) int64_t revision;
@property (nonatomic, readwrite) int64_t activeTcp;
@property (nonatomic, readwrite, copy) NSString *state;
@property (nonatomic, readwrite, copy, nullable) NSString *errorMessage;
@property (nonatomic, readwrite) BOOL ok;
@property (nonatomic, readwrite, copy, nullable) NSArray *flows;
@property (nonatomic, readwrite) BOOL partial;
@end

@implementation DingoHostProviderReply

/// Fields shared by status and reload replies.
+ (instancetype)commonFieldsFromDictionary:(NSDictionary *)reply
                     fallbackConnectedAtMs:(int64_t)fallbackConnectedAtMs {
    DingoHostProviderReply *out = [[self alloc] init];
    out.connectedAtMs = fallbackConnectedAtMs;
    out.state = DingoStateConnected;

    int64_t val = 0;
    if (DingoHostExtractNonNegativeInt64(reply[DingoIPCFieldUploaded], &val)) out.uploaded = val;
    if (DingoHostExtractNonNegativeInt64(reply[DingoIPCFieldDownloaded], &val)) out.downloaded = val;
    if (DingoHostExtractNonNegativeInt64(reply[DingoIPCFieldConnectedAt], &val) && val > 0) {
        out.connectedAtMs = val;
    }
    if (DingoHostExtractNonNegativeInt64(reply[DingoIPCFieldRevision], &val)) out.revision = val;

    id stObj = reply[DingoIPCFieldState];
    if ([stObj isKindOfClass:[NSString class]] && [(NSString *)stObj length] > 0) {
        out.state = (NSString *)stObj;
    }
    id errObj = reply[DingoIPCFieldError];
    if ([errObj isKindOfClass:[NSString class]] && [(NSString *)errObj length] > 0) {
        out.errorMessage = (NSString *)errObj;
    }
    return out;
}

+ (instancetype)statusReplyFromDictionary:(NSDictionary *)reply
                    fallbackConnectedAtMs:(int64_t)fallbackConnectedAtMs
                      includeStatusFields:(BOOL)includeStatusFields {
    DingoHostProviderReply *out = [self commonFieldsFromDictionary:reply
                                             fallbackConnectedAtMs:fallbackConnectedAtMs];
    out.flows = includeStatusFields ? @[] : nil;
    if (includeStatusFields) {
        int64_t val = 0;
        if (DingoHostExtractNonNegativeInt64(reply[DingoIPCFieldActiveTcp], &val)) {
            out.activeTcp = val;
        }
        BOOL replyPartial = NO;
        if (DingoHostExtractOptionalBool(reply[DingoIPCFieldPartial], NO, &replyPartial)) {
            out.partial = replyPartial;
        }
        id flowsObj = reply[DingoIPCFieldFlows];
        if ([flowsObj isKindOfClass:[NSArray class]]) {
            BOOL truncated = NO;
            out.flows = DingoHostFilterBoundedFlowRows(flowsObj, &truncated);
            if (truncated) {
                out.partial = YES;
            }
        } else if (flowsObj != nil && flowsObj != [NSNull null]) {
            out.partial = YES;
        }
    }
    return out;
}

+ (instancetype)reloadReplyFromDictionary:(NSDictionary *)reply
                     fallbackConnectedAtMs:(int64_t)fallbackConnectedAtMs {
    DingoHostProviderReply *out = [self commonFieldsFromDictionary:reply
                                             fallbackConnectedAtMs:fallbackConnectedAtMs];
    id okObj = reply[DingoIPCFieldOK];
    if ([okObj isKindOfClass:[NSNumber class]]) {
        out.ok = [(NSNumber *)okObj boolValue];
    }
    if (!out.ok && out.errorMessage.length == 0) {
        out.errorMessage = @"Configuration reload failed";
    }
    return out;
}

@end
