#import "DingoHostProviderReply.h"

#import "DingoHostCodec.h"

@interface DingoHostProviderReply ()
@property (nonatomic, readwrite) uint64_t requestId;
@property (nonatomic, readwrite) BOOL hasRequestId;
@property (nonatomic, readwrite) uint64_t sessionEpoch;
@property (nonatomic, readwrite) BOOL hasSessionEpoch;
@property (nonatomic, readwrite, copy, nullable) NSString *errorKind;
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

    uint64_t uval = 0;
    if (DingoHostExtractUnsignedInt64(reply[DingoIOSIPCFieldRequestID], &uval) && uval > 0) {
        out.requestId = uval;
        out.hasRequestId = YES;
    }
    if (DingoHostExtractUnsignedInt64(reply[DingoIOSIPCFieldSessionEpoch], &uval)) {
        out.sessionEpoch = uval;
        out.hasSessionEpoch = YES;
    }
    out.errorKind = DingoIOSNormalizeErrorKind(reply[DingoIOSIPCFieldErrorKind]);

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

- (BOOL)matchesExpectedRequestId:(uint64_t)expectedRequestId
            expectedSessionEpoch:(uint64_t)expectedSessionEpoch
             currentSessionEpoch:(uint64_t)currentSessionEpoch
             mismatchDescription:(NSString *_Nullable *_Nullable)outReason {
    if ([self.errorKind isEqualToString:DingoIOSErrorKindStaleSession]) {
        if (outReason) {
            *outReason = self.errorMessage.length > 0
                ? self.errorMessage
                : DingoIOSStaleSessionErrorMessage;
        }
        return NO;
    }

    if (expectedRequestId > 0 && self.hasRequestId && self.requestId != expectedRequestId) {
        if (outReason) {
            *outReason = @"Stale session: provider reply request ID mismatch.";
        }
        return NO;
    }

    if (self.hasSessionEpoch && self.sessionEpoch > 0) {
        if (expectedSessionEpoch > 0 && self.sessionEpoch != expectedSessionEpoch) {
            if (outReason) {
                *outReason = DingoIOSStaleSessionErrorMessage;
            }
            return NO;
        }
        if (currentSessionEpoch > 0 && self.sessionEpoch < currentSessionEpoch) {
            if (outReason) {
                *outReason = DingoIOSStaleSessionErrorMessage;
            }
            return NO;
        }
    }

    return YES;
}

@end
