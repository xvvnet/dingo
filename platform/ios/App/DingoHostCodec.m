#import "DingoHostCodec.h"

#import <CoreFoundation/CoreFoundation.h>
#import <math.h>

BOOL DingoHostIsJSONBoolean(id _Nullable obj) {
    if (![obj isKindOfClass:[NSNumber class]]) {
        return NO;
    }
    return CFGetTypeID((__bridge CFTypeRef)obj) == CFBooleanGetTypeID();
}

BOOL DingoHostExtractNonNegativeInt64(id _Nullable obj, int64_t *_Nullable outValue) {
    if (![obj isKindOfClass:[NSNumber class]] || DingoHostIsJSONBoolean(obj)) {
        return NO;
    }
    NSNumber *num = (NSNumber *)obj;
    const char *type = num.objCType;
    if (!type || type[0] == '\0') {
        return NO;
    }
    if (type[0] == 'f' || type[0] == 'd') {
        double d = num.doubleValue;
        if (!isfinite(d) || d < 0.0 || floor(d) != d || d >= 9223372036854775808.0) {
            return NO;
        }
        if (outValue) {
            *outValue = (int64_t)d;
        }
        return YES;
    }
    int64_t val = num.longLongValue;
    if (val < 0) {
        return NO;
    }
    if (outValue) {
        *outValue = val;
    }
    return YES;
}

BOOL DingoHostExtractUnsignedInt64(id _Nullable obj, uint64_t *_Nullable outValue) {
    return DingoIOSExtractUnsignedInt64(obj, outValue);
}

BOOL DingoHostExtractOptionalUnsignedInt64(id _Nullable obj, uint64_t *_Nullable outValue) {
    return DingoIOSExtractOptionalUnsignedInt64(obj, outValue);
}

BOOL DingoHostExtractOptionalPositiveUnsignedInt64(id _Nullable obj, uint64_t *_Nullable outValue) {
    if (!obj || obj == [NSNull null]) {
        if (outValue) {
            *outValue = 0;
        }
        return YES;
    }
    uint64_t val = 0;
    if (!DingoHostExtractUnsignedInt64(obj, &val) || val == 0) {
        return NO;
    }
    if (outValue) {
        *outValue = val;
    }
    return YES;
}

BOOL DingoHostExtractOptionalBool(id _Nullable obj, BOOL defaultVal, BOOL *_Nullable outValue) {
    if (!obj || obj == [NSNull null]) {
        if (outValue) {
            *outValue = defaultVal;
        }
        return YES;
    }
    if (!DingoHostIsJSONBoolean(obj)) {
        return NO;
    }
    if (outValue) {
        *outValue = [(NSNumber *)obj boolValue];
    }
    return YES;
}

BOOL DingoHostExtractOptionalPositiveInt64(id _Nullable obj, int64_t *_Nullable outValue) {
    if (!obj || obj == [NSNull null]) {
        if (outValue) {
            *outValue = 0;
        }
        return YES;
    }
    int64_t val = 0;
    if (!DingoHostExtractNonNegativeInt64(obj, &val) || val <= 0) {
        return NO;
    }
    if (outValue) {
        *outValue = val;
    }
    return YES;
}

int64_t DingoHostUnixMsFromDate(NSDate *_Nullable date) {
    if (!date) {
        return 0;
    }
    double ms = [date timeIntervalSince1970] * 1000.0;
    if (ms <= 0.0) {
        return 0;
    }
    return (int64_t)llround(ms);
}

static NSString *DingoHostSerializeJSONDictionary(NSDictionary *dict, NSString *fallback) {
    NSError *jsonErr = nil;
    NSData *data = [NSJSONSerialization dataWithJSONObject:dict options:0 error:&jsonErr];
    if (!data || jsonErr) {
        return fallback;
    }
    return [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] ?: fallback;
}

NSArray<NSDictionary<NSString *, id> *> *DingoHostFilterBoundedFlowRows(id _Nullable flowsObj,
                                                                        BOOL *_Nullable outTruncated) {
    if (outTruncated) {
        *outTruncated = NO;
    }
    if (![flowsObj isKindOfClass:[NSArray class]]) {
        return @[];
    }
    NSArray *rawFlows = (NSArray *)flowsObj;
    NSMutableArray<NSDictionary<NSString *, id> *> *filtered =
        [NSMutableArray arrayWithCapacity:MIN(rawFlows.count, kMaxStatusFlowRows)];
    NSUInteger usedBytes = 2U; // "[]"
    for (id item in rawFlows) {
        if (![item isKindOfClass:[NSDictionary class]]) {
            continue;
        }
        NSDictionary *row = (NSDictionary *)item;
        if (![NSJSONSerialization isValidJSONObject:row]) {
            continue;
        }
        if (filtered.count >= kMaxStatusFlowRows) {
            if (outTruncated) {
                *outTruncated = YES;
            }
            break;
        }
        NSError *rowErr = nil;
        NSData *rowData = [NSJSONSerialization dataWithJSONObject:row options:0 error:&rowErr];
        if (!rowData || rowErr) {
            continue;
        }
        NSUInteger addedBytes = rowData.length + (filtered.count > 0 ? 1U : 0U);
        if (usedBytes + addedBytes > kMaxFlowPayloadBytes) {
            if (outTruncated) {
                *outTruncated = YES;
            }
            break;
        }
        [filtered addObject:row];
        usedBytes += addedBytes;
    }
    return filtered;
}

NSString *DingoHostSerializeStatusSnapshotWithContext(uint64_t requestId,
                                                      uint64_t sessionEpoch,
                                                      NSString *_Nullable state,
                                                      int64_t uploaded,
                                                      int64_t downloaded,
                                                      int64_t connectedAtMs,
                                                      NSString *_Nullable errorMsg,
                                                      NSString *_Nullable errorKind,
                                                      int64_t revision,
                                                      BOOL includeStatusFields,
                                                      int64_t activeTcp,
                                                      NSArray *_Nullable flows,
                                                      BOOL partial) {
    NSString *safeState = state ?: DingoStateDisconnected;
    if (![safeState isEqualToString:DingoStateDisconnected] &&
        ![safeState isEqualToString:DingoStateConnecting] &&
        ![safeState isEqualToString:DingoStateConnected] &&
        ![safeState isEqualToString:DingoStateDisconnecting] &&
        ![safeState isEqualToString:DingoStateError]) {
        safeState = DingoStateError;
    }

    // Only kinds the bridge knows structurally are reported; the Rust core
    // classifies free-text errors when `errorKind` is absent.
    NSString *resolvedErrorKind = DingoIOSNormalizeErrorKind(errorKind);

    NSMutableDictionary *dict = [@{
        DingoIOSIPCFieldRequestID: @(requestId),
        DingoIOSIPCFieldSessionEpoch: @(sessionEpoch),
        DingoIPCFieldState: safeState,
        DingoIPCFieldUploaded: @(uploaded >= 0 ? uploaded : 0),
        DingoIPCFieldDownloaded: @(downloaded >= 0 ? downloaded : 0),
        DingoIPCFieldConnectedAt: connectedAtMs > 0 ? @(connectedAtMs) : [NSNull null],
        DingoIPCFieldError: errorMsg.length > 0 ? errorMsg : [NSNull null],
        DingoIOSIPCFieldErrorKind: resolvedErrorKind ?: [NSNull null],
        DingoIPCFieldRevision: @(revision >= 0 ? revision : 0),
    } mutableCopy];
    if (includeStatusFields) {
        // Remote diagnostics uploads remain disabled on iOS (`connections: []`),
        // while bounded on-device `flows` from local IPC are delivered to the foreground app UI.
        dict[DingoIPCFieldConnections] = @[];
        dict[DingoIPCFieldActiveTcp] = @(activeTcp >= 0 ? activeTcp : 0);
        dict[DingoIPCFieldFlows] = [flows isKindOfClass:[NSArray class]] ? flows : @[];
        dict[DingoIPCFieldPartial] = @(partial);
    }
    NSString *fallback = includeStatusFields
        ? [NSString stringWithFormat:
           @"{\"requestId\":%llu,\"sessionEpoch\":%llu,\"state\":\"error\",\"uploaded\":0,\"downloaded\":0,\"connectedAt\":null,\"error\":\"JSON serialization failed\",\"errorKind\":\"internal\",\"revision\":0,\"connections\":[],\"activeTcp\":0,\"flows\":[],\"partial\":false}",
           (unsigned long long)requestId, (unsigned long long)sessionEpoch]
        : [NSString stringWithFormat:
           @"{\"requestId\":%llu,\"sessionEpoch\":%llu,\"state\":\"error\",\"uploaded\":0,\"downloaded\":0,\"connectedAt\":null,\"error\":\"JSON serialization failed\",\"errorKind\":\"internal\",\"revision\":0}",
           (unsigned long long)requestId, (unsigned long long)sessionEpoch];
    return DingoHostSerializeJSONDictionary(dict, fallback);
}

NSString *DingoHostSerializeSimpleSnapshotWithContext(uint64_t requestId,
                                                      uint64_t sessionEpoch,
                                                      NSString *state,
                                                      int64_t uploaded,
                                                      int64_t downloaded,
                                                      int64_t connectedAtMs,
                                                      NSString *_Nullable errorMsg,
                                                      NSString *_Nullable errorKind,
                                                      int64_t revision,
                                                      BOOL includeStatusFields) {
    return DingoHostSerializeStatusSnapshotWithContext(requestId,
                                                       sessionEpoch,
                                                       state,
                                                       uploaded,
                                                       downloaded,
                                                       connectedAtMs,
                                                       errorMsg,
                                                       errorKind,
                                                       revision,
                                                       includeStatusFields,
                                                       0,
                                                       includeStatusFields ? @[] : nil,
                                                       NO);
}

NSString *DingoHostSerializeErrorSnapshotWithContext(uint64_t requestId,
                                                     uint64_t sessionEpoch,
                                                     NSString *message,
                                                     NSString *_Nullable errorKind,
                                                     BOOL includeStatusFields) {
    return DingoHostSerializeSimpleSnapshotWithContext(requestId,
                                                       sessionEpoch,
                                                       DingoStateError,
                                                       0,
                                                       0,
                                                       0,
                                                       message,
                                                       errorKind,
                                                       0,
                                                       includeStatusFields);
}
