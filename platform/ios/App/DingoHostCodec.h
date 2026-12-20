#import <Foundation/Foundation.h>
#import <stdint.h>

#import "DingoHostInternal.h"

NS_ASSUME_NONNULL_BEGIN

// Foundation-only JSON helpers and the status snapshot wire format returned to
// Rust. Nothing here touches NetworkExtension, so it can be unit-tested on macOS.

DINGO_HOST_INTERNAL BOOL DingoHostIsJSONBoolean(id _Nullable obj);
DINGO_HOST_INTERNAL BOOL DingoHostExtractNonNegativeInt64(id _Nullable obj, int64_t *_Nullable outValue);
DINGO_HOST_INTERNAL BOOL DingoHostExtractUnsignedInt64(id _Nullable obj, uint64_t *_Nullable outValue);
DINGO_HOST_INTERNAL BOOL DingoHostExtractOptionalUnsignedInt64(id _Nullable obj, uint64_t *_Nullable outValue);
DINGO_HOST_INTERNAL BOOL DingoHostExtractOptionalPositiveUnsignedInt64(id _Nullable obj, uint64_t *_Nullable outValue);
DINGO_HOST_INTERNAL BOOL DingoHostExtractOptionalBool(id _Nullable obj, BOOL defaultVal, BOOL *_Nullable outValue);
DINGO_HOST_INTERNAL BOOL DingoHostExtractOptionalPositiveInt64(id _Nullable obj, int64_t *_Nullable outValue);
DINGO_HOST_INTERNAL int64_t DingoHostUnixMsFromDate(NSDate *_Nullable date);

/// Keeps at most kMaxStatusFlowRows rows / kMaxFlowPayloadBytes of valid JSON objects.
DINGO_HOST_INTERNAL NSArray<NSDictionary<NSString *, id> *> *DingoHostFilterBoundedFlowRows(
    id _Nullable flowsObj, BOOL *_Nullable outTruncated);

/// Full snapshot serializer with top-level `requestId`, `sessionEpoch`, and `errorKind`.
/// Unknown states collapse to `error`; negative counters clamp to 0.
DINGO_HOST_INTERNAL NSString *DingoHostSerializeStatusSnapshotWithContext(uint64_t requestId,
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
                                                                          BOOL partial);

DINGO_HOST_INTERNAL NSString *DingoHostSerializeSimpleSnapshotWithContext(uint64_t requestId,
                                                                          uint64_t sessionEpoch,
                                                                          NSString *state,
                                                                          int64_t uploaded,
                                                                          int64_t downloaded,
                                                                          int64_t connectedAtMs,
                                                                          NSString *_Nullable errorMsg,
                                                                          NSString *_Nullable errorKind,
                                                                          int64_t revision,
                                                                          BOOL includeStatusFields);

DINGO_HOST_INTERNAL NSString *DingoHostSerializeErrorSnapshotWithContext(uint64_t requestId,
                                                                         uint64_t sessionEpoch,
                                                                         NSString *message,
                                                                         NSString *_Nullable errorKind,
                                                                         BOOL includeStatusFields);

NS_ASSUME_NONNULL_END
