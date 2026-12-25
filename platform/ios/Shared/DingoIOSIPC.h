#ifndef DINGO_IOS_IPC_H
#define DINGO_IOS_IPC_H

#import <Foundation/Foundation.h>
#import <fcntl.h>
#import <math.h>
#import <stdint.h>
#import <sys/stat.h>
#import <unistd.h>

#import "../../apple/DingoIPC.h"

NS_ASSUME_NONNULL_BEGIN

static NSString *const DingoIOSHostErrorDomain = @"net.xvv.dingo.ios.host";

// Shared iOS correlation & error-classification wire fields across:
//   - Rust <-> App (`dingo_host_request` HostRequest / HostResponse JSON)
//   - App <-> Provider (`sendProviderMessage` / `handleAppMessage` JSON)
//   - App -> Provider (`startTunnelWithOptions:` in-memory options)
//   - Provider <-> Rust `dingo-tunnel-control`
//
// `sessionEpoch` is the shared persistent auth session epoch from App Group
// coordination (`0` = unknown/omitted). It is strictly distinct from the App
// host controller's local operation generation.
static NSString *const DingoIOSIPCFieldRequestID = @"requestId";
static NSString *const DingoIOSIPCFieldSessionEpoch = @"sessionEpoch";
static NSString *const DingoIOSIPCFieldErrorKind = @"errorKind";

static NSString *const DingoIOSTunnelOptionRequestIDKey = @"requestId";
static NSString *const DingoIOSTunnelOptionSessionEpochKey = @"sessionEpoch";

// Canonical `ControlErrorKind` camelCase wire values (matches
// `crates/dingo-core/src/types.rs`).
static NSString *const DingoIOSErrorKindInvalidRequest = @"invalidRequest";
static NSString *const DingoIOSErrorKindUnconfigured = @"unconfigured";
static NSString *const DingoIOSErrorKindUnauthorized = @"unauthorized";
static NSString *const DingoIOSErrorKindRevoked = @"revoked";
static NSString *const DingoIOSErrorKindExpired = @"expired";
static NSString *const DingoIOSErrorKindStaleSession = @"staleSession";
static NSString *const DingoIOSErrorKindCancelled = @"cancelled";
static NSString *const DingoIOSErrorKindNetwork = @"network";
static NSString *const DingoIOSErrorKindServer = @"server";
static NSString *const DingoIOSErrorKindEngine = @"engine";
static NSString *const DingoIOSErrorKindInternal = @"internal";

// Fixed timeout vocabulary of redacted traces (`none` = not a timeout).
static NSString *const DingoIOSTimeoutKindNone = @"none";

static NSString *const DingoIOSStaleSessionErrorMessage =
    @"Stale session epoch. Tunnel control state changed.";

static inline NSString *_Nullable DingoIOSNormalizeErrorKind(id _Nullable raw) {
    if (![raw isKindOfClass:[NSString class]]) {
        return nil;
    }
    NSString *kind = (NSString *)raw;
    if ([kind isEqualToString:DingoIOSErrorKindInvalidRequest]) return DingoIOSErrorKindInvalidRequest;
    if ([kind isEqualToString:DingoIOSErrorKindUnconfigured]) return DingoIOSErrorKindUnconfigured;
    if ([kind isEqualToString:DingoIOSErrorKindUnauthorized]) return DingoIOSErrorKindUnauthorized;
    if ([kind isEqualToString:DingoIOSErrorKindRevoked]) return DingoIOSErrorKindRevoked;
    if ([kind isEqualToString:DingoIOSErrorKindExpired]) return DingoIOSErrorKindExpired;
    if ([kind isEqualToString:DingoIOSErrorKindStaleSession]) return DingoIOSErrorKindStaleSession;
    if ([kind isEqualToString:DingoIOSErrorKindCancelled]) return DingoIOSErrorKindCancelled;
    if ([kind isEqualToString:DingoIOSErrorKindNetwork]) return DingoIOSErrorKindNetwork;
    if ([kind isEqualToString:DingoIOSErrorKindServer]) return DingoIOSErrorKindServer;
    if ([kind isEqualToString:DingoIOSErrorKindEngine]) return DingoIOSErrorKindEngine;
    if ([kind isEqualToString:DingoIOSErrorKindInternal]) return DingoIOSErrorKindInternal;
    return nil;
}

// MARK: Shared helpers (App host bridge + Packet Tunnel provider)
//
// Header-only on purpose: the provider unit tests are compiled from an explicit
// source list, so shared logic must not require another translation unit.

/// Strict JSON unsigned integer: rejects booleans, negatives, fractions and non-numbers.
static inline BOOL DingoIOSExtractUnsignedInt64(id _Nullable obj, uint64_t *_Nullable outValue) {
    if (![obj isKindOfClass:[NSNumber class]] ||
        CFGetTypeID((__bridge CFTypeRef)obj) == CFBooleanGetTypeID()) {
        return NO;
    }
    NSNumber *num = (NSNumber *)obj;
    const char *type = num.objCType;
    if (!type || type[0] == '\0') {
        return NO;
    }
    uint64_t value = 0;
    switch (type[0]) {
        case 'f':
        case 'd': {
            double d = num.doubleValue;
            if (!isfinite(d) || d < 0.0 || floor(d) != d || d >= 18446744073709551616.0) {
                return NO;
            }
            value = (uint64_t)d;
            break;
        }
        case 'C':
        case 'S':
        case 'I':
        case 'L':
        case 'Q':
            value = num.unsignedLongLongValue;
            break;
        default: {
            long long v = num.longLongValue;
            if (v < 0) {
                return NO;
            }
            value = (uint64_t)v;
            break;
        }
    }
    if (outValue) {
        *outValue = value;
    }
    return YES;
}

/// Like `DingoIOSExtractUnsignedInt64`, but absent/null yields 0 (YES): "unknown/omitted".
static inline BOOL DingoIOSExtractOptionalUnsignedInt64(id _Nullable obj, uint64_t *_Nullable outValue) {
    if (!obj || obj == [NSNull null]) {
        if (outValue) {
            *outValue = 0;
        }
        return YES;
    }
    return DingoIOSExtractUnsignedInt64(obj, outValue);
}

/// Reads the persistent auth `sessionEpoch` that the Rust core publishes to
/// `<appGroupDir>/runtime/session-epoch.json` (`SharedCoordinationStore`).
/// Rejects symlinks, non-regular files, files over 8 KiB, and unknown versions.
/// Returns 0 when unavailable (0 = unknown, never "epoch zero").
static inline uint64_t DingoIOSReadSessionEpoch(NSString *_Nullable appGroupDir) {
    if (appGroupDir.length == 0) {
        return 0;
    }
    NSString *path = [[appGroupDir stringByAppendingPathComponent:@"runtime"]
                      stringByAppendingPathComponent:@"session-epoch.json"];
    const char *cPath = path.fileSystemRepresentation;
    if (!cPath || cPath[0] == '\0') {
        return 0;
    }
    int fd = open(cPath, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return 0;
    }
    static const size_t kMaxBytes = 8U * 1024U;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
        (size_t)st.st_size > kMaxBytes) {
        close(fd);
        return 0;
    }
    size_t expected = (size_t)st.st_size;
    NSMutableData *buf = [NSMutableData dataWithLength:expected];
    size_t totalRead = 0;
    while (buf && totalRead < expected) {
        ssize_t n = read(fd, (uint8_t *)buf.mutableBytes + totalRead, expected - totalRead);
        if (n <= 0) {
            buf = nil;
            break;
        }
        totalRead += (size_t)n;
    }
    close(fd);
    if (!buf) {
        return 0;
    }
    id parsed = [NSJSONSerialization JSONObjectWithData:buf options:0 error:nil];
    uint64_t version = 0;
    uint64_t epoch = 0;
    if (![parsed isKindOfClass:[NSDictionary class]] ||
        !DingoIOSExtractUnsignedInt64(parsed[@"version"], &version) || version != 1 ||
        !DingoIOSExtractUnsignedInt64(parsed[@"epoch"], &epoch)) {
        return 0;
    }
    return epoch;
}

/// Classifies an error by its domain/code only (nil when the code is unknown).
///
/// Deliberately no message matching: the Rust core owns free-text classification
/// (`classify_control_error`) and applies it whenever a host/provider reply
/// carries no `errorKind`, so bridges only report kinds they know structurally.
static inline NSString *_Nullable DingoIOSErrorKindForError(NSError *_Nullable error) {
    if (!error) {
        return nil;
    }
    NSString *domain = error.domain;
    NSInteger code = error.code;
    if ([domain isEqualToString:DingoIOSHostErrorDomain]) {
        // 1010/1011/1012/1022: manager load/save/reload and provider IPC timeouts.
        switch (code) {
            case 1010: case 1011: case 1012: case 1022: return DingoIOSErrorKindNetwork;
            case 1020: return DingoIOSErrorKindInternal;
            case 1026: return DingoIOSErrorKindStaleSession;
            case 1021: case 1023: case 1024: case 1025: return DingoIOSErrorKindEngine;
            default: return nil;
        }
    }
    if ([domain isEqualToString:DingoTunnelErrorDomain]) {
        switch (code) {
            case 3001: case 3002: case 3003: return DingoIOSErrorKindUnconfigured;
            case 3009: return DingoIOSErrorKindCancelled;
            case 3010: return DingoIOSErrorKindExpired;
            case 3011: return DingoIOSErrorKindRevoked;
            case 3012: return DingoIOSErrorKindStaleSession;
            // 20xx: engine validation, patch and start. Their text must not pick the kind.
            case 2023: case 2032: case 2034: case 2040: case 2041:
            case 3005: case 3020: return DingoIOSErrorKindEngine;
            default: return nil;
        }
    }
    if ([domain isEqualToString:@"NEVPNErrorDomain"]) {
        // NEVPNError: 1 invalid, 2 disabled, 3 connection failed, 4 stale configuration,
        // 5 read/write failed (permission prompt denied), 6 unknown.
        switch (code) {
            case 1: case 2: return DingoIOSErrorKindUnconfigured;
            case 3: return DingoIOSErrorKindNetwork;
            case 4: return DingoIOSErrorKindStaleSession;
            case 5: return DingoIOSErrorKindUnauthorized;
            case 6: return DingoIOSErrorKindEngine;
            default: return nil;
        }
    }
    return nil;
}

/// Trace fields are fixed-vocabulary tokens only: anything else collapses to `fallback`.
static inline NSString *DingoIOSTraceToken(NSString *_Nullable raw, NSString *fallback) {
    if (![raw isKindOfClass:[NSString class]] || raw.length == 0 || raw.length > 32) {
        return fallback;
    }
    for (NSUInteger i = 0; i < raw.length; i++) {
        unichar c = [raw characterAtIndex:i];
        BOOL allowed = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                       (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        if (!allowed) {
            return fallback;
        }
    }
    return raw;
}

/// Strictly redacted, fixed-field trace line shared by host (`host.*`) and provider
/// (`provider.*`). Enums and numbers only: never YAML, URLs, accounts, paths, or error text.
/// `generation` is the emitter-local operation/lifecycle counter (not the session epoch).
static inline NSString *DingoIOSFormatTraceLine(NSString *source,
                                                uint64_t requestId,
                                                uint64_t reqEpoch,
                                                uint64_t curEpoch,
                                                uint64_t generation,
                                                NSString *_Nullable fromState,
                                                NSString *_Nullable toState,
                                                NSString *_Nullable timeoutKind,
                                                NSString *_Nullable errorKind,
                                                NSString *outcome,
                                                int64_t revision,
                                                long errorCode) {
    NSString *transition = @"none";
    if (fromState.length > 0 && toState.length > 0) {
        transition = [NSString stringWithFormat:@"%@->%@",
                      DingoIOSTraceToken(fromState, @"unknown"),
                      DingoIOSTraceToken(toState, @"unknown")];
    } else if (toState.length > 0) {
        transition = DingoIOSTraceToken(toState, @"unknown");
    }
    return [NSString stringWithFormat:
            @"trace src=%@ reqId=%llu reqEpoch=%llu curEpoch=%llu gen=%llu state=%@ timeout=%@ errKind=%@ outcome=%@ rev=%lld code=%ld",
            DingoIOSTraceToken(source, @"unknown"),
            (unsigned long long)requestId,
            (unsigned long long)reqEpoch,
            (unsigned long long)curEpoch,
            (unsigned long long)generation,
            transition,
            DingoIOSTraceToken(timeoutKind, DingoIOSTimeoutKindNone),
            DingoIOSNormalizeErrorKind(errorKind) ?: @"none",
            DingoIOSTraceToken(outcome, @"unknown"),
            (long long)(revision >= 0 ? revision : 0),
            errorCode];
}

NS_ASSUME_NONNULL_END

#endif /* DINGO_IOS_IPC_H */
