#import "DingoHostLog.h"

#import <dispatch/dispatch.h>

static DingoHostTraceObserver gTraceObserver = nil;

static NSObject *DingoHostTraceObserverLock(void) {
    static NSObject *lock = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        lock = [[NSObject alloc] init];
    });
    return lock;
}

os_log_t DingoHostLog(void) {
    static os_log_t log = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        log = os_log_create("net.xvv.dingo.ios", "host");
    });
    return log;
}

NSString *DingoHostTimeoutKindForError(NSError *_Nullable error,
                                       NSString *_Nullable providerTimeoutKind) {
    if (!error) {
        return DingoHostTimeoutNone;
    }
    if ([error.domain isEqualToString:DingoIOSHostErrorDomain]) {
        switch (error.code) {
            case 1010: return DingoHostTimeoutManagerLoad;
            case 1011: return DingoHostTimeoutManagerSave;
            case 1012: return DingoHostTimeoutManagerReload;
            case 1022: return providerTimeoutKind.length > 0 ? providerTimeoutKind : DingoHostTimeoutProviderStatus;
            default:   return DingoHostTimeoutNone;
        }
    }
    return DingoHostTimeoutNone;
}

void DingoHostEmitTrace(BOOL isError,
                        NSString *source,
                        uint64_t requestId,
                        uint64_t reqEpoch,
                        uint64_t curEpoch,
                        uint64_t opGen,
                        NSString *_Nullable fromState,
                        NSString *_Nullable toState,
                        NSString *_Nullable timeoutKind,
                        NSString *_Nullable errorKind,
                        NSString *outcome,
                        int64_t revision,
                        long errorCode) {
    NSString *line = DingoIOSFormatTraceLine(source, requestId, reqEpoch, curEpoch, opGen,
                                             fromState, toState, timeoutKind, errorKind,
                                             outcome, revision, errorCode);
    if (isError) {
        os_log_error(DingoHostLog(), "%{public}@", line);
    } else {
        os_log_info(DingoHostLog(), "%{public}@", line);
    }

    DingoHostTraceObserver observer = nil;
    @synchronized (DingoHostTraceObserverLock()) {
        observer = gTraceObserver;
    }
    if (observer) {
        observer(line, isError);
    }
}

void DingoHostSetTraceObserver(DingoHostTraceObserver _Nullable observer) {
    @synchronized (DingoHostTraceObserverLock()) {
        gTraceObserver = [observer copy];
    }
}
