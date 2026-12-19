#import "DingoPacketWriter.h"

#import <os/log.h>
#import <stdatomic.h>
#import <sys/socket.h>

NS_ASSUME_NONNULL_BEGIN

// One batch in writePackets and at most one waiting. A slow flow pushes
// back on the producer instead of retaining an unbounded chain of blocks.
static const NSUInteger kBatchPackets = 32;
static const NSUInteger kBatchBytes = 64 * 1024;

@implementation DingoPacketWriter {
    id<DingoPacketFlow> _flow;
    _Atomic int64_t _egressPackets;
    _Atomic int64_t _failedWrites;
    _Atomic int64_t _backpressureWaits;
    dispatch_queue_t _writeQueue;
    NSCondition *_space;
    NSMutableArray<NSData *> *_packets;
    NSMutableArray<NSNumber *> *_protocols;
    NSUInteger _pendingBytes;
}

- (instancetype)initWithFlow:(id<DingoPacketFlow>)flow {
    return [self initWithFlow:flow batched:NO];
}

- (instancetype)initWithFlow:(id<DingoPacketFlow>)flow batched:(BOOL)batched {
    self = [super init];
    if (self) {
        _flow = flow;
        atomic_init(&_egressPackets, 0);
        atomic_init(&_failedWrites, 0);
        atomic_init(&_backpressureWaits, 0);
        if (batched) {
            _space = [[NSCondition alloc] init];
            _writeQueue = dispatch_queue_create("net.xvv.dingo.tunnel.write", DISPATCH_QUEUE_SERIAL);
        }
    }
    return self;
}

- (void)submitPackets:(NSArray<NSData *> *)packets protocols:(NSArray<NSNumber *> *)protocols {
    if ([_flow writePackets:packets withProtocols:protocols]) {
        atomic_fetch_add_explicit(&_egressPackets, packets.count, memory_order_relaxed);
        return;
    }

    // The BOOL result gives no per-packet progress. Replaying the whole
    // batch could duplicate an already delivered prefix.
    int64_t failures = atomic_fetch_add_explicit(&_failedWrites, 1, memory_order_relaxed) + 1;
    if ((failures & (failures - 1)) == 0) {
        os_log_error(OS_LOG_DEFAULT, "Dingo packet flow write failures=%lld", failures);
    }
}

- (void)flushBatch {
    @autoreleasepool {
        [_space lock];
        NSArray *packets = _packets;
        NSArray *protocols = _protocols;
        _packets = nil;
        _protocols = nil;
        _pendingBytes = 0;
        [_space broadcast];
        [_space unlock];

        [self submitPackets:packets protocols:protocols];
    }
}

- (void)writeData:(const uint8_t *)data length:(NSUInteger)length {
    if (!data || length == 0 || length > kBatchBytes) {
        return;
    }
    uint8_t version = data[0] >> 4;
    if (version != 4 && version != 6) {
        return;
    }

    @autoreleasepool {
        NSNumber *protocol = version == 4 ? @(AF_INET) : @(AF_INET6);
        if (!_writeQueue) {
            NSData *packet = [NSData dataWithBytes:data length:length];
            [self submitPackets:@[packet] protocols:@[protocol]];
            return;
        }

        [_space lock];
        while (_packets.count >= kBatchPackets || _pendingBytes + length > kBatchBytes) {
            atomic_fetch_add_explicit(&_backpressureWaits, 1, memory_order_relaxed);
            [_space wait];
        }
        if (!_packets) {
            _packets = [NSMutableArray arrayWithCapacity:kBatchPackets];
            _protocols = [NSMutableArray arrayWithCapacity:kBatchPackets];
            // Schedule immediately so sparse packets never wait for a full batch.
            dispatch_async(_writeQueue, ^{ [self flushBatch]; });
        }
        // Rust owns the buffer only until this callback returns.
        [_packets addObject:[NSData dataWithBytes:data length:length]];
        [_protocols addObject:protocol];
        _pendingBytes += length;
        [_space unlock];
    }
}

- (void)drain {
    if (_writeQueue) {
        dispatch_sync(_writeQueue, ^{});
    }
}

- (int64_t)egressPackets {
    return atomic_load_explicit(&_egressPackets, memory_order_relaxed);
}

- (int64_t)failedWrites {
    return atomic_load_explicit(&_failedWrites, memory_order_relaxed);
}

- (int64_t)backpressureWaits {
    return atomic_load_explicit(&_backpressureWaits, memory_order_relaxed);
}

@end

void DingoPacketWriterCallback(void *_Nullable ctx, const uint8_t *_Nullable data, uintptr_t len) {
    if (!ctx || !data || len == 0) {
        return;
    }
    DingoPacketWriter *writer = (__bridge DingoPacketWriter *)ctx;
    [writer writeData:data length:(NSUInteger)len];
}

NS_ASSUME_NONNULL_END
