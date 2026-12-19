#import "DingoPacketWriter.h"

#import <stdatomic.h>
#import <sys/socket.h>

NS_ASSUME_NONNULL_BEGIN

static NSArray<NSNumber *> *sIPv4Proto;
static NSArray<NSNumber *> *sIPv6Proto;

@implementation DingoPacketWriter {
    id<DingoPacketFlow> _flow;
    _Atomic int64_t _egressPackets;
}

+ (void)initialize {
    if (self == [DingoPacketWriter class]) {
        sIPv4Proto = @[@(AF_INET)];
        sIPv6Proto = @[@(AF_INET6)];
    }
}

- (instancetype)initWithFlow:(id<DingoPacketFlow>)flow {
    self = [super init];
    if (self) {
        _flow = flow;
        atomic_init(&_egressPackets, 0);
    }
    return self;
}

- (void)writeData:(const uint8_t *)data length:(NSUInteger)length {
    if (!data || length == 0) {
        return;
    }
    uint8_t version = data[0] >> 4;
    NSArray<NSNumber *> *proto = nil;
    if (version == 4) {
        proto = sIPv4Proto;
    } else if (version == 6) {
        proto = sIPv6Proto;
    } else {
        // Ignore non-IP frames.
        return;
    }

    @autoreleasepool {
        NSData *packet = [NSData dataWithBytes:data length:length];
        if ([_flow writePackets:@[packet] withProtocols:proto]) {
            atomic_fetch_add_explicit(&_egressPackets, 1, memory_order_relaxed);
        }
    }
}

- (int64_t)egressPackets {
    return atomic_load_explicit(&_egressPackets, memory_order_relaxed);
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
