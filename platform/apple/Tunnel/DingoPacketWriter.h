#ifndef DINGO_PACKET_WRITER_H
#define DINGO_PACKET_WRITER_H

#import <Foundation/Foundation.h>
#import <NetworkExtension/NetworkExtension.h>
#import <stdint.h>

NS_ASSUME_NONNULL_BEGIN

/**
 * Abstraction matching NEPacketTunnelFlow's packet I/O methods so the
 * writer and engine can be unit-tested outside nesessionmanager.
 */
@protocol DingoPacketFlow <NSObject>
- (void)readPacketsWithCompletionHandler:(void (^)(NSArray<NSData *> *packets,
                                                   NSArray<NSNumber *> *protocols))completionHandler;
- (BOOL)writePackets:(NSArray<NSData *> *)packets
       withProtocols:(NSArray<NSNumber *> *)protocols;
@end

@interface NEPacketTunnelFlow (DingoPacketFlow) <DingoPacketFlow>
@end

/**
 * Egress packet bridge from meow-ios-ffi (`MeowWritePacket`) to
 * `NEPacketTunnelFlow`. Thread-safe: called from Rust's tokio worker threads.
 */
@interface DingoPacketWriter : NSObject

@property (nonatomic, readonly) int64_t egressPackets;
@property (nonatomic, readonly) int64_t failedWrites;
@property (nonatomic, readonly) int64_t backpressureWaits;

- (instancetype)initWithFlow:(id<DingoPacketFlow>)flow;
- (instancetype)initWithFlow:(id<DingoPacketFlow>)flow
                     batched:(BOOL)batched NS_DESIGNATED_INITIALIZER;
- (instancetype)init NS_UNAVAILABLE;

- (void)writeData:(const uint8_t *)data length:(NSUInteger)length;

/** Call on the control queue after meow_tun_stop_blocking(), before reuse or release. */
- (void)drain;

@end

/**
 * C callback matching `MeowWritePacket` (`void (*)(void *, const uint8_t *, uintptr_t)`).
 * `ctx` must be a CFBridgingRetain'd `DingoPacketWriter *` kept alive until
 * `meow_tun_stop_blocking()` has returned.
 */
void DingoPacketWriterCallback(void *_Nullable ctx, const uint8_t *_Nullable data, uintptr_t len);

NS_ASSUME_NONNULL_END

#endif /* DINGO_PACKET_WRITER_H */
