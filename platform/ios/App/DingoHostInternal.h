#ifndef DINGO_HOST_INTERNAL_H
#define DINGO_HOST_INTERNAL_H

// Shared internals for the iOS host bridge split.
//
// The only symbol the App binary exports for Rust is `dingo_host_request`
// (DingoHostBridge.m). Everything else in this directory is an implementation
// detail and is kept hidden so the C ABI cannot drift by accident.

#import <Foundation/Foundation.h>
#import "DingoIOSIPC.h"

#define DINGO_HOST_INTERNAL __attribute__((visibility("hidden")))

NS_ASSUME_NONNULL_BEGIN

// NetworkExtension preference and tunnel lifecycle timeouts.
static const NSTimeInterval kManagerLoadTimeoutSec      = 10.0;
static const NSTimeInterval kManagerSaveTimeoutSec      = 30.0;
static const NSTimeInterval kTunnelStartWaitTimeoutSec  = 15.0;
static const NSTimeInterval kTunnelStopWaitTimeoutSec   = 8.0;
static const NSTimeInterval kProviderStatusTimeoutSec   = 3.0;
static const NSTimeInterval kProviderReloadTimeoutSec   = 15.0;
static const NSTimeInterval kDisconnectErrorTimeoutSec  = 2.0;

// Payload safety caps.
static const NSUInteger kMaxYAMLBytes          = 16U * 1024U * 1024U; // 16 MiB safety cap
static const NSUInteger kMaxProviderReplyBytes = 512U * 1024U;        // 512 KiB IPC reply safety cap
static const NSUInteger kMaxStatusFlowRows     = 128U;                // Matches engine FLOW_MAX_ROWS_PER_CALL
static const NSUInteger kMaxFlowPayloadBytes   = 192U * 1024U;        // Matches engine FLOW_MAX_PAYLOAD_BYTES

NS_ASSUME_NONNULL_END

#endif /* DINGO_HOST_INTERNAL_H */
