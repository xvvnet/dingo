#ifndef DINGO_HOST_BRIDGE_H
#define DINGO_HOST_BRIDGE_H

#import <Foundation/Foundation.h>
#import "DingoSharedKeychain.h"

NS_ASSUME_NONNULL_BEGIN

#ifdef __cplusplus
extern "C" {
#endif

/// Register dingo-native before creating the first NshAppView.
void dingo_nsh_register_ui_sets(void);

/// Synchronous tunnel operations from a Rust worker. Free with dingo_host_free.
char *dingo_host_request(const char *json);

#ifdef __cplusplus
}
#endif

NS_ASSUME_NONNULL_END

#endif /* DINGO_HOST_BRIDGE_H */
