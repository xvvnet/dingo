#ifndef DINGO_SHARED_KEYCHAIN_H
#define DINGO_SHARED_KEYCHAIN_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Shared iOS Keychain CRUD FFI used by both the main app (`dingo-native`) and
 * the Packet Tunnel Extension (`libdingo_tunnel_control.a`).
 *
 * Access group:
 *   Resolved from `DingoKeychainAccessGroup` in main bundle Info.plist
 *   (expanded by Xcode to `$(AppIdentifierPrefix)net.xvv.dingo.ios.shared`).
 *   Items are always stored with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`
 *   and `kSecAttrSynchronizable = kCFBooleanFalse`.
 *
 * Return codes:
 *    0 = success
 *    1 = item not found (for get/delete; delete treats missing item as non-error)
 *   <0 = error (OSStatus or negative errno; optional UTF-8 message in err_buf)
 */
int32_t dingo_keychain_get(
    const char *service,
    const char *account,
    uint8_t **out_data,
    size_t *out_len,
    char *err_buf,
    size_t err_buf_len
);

int32_t dingo_keychain_set(
    const char *service,
    const char *account,
    const uint8_t *data,
    size_t data_len,
    char *err_buf,
    size_t err_buf_len
);

int32_t dingo_keychain_delete(
    const char *service,
    const char *account,
    char *err_buf,
    size_t err_buf_len
);

/**
 * Securely wipes (`len` bytes) and frees a buffer returned by `dingo_keychain_get`.
 */
void dingo_keychain_free(uint8_t *data, size_t len);

/**
 * Returns the shared App Group container directory path (`group.net.xvv.dingo.ios`)
 * as a heap-allocated NUL-terminated UTF-8 C string, or NULL if unavailable.
 * Caller must free non-NULL return values with `dingo_host_free`.
 */
char *dingo_ios_app_group_dir(void);

/**
 * Frees heap-allocated C strings returned by `dingo_host_request` or
 * `dingo_ios_app_group_dir`. Safe to call with NULL.
 */
void dingo_host_free(char *ptr);

#ifdef __cplusplus
}
#endif

#endif /* DINGO_SHARED_KEYCHAIN_H */
