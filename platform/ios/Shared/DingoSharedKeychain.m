#import "DingoSharedKeychain.h"

#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <TargetConditionals.h>
#import <stdlib.h>
#import <string.h>

static NSString *const DingoDefaultAppGroupIdentifier = @"group.net.xvv.dingo.ios";
static NSString *const DingoInfoPlistAppGroupKey = @"DingoAppGroupIdentifier";
static NSString *const DingoInfoPlistKeychainAccessGroupKey = @"DingoKeychainAccessGroup";

static void DingoWriteErrorBuffer(char *err_buf, size_t err_buf_len, NSString *message) {
    if (!err_buf || err_buf_len == 0) {
        return;
    }
    const char *utf8 = message.UTF8String ?: "Unknown keychain error";
    size_t copyLen = strnlen(utf8, err_buf_len - 1);
    memcpy(err_buf, utf8, copyLen);
    err_buf[copyLen] = '\0';
}

static void DingoSecureZero(void *ptr, size_t len) {
    if (!ptr || len == 0) {
        return;
    }
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

static NSString *_Nullable DingoResolveKeychainAccessGroup(void) {
    id raw = [[NSBundle mainBundle] objectForInfoDictionaryKey:DingoInfoPlistKeychainAccessGroupKey];
    if (![raw isKindOfClass:[NSString class]]) {
        return nil;
    }
    NSString *trimmed = [(NSString *)raw stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (trimmed.length == 0) {
        return nil;
    }
    // Reject unexpanded Xcode variable placeholders (e.g. "$(AppIdentifierPrefix)...")
    // or prefix-less ".net.xvv..." values that can occur on unsigned simulator builds.
    if ([trimmed containsString:@"$("] || [trimmed hasPrefix:@"."]) {
        return nil;
    }
    return trimmed;
}

static NSString *DingoResolveAppGroupIdentifier(void) {
    id raw = [[NSBundle mainBundle] objectForInfoDictionaryKey:DingoInfoPlistAppGroupKey];
    if ([raw isKindOfClass:[NSString class]]) {
        NSString *trimmed = [(NSString *)raw stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        if (trimmed.length > 0 && ![trimmed containsString:@"$("]) {
            return trimmed;
        }
    }
    return DingoDefaultAppGroupIdentifier;
}

static NSMutableDictionary *DingoBaseKeychainQuery(NSString *service,
                                                   NSString *account,
                                                   NSString *_Nullable accessGroup) {
    NSMutableDictionary *query = [@{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: service,
        (__bridge id)kSecAttrAccount: account,
        (__bridge id)kSecAttrSynchronizable: (__bridge id)kCFBooleanFalse,
    } mutableCopy];
    if (accessGroup.length > 0) {
        query[(__bridge id)kSecAttrAccessGroup] = accessGroup;
    }
    return query;
}

static BOOL DingoShouldRetryWithoutAccessGroupOnSimulator(OSStatus status, NSString *_Nullable accessGroup) {
#if TARGET_OS_SIMULATOR
    return (status == errSecMissingEntitlement && accessGroup.length > 0);
#else
    (void)status;
    (void)accessGroup;
    return NO;
#endif
}

static NSString *DingoFormatOSStatus(NSString *op, OSStatus status) {
    CFStringRef cfMsg = SecCopyErrorMessageString(status, NULL);
    if (cfMsg) {
        NSString *msg = (__bridge_transfer NSString *)cfMsg;
        return [NSString stringWithFormat:@"Keychain %@ failed (OSStatus %d: %@)", op, (int)status, msg];
    }
    return [NSString stringWithFormat:@"Keychain %@ failed (OSStatus %d)", op, (int)status];
}

static int32_t DingoNormalizeErrorCode(OSStatus status) {
    if (status < 0) {
        return (int32_t)status;
    }
    return -1;
}

int32_t dingo_keychain_get(
    const char *service,
    const char *account,
    uint8_t **out_data,
    size_t *out_len,
    char *err_buf,
    size_t err_buf_len
) {
    @autoreleasepool {
        if (out_data) *out_data = NULL;
        if (out_len) *out_len = 0;

        if (!service || !account || !out_data || !out_len) {
            DingoWriteErrorBuffer(err_buf, err_buf_len, @"Invalid arguments to dingo_keychain_get");
            return -1;
        }

        NSString *nsService = [NSString stringWithUTF8String:service];
        NSString *nsAccount = [NSString stringWithUTF8String:account];
        if (nsService.length == 0 || nsAccount.length == 0) {
            DingoWriteErrorBuffer(err_buf, err_buf_len, @"Keychain service and account must be non-empty UTF-8");
            return -1;
        }

        NSString *accessGroup = DingoResolveKeychainAccessGroup();
#if !TARGET_OS_SIMULATOR
        if (accessGroup.length == 0) {
            DingoWriteErrorBuffer(err_buf, err_buf_len, @"Missing DingoKeychainAccessGroup entitlement/Info.plist configuration");
            return (int32_t)errSecMissingEntitlement;
        }
#endif

        CFTypeRef result = NULL;
        NSMutableDictionary *query = DingoBaseKeychainQuery(nsService, nsAccount, accessGroup);
        query[(__bridge id)kSecReturnData] = (__bridge id)kCFBooleanTrue;
        query[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitOne;

        OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
        if (DingoShouldRetryWithoutAccessGroupOnSimulator(status, accessGroup)) {
            if (result) {
                CFRelease(result);
                result = NULL;
            }
            NSMutableDictionary *fallback = DingoBaseKeychainQuery(nsService, nsAccount, nil);
            fallback[(__bridge id)kSecReturnData] = (__bridge id)kCFBooleanTrue;
            fallback[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitOne;
            status = SecItemCopyMatching((__bridge CFDictionaryRef)fallback, &result);
        }

        if (status == errSecItemNotFound) {
            if (result) CFRelease(result);
            return 1;
        }
        if (status != errSecSuccess) {
            if (result) CFRelease(result);
            DingoWriteErrorBuffer(err_buf, err_buf_len, DingoFormatOSStatus(@"get", status));
            return DingoNormalizeErrorCode(status);
        }

        NSData *data = (__bridge_transfer NSData *)result;
        if (![data isKindOfClass:[NSData class]]) {
            DingoWriteErrorBuffer(err_buf, err_buf_len, @"Keychain returned unexpected non-data item");
            return -1;
        }

        size_t len = (size_t)data.length;
        uint8_t *buf = (uint8_t *)malloc(len > 0 ? len : 1);
        if (!buf) {
            DingoWriteErrorBuffer(err_buf, err_buf_len, @"Out of memory reading keychain item");
            return -1;
        }
        if (len > 0) {
            memcpy(buf, data.bytes, len);
        }
        *out_data = buf;
        *out_len = len;
        return 0;
    }
}

static OSStatus DingoUpsertKeychainItem(NSString *service,
                                        NSString *account,
                                        NSData *valueData,
                                        NSString *_Nullable accessGroup) {
    NSMutableDictionary *matchQuery = DingoBaseKeychainQuery(service, account, accessGroup);
    NSDictionary *updateAttrs = @{
        (__bridge id)kSecValueData: valueData,
        (__bridge id)kSecAttrAccessible: (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
    };

    OSStatus status = SecItemUpdate((__bridge CFDictionaryRef)matchQuery, (__bridge CFDictionaryRef)updateAttrs);
    if (status == errSecItemNotFound) {
        NSMutableDictionary *addQuery = DingoBaseKeychainQuery(service, account, accessGroup);
        addQuery[(__bridge id)kSecValueData] = valueData;
        addQuery[(__bridge id)kSecAttrAccessible] = (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly;
        status = SecItemAdd((__bridge CFDictionaryRef)addQuery, NULL);
        if (status == errSecDuplicateItem) {
            // Concurrent writer race: retry update once.
            status = SecItemUpdate((__bridge CFDictionaryRef)matchQuery, (__bridge CFDictionaryRef)updateAttrs);
        }
    }
    return status;
}

int32_t dingo_keychain_set(
    const char *service,
    const char *account,
    const uint8_t *data,
    size_t data_len,
    char *err_buf,
    size_t err_buf_len
) {
    @autoreleasepool {
        if (!service || !account || (!data && data_len > 0)) {
            DingoWriteErrorBuffer(err_buf, err_buf_len, @"Invalid arguments to dingo_keychain_set");
            return -1;
        }

        NSString *nsService = [NSString stringWithUTF8String:service];
        NSString *nsAccount = [NSString stringWithUTF8String:account];
        if (nsService.length == 0 || nsAccount.length == 0) {
            DingoWriteErrorBuffer(err_buf, err_buf_len, @"Keychain service and account must be non-empty UTF-8");
            return -1;
        }

        NSString *accessGroup = DingoResolveKeychainAccessGroup();
#if !TARGET_OS_SIMULATOR
        if (accessGroup.length == 0) {
            DingoWriteErrorBuffer(err_buf, err_buf_len, @"Missing DingoKeychainAccessGroup entitlement/Info.plist configuration");
            return (int32_t)errSecMissingEntitlement;
        }
#endif

        NSData *valueData = [NSData dataWithBytes:data length:data_len];
        OSStatus status = DingoUpsertKeychainItem(nsService, nsAccount, valueData, accessGroup);
        if (DingoShouldRetryWithoutAccessGroupOnSimulator(status, accessGroup)) {
            status = DingoUpsertKeychainItem(nsService, nsAccount, valueData, nil);
        }

        if (status != errSecSuccess) {
            DingoWriteErrorBuffer(err_buf, err_buf_len, DingoFormatOSStatus(@"set", status));
            return DingoNormalizeErrorCode(status);
        }
        return 0;
    }
}

int32_t dingo_keychain_delete(
    const char *service,
    const char *account,
    char *err_buf,
    size_t err_buf_len
) {
    @autoreleasepool {
        if (!service || !account) {
            DingoWriteErrorBuffer(err_buf, err_buf_len, @"Invalid arguments to dingo_keychain_delete");
            return -1;
        }

        NSString *nsService = [NSString stringWithUTF8String:service];
        NSString *nsAccount = [NSString stringWithUTF8String:account];
        if (nsService.length == 0 || nsAccount.length == 0) {
            DingoWriteErrorBuffer(err_buf, err_buf_len, @"Keychain service and account must be non-empty UTF-8");
            return -1;
        }

        NSString *accessGroup = DingoResolveKeychainAccessGroup();
#if !TARGET_OS_SIMULATOR
        if (accessGroup.length == 0) {
            DingoWriteErrorBuffer(err_buf, err_buf_len, @"Missing DingoKeychainAccessGroup entitlement/Info.plist configuration");
            return (int32_t)errSecMissingEntitlement;
        }
#endif

        NSMutableDictionary *query = DingoBaseKeychainQuery(nsService, nsAccount, accessGroup);
        OSStatus status = SecItemDelete((__bridge CFDictionaryRef)query);
        if (DingoShouldRetryWithoutAccessGroupOnSimulator(status, accessGroup)) {
            NSMutableDictionary *fallback = DingoBaseKeychainQuery(nsService, nsAccount, nil);
            status = SecItemDelete((__bridge CFDictionaryRef)fallback);
        }

        if (status == errSecItemNotFound) {
            return 1;
        }
        if (status != errSecSuccess) {
            DingoWriteErrorBuffer(err_buf, err_buf_len, DingoFormatOSStatus(@"delete", status));
            return DingoNormalizeErrorCode(status);
        }
        return 0;
    }
}

void dingo_keychain_free(uint8_t *data, size_t len) {
    if (!data) {
        return;
    }
    DingoSecureZero(data, len);
    free(data);
}

char *dingo_ios_app_group_dir(void) {
    @autoreleasepool {
        NSString *groupID = DingoResolveAppGroupIdentifier();
        NSURL *containerURL = [[NSFileManager defaultManager]
            containerURLForSecurityApplicationGroupIdentifier:groupID];
        NSString *path = containerURL.path;
        if (path.length == 0) {
#if TARGET_OS_SIMULATOR
            // Fallback ONLY for unsigned simulator runs without App Group provisioning.
            NSURL *appSupport = [[[NSFileManager defaultManager]
                URLsForDirectory:NSApplicationSupportDirectory
                       inDomains:NSUserDomainMask] firstObject];
            if (appSupport) {
                path = [appSupport URLByAppendingPathComponent:@"DingoAppGroupFallback" isDirectory:YES].path;
                [[NSFileManager defaultManager] createDirectoryAtPath:path
                                          withIntermediateDirectories:YES
                                                           attributes:nil
                                                                error:nil];
            }
#endif
        }
        if (path.length == 0) {
            return NULL;
        }
        const char *utf8 = path.UTF8String;
        if (!utf8) {
            return NULL;
        }
        return strdup(utf8);
    }
}

void dingo_host_free(char *ptr) {
    if (ptr) {
        free(ptr);
    }
}
