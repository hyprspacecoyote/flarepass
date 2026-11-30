#import <AppKit/AppKit.h>
#import <CoreGraphics/CoreGraphics.h>
#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <Security/Security.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static NSDictionary *vw_bio_base_query(const char *service, const char *account) {
    return @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: [NSString stringWithUTF8String:service],
        (__bridge id)kSecAttrAccount: [NSString stringWithUTF8String:account],
        (__bridge id)kSecUseDataProtectionKeychain: @YES,
    };
}

int vw_macos_copy_clipboard(const uint8_t *utf8, size_t len, int concealed) {
    @autoreleasepool {
        NSString *str = (utf8 && len > 0)
            ? [[NSString alloc] initWithBytes:utf8 length:len encoding:NSUTF8StringEncoding]
            : @"";
        if (!str) return 0;

        NSPasteboard *pb = [NSPasteboard generalPasteboard];
        [pb clearContents];
        BOOL ok = [pb setString:str forType:NSPasteboardTypeString];
        if (ok && concealed) {
            [pb setData:[NSData data] forType:@"org.nspasteboard.ConcealedType"];
            [pb setData:[NSData data] forType:@"org.nspasteboard.TransientType"];
        }
        return ok ? 1 : 0;
    }
}

int vw_macos_is_screen_locked(void) {
    @autoreleasepool {
        CFDictionaryRef dict = CGSessionCopyCurrentDictionary();
        if (!dict) return 0;
        NSDictionary *ns = (__bridge_transfer NSDictionary *)dict;
        NSNumber *locked = ns[@"CGSSessionScreenIsLocked"];
        return [locked boolValue] ? 1 : 0;
    }
}

int vw_macos_keychain_set_bio(const char *service, const char *account, const uint8_t *data, size_t len) {
    @autoreleasepool {
        if (!service || !account || !data || len == 0) return -50;
        NSString *svc = [NSString stringWithUTF8String:service];
        NSString *acc = [NSString stringWithUTF8String:account];
        NSData *val = [NSData dataWithBytes:data length:len];
        SecItemDelete((__bridge CFDictionaryRef)vw_bio_base_query(service, account));

        CFErrorRef err = NULL;
        SecAccessControlRef sac = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecAccessControlBiometryCurrentSet,
            &err
        );
        if (!sac) {
            if (err) CFRelease(err);
            return -50;
        }
        NSDictionary *addQuery = @{
            (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
            (__bridge id)kSecAttrService: svc,
            (__bridge id)kSecAttrAccount: acc,
            (__bridge id)kSecValueData: val,
            (__bridge id)kSecAttrAccessControl: (__bridge id)sac,
            (__bridge id)kSecUseDataProtectionKeychain: @YES,
        };
        OSStatus st = SecItemAdd((__bridge CFDictionaryRef)addQuery, NULL);
        CFRelease(sac);
        return (int)st;
    }
}

int vw_macos_keychain_get_bio(const char *service, const char *account, const char *prompt, uint8_t **out_buf, size_t *out_len) {
    @autoreleasepool {
        if (!service || !account || !out_buf || !out_len) return 0;
        *out_buf = NULL;
        *out_len = 0;
        NSString *svc = [NSString stringWithUTF8String:service];
        NSString *acc = [NSString stringWithUTF8String:account];
        NSString *reason = prompt ? [NSString stringWithUTF8String:prompt] : @"Unlock Flarepass";
        LAContext *ctx = [[LAContext alloc] init];
        ctx.localizedReason = reason ?: @"Unlock Flarepass";

        NSDictionary *query = @{
            (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
            (__bridge id)kSecAttrService: svc,
            (__bridge id)kSecAttrAccount: acc,
            (__bridge id)kSecReturnData: @YES,
            (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitOne,
            (__bridge id)kSecUseDataProtectionKeychain: @YES,
            (__bridge id)kSecUseAuthenticationContext: ctx,
        };
        CFTypeRef res = NULL;
        OSStatus st = SecItemCopyMatching((__bridge CFDictionaryRef)query, &res);
        if (st != errSecSuccess || !res) return 0;
        NSData *ns = (__bridge_transfer NSData *)res;
        size_t n = [ns length];
        if (n == 0) return 0;
        uint8_t *buf = (uint8_t *)malloc(n);
        if (!buf) return 0;
        memcpy(buf, [ns bytes], n);
        *out_buf = buf;
        *out_len = n;
        return 1;
    }
}

void vw_macos_keychain_delete_bio(const char *service, const char *account) {
    @autoreleasepool {
        if (!service || !account) return;
        SecItemDelete((__bridge CFDictionaryRef)vw_bio_base_query(service, account));
    }
}

void vw_macos_free_secret(uint8_t *buf, size_t len) {
    if (!buf) return;
    volatile uint8_t *p = buf;
    for (size_t i = 0; i < len; i++) p[i] = 0;
    free(buf);
}
