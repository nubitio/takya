#ifndef TAKYA_IOS_CORE_H
#define TAKYA_IOS_CORE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    TAKYA_IOS_SCAN_JAILBREAK = 1u << 0,
    TAKYA_IOS_SCAN_HOOKING = 1u << 1,
    TAKYA_IOS_SCAN_DEBUGGER = 1u << 2,
    TAKYA_IOS_SCAN_SIMULATOR = 1u << 3,
    TAKYA_IOS_SCAN_INTEGRITY = 1u << 4
};

/// Heap-allocated UTF-8 JSON. Free with `takya_ios_string_free`.
char *takya_ios_native_scan(uint32_t flags, const char *executable_path);

/// `1` if `sysctl` reports `P_TRACED`, `0` otherwise.
int takya_ios_debugger_attached(void);

/// Opt-in `PT_DENY_ATTACH`. Returns `0` on success. Not for App Store builds.
int takya_ios_deny_attach(void);

/// `1` when the Mach-O at `path` contains `LC_CODE_SIGNATURE`.
int takya_ios_has_code_signature(const char *path);

void takya_ios_string_free(char *ptr);

#ifdef __cplusplus
}
#endif

#endif
