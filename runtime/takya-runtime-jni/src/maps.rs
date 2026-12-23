//! Detect known instrumentation artifacts in `/proc/self/maps`.

/// Library / mapping names associated with common instrumentation frameworks.
/// Matching is case-insensitive and limited to these tokens to avoid flagging
/// unrelated paths that merely contain a short substring.
pub const SUSPICIOUS_MAP_MARKERS: &[&str] = &[
    "frida-agent",
    "frida-gadget",
    "libxposed",
    "lsposed",
    "substrate",
];

/// Return the first matching marker found in a maps dump, if any.
pub fn find_suspicious_marker(maps: &str) -> Option<&'static str> {
    for line in maps.lines() {
        let lower = line.to_ascii_lowercase();
        for marker in SUSPICIOUS_MAP_MARKERS {
            if lower.contains(marker) {
                return Some(*marker);
            }
        }
    }
    None
}

/// `true` when any known instrumentation artifact is mapped.
pub fn maps_look_suspicious(maps: &str) -> bool {
    find_suspicious_marker(maps).is_some()
}

/// Read `/proc/self/maps` and scan for instrumentation artifacts.
pub fn detect_self_suspicious_maps() -> bool {
    match std::fs::read_to_string("/proc/self/maps") {
        Ok(maps) => maps_look_suspicious(&maps),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_known_instrumentation_libraries() {
        let maps = "\
7f00-7f01 r-xp 00000000 00:00 0 /data/local/tmp/re.frida.server/frida-agent-64.so
7f02-7f03 r-xp 00000000 00:00 0 /system/lib64/libc.so
";
        assert_eq!(find_suspicious_marker(maps), Some("frida-agent"));
        assert!(maps_look_suspicious(
            "aaaa r-xp 0 00:00 0 /data/app/libfrida-gadget.so\n"
        ));
        assert!(maps_look_suspicious(
            "aaaa r-xp 0 00:00 0 /system/lib/libxposed_art.so\n"
        ));
        assert!(maps_look_suspicious(
            "aaaa r-xp 0 00:00 0 /data/adb/lspd/liblsposed.so\n"
        ));
        assert!(maps_look_suspicious(
            "aaaa r-xp 0 00:00 0 /system/lib/libsubstrate.so\n"
        ));
    }

    #[test]
    fn ignores_unrelated_maps_lines() {
        let maps = "\
7f00-7f01 r-xp 00000000 00:00 0 /system/lib64/libc.so
7f02-7f03 r--p 00000000 00:00 0 /apex/com.android.runtime/lib64/libbase.so
7f04-7f05 rw-p 00000000 00:00 0 [anon:dalvik-main space]
";
        assert!(!maps_look_suspicious(maps));
        assert!(!maps_look_suspicious("friendly-agent-helper.so"));
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn scans_real_proc_self_maps_on_linux() {
        let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
        assert!(maps.contains('/'), "maps dump should contain pathnames");
        // The test process itself is not instrumented.
        assert!(!detect_self_suspicious_maps());
    }
}
