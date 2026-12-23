//! Conservative integrity checks for `libtakya_runtime_jni`.
//!
//! Scope:
//! - `/proc/self/maps` entries for this library must not be writable+executable.
//! - If the library is mapped, at least one mapping must be executable.
//! - A dedicated probe function is inspected for a handful of well-known
//!   inline-hook trampolines (`jmp rel32`, `jmp [rip]`, AArch64 `ldr/br`).
//!
//! Limitations (honest):
//! - Absence of the library in `maps` is treated as clean so host JVM tests
//!   and unusual loaders do not false-positive.
//! - This does not detect a carefully relocated clone, a debugger that keeps
//!   pages `r-xp`, or hooks that preserve the original prologue.
//! - It is not a substitute for Play Integrity or server-side attestation.

const LIBRARY_MARKERS: &[&str] = &["libtakya_runtime_jni.so", "libtakya_runtime_jni.dylib"];

/// `true` when maps show a clearly tampered mapping of this library.
pub fn maps_library_tampered(maps: &str) -> bool {
    let mut seen = false;
    let mut executable = false;
    for line in maps.lines() {
        if !LIBRARY_MARKERS.iter().any(|marker| line.contains(marker)) {
            continue;
        }
        seen = true;
        let perms = line.split_whitespace().nth(1).unwrap_or("");
        if perms.contains('w') && perms.contains('x') {
            return true;
        }
        if perms.contains('x') {
            executable = true;
        }
    }
    seen && !executable
}

/// Inspect a function prologue for classic inline-hook trampolines.
pub fn prologue_looks_hooked(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    // x86/x86_64: jmp rel32
    if bytes[0] == 0xe9 {
        return true;
    }
    // x86/x86_64: jmp [rip+disp32] / jmp [disp32]
    if bytes.len() >= 2 && bytes[0] == 0xff && bytes[1] == 0x25 {
        return true;
    }
    // AArch64: ldr x16, #8; br x16
    if bytes.len() >= 8 && bytes[..8] == [0x50, 0x00, 0x00, 0x58, 0x00, 0x02, 0x1f, 0xd6] {
        return true;
    }
    false
}

#[inline(never)]
fn integrity_probe() -> u32 {
    0x544b_5941
}

fn probe_prologue() -> [u8; 8] {
    let ptr = integrity_probe as *const ();
    let mut out = [0u8; 8];
    // SAFETY: `integrity_probe` is a live function in this library; reading the
    // first bytes of our own text is the conservative hook check documented above.
    unsafe {
        std::ptr::copy_nonoverlapping(ptr as *const u8, out.as_mut_ptr(), out.len());
    }
    out
}

/// Combined native signal used by `TakyaIntegrity`.
pub fn detect_self_library_tamper() -> bool {
    if prologue_looks_hooked(&probe_prologue()) {
        return true;
    }
    match std::fs::read_to_string("/proc/self/maps") {
        Ok(maps) => maps_library_tampered(&maps),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_rwx_or_missing_executable_mapping() {
        let rwx = "7f00-7f01 rwxp 00000000 00:00 0 /data/app/lib/libtakya_runtime_jni.so\n";
        assert!(maps_library_tampered(rwx));
        let no_x = "7f00-7f01 rw-p 00000000 00:00 0 /data/app/lib/libtakya_runtime_jni.so\n";
        assert!(maps_library_tampered(no_x));
        let clean = "\
7f00-7f01 r-xp 00000000 00:00 0 /data/app/lib/libtakya_runtime_jni.so
7f02-7f03 r--p 00001000 00:00 0 /data/app/lib/libtakya_runtime_jni.so
";
        assert!(!maps_library_tampered(clean));
        assert!(!maps_library_tampered(
            "7f00-7f01 r-xp 00000000 00:00 0 /system/lib64/libc.so\n"
        ));
    }

    #[test]
    fn detects_classic_trampolines_only() {
        assert!(prologue_looks_hooked(&[0xe9, 0, 0, 0, 0]));
        assert!(prologue_looks_hooked(&[0xff, 0x25, 0, 0, 0, 0]));
        assert!(prologue_looks_hooked(&[
            0x50, 0x00, 0x00, 0x58, 0x00, 0x02, 0x1f, 0xd6
        ]));
        assert!(!prologue_looks_hooked(&[0xf3, 0x0f, 0x1e, 0xfa, 0x55]));
        assert!(!prologue_looks_hooked(&probe_prologue()));
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn host_process_is_not_flagged() {
        assert!(!detect_self_library_tamper());
    }
}
