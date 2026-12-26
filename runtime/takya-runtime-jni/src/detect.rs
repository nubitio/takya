//! Host-testable root, hooking and emulator heuristics.
//!
//! Parsers take injected `/proc` text, path sets and property maps so unit tests
//! run on a Linux host. Live probes read the real process environment and, on
//! Android, ` __system_property_get`. Missing files are treated as clean so a
//! host JVM or a locked-down `/proc` does not false-positive.
//!
//! These signals raise the cost of casual analysis. A determined attacker on a
//! compromised device can hide every one of them. They do not replace Play
//! Integrity or server-side checks.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::maps::find_suspicious_marker;
use crate::tracer::parse_tracer_pid;

/// `su` / Superuser binaries and packages.
pub const ROOT_SU_PATH: u32 = 1 << 0;
/// Magisk or KernelSU artifacts on disk.
pub const ROOT_MAGISK_KSU: u32 = 1 << 1;
/// Magisk / KernelSU / overlay mounts on `/system`.
pub const ROOT_MOUNTS: u32 = 1 << 2;
/// Build properties typical of userdebug, eng or unlocked images.
pub const ROOT_PROPS: u32 = 1 << 3;

/// Instrumentation libraries in `/proc/self/maps`.
pub const HOOK_MAPS: u32 = 1 << 0;
/// Frida / GLib worker thread names in `/proc/self/task/*/comm`.
pub const HOOK_THREADS: u32 = 1 << 1;
/// `TracerPid` is not zero.
pub const HOOK_TRACER: u32 = 1 << 2;

/// Emulator fingerprints in system properties.
pub const EMU_PROPS: u32 = 1 << 0;
/// QEMU / goldfish device nodes.
pub const EMU_DEVICES: u32 = 1 << 1;

/// Well-known `su` and Superuser locations.
pub const SU_PATHS: &[&str] = &[
    "su",
    "/sbin/su",
    "/system/bin/su",
    "/system/xbin/su",
    "/system/bin/failsafe/su",
    "/system/sd/xbin/su",
    "/data/local/su",
    "/data/local/bin/su",
    "/data/local/xbin/su",
    "/su/bin/su",
    "/su/bin/daemonsu",
    "/system/xbin/daemonsu",
    "/system/app/Superuser.apk",
    "/system/app/Superuser/Superuser.apk",
    "/system/app/SuperSU.apk",
    "/system/etc/init.d/99SuperSUDaemon",
];

/// Magisk and KernelSU paths that a stock production image does not ship.
pub const MAGISK_KSU_PATHS: &[&str] = &[
    "/data/adb/magisk",
    "/data/adb/magisk.db",
    "/data/adb/magisk.img",
    "/sbin/.magisk",
    "/cache/magisk.log",
    "/data/adb/modules",
    "/data/adb/ksu",
    "/data/adb/ksud",
    "/data/adb/ksu/bin/ksud",
];

/// Mapping names associated with Frida, Zygisk, LSPosed, Xposed and Substrate.
pub const HOOK_MAP_MARKERS: &[&str] = &[
    "frida-agent",
    "frida-gadget",
    "libfrida",
    "zygisk",
    "lsposed",
    "liblspd",
    "xposed",
    "substrate",
    "libsubstrate",
    "cynject",
];

/// Thread names (`comm` is truncated to 15 bytes) used by Frida workers.
///
/// `gmain` and `gdbus` also appear in unrelated GLib processes; they are
/// reported as signals and documented as a possible false positive.
pub const HOOK_THREAD_NAMES: &[&str] = &[
    "gum-js-loop",
    "gmain",
    "gdbus",
    "pool-frida",
    "frida-helper",
];

const EMULATOR_DEVICE_NODES: &[&str] = &["/dev/qemu_pipe", "/dev/goldfish_pipe"];

const EMULATOR_HARDWARE: &[&str] = &["goldfish", "ranchu", "cutf_cvm"];

const EMULATOR_TOKENS: &[&str] = &["generic", "emulator", "sdk_gphone", "vbox86"];

/// Injectable view of the process environment.
pub trait EnvProbe {
    fn path_exists(&self, path: &str) -> bool;
    fn read_to_string(&self, path: &str) -> Option<String>;
    fn thread_comms(&self) -> Vec<String>;
    fn property(&self, name: &str) -> Option<String>;
}

/// Live process: real `/proc`, filesystem and (on Android) system properties.
pub struct LiveProbe;

impl EnvProbe for LiveProbe {
    fn path_exists(&self, path: &str) -> bool {
        path_accessible(path)
    }

    fn read_to_string(&self, path: &str) -> Option<String> {
        fs::read_to_string(path).ok()
    }

    fn thread_comms(&self) -> Vec<String> {
        read_live_thread_comms()
    }

    fn property(&self, name: &str) -> Option<String> {
        live_property(name)
    }
}

/// In-memory probe used by host unit tests.
#[derive(Debug, Default, Clone)]
pub struct MockProbe {
    pub paths: Vec<String>,
    pub files: BTreeMap<String, String>,
    pub threads: Vec<String>,
    pub props: BTreeMap<String, String>,
}

impl MockProbe {
    pub fn with_path(mut self, path: &str) -> Self {
        self.paths.push(path.into());
        self
    }

    pub fn with_file(mut self, path: &str, contents: &str) -> Self {
        self.files.insert(path.into(), contents.into());
        self
    }

    pub fn with_thread(mut self, name: &str) -> Self {
        self.threads.push(name.into());
        self
    }

    pub fn with_prop(mut self, key: &str, value: &str) -> Self {
        self.props.insert(key.into(), value.into());
        self
    }
}

impl EnvProbe for MockProbe {
    fn path_exists(&self, path: &str) -> bool {
        self.paths.iter().any(|candidate| candidate == path) || self.files.contains_key(path)
    }

    fn read_to_string(&self, path: &str) -> Option<String> {
        self.files.get(path).cloned()
    }

    fn thread_comms(&self) -> Vec<String> {
        self.threads.clone()
    }

    fn property(&self, name: &str) -> Option<String> {
        self.props.get(name).cloned()
    }
}

/// Structured detector outcome: bitmask plus human-readable details.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DetectReport {
    pub bits: u32,
    pub details: Vec<String>,
}

impl DetectReport {
    pub fn detected(&self) -> bool {
        self.bits != 0
    }

    pub fn detail_line(&self) -> String {
        self.details.join(",")
    }
}

fn path_accessible(path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    // `su` without a slash is resolved against PATH, matching a shell lookup.
    if !path.contains('/') {
        if Path::new(path).exists() {
            return true;
        }
        if let Some(paths) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&paths) {
                if dir.join(path).exists() {
                    return true;
                }
            }
        }
        return false;
    }
    Path::new(path).exists()
}

fn read_live_thread_comms() -> Vec<String> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir("/proc/self/task") else {
        return out;
    };
    for entry in entries.flatten() {
        if let Ok(comm) = fs::read_to_string(entry.path().join("comm")) {
            let name = comm.trim();
            if !name.is_empty() {
                out.push(name.to_string());
            }
        }
    }
    out
}

fn live_property(name: &str) -> Option<String> {
    #[cfg(target_os = "android")]
    {
        android_property(name)
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = name;
        None
    }
}

#[cfg(target_os = "android")]
fn android_property(name: &str) -> Option<String> {
    use std::ffi::{CString, c_char, c_int};

    const PROP_VALUE_MAX: usize = 92;
    unsafe extern "C" {
        fn __system_property_get(key: *const c_char, value: *mut c_char) -> c_int;
    }
    let key = CString::new(name).ok()?;
    let mut buf = [0u8; PROP_VALUE_MAX];
    // SAFETY: `key` is a valid C string and `buf` is PROP_VALUE_MAX bytes, which
    // is the documented output size of `__system_property_get`.
    let n = unsafe { __system_property_get(key.as_ptr(), buf.as_mut_ptr().cast()) };
    if n <= 0 {
        return None;
    }
    let len = (n as usize).min(PROP_VALUE_MAX.saturating_sub(1));
    String::from_utf8(buf[..len].to_vec()).ok()
}

fn push_detail(report: &mut DetectReport, bit: u32, detail: impl Into<String>) {
    report.bits |= bit;
    report.details.push(detail.into());
}

/// Parse `/proc/*/mounts` for Magisk, KernelSU or an overlay on `/system`.
pub fn mounts_root_signals(mounts: &str) -> Vec<String> {
    let mut hits = Vec::new();
    for line in mounts.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.contains("magisk") {
            hits.push(format!("mount_magisk:{line}"));
            continue;
        }
        if lower.contains("ksu") {
            hits.push(format!("mount_ksu:{line}"));
            continue;
        }
        let mut fields = line.split_whitespace();
        let _device = fields.next();
        let mountpoint = fields.next().unwrap_or("");
        let fstype = fields.next().unwrap_or("");
        if fstype.eq_ignore_ascii_case("overlay")
            && (mountpoint == "/system" || mountpoint.starts_with("/system/"))
        {
            hits.push(format!("mount_overlay:{mountpoint}"));
        }
    }
    hits
}

/// First hooking marker in a maps dump, including the Stage 5 debug markers.
pub fn find_hook_map_marker(maps: &str) -> Option<&'static str> {
    if let Some(marker) = find_suspicious_marker(maps) {
        return Some(marker);
    }
    for line in maps.lines() {
        let lower = line.to_ascii_lowercase();
        for marker in HOOK_MAP_MARKERS {
            if lower.contains(marker) {
                return Some(*marker);
            }
        }
    }
    None
}

/// `true` when `comm` matches a known instrumentation thread name.
pub fn thread_name_looks_hooked(comm: &str) -> Option<&'static str> {
    let name = comm.trim();
    HOOK_THREAD_NAMES
        .iter()
        .copied()
        .find(|marker| name.eq_ignore_ascii_case(marker))
}

fn prop_contains_token(value: &str, tokens: &'static [&'static str]) -> Option<&'static str> {
    let lower = value.to_ascii_lowercase();
    tokens.iter().copied().find(|token| lower.contains(token))
}

/// Root heuristics against an injected environment.
pub fn detect_root_with(probe: &dyn EnvProbe) -> DetectReport {
    let mut report = DetectReport::default();
    for path in SU_PATHS {
        if probe.path_exists(path) {
            push_detail(&mut report, ROOT_SU_PATH, format!("su_path:{path}"));
        }
    }
    for path in MAGISK_KSU_PATHS {
        if probe.path_exists(path) {
            push_detail(&mut report, ROOT_MAGISK_KSU, format!("root_path:{path}"));
        }
    }
    if let Some(mounts) = probe.read_to_string("/proc/self/mounts") {
        for hit in mounts_root_signals(&mounts) {
            push_detail(&mut report, ROOT_MOUNTS, hit);
        }
    }
    if let Some(tags) = probe.property("ro.build.tags")
        && tags.to_ascii_lowercase().contains("test-keys")
    {
        push_detail(&mut report, ROOT_PROPS, "prop:ro.build.tags=test-keys");
    }
    if probe.property("ro.debuggable").as_deref() == Some("1") {
        push_detail(&mut report, ROOT_PROPS, "prop:ro.debuggable=1");
    }
    if probe.property("ro.secure").as_deref() == Some("0") {
        push_detail(&mut report, ROOT_PROPS, "prop:ro.secure=0");
    }
    if let Some(state) = probe.property("ro.boot.verifiedbootstate") {
        let lower = state.to_ascii_lowercase();
        if lower == "orange" || lower == "yellow" {
            push_detail(
                &mut report,
                ROOT_PROPS,
                format!("prop:ro.boot.verifiedbootstate={lower}"),
            );
        }
    }
    report
}

/// Hooking / Frida / tracer heuristics against an injected environment.
pub fn detect_hooking_with(probe: &dyn EnvProbe) -> DetectReport {
    let mut report = DetectReport::default();
    if let Some(maps) = probe.read_to_string("/proc/self/maps")
        && let Some(marker) = find_hook_map_marker(&maps)
    {
        push_detail(&mut report, HOOK_MAPS, format!("maps:{marker}"));
    }
    for comm in probe.thread_comms() {
        if let Some(marker) = thread_name_looks_hooked(&comm) {
            push_detail(&mut report, HOOK_THREADS, format!("thread:{marker}"));
        }
    }
    if let Some(status) = probe.read_to_string("/proc/self/status")
        && let Some(pid) = parse_tracer_pid(&status)
        && pid != 0
    {
        push_detail(&mut report, HOOK_TRACER, format!("tracer_pid:{pid}"));
    }
    report
}

/// Emulator heuristics against an injected environment.
pub fn detect_emulator_with(probe: &dyn EnvProbe) -> DetectReport {
    let mut report = DetectReport::default();
    if probe.property("ro.kernel.qemu").as_deref() == Some("1") {
        push_detail(&mut report, EMU_PROPS, "prop:ro.kernel.qemu=1");
    }
    if let Some(hardware) = probe.property("ro.hardware") {
        let lower = hardware.to_ascii_lowercase();
        if EMULATOR_HARDWARE.iter().any(|value| lower == *value) {
            push_detail(&mut report, EMU_PROPS, format!("prop:ro.hardware={lower}"));
        }
    }
    for key in [
        "ro.product.model",
        "ro.build.fingerprint",
        "ro.product.device",
    ] {
        if let Some(value) = probe.property(key)
            && let Some(token) = prop_contains_token(&value, EMULATOR_TOKENS)
        {
            push_detail(&mut report, EMU_PROPS, format!("prop:{key}~{token}"));
        }
    }
    for path in EMULATOR_DEVICE_NODES {
        if probe.path_exists(path) {
            push_detail(&mut report, EMU_DEVICES, format!("dev:{path}"));
        }
    }
    report
}

/// Live root scan of this process.
pub fn detect_root() -> DetectReport {
    detect_root_with(&LiveProbe)
}

/// Live hooking scan of this process.
pub fn detect_hooking() -> DetectReport {
    detect_hooking_with(&LiveProbe)
}

/// Live emulator scan of this process.
pub fn detect_emulator() -> DetectReport {
    detect_emulator_with(&LiveProbe)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clean_device() -> MockProbe {
        MockProbe::default()
            .with_file(
                "/proc/self/mounts",
                "/dev/block/dm-0 /system ext4 ro,seclabel 0 0\n",
            )
            .with_file(
                "/proc/self/maps",
                "7f00-7f01 r-xp 00000000 00:00 0 /system/lib64/libc.so\n",
            )
            .with_file("/proc/self/status", "Name:\tapp\nTracerPid:\t0\n")
            .with_thread("app")
            .with_prop("ro.build.tags", "release-keys")
            .with_prop("ro.debuggable", "0")
            .with_prop("ro.secure", "1")
            .with_prop("ro.boot.verifiedbootstate", "green")
            .with_prop("ro.hardware", "qcom")
            .with_prop("ro.product.model", "Pixel 8")
            .with_prop(
                "ro.build.fingerprint",
                "google/shiba/shiba:14/AP1A.240505.005/123:user/release-keys",
            )
            .with_prop("ro.kernel.qemu", "0")
    }

    #[test]
    fn clean_device_is_quiet() {
        let probe = clean_device();
        assert!(!detect_root_with(&probe).detected());
        assert!(!detect_hooking_with(&probe).detected());
        assert!(!detect_emulator_with(&probe).detected());
    }

    #[test]
    fn detects_su_magisk_mounts_and_test_keys() {
        let rooted = clean_device()
            .with_path("/system/xbin/su")
            .with_path("/data/adb/magisk")
            .with_file(
                "/proc/self/mounts",
                "magisk /system overlay rw,seclabel 0 0\n/dev/block/dm-1 /system/priv-app overlay ro 0 0\n",
            )
            .with_prop("ro.build.tags", "release-keys,test-keys")
            .with_prop("ro.debuggable", "1")
            .with_prop("ro.secure", "0")
            .with_prop("ro.boot.verifiedbootstate", "orange");
        let report = detect_root_with(&rooted);
        assert_eq!(
            report.bits,
            ROOT_SU_PATH | ROOT_MAGISK_KSU | ROOT_MOUNTS | ROOT_PROPS
        );
        assert!(report.detail_line().contains("su_path:/system/xbin/su"));
        assert!(report.detail_line().contains("/data/adb/magisk"));
        assert!(report.detail_line().contains("mount_magisk:"));
        assert!(report.detail_line().contains("test-keys"));
    }

    #[test]
    fn detects_kernelsu_path_and_overlay_on_system() {
        let probe = clean_device().with_path("/data/adb/ksu").with_file(
            "/proc/self/mounts",
            "overlay /system overlay ro 0 0\n/dev/root / ext4 rw 0 0\n",
        );
        let report = detect_root_with(&probe);
        assert!(report.bits & ROOT_MAGISK_KSU != 0);
        assert!(report.bits & ROOT_MOUNTS != 0);
        assert!(
            mounts_root_signals("overlay / overlay rw 0 0\n").is_empty(),
            "overlay on / must not count as a /system anomaly"
        );
    }

    #[test]
    fn detects_frida_maps_threads_and_tracer() {
        let frida = clean_device()
            .with_file(
                "/proc/self/maps",
                "7f00-7f01 r-xp 00000000 00:00 0 /data/local/tmp/re.frida.server/frida-agent-64.so\n",
            )
            .with_thread("gum-js-loop")
            .with_file("/proc/self/status", "Name:\tapp\nTracerPid:\t4242\n");
        let report = detect_hooking_with(&frida);
        assert_eq!(report.bits, HOOK_MAPS | HOOK_THREADS | HOOK_TRACER);
        assert!(report.detail_line().contains("maps:frida-agent"));
        assert!(report.detail_line().contains("thread:gum-js-loop"));
        assert!(report.detail_line().contains("tracer_pid:4242"));
    }

    #[test]
    fn detects_zygisk_lsposed_xposed_substrate_and_gadget() {
        for (maps, marker) in [
            (
                "aaaa r-xp 0 00:00 0 /data/adb/modules/zygisk/libzygisk.so\n",
                "zygisk",
            ),
            ("aaaa r-xp 0 00:00 0 /data/adb/lspd/liblspd.so\n", "liblspd"),
            (
                "aaaa r-xp 0 00:00 0 /system/lib/libxposed_art.so\n",
                "xposed",
            ),
            (
                "aaaa r-xp 0 00:00 0 /system/lib/libsubstrate.so\n",
                "substrate",
            ),
            (
                "aaaa r-xp 0 00:00 0 /data/app/libfrida-gadget.so\n",
                "frida-gadget",
            ),
            (
                "aaaa r-xp 0 00:00 0 /data/local/tmp/cynject.so\n",
                "cynject",
            ),
        ] {
            let probe = clean_device().with_file("/proc/self/maps", maps);
            let report = detect_hooking_with(&probe);
            assert!(
                report.bits & HOOK_MAPS != 0,
                "expected maps hit for {marker} in {maps}"
            );
            assert!(
                report.detail_line().contains(marker) || find_hook_map_marker(maps).is_some(),
                "{}",
                report.detail_line()
            );
        }
    }

    #[test]
    fn detects_frida_helper_and_gmain_threads() {
        let probe = clean_device()
            .with_thread("pool-frida")
            .with_thread("gmain")
            .with_thread("gdbus")
            .with_thread("frida-helper");
        let report = detect_hooking_with(&probe);
        assert_eq!(report.bits, HOOK_THREADS);
        assert!(report.details.len() >= 4);
    }

    #[test]
    fn tracer_pid_zero_is_clean_nonzero_is_hooking() {
        assert_eq!(
            detect_hooking_with(&clean_device().with_file("/proc/self/status", "TracerPid:\t0\n"))
                .bits
                & HOOK_TRACER,
            0
        );
        assert_ne!(
            detect_hooking_with(&clean_device().with_file("/proc/self/status", "TracerPid:\t7\n"))
                .bits
                & HOOK_TRACER,
            0
        );
    }

    #[test]
    fn detects_goldfish_ranchu_qemu_and_sdk_fingerprints() {
        let emu = clean_device()
            .with_prop("ro.kernel.qemu", "1")
            .with_prop("ro.hardware", "ranchu")
            .with_prop("ro.product.model", "sdk_gphone64_x86_64")
            .with_prop(
                "ro.build.fingerprint",
                "generic/sdk_gphone64_x86_64/emu64x:14/UE1A/userdebug/dev-keys",
            )
            .with_path("/dev/qemu_pipe")
            .with_path("/dev/goldfish_pipe");
        let report = detect_emulator_with(&emu);
        assert_eq!(report.bits, EMU_PROPS | EMU_DEVICES);
        assert!(report.detail_line().contains("ro.kernel.qemu=1"));
        assert!(report.detail_line().contains("ranchu"));
        assert!(report.detail_line().contains("/dev/qemu_pipe"));

        let goldfish = clean_device().with_prop("ro.hardware", "goldfish");
        assert!(detect_emulator_with(&goldfish).bits & EMU_PROPS != 0);
        let cutf = clean_device().with_prop("ro.hardware", "cutf_cvm");
        assert!(detect_emulator_with(&cutf).bits & EMU_PROPS != 0);
        let vbox = clean_device().with_prop("ro.product.model", "vbox86p");
        assert!(detect_emulator_with(&vbox).bits & EMU_PROPS != 0);
    }

    #[test]
    fn missing_proc_files_are_treated_as_clean() {
        let empty = MockProbe::default();
        assert!(!detect_root_with(&empty).detected());
        assert!(!detect_hooking_with(&empty).detected());
        assert!(!detect_emulator_with(&empty).detected());
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn live_probe_reads_proc_without_panicking() {
        let _ = detect_root();
        let _ = detect_hooking();
        let _ = detect_emulator();
        assert!(Path::new("/proc/self/maps").exists());
    }
}
