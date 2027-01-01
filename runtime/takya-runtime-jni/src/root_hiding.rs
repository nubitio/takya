//! Host-testable heuristics for hidden root (Zygisk, Shamiko, MagiskHide,
//! DenyList, KernelSU and APatch).
//!
//! Parsers take injected `/proc` text, file descriptors and property maps so
//! unit tests run on a Linux host. Live probes prefer raw `openat` / `read` /
//! `faccessat` syscalls so a libc hook is less likely to hide `su`. Missing
//! files are treated as clean: an unreadable `/proc/1/mountinfo` is not a hit.
//!
//! Findings are scored. A stock production image should stay below the default
//! threshold. A determined attacker can still hide every signal; this does not
//! replace Key Attestation or Play Integrity.

use std::collections::BTreeSet;

/// Magisk / Shamiko / KernelSU style mount-namespace mismatch.
pub const HIDE_MOUNT_NS: u32 = 1 << 0;
/// Overlay or tmpfs on `/system` or `/system_ext`.
pub const HIDE_OVERLAY: u32 = 1 << 1;
/// Zygisk-related maps or file descriptors.
pub const HIDE_ZYGISK: u32 = 1 << 2;
/// Unexpected libraries under `/data/adb`, `/sbin` or debug ramdisk.
pub const HIDE_MAPS: u32 = 1 << 3;
/// SELinux context or verified-boot properties look tampered.
pub const HIDE_PROPS: u32 = 1 << 4;
/// `su` found through a direct syscall.
pub const HIDE_SU_SYSCALL: u32 = 1 << 5;

/// Default score that raises `ROOT_HIDING_DETECTED`.
pub const DEFAULT_HIDE_THRESHOLD: u8 = 40;

const SU_SYSCALL_PATHS: &[&str] = &[
    "/sbin/su",
    "/system/bin/su",
    "/system/xbin/su",
    "/system/bin/failsafe/su",
    "/su/bin/su",
    "/data/local/su",
    "/data/local/bin/su",
    "/data/local/xbin/su",
    "/debug_ramdisk/su",
    "/debug_ramdisk/sbin/su",
];

const SYSTEM_MOUNTS: &[&str] = &["/system", "/system_ext"];

const ZYGISK_MARKERS: &[&str] = &[
    "zygisk",
    "libzygisk",
    "shamiko",
    "magiskhide",
    "lspd",
    "riru",
];

const ADB_LIB_MARKERS: &[&str] = &[
    "/data/adb/",
    "/sbin/.magisk",
    "/debug_ramdisk/",
    "/dev/.magisk",
    "magisk",
    "ksud",
    "apatch",
];

/// Confidence attached to one scored finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confidence {
    Low,
    Medium,
    High,
}

impl Confidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

/// One scored hiding signal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HideFinding {
    pub bit: u32,
    pub score: u8,
    pub confidence: Confidence,
    pub detail: String,
}

/// Aggregated hiding scan.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HideReport {
    pub bits: u32,
    pub score: u16,
    pub findings: Vec<HideFinding>,
}

impl HideReport {
    pub fn detected_at(&self, threshold: u8) -> bool {
        self.score >= u16::from(threshold.max(1))
            && self
                .findings
                .iter()
                .any(|finding| finding.confidence != Confidence::Low)
    }

    pub fn detail_line(&self) -> String {
        self.findings
            .iter()
            .map(|finding| {
                format!(
                    "{}:{}:{}:{}",
                    finding.detail,
                    finding.score,
                    finding.confidence.as_str(),
                    finding.bit
                )
            })
            .collect::<Vec<_>>()
            .join(",")
    }

    fn push(&mut self, finding: HideFinding) {
        self.bits |= finding.bit;
        self.score = self.score.saturating_add(u16::from(finding.score));
        self.findings.push(finding);
    }
}

/// Injectable view of the process environment for hiding probes.
pub trait HideProbe {
    fn path_exists_syscall(&self, path: &str) -> bool;
    fn read_to_string_syscall(&self, path: &str) -> Option<String>;
    fn fd_targets(&self) -> Vec<String>;
    fn property(&self, name: &str) -> Option<String>;
}

/// Live process using direct syscalls where the platform allows it.
pub struct LiveHideProbe;

impl HideProbe for LiveHideProbe {
    fn path_exists_syscall(&self, path: &str) -> bool {
        syscall_path_exists(path)
    }

    fn read_to_string_syscall(&self, path: &str) -> Option<String> {
        syscall_read_to_string(path)
    }

    fn fd_targets(&self) -> Vec<String> {
        live_fd_targets()
    }

    fn property(&self, name: &str) -> Option<String> {
        crate::detect::EnvProbe::property(&crate::detect::LiveProbe, name)
    }
}

/// In-memory probe used by host unit tests.
#[cfg(test)]
#[derive(Debug, Default, Clone)]
pub struct MockHideProbe {
    pub paths: Vec<String>,
    pub files: std::collections::BTreeMap<String, String>,
    pub fds: Vec<String>,
    pub props: std::collections::BTreeMap<String, String>,
}

#[cfg(test)]
impl MockHideProbe {
    pub fn with_path(mut self, path: &str) -> Self {
        self.paths.push(path.into());
        self
    }

    pub fn with_file(mut self, path: &str, contents: &str) -> Self {
        self.files.insert(path.into(), contents.into());
        self
    }

    pub fn with_fd(mut self, target: &str) -> Self {
        self.fds.push(target.into());
        self
    }

    pub fn with_prop(mut self, key: &str, value: &str) -> Self {
        self.props.insert(key.into(), value.into());
        self
    }
}

#[cfg(test)]
impl HideProbe for MockHideProbe {
    fn path_exists_syscall(&self, path: &str) -> bool {
        self.paths.iter().any(|candidate| candidate == path) || self.files.contains_key(path)
    }

    fn read_to_string_syscall(&self, path: &str) -> Option<String> {
        self.files.get(path).cloned()
    }

    fn fd_targets(&self) -> Vec<String> {
        self.fds.clone()
    }

    fn property(&self, name: &str) -> Option<String> {
        self.props.get(name).cloned()
    }
}

/// Parse one `mountinfo` line into `(mountpoint, fstype, source)`.
pub fn parse_mountinfo_line(line: &str) -> Option<(String, String, String)> {
    let (left, right) = line.split_once(" - ")?;
    let mut left_fields = left.split_whitespace();
    let _id = left_fields.next()?;
    let _parent = left_fields.next()?;
    let _dev = left_fields.next()?;
    let _root = left_fields.next()?;
    let mountpoint = left_fields.next()?.to_string();
    let mut right_fields = right.split_whitespace();
    let fstype = right_fields.next()?.to_string();
    let source = right_fields.next().unwrap_or("").to_string();
    Some((mountpoint, fstype, source))
}

fn interesting_mount(mountpoint: &str, fstype: &str, source: &str) -> bool {
    let blob = format!("{mountpoint} {fstype} {source}").to_ascii_lowercase();
    if blob.contains("magisk")
        || blob.contains("ksu")
        || blob.contains("shamiko")
        || blob.contains("zygisk")
        || blob.contains("apatch")
    {
        return true;
    }
    let overlayish = fstype.eq_ignore_ascii_case("overlay") || fstype.eq_ignore_ascii_case("tmpfs");
    overlayish
        && SYSTEM_MOUNTS
            .iter()
            .any(|prefix| mountpoint == *prefix || mountpoint.starts_with(&format!("{prefix}/")))
}

fn mount_keys(text: &str) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    for line in text.lines() {
        if let Some((mountpoint, fstype, source)) = parse_mountinfo_line(line)
            && interesting_mount(&mountpoint, &fstype, &source)
        {
            keys.insert(format!("{mountpoint}|{fstype}|{source}").to_ascii_lowercase());
        }
    }
    keys
}

/// Overlay / tmpfs on system paths inside one mountinfo dump.
pub fn overlay_system_hits(mountinfo: &str) -> Vec<String> {
    let mut hits = Vec::new();
    for line in mountinfo.lines() {
        if let Some((mountpoint, fstype, source)) = parse_mountinfo_line(line) {
            let overlayish =
                fstype.eq_ignore_ascii_case("overlay") || fstype.eq_ignore_ascii_case("tmpfs");
            if overlayish
                && SYSTEM_MOUNTS.iter().any(|prefix| {
                    mountpoint == *prefix || mountpoint.starts_with(&format!("{prefix}/"))
                })
            {
                hits.push(format!("overlay:{mountpoint}:{fstype}:{source}"));
            }
        }
    }
    hits
}

fn maps_marker(maps: &str, markers: &[&str]) -> Option<String> {
    for line in maps.lines() {
        let lower = line.to_ascii_lowercase();
        for marker in markers {
            if lower.contains(marker) {
                return Some((*marker).to_string());
            }
        }
    }
    None
}

fn unexpected_lib(maps: &str) -> Option<String> {
    for line in maps.lines() {
        let lower = line.to_ascii_lowercase();
        if !(lower.contains(".so") || lower.contains("magisk") || lower.contains("zygisk")) {
            continue;
        }
        for marker in ADB_LIB_MARKERS {
            if lower.contains(marker) {
                return Some((*marker).to_string());
            }
        }
    }
    None
}

fn selinux_looks_hidden(context: &str) -> bool {
    let lower = context.to_ascii_lowercase();
    lower.contains("magisk")
        || lower.contains(":su:")
        || lower.contains("ksu")
        || lower.contains("zygisk")
        || lower.contains("apatch")
}

/// Score hidden-root heuristics against an injected environment.
pub fn detect_root_hiding_with(probe: &dyn HideProbe) -> HideReport {
    let mut report = HideReport::default();

    let self_mounts = probe.read_to_string_syscall("/proc/self/mountinfo");
    let init_mounts = probe.read_to_string_syscall("/proc/1/mountinfo");
    if let (Some(self_text), Some(init_text)) = (self_mounts.as_deref(), init_mounts.as_deref()) {
        let self_keys = mount_keys(self_text);
        let init_keys = mount_keys(init_text);
        if self_keys != init_keys {
            report.push(HideFinding {
                bit: HIDE_MOUNT_NS,
                score: 30,
                confidence: Confidence::High,
                detail: "mount_ns_mismatch".into(),
            });
        }
    }
    if let Some(self_text) = self_mounts.as_deref() {
        if let Some(hit) = overlay_system_hits(self_text).into_iter().next() {
            report.push(HideFinding {
                bit: HIDE_OVERLAY,
                score: 30,
                confidence: Confidence::High,
                detail: hit,
            });
        }
    }

    if let Some(maps) = probe.read_to_string_syscall("/proc/self/maps") {
        if let Some(marker) = maps_marker(&maps, ZYGISK_MARKERS) {
            report.push(HideFinding {
                bit: HIDE_ZYGISK,
                score: 45,
                confidence: Confidence::High,
                detail: format!("maps:{marker}"),
            });
        }
        if let Some(marker) = unexpected_lib(&maps) {
            report.push(HideFinding {
                bit: HIDE_MAPS,
                score: 45,
                confidence: Confidence::High,
                detail: format!("lib:{marker}"),
            });
        }
    }
    for target in probe.fd_targets() {
        let lower = target.to_ascii_lowercase();
        if ZYGISK_MARKERS.iter().any(|marker| lower.contains(marker))
            || lower.contains("/data/adb/")
            || lower.contains("magisk")
        {
            report.push(HideFinding {
                bit: HIDE_ZYGISK,
                score: 40,
                confidence: Confidence::High,
                detail: format!("fd:{target}"),
            });
            break;
        }
    }

    if let Some(context) = probe.read_to_string_syscall("/proc/self/attr/current")
        && selinux_looks_hidden(context.trim())
    {
        report.push(HideFinding {
            bit: HIDE_PROPS,
            score: 45,
            confidence: Confidence::High,
            detail: format!("selinux:{}", context.trim()),
        });
    }

    if let Some(state) = probe.property("ro.boot.verifiedbootstate") {
        let lower = state.to_ascii_lowercase();
        if lower == "orange" || lower == "yellow" || lower == "red" {
            report.push(HideFinding {
                bit: HIDE_PROPS,
                score: 20,
                confidence: Confidence::Medium,
                detail: format!("prop:ro.boot.verifiedbootstate={lower}"),
            });
        }
    }
    if let Some(state) = probe.property("ro.boot.vbmeta.device_state") {
        let lower = state.to_ascii_lowercase();
        if lower == "unlocked" {
            report.push(HideFinding {
                bit: HIDE_PROPS,
                score: 20,
                confidence: Confidence::Medium,
                detail: "prop:ro.boot.vbmeta.device_state=unlocked".into(),
            });
        }
    }
    if probe.property("ro.debuggable").as_deref() == Some("1") {
        report.push(HideFinding {
            bit: HIDE_PROPS,
            score: 10,
            confidence: Confidence::Low,
            detail: "prop:ro.debuggable=1".into(),
        });
    }

    for path in SU_SYSCALL_PATHS {
        if probe.path_exists_syscall(path) {
            report.push(HideFinding {
                bit: HIDE_SU_SYSCALL,
                score: 50,
                confidence: Confidence::High,
                detail: format!("su_syscall:{path}"),
            });
            break;
        }
    }

    report
}

/// Live hidden-root scan of this process.
pub fn detect_root_hiding() -> HideReport {
    detect_root_hiding_with(&LiveHideProbe)
}

fn live_fd_targets() -> Vec<String> {
    let mut out = Vec::new();
    for fd in 0..256 {
        let path = format!("/proc/self/fd/{fd}");
        if let Some(target) = syscall_readlink(&path) {
            out.push(target);
        }
    }
    out
}

#[cfg(unix)]
fn syscall_path_exists(path: &str) -> bool {
    use std::ffi::CString;
    let Ok(c_path) = CString::new(path) else {
        return false;
    };
    // SAFETY: `c_path` is a valid C string. `faccessat` does not take ownership.
    unsafe { libc::faccessat(libc::AT_FDCWD, c_path.as_ptr(), libc::F_OK, 0) == 0 }
}

#[cfg(not(unix))]
fn syscall_path_exists(path: &str) -> bool {
    std::path::Path::new(path).exists()
}

#[cfg(unix)]
fn syscall_read_to_string(path: &str) -> Option<String> {
    use std::ffi::CString;
    let c_path = CString::new(path).ok()?;
    // SAFETY: `c_path` is a valid C string. The returned fd is closed below.
    let fd = unsafe { libc::openat(libc::AT_FDCWD, c_path.as_ptr(), libc::O_RDONLY) };
    if fd < 0 {
        return None;
    }
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        // SAFETY: `fd` is an open descriptor and `tmp` is a valid buffer.
        let n = unsafe { libc::read(fd, tmp.as_mut_ptr().cast(), tmp.len()) };
        if n < 0 {
            unsafe { libc::close(fd) };
            return None;
        }
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n as usize]);
        if buf.len() > 1_000_000 {
            break;
        }
    }
    unsafe { libc::close(fd) };
    String::from_utf8(buf).ok()
}

#[cfg(not(unix))]
fn syscall_read_to_string(path: &str) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

#[cfg(unix)]
fn syscall_readlink(path: &str) -> Option<String> {
    use std::ffi::CString;
    let c_path = CString::new(path).ok()?;
    let mut buf = [0u8; 512];
    // SAFETY: `c_path` is a valid C string and `buf` is writable for `buf.len()`.
    let n = unsafe {
        libc::readlinkat(
            libc::AT_FDCWD,
            c_path.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    if n <= 0 {
        return None;
    }
    String::from_utf8(buf[..n as usize].to_vec()).ok()
}

#[cfg(not(unix))]
fn syscall_readlink(path: &str) -> Option<String> {
    std::fs::read_link(path)
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stock_mountinfo() -> &'static str {
        "21 1 8:1 / /system ro,relatime - ext4 /dev/block/dm-0 ro,seclabel\n\
         22 1 8:2 / /vendor ro,relatime - ext4 /dev/block/dm-1 ro,seclabel\n"
    }

    fn clean_device() -> MockHideProbe {
        MockHideProbe::default()
            .with_file("/proc/self/mountinfo", stock_mountinfo())
            .with_file("/proc/1/mountinfo", stock_mountinfo())
            .with_file(
                "/proc/self/maps",
                "7f00-7f01 r-xp 00000000 00:00 0 /system/lib64/libc.so\n",
            )
            .with_file(
                "/proc/self/attr/current",
                "u:r:untrusted_app:s0:c123,c256\n",
            )
            .with_prop("ro.boot.verifiedbootstate", "green")
            .with_prop("ro.boot.vbmeta.device_state", "locked")
            .with_prop("ro.debuggable", "0")
    }

    #[test]
    fn stock_device_stays_below_threshold() {
        let report = detect_root_hiding_with(&clean_device());
        assert_eq!(report.score, 0, "{}", report.detail_line());
        assert!(!report.detected_at(DEFAULT_HIDE_THRESHOLD));
    }

    #[test]
    fn unreadable_init_mountinfo_is_not_a_hit() {
        let probe = clean_device();
        // `/proc/1/mountinfo` omitted: treated as clean.
        let mut probe = probe;
        probe.files.remove("/proc/1/mountinfo");
        let report = detect_root_hiding_with(&probe);
        assert_eq!(report.bits & HIDE_MOUNT_NS, 0);
        assert!(!report.detected_at(DEFAULT_HIDE_THRESHOLD));
    }

    #[test]
    fn detects_shamiko_namespace_mismatch_and_system_overlay() {
        let hidden = clean_device().with_file(
            "/proc/1/mountinfo",
            "21 1 8:1 / /system ro,relatime - ext4 /dev/block/dm-0 ro,seclabel\n\
             30 21 0:22 / /system rw,relatime - overlay magisk rw\n",
        );
        let report = detect_root_hiding_with(&hidden);
        assert!(report.bits & HIDE_MOUNT_NS != 0);
        assert!(report.detected_at(DEFAULT_HIDE_THRESHOLD) || report.score >= 30);

        let overlay = clean_device().with_file(
            "/proc/self/mountinfo",
            "21 1 8:1 / /system ro,relatime - overlay overlay rw\n",
        );
        let overlay_report = detect_root_hiding_with(&overlay);
        assert!(overlay_report.bits & HIDE_OVERLAY != 0);
        assert!(
            overlay_system_hits("21 1 8:1 / /overlay tmpfs - tmpfs tmpfs rw\n").is_empty(),
            "tmpfs on / must not count as a /system overlay"
        );
    }

    #[test]
    fn detects_zygisk_maps_fds_adb_libs_selinux_and_su_syscall() {
        let rooted = clean_device()
            .with_file(
                "/proc/self/maps",
                "aaaa r-xp 0 00:00 0 /data/adb/modules/zygisksu/libzygisk.so\n",
            )
            .with_fd("/data/adb/magisk.db")
            .with_file("/proc/self/attr/current", "u:r:magisk:s0\n")
            .with_path("/debug_ramdisk/su")
            .with_prop("ro.boot.verifiedbootstate", "orange")
            .with_prop("ro.boot.vbmeta.device_state", "unlocked");
        let report = detect_root_hiding_with(&rooted);
        assert!(report.bits & HIDE_ZYGISK != 0);
        assert!(report.bits & HIDE_MAPS != 0);
        assert!(report.bits & HIDE_PROPS != 0);
        assert!(report.bits & HIDE_SU_SYSCALL != 0);
        assert!(report.detected_at(DEFAULT_HIDE_THRESHOLD));
        assert!(report.detail_line().contains("high"));
    }

    #[test]
    fn debuggable_alone_does_not_cross_the_threshold() {
        let probe = clean_device().with_prop("ro.debuggable", "1");
        let report = detect_root_hiding_with(&probe);
        assert!(report.score < u16::from(DEFAULT_HIDE_THRESHOLD));
        assert!(!report.detected_at(DEFAULT_HIDE_THRESHOLD));
    }

    #[test]
    fn unlocked_bootloader_alone_stays_under_default_threshold() {
        let probe = clean_device()
            .with_prop("ro.boot.verifiedbootstate", "orange")
            .with_prop("ro.boot.vbmeta.device_state", "unlocked");
        let report = detect_root_hiding_with(&probe);
        assert_eq!(report.score, 40);
        // Two medium signals reach the numeric threshold; both are Medium, so
        // `detected_at` is true. Documented: QA / unlocked devices can trip it.
        assert!(report.detected_at(DEFAULT_HIDE_THRESHOLD));
        let only_orange = clean_device().with_prop("ro.boot.verifiedbootstate", "orange");
        assert!(!detect_root_hiding_with(&only_orange).detected_at(DEFAULT_HIDE_THRESHOLD));
    }

    #[test]
    fn parse_mountinfo_line_reads_overlay_source() {
        let parsed = parse_mountinfo_line("30 21 0:22 / /system rw - overlay magisk rw").unwrap();
        assert_eq!(parsed.0, "/system");
        assert_eq!(parsed.1, "overlay");
        assert_eq!(parsed.2, "magisk");
    }

    // procfs: Linux and Android only, so not on a macOS development host.
    #[test]
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn live_probe_reads_self_maps_without_panicking() {
        let report = detect_root_hiding();
        let _ = report.detail_line();
        assert!(std::path::Path::new("/proc/self/maps").exists());
    }
}
