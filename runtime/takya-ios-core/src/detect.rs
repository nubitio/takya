//! Host-testable jailbreak, hooking, debugger and simulator heuristics.
//!
//! Live probes run on Apple targets. On Linux the live environment is quiet so
//! `cargo test --workspace` stays green. These signals raise the cost of casual
//! analysis; a compromised device can hide every one of them.

use std::collections::BTreeMap;
use std::fs;
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::time::Duration;

/// Well-known jailbreak files or directories exist.
pub const JB_PATH: u32 = 1 << 0;
/// Sandbox escape: the process wrote outside its container.
pub const JB_SANDBOX: u32 = 1 << 1;
/// Loaded image looks like a jailbreak tweak runtime.
pub const JB_DYLIB: u32 = 1 << 2;

/// Loaded image looks like Frida, Cycript or a similar injector.
pub const HOOK_DYLIB: u32 = 1 << 0;
/// Local Frida ports accepted a TCP connection.
pub const HOOK_PORT: u32 = 1 << 1;
/// `dladdr` of a libc symbol points at an unexpected image (fishhook-style).
pub const HOOK_SYMBOL: u32 = 1 << 2;

/// Simulator environment variables are present.
pub const SIM_ENV: u32 = 1 << 0;
/// Compile-time or runtime simulator markers.
pub const SIM_RUNTIME: u32 = 1 << 1;

/// Paths a stock App Store image does not ship.
pub const JAILBREAK_PATHS: &[&str] = &[
    "/Applications/Cydia.app",
    "/Applications/Sileo.app",
    "/Applications/Zebra.app",
    "/Applications/blackra1n.app",
    "/Library/MobileSubstrate/MobileSubstrate.dylib",
    "/usr/lib/libjailbreak.dylib",
    "/bin/bash",
    "/usr/sbin/sshd",
    "/usr/bin/ssh",
    "/etc/apt",
    "/private/var/lib/apt/",
    "/private/var/lib/cydia",
    "/private/var/stash",
    "/var/jb",
    "/usr/libexec/cydia",
    "/usr/libexec/sftp-server",
];

/// Image-name markers for jailbreak runtimes.
pub const JAILBREAK_DYLIB_MARKERS: &[&str] = &[
    "mobilesubstrate",
    "substrateloader",
    "substrateinserter",
    "cydiasubstrate",
    "libhooker",
    "tweakinject",
    "libjailbreak",
    "cynject",
];

/// Image-name markers for instrumentation.
pub const HOOK_DYLIB_MARKERS: &[&str] = &[
    "fridagadget",
    "frida-agent",
    "frida",
    "libcycript",
    "cycript",
    "sslkillswitch",
];

const FRIDA_PORTS: &[u16] = &[27042, 27043];
const SANDBOX_PROBE: &str = "/private/takya_jb_probe";

/// Injectable view of the process environment.
pub trait EnvProbe {
    fn path_exists(&self, path: &str) -> bool;
    fn image_names(&self) -> Vec<String>;
    fn port_open(&self, port: u16) -> bool;
    fn sandbox_write_succeeded(&self) -> bool;
    fn symbol_image(&self, symbol: &str) -> Option<String>;
    fn env_var(&self, name: &str) -> Option<String>;
    fn debugger_attached(&self) -> bool;
}

/// Live process environment.
pub struct LiveProbe;

impl EnvProbe for LiveProbe {
    fn path_exists(&self, path: &str) -> bool {
        Path::new(path).exists()
    }

    fn image_names(&self) -> Vec<String> {
        live_image_names()
    }

    fn port_open(&self, port: u16) -> bool {
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        TcpStream::connect_timeout(&addr, Duration::from_millis(80)).is_ok()
    }

    fn sandbox_write_succeeded(&self) -> bool {
        live_sandbox_write()
    }

    fn symbol_image(&self, symbol: &str) -> Option<String> {
        live_symbol_image(symbol)
    }

    fn env_var(&self, name: &str) -> Option<String> {
        std::env::var(name).ok()
    }

    fn debugger_attached(&self) -> bool {
        debugger_attached()
    }
}

/// In-memory probe used by host unit tests.
#[derive(Debug, Default, Clone)]
pub struct MockProbe {
    pub paths: Vec<String>,
    pub images: Vec<String>,
    pub ports: Vec<u16>,
    pub sandbox_write: bool,
    pub symbols: BTreeMap<String, String>,
    pub env: BTreeMap<String, String>,
    pub traced: bool,
}

impl MockProbe {
    #[must_use]
    pub fn with_path(mut self, path: &str) -> Self {
        self.paths.push(path.into());
        self
    }

    #[must_use]
    pub fn with_image(mut self, name: &str) -> Self {
        self.images.push(name.into());
        self
    }

    #[must_use]
    pub fn with_port(mut self, port: u16) -> Self {
        self.ports.push(port);
        self
    }

    #[must_use]
    pub fn with_sandbox_write(mut self) -> Self {
        self.sandbox_write = true;
        self
    }

    #[must_use]
    pub fn with_symbol(mut self, symbol: &str, image: &str) -> Self {
        self.symbols.insert(symbol.into(), image.into());
        self
    }

    #[must_use]
    pub fn with_env(mut self, key: &str, value: &str) -> Self {
        self.env.insert(key.into(), value.into());
        self
    }
}

impl EnvProbe for MockProbe {
    fn path_exists(&self, path: &str) -> bool {
        self.paths.iter().any(|candidate| candidate == path)
    }

    fn image_names(&self) -> Vec<String> {
        self.images.clone()
    }

    fn port_open(&self, port: u16) -> bool {
        self.ports.contains(&port)
    }

    fn sandbox_write_succeeded(&self) -> bool {
        self.sandbox_write
    }

    fn symbol_image(&self, symbol: &str) -> Option<String> {
        self.symbols.get(symbol).cloned()
    }

    fn env_var(&self, name: &str) -> Option<String> {
        self.env.get(name).cloned()
    }

    fn debugger_attached(&self) -> bool {
        self.traced
    }
}

/// Structured detector outcome: bitmask plus human-readable details.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DetectReport {
    pub bits: u32,
    pub details: Vec<String>,
}

impl DetectReport {
    #[must_use]
    pub fn detected(&self) -> bool {
        self.bits != 0
    }

    #[must_use]
    pub fn detail_line(&self) -> String {
        self.details.join(",")
    }
}

fn push_detail(report: &mut DetectReport, bit: u32, detail: impl Into<String>) {
    report.bits |= bit;
    report.details.push(detail.into());
}

/// First jailbreak path present in `probe`.
#[must_use]
pub fn jailbreak_path_hit(probe: &dyn EnvProbe) -> Option<&'static str> {
    JAILBREAK_PATHS
        .iter()
        .copied()
        .find(|path| probe.path_exists(path))
}

/// `true` when a loaded image name matches a jailbreak runtime marker.
#[must_use]
pub fn dylib_looks_jailbroken(name: &str) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    JAILBREAK_DYLIB_MARKERS
        .iter()
        .copied()
        .find(|marker| lower.contains(marker))
}

/// `true` when a loaded image name matches an instrumentation marker.
#[must_use]
pub fn dylib_looks_hooking(name: &str) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    HOOK_DYLIB_MARKERS
        .iter()
        .copied()
        .find(|marker| lower.contains(marker))
}

fn symbol_image_looks_tampered(image: &str) -> bool {
    let lower = image.to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    const EXPECTED: &[&str] = &[
        "libsystem",
        "libdyld",
        "dyld",
        "/usr/lib/system/",
        "libsystem_kernel",
        "libsystem_c",
        "libsystem_platform",
    ];
    if EXPECTED.iter().any(|ok| lower.contains(ok)) {
        return false;
    }
    dylib_looks_hooking(&lower).is_some()
        || dylib_looks_jailbroken(&lower).is_some()
        || lower.contains("frida")
        || lower.contains("substrate")
}

/// Jailbreak heuristics against an injected environment.
#[must_use]
pub fn detect_jailbreak_with(probe: &dyn EnvProbe) -> DetectReport {
    let mut report = DetectReport::default();
    for path in JAILBREAK_PATHS {
        if probe.path_exists(path) {
            push_detail(&mut report, JB_PATH, format!("path:{path}"));
        }
    }
    if probe.sandbox_write_succeeded() {
        push_detail(&mut report, JB_SANDBOX, "sandbox_write:/private");
    }
    for image in probe.image_names() {
        if let Some(marker) = dylib_looks_jailbroken(&image) {
            push_detail(&mut report, JB_DYLIB, format!("dylib:{marker}"));
        }
    }
    report
}

/// Frida / hooking heuristics against an injected environment.
#[must_use]
pub fn detect_hooking_with(probe: &dyn EnvProbe) -> DetectReport {
    let mut report = DetectReport::default();
    for image in probe.image_names() {
        if let Some(marker) = dylib_looks_hooking(&image) {
            push_detail(&mut report, HOOK_DYLIB, format!("dylib:{marker}"));
        }
    }
    for port in FRIDA_PORTS {
        if probe.port_open(*port) {
            push_detail(&mut report, HOOK_PORT, format!("port:{port}"));
        }
    }
    for symbol in ["open", "stat", "dlopen", "ptrace"] {
        if let Some(image) = probe.symbol_image(symbol)
            && symbol_image_looks_tampered(&image)
        {
            push_detail(
                &mut report,
                HOOK_SYMBOL,
                format!("symbol:{symbol}->{image}"),
            );
        }
    }
    report
}

/// Simulator heuristics against an injected environment.
#[must_use]
pub fn detect_simulator_with(probe: &dyn EnvProbe) -> DetectReport {
    let mut report = DetectReport::default();
    for key in [
        "SIMULATOR_UDID",
        "SIMULATOR_DEVICE_NAME",
        "SIMULATOR_RUNTIME_VERSION",
    ] {
        if probe.env_var(key).is_some() {
            push_detail(&mut report, SIM_ENV, format!("env:{key}"));
        }
    }
    if cfg!(target_abi = "sim") || (cfg!(target_os = "ios") && cfg!(target_arch = "x86_64")) {
        push_detail(&mut report, SIM_RUNTIME, "runtime:simulator_target");
    }
    report
}

/// Live jailbreak scan of this process.
///
/// Host Linux and macOS stay quiet: those environments ship `/bin/bash` and
/// would false-positive the iOS path list.
#[must_use]
pub fn detect_jailbreak() -> DetectReport {
    #[cfg(target_os = "ios")]
    {
        detect_jailbreak_with(&LiveProbe)
    }
    #[cfg(not(target_os = "ios"))]
    {
        DetectReport::default()
    }
}

/// Live hooking scan of this process.
#[must_use]
pub fn detect_hooking() -> DetectReport {
    #[cfg(target_os = "ios")]
    {
        detect_hooking_with(&LiveProbe)
    }
    #[cfg(not(target_os = "ios"))]
    {
        DetectReport::default()
    }
}

/// Live simulator scan of this process.
#[must_use]
pub fn detect_simulator() -> DetectReport {
    #[cfg(target_os = "ios")]
    {
        detect_simulator_with(&LiveProbe)
    }
    #[cfg(not(target_os = "ios"))]
    {
        DetectReport::default()
    }
}

/// `true` when a debugger is attached (`P_TRACED` on Apple, `false` elsewhere).
#[must_use]
pub fn debugger_attached() -> bool {
    live_debugger_attached()
}

/// Ask the kernel to deny a future attach. Opt-in; not App Store safe.
///
/// # Errors
///
/// Returns an error when the platform does not support the request or `ptrace` fails.
pub fn deny_attach() -> Result<(), String> {
    live_deny_attach()
}

fn live_sandbox_write() -> bool {
    match fs::write(SANDBOX_PROBE, b"takya") {
        Ok(()) => {
            let _ = fs::remove_file(SANDBOX_PROBE);
            true
        }
        Err(_) => false,
    }
}

#[cfg(any(target_os = "ios", target_os = "macos"))]
fn live_image_names() -> Vec<String> {
    use std::ffi::CStr;

    unsafe extern "C" {
        fn _dyld_image_count() -> u32;
        fn _dyld_get_image_name(image_index: u32) -> *const std::ffi::c_char;
    }

    let mut names = Vec::new();
    // SAFETY: dyld image enumeration is a public Darwin API. Indices below
    // `_dyld_image_count` return a stable C string for the process lifetime of
    // that image; we copy the bytes immediately.
    let count = unsafe { _dyld_image_count() };
    for index in 0..count {
        let ptr = unsafe { _dyld_get_image_name(index) };
        if ptr.is_null() {
            continue;
        }
        let name = unsafe { CStr::from_ptr(ptr) };
        if let Ok(text) = name.to_str() {
            names.push(text.to_string());
        }
    }
    names
}

#[cfg(not(any(target_os = "ios", target_os = "macos")))]
fn live_image_names() -> Vec<String> {
    Vec::new()
}

#[cfg(any(target_os = "ios", target_os = "macos"))]
fn live_symbol_image(symbol: &str) -> Option<String> {
    use std::ffi::{CStr, CString};

    #[repr(C)]
    struct DlInfo {
        dli_fname: *const std::ffi::c_char,
        dli_fbase: *mut std::ffi::c_void,
        dli_sname: *const std::ffi::c_char,
        dli_saddr: *mut std::ffi::c_void,
    }

    unsafe extern "C" {
        fn dlsym(
            handle: *mut std::ffi::c_void,
            symbol: *const std::ffi::c_char,
        ) -> *mut std::ffi::c_void;
        fn dladdr(addr: *const std::ffi::c_void, info: *mut DlInfo) -> i32;
    }

    const RTLD_DEFAULT: *mut std::ffi::c_void = -2isize as *mut std::ffi::c_void;
    let c_symbol = CString::new(symbol).ok()?;
    // SAFETY: `dlsym` / `dladdr` are public Darwin APIs. We pass a valid C
    // string and a stack `DlInfo`. Null results mean the symbol is absent.
    unsafe {
        let addr = dlsym(RTLD_DEFAULT, c_symbol.as_ptr());
        if addr.is_null() {
            return None;
        }
        let mut info = DlInfo {
            dli_fname: std::ptr::null(),
            dli_fbase: std::ptr::null_mut(),
            dli_sname: std::ptr::null(),
            dli_saddr: std::ptr::null_mut(),
        };
        if dladdr(addr, &raw mut info) == 0 || info.dli_fname.is_null() {
            return None;
        }
        CStr::from_ptr(info.dli_fname)
            .to_str()
            .ok()
            .map(ToOwned::to_owned)
    }
}

#[cfg(not(any(target_os = "ios", target_os = "macos")))]
fn live_symbol_image(_symbol: &str) -> Option<String> {
    None
}

#[cfg(any(target_os = "ios", target_os = "macos"))]
fn live_debugger_attached() -> bool {
    // Public sysctl MIB: CTL_KERN, KERN_PROC, KERN_PROC_PID, pid.
    const CTL_KERN: i32 = 1;
    const KERN_PROC: i32 = 14;
    const KERN_PROC_PID: i32 = 1;
    const P_TRACED: i32 = 0x0000_0800;

    #[repr(C)]
    struct KinfoProc {
        // The real `kinfo_proc` is large; we only need `kp_proc.p_flag`, which
        // sits after the `extern_proc` prefix. A 648-byte buffer covers Darwin
        // layouts used by iOS 15+ without importing private headers.
        bytes: [u8; 648],
    }

    unsafe extern "C" {
        fn sysctl(
            name: *mut i32,
            namelen: u32,
            oldp: *mut std::ffi::c_void,
            oldlenp: *mut usize,
            newp: *mut std::ffi::c_void,
            newlen: usize,
        ) -> i32;
        fn getpid() -> i32;
    }

    let mut mib = [CTL_KERN, KERN_PROC, KERN_PROC_PID, 0];
    // SAFETY: `getpid` is always valid.
    mib[3] = unsafe { getpid() };
    let mut info = KinfoProc { bytes: [0; 648] };
    let mut size = info.bytes.len();
    // SAFETY: `sysctl` writes at most `size` bytes into `info`. A non-zero
    // return means the query failed; we treat that as not traced.
    let rc = unsafe {
        sysctl(
            mib.as_mut_ptr(),
            4,
            info.bytes.as_mut_ptr().cast(),
            &raw mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || size < 32 {
        return false;
    }
    // `extern_proc.p_flag` is the first 4 bytes of `kp_proc` on Darwin arm64/x86_64
    // after the `p_un` union (16 bytes) — offset 32 of `kinfo_proc`.
    let flag_bytes: [u8; 4] = info.bytes[32..36].try_into().unwrap_or([0; 4]);
    let flags = i32::from_ne_bytes(flag_bytes);
    flags & P_TRACED != 0
}

#[cfg(not(any(target_os = "ios", target_os = "macos")))]
fn live_debugger_attached() -> bool {
    false
}

#[cfg(any(target_os = "ios", target_os = "macos"))]
fn live_deny_attach() -> Result<(), String> {
    const PT_DENY_ATTACH: i32 = 31;
    unsafe extern "C" {
        fn ptrace(request: i32, pid: i32, addr: *mut std::ffi::c_char, data: i32) -> i32;
    }
    // SAFETY: `ptrace(PT_DENY_ATTACH)` is the documented Darwin request. It is
    // not an App Store public API; callers must opt in.
    let rc = unsafe { ptrace(PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) };
    if rc == 0 {
        Ok(())
    } else {
        Err("ptrace PT_DENY_ATTACH failed".into())
    }
}

#[cfg(not(any(target_os = "ios", target_os = "macos")))]
fn live_deny_attach() -> Result<(), String> {
    Err("PT_DENY_ATTACH is only available on Apple targets".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clean() -> MockProbe {
        MockProbe::default()
            .with_image("/usr/lib/libSystem.B.dylib")
            .with_symbol("open", "/usr/lib/system/libsystem_kernel.dylib")
            .with_symbol("stat", "/usr/lib/system/libsystem_kernel.dylib")
            .with_symbol("dlopen", "/usr/lib/system/libdyld.dylib")
            .with_symbol("ptrace", "/usr/lib/system/libsystem_kernel.dylib")
    }

    #[test]
    fn clean_device_is_quiet() {
        let probe = clean();
        assert!(!detect_jailbreak_with(&probe).detected());
        assert!(!detect_hooking_with(&probe).detected());
        assert!(!detect_simulator_with(&probe).detected() || cfg!(target_abi = "sim"));
    }

    #[test]
    fn detects_cydia_sandbox_and_substrate() {
        let probe = clean()
            .with_path("/Applications/Cydia.app")
            .with_sandbox_write()
            .with_image("/Library/MobileSubstrate/MobileSubstrate.dylib");
        let report = detect_jailbreak_with(&probe);
        assert_eq!(report.bits, JB_PATH | JB_SANDBOX | JB_DYLIB);
        assert!(report.detail_line().contains("Cydia.app"));
        assert!(report.detail_line().contains("sandbox_write"));
        assert!(report.detail_line().contains("mobilesubstrate"));
    }

    #[test]
    fn detects_frida_image_port_and_symbol() {
        let probe = clean()
            .with_image("/usr/lib/FridaGadget.dylib")
            .with_port(27042)
            .with_symbol("open", "/usr/lib/FridaGadget.dylib");
        let report = detect_hooking_with(&probe);
        assert_eq!(report.bits, HOOK_DYLIB | HOOK_PORT | HOOK_SYMBOL);
        assert!(
            report.detail_line().contains("fridagadget") || report.detail_line().contains("frida")
        );
        assert!(report.detail_line().contains("port:27042"));
    }

    #[test]
    fn detects_simulator_environment() {
        let probe = clean().with_env("SIMULATOR_UDID", "ABC");
        let report = detect_simulator_with(&probe);
        assert!(report.bits & SIM_ENV != 0);
        assert!(report.detail_line().contains("SIMULATOR_UDID"));
    }

    #[test]
    fn live_scan_does_not_panic() {
        let _ = detect_jailbreak();
        let _ = detect_hooking();
        let _ = detect_simulator();
        let _ = debugger_attached();
    }
}
