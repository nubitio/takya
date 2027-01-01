//! Native iOS runtime core for Takya phase-1 RASP checks.
//!
//! Host tests inject a mock environment. Live dyld / `sysctl` probes compile
//! on Apple targets; Linux keeps the crate in the workspace so fmt, clippy
//! and `cargo test` stay green.

mod detect;
mod ffi;
mod macho;
mod pin;
mod telemetry;
mod vault;
mod wipe;

pub use detect::{
    DetectReport, EnvProbe, HOOK_DYLIB, HOOK_PORT, HOOK_SYMBOL, JB_DYLIB, JB_PATH, JB_SANDBOX,
    LiveProbe, MockProbe, SIM_ENV, SIM_RUNTIME, debugger_attached, deny_attach, detect_hooking,
    detect_hooking_with, detect_jailbreak, detect_jailbreak_with, detect_simulator,
    detect_simulator_with, dylib_looks_hooking, dylib_looks_jailbroken, jailbreak_path_hit,
};
pub use macho::{has_code_signature, macho_has_code_signature};
pub use pin::{TelemetryPin, encode_tkt1, parse_tkt1, parse_tkt1_from_integrity_blob};
pub use telemetry::{TAKYA_VERSION, TELEMETRY_SCHEMA, canonical_bytes, https_endpoint, to_json};
pub use vault::unmask_vault_key;
pub use wipe::{wipe_bytes, wipe_key};

/// JSON snapshot of the native probes requested by `flags`.
#[must_use]
pub fn native_scan_json(flags: u32, executable_path: Option<&str>) -> String {
    ffi::scan_json(flags, executable_path)
}
