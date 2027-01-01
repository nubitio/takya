//! C ABI consumed by the Swift package `TakyaIOS`.

use std::ffi::{CStr, CString};
use std::os::raw::c_char;

use crate::detect::{
    debugger_attached, deny_attach, detect_hooking, detect_jailbreak, detect_simulator,
};
use crate::macho::has_code_signature;

pub const SCAN_JAILBREAK: u32 = 1 << 0;
pub const SCAN_HOOKING: u32 = 1 << 1;
pub const SCAN_DEBUGGER: u32 = 1 << 2;
pub const SCAN_SIMULATOR: u32 = 1 << 3;
pub const SCAN_INTEGRITY: u32 = 1 << 4;

fn json_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out
}

pub fn scan_json(flags: u32, executable_path: Option<&str>) -> String {
    let jailbreak = if flags & SCAN_JAILBREAK != 0 {
        detect_jailbreak()
    } else {
        crate::detect::DetectReport::default()
    };
    let hooking = if flags & SCAN_HOOKING != 0 {
        detect_hooking()
    } else {
        crate::detect::DetectReport::default()
    };
    let debugger = flags & SCAN_DEBUGGER != 0 && debugger_attached();
    let simulator = if flags & SCAN_SIMULATOR != 0 {
        detect_simulator()
    } else {
        crate::detect::DetectReport::default()
    };
    let signed = if flags & SCAN_INTEGRITY != 0 {
        executable_path.is_some_and(has_code_signature)
    } else {
        true
    };

    format!(
        "{{\"jailbreakBits\":{},\"jailbreakDetail\":\"{}\",\"hookingBits\":{},\"hookingDetail\":\"{}\",\"debuggerAttached\":{},\"simulatorBits\":{},\"simulatorDetail\":\"{}\",\"codeSignaturePresent\":{},\"nativeAvailable\":true}}",
        jailbreak.bits,
        json_escape(&jailbreak.detail_line()),
        hooking.bits,
        json_escape(&hooking.detail_line()),
        if debugger { "true" } else { "false" },
        simulator.bits,
        json_escape(&simulator.detail_line()),
        if signed { "true" } else { "false" },
    )
}

fn leak_c_string(value: String) -> *mut c_char {
    CString::new(value)
        .unwrap_or_else(|_| CString::new("{}").expect("empty json"))
        .into_raw()
}

/// # Safety
///
/// `executable_path` must be null or a valid NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn takya_ios_native_scan(
    flags: u32,
    executable_path: *const c_char,
) -> *mut c_char {
    let path = if executable_path.is_null() {
        None
    } else {
        unsafe { CStr::from_ptr(executable_path) }.to_str().ok()
    };
    leak_c_string(scan_json(flags, path))
}

#[unsafe(no_mangle)]
pub extern "C" fn takya_ios_debugger_attached() -> i32 {
    i32::from(debugger_attached())
}

#[unsafe(no_mangle)]
pub extern "C" fn takya_ios_deny_attach() -> i32 {
    match deny_attach() {
        Ok(()) => 0,
        Err(_) => -1,
    }
}

/// # Safety
///
/// `path` must be null or a valid NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn takya_ios_has_code_signature(path: *const c_char) -> i32 {
    if path.is_null() {
        return 0;
    }
    let Ok(text) = unsafe { CStr::from_ptr(path) }.to_str() else {
        return 0;
    };
    i32::from(has_code_signature(text))
}

/// # Safety
///
/// `ptr` must be null or a pointer previously returned by this crate.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn takya_ios_string_free(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    drop(unsafe { CString::from_raw(ptr) });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_flags_report_native_available() {
        let json = scan_json(0, None);
        assert!(json.contains("\"nativeAvailable\":true"));
        assert!(json.contains("\"jailbreakBits\":0"));
    }
}
