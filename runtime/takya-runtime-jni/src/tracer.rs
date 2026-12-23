//! Parse `TracerPid` from `/proc/self/status`.

/// Extract `TracerPid` from a `/proc/*/status` buffer. Returns `None` if absent.
pub fn parse_tracer_pid(status: &str) -> Option<i32> {
    for line in status.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("TracerPid:") else {
            continue;
        };
        let value = rest.trim();
        if value.is_empty() {
            return None;
        }
        return value.parse::<i32>().ok();
    }
    None
}

/// Read `/proc/self/status` and return `TracerPid`, or `-1` if unavailable.
pub fn read_self_tracer_pid() -> i32 {
    match std::fs::read_to_string("/proc/self/status") {
        Ok(status) => parse_tracer_pid(&status).unwrap_or(-1),
        Err(_) => -1,
    }
}

/// `true` when a tracer is attached (`TracerPid > 0`).
pub fn is_being_traced() -> bool {
    read_self_tracer_pid() > 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tracer_pid_line() {
        let status = "Name:\ttakya\nTracerPid:\t0\nUid:\t1000\n";
        assert_eq!(parse_tracer_pid(status), Some(0));
        let traced = "Name:\tapp\nTracerPid:  42\n";
        assert_eq!(parse_tracer_pid(traced), Some(42));
        assert_eq!(parse_tracer_pid("Name:\tapp\n"), None);
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn reads_real_proc_self_status_on_linux() {
        let pid = read_self_tracer_pid();
        assert!(
            pid >= 0,
            "expected TracerPid from /proc/self/status, got {pid}"
        );
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        assert_eq!(parse_tracer_pid(&status), Some(pid));
    }
}
