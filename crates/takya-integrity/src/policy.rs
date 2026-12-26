use serde::{Deserialize, Serialize};

use crate::error::{IntegrityError, Result};

/// Runtime reaction when an integrity check fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum IntegrityPolicy {
    /// Record findings and continue. Default for production telemetry.
    #[default]
    ReportOnly,
    /// Invoke the host callback with [`crate::IntegrityManifest`] findings.
    Callback,
    /// Abort the process after recording findings.
    FailFast,
}

impl IntegrityPolicy {
    /// Canonical JSON / config token.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReportOnly => "report_only",
            Self::Callback => "callback",
            Self::FailFast => "fail_fast",
        }
    }

    /// Parse config / CLI values (`report_only`, `ReportOnly`, `REPORT_ONLY`, …).
    pub fn parse(value: &str) -> Result<Self> {
        let normalized = value.trim().to_ascii_lowercase().replace(['-', ' '], "_");
        match normalized.as_str() {
            "report_only" | "reportonly" => Ok(Self::ReportOnly),
            "callback" => Ok(Self::Callback),
            "fail_fast" | "failfast" => Ok(Self::FailFast),
            other => Err(IntegrityError::msg(format!(
                "unknown integrity policy '{other}'; expected report_only, callback or fail_fast"
            ))),
        }
    }
}

/// Granular integrity checks written into the embedded manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IntegrityChecks {
    #[serde(default = "default_true")]
    pub check_signature: bool,
    #[serde(default = "default_true")]
    pub check_dex: bool,
    #[serde(default = "default_true")]
    pub check_debug: bool,
    #[serde(default = "default_true")]
    pub enable_jni: bool,
    /// Opt-in root / Magisk / KernelSU heuristics. Default `false` so existing
    /// manifests stay valid and production apps are not flagged by accident.
    #[serde(default)]
    pub check_root: bool,
    /// Opt-in Frida / Zygisk / LSPosed / Xposed / Substrate / tracer heuristics.
    #[serde(default)]
    pub check_hooking: bool,
    /// Opt-in Android emulator heuristics.
    #[serde(default)]
    pub check_emulator: bool,
}

fn default_true() -> bool {
    true
}

impl Default for IntegrityChecks {
    fn default() -> Self {
        Self {
            check_signature: true,
            check_dex: true,
            check_debug: true,
            enable_jni: true,
            check_root: false,
            check_hooking: false,
            check_emulator: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_policy_aliases() {
        assert_eq!(
            IntegrityPolicy::parse("REPORT_ONLY").unwrap(),
            IntegrityPolicy::ReportOnly
        );
        assert_eq!(
            IntegrityPolicy::parse("FailFast").unwrap(),
            IntegrityPolicy::FailFast
        );
        assert_eq!(
            IntegrityPolicy::parse("callback").unwrap(),
            IntegrityPolicy::Callback
        );
        assert!(IntegrityPolicy::parse("drop-tables").is_err());
    }

    #[test]
    fn missing_environment_checks_default_off() {
        let checks: IntegrityChecks = serde_json::from_str(
            r#"{"checkSignature":true,"checkDex":true,"checkDebug":false,"enableJni":true}"#,
        )
        .unwrap();
        assert!(checks.check_signature && checks.check_dex && checks.enable_jni);
        assert!(!checks.check_debug);
        assert!(!checks.check_root && !checks.check_hooking && !checks.check_emulator);

        let enabled: IntegrityChecks = serde_json::from_str(
            r#"{"checkSignature":true,"checkDex":true,"checkDebug":true,"enableJni":true,"checkRoot":true,"checkHooking":true,"checkEmulator":true}"#,
        )
        .unwrap();
        assert!(enabled.check_root && enabled.check_hooking && enabled.check_emulator);
    }
}
