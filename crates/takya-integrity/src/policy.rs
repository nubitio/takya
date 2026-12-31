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
    /// Opt-in overlay / tapjacking heuristics and last obscured-touch signal.
    #[serde(default)]
    pub check_overlay: bool,
    /// Opt-in untrusted accessibility-service heuristics.
    #[serde(default)]
    pub check_accessibility: bool,
    /// Opt-in screen-capture / secondary-display heuristics.
    #[serde(default)]
    pub check_screen_capture: bool,
    /// Opt-in app-clone / virtual-space heuristics.
    #[serde(default)]
    pub check_app_clone: bool,
    /// Opt-in developer-options / ADB heuristics (low severity).
    #[serde(default)]
    pub check_developer_options: bool,
    /// Opt-in active-VPN heuristic (low severity).
    #[serde(default)]
    pub check_vpn: bool,
    /// Extra accessibility packages treated as legitimate. Default empty;
    /// the runtime still allows TalkBack, Switch Access and other built-ins.
    #[serde(default)]
    pub accessibility_allowlist: Vec<String>,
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
            check_overlay: false,
            check_accessibility: false,
            check_screen_capture: false,
            check_app_clone: false,
            check_developer_options: false,
            check_vpn: false,
            accessibility_allowlist: Vec::new(),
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
        assert!(
            !checks.check_overlay
                && !checks.check_accessibility
                && !checks.check_screen_capture
                && !checks.check_app_clone
                && !checks.check_developer_options
                && !checks.check_vpn
        );
        assert!(checks.accessibility_allowlist.is_empty());

        let enabled: IntegrityChecks = serde_json::from_str(
            r#"{"checkSignature":true,"checkDex":true,"checkDebug":true,"enableJni":true,"checkRoot":true,"checkHooking":true,"checkEmulator":true}"#,
        )
        .unwrap();
        assert!(enabled.check_root && enabled.check_hooking && enabled.check_emulator);
        assert!(!enabled.check_overlay && !enabled.check_vpn);

        let screen: IntegrityChecks = serde_json::from_str(
            r#"{"checkOverlay":true,"checkAccessibility":true,"checkScreenCapture":true,"checkAppClone":true,"checkDeveloperOptions":true,"checkVpn":true,"accessibilityAllowlist":["com.example.reader"]}"#,
        )
        .unwrap();
        assert!(
            screen.check_overlay
                && screen.check_accessibility
                && screen.check_screen_capture
                && screen.check_app_clone
                && screen.check_developer_options
                && screen.check_vpn
        );
        assert_eq!(screen.accessibility_allowlist, vec!["com.example.reader"]);
    }
}
