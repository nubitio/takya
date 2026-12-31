//! Compact, deterministic integrity manifest (`takya-integrity/v1`).

use serde::{Deserialize, Serialize};

use crate::error::{IntegrityError, Result};
use crate::hash::DexDigest;
use crate::policy::{IntegrityChecks, IntegrityPolicy};

/// Schema identifier embedded in APK/AAB assets.
pub const MANIFEST_SCHEMA_V1: &str = "takya-integrity/v1";

/// Manifest written to `assets/takya-integrity.json` (APK) or `base/assets/…` (AAB).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IntegrityManifest {
    pub schema: String,
    pub policy: IntegrityPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_cert_sha256: Option<String>,
    pub checks: IntegrityChecks,
    #[serde(
        default,
        skip_serializing_if = "crate::policy::TelemetryManifest::is_disabled"
    )]
    pub telemetry: crate::policy::TelemetryManifest,
    pub dex: Vec<DexDigest>,
}

impl IntegrityManifest {
    pub fn new(
        policy: IntegrityPolicy,
        expected_cert_sha256: Option<String>,
        checks: IntegrityChecks,
        dex: Vec<DexDigest>,
    ) -> Self {
        Self::with_telemetry(
            policy,
            expected_cert_sha256,
            checks,
            crate::policy::TelemetryManifest::default(),
            dex,
        )
    }

    pub fn with_telemetry(
        policy: IntegrityPolicy,
        expected_cert_sha256: Option<String>,
        checks: IntegrityChecks,
        telemetry: crate::policy::TelemetryManifest,
        dex: Vec<DexDigest>,
    ) -> Self {
        Self {
            schema: MANIFEST_SCHEMA_V1.into(),
            policy,
            expected_cert_sha256,
            checks,
            telemetry,
            dex,
        }
    }

    /// Compact JSON with a trailing newline. Field order follows the struct.
    pub fn to_compact_json(&self) -> Result<String> {
        let mut json = serde_json::to_string(self)?;
        json.push('\n');
        Ok(json)
    }

    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let manifest: Self = serde_json::from_slice(bytes)?;
        if manifest.schema != MANIFEST_SCHEMA_V1 {
            return Err(IntegrityError::msg(format!(
                "unsupported integrity schema '{}'; expected {MANIFEST_SCHEMA_V1}",
                manifest.schema
            )));
        }
        if manifest.dex.is_empty() {
            return Err(IntegrityError::msg(
                "integrity manifest does not list any DEX hashes",
            ));
        }
        Ok(manifest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::DexDigest;

    #[test]
    fn compact_json_is_deterministic_and_roundtrips() {
        let manifest = IntegrityManifest::new(
            IntegrityPolicy::ReportOnly,
            Some("aa".repeat(32)),
            IntegrityChecks::default(),
            vec![DexDigest {
                name: "classes.dex".into(),
                sha256: "bb".repeat(32),
                size: 12,
            }],
        );
        let json = manifest.to_compact_json().unwrap();
        assert!(json.contains("\"schema\":\"takya-integrity/v1\""));
        assert!(!json.contains('\n') || json.ends_with('\n'));
        let parsed = IntegrityManifest::parse(json.as_bytes()).unwrap();
        assert_eq!(parsed, manifest);
        assert_eq!(manifest.to_compact_json().unwrap(), json);
        assert!(json.contains("\"checkRoot\":false"));
        assert!(json.contains("\"checkHooking\":false"));
        assert!(json.contains("\"checkEmulator\":false"));
        assert!(json.contains("\"checkOverlay\":false"));
        assert!(json.contains("\"checkAccessibility\":false"));
        assert!(json.contains("\"checkScreenCapture\":false"));
        assert!(json.contains("\"checkAppClone\":false"));
        assert!(json.contains("\"checkDeveloperOptions\":false"));
        assert!(json.contains("\"checkVpn\":false"));
    }

    #[test]
    fn legacy_manifest_without_environment_checks_defaults_them_off() {
        let json = br#"{"schema":"takya-integrity/v1","policy":"report_only","checks":{"checkSignature":true,"checkDex":true,"checkDebug":true,"enableJni":true},"dex":[{"name":"classes.dex","sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","size":12}]}"#;
        let parsed = IntegrityManifest::parse(json).unwrap();
        assert!(parsed.checks.check_signature && parsed.checks.enable_jni);
        assert!(
            !parsed.checks.check_root
                && !parsed.checks.check_hooking
                && !parsed.checks.check_emulator
                && !parsed.checks.check_overlay
                && !parsed.checks.check_accessibility
                && !parsed.checks.check_screen_capture
                && !parsed.checks.check_app_clone
                && !parsed.checks.check_developer_options
                && !parsed.checks.check_vpn
        );
        assert!(parsed.checks.accessibility_allowlist.is_empty());
    }
}
