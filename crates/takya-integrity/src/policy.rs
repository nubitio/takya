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
    pub check_signature: bool,
    pub check_dex: bool,
    pub check_debug: bool,
    pub enable_jni: bool,
}

impl Default for IntegrityChecks {
    fn default() -> Self {
        Self {
            check_signature: true,
            check_dex: true,
            check_debug: true,
            enable_jni: true,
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
}
