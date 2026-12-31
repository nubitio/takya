//! Google Key Attestation revocation list (`https://android.googleapis.com/attestation/status`).
//!
//! The verifier is I/O-free: the caller fetches and supplies the JSON or a parsed list.

use std::collections::BTreeMap;

use serde::Deserialize;

use crate::error::{AttestationError, Result};

/// Status of a revoked or suspended attestation certificate serial.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RevocationStatus {
    Revoked,
    Suspended,
}

/// One entry from Google's attestation status JSON.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct RevocationEntry {
    pub status: RevocationStatus,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub expires: Option<String>,
    #[serde(default)]
    pub comment: Option<String>,
}

/// Parsed revocation list keyed by lowercase hex serial without leading zeros.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RevocationList {
    pub entries: BTreeMap<String, RevocationEntry>,
}

/// How a backend should behave when the revocation list cannot be refreshed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RevocationFailureMode {
    /// Reject attestation when the list is missing or stale.
    #[default]
    FailClosed,
    /// Continue without a list and record a finding. Unsafe for production fintech.
    FailOpen,
}

/// Cache metadata for Google's attestation status document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevocationCacheMeta {
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub fetched_at: u64,
    pub max_age_secs: u64,
}

impl RevocationCacheMeta {
    /// Google currently publishes `Cache-Control: public, max-age=86400`.
    pub const DEFAULT_MAX_AGE_SECS: u64 = 86_400;

    pub fn is_fresh(&self, now: u64) -> bool {
        now.saturating_sub(self.fetched_at) < self.max_age_secs
    }
}

/// Parse `max-age` from a `Cache-Control` header. Unknown directives are ignored.
pub fn cache_control_max_age(header: &str) -> Option<u64> {
    for part in header.split(',') {
        let part = part.trim();
        if let Some(value) = part.strip_prefix("max-age=") {
            return value.trim().parse().ok();
        }
        if let Some(value) = part.strip_prefix("max-age =") {
            return value.trim().parse().ok();
        }
    }
    None
}

#[derive(Deserialize)]
struct RawRevocationList {
    entries: BTreeMap<String, RevocationEntry>,
}

impl RevocationList {
    /// Empty list: nothing is revoked.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Parse Google's `{"entries": {"<serial_hex_lower>": {"status": ...}}}` format.
    pub fn parse_json(json: &str) -> Result<Self> {
        let raw: RawRevocationList = serde_json::from_str(json)?;
        let mut entries = BTreeMap::new();
        for (serial, entry) in raw.entries {
            entries.insert(normalize_serial_hex(&serial)?, entry);
        }
        Ok(Self { entries })
    }

    /// Look up a certificate serial (raw big-endian INTEGER bytes).
    pub fn lookup(&self, serial_bytes: &[u8]) -> Option<&RevocationEntry> {
        self.entries.get(&serial_bytes_to_hex(serial_bytes))
    }
}

/// Convert an X.509 serial INTEGER to Google's lowercase hex form.
pub fn serial_bytes_to_hex(serial_bytes: &[u8]) -> String {
    let mut hex = hex::encode(serial_bytes);
    while hex.starts_with('0') && hex.len() > 1 {
        hex.remove(0);
    }
    hex
}

fn normalize_serial_hex(serial: &str) -> Result<String> {
    let trimmed = serial.trim().trim_start_matches("0x").to_ascii_lowercase();
    if trimmed.is_empty() || !trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(AttestationError::msg(format!(
            "revocation serial '{serial}' is not hexadecimal"
        )));
    }
    let mut hex = trimmed;
    while hex.starts_with('0') && hex.len() > 1 {
        hex.remove(0);
    }
    Ok(hex)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_google_status_format() {
        let json = r#"{
          "entries": {
            "2c8cdddfd5e03bfc": {
              "status": "REVOKED",
              "reason": "KEY_COMPROMISE"
            },
            "c8966fcb2fbb0d7a": {
              "status": "SUSPENDED",
              "reason": "SOFTWARE_FLAW"
            }
          }
        }"#;
        let list = RevocationList::parse_json(json).unwrap();
        let revoked = list
            .lookup(&hex::decode("2c8cdddfd5e03bfc").unwrap())
            .unwrap();
        assert_eq!(revoked.status, RevocationStatus::Revoked);
        let suspended = list
            .lookup(&hex::decode("00c8966fcb2fbb0d7a").unwrap())
            .unwrap();
        assert_eq!(suspended.status, RevocationStatus::Suspended);
        assert!(list.lookup(&[0x01, 0x02]).is_none());
    }

    #[test]
    fn cache_control_max_age_parses_google_header() {
        assert_eq!(cache_control_max_age("public, max-age=86400"), Some(86_400));
        let meta = RevocationCacheMeta {
            etag: Some("\"abc\"".into()),
            last_modified: None,
            fetched_at: 1_000,
            max_age_secs: 60,
        };
        assert!(meta.is_fresh(1_059));
        assert!(!meta.is_fresh(1_060));
    }
}
