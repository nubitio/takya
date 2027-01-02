use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{MappingError, Result};

/// Auditable summary written to `takya-report.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TakyaReport {
    pub schema: String,
    pub stage: String,
    pub strings_analyzed: u64,
    pub strings_encrypted: u64,
    pub strings_excluded: u64,
    pub excluded_by_reason: BTreeMap<String, u64>,
    pub warnings: Vec<ReportWarning>,
    pub dex_before: Vec<DexStats>,
    pub dex_after: Vec<DexStats>,
    #[serde(default)]
    pub resources: ResourceStats,
    #[serde(default)]
    pub integrity: IntegrityStats,
    #[serde(default)]
    pub methods_flattened: u64,
    #[serde(default)]
    pub static_strings_encrypted: u64,
    #[serde(default)]
    pub integrity_probes_injected: u64,
    /// Of the injected probes, those that carry the byte they expect.
    #[serde(default)]
    pub integrity_probes_pinned: u64,
    #[serde(default)]
    pub integrity_probes_skipped: u64,
    #[serde(default)]
    pub assets_encrypted: u64,
    #[serde(default)]
    pub assets_skipped: u64,
    #[serde(default)]
    pub methods_virtualized: u64,
    #[serde(default)]
    pub methods_arithmetic_obfuscated: u64,
    #[serde(default)]
    pub calls_hidden: u64,
    #[serde(default)]
    pub classes_encrypted: u64,
    /// Encrypted class payload (`TKC1`). Not serialized: the CLI writes it as an asset.
    #[serde(skip)]
    pub class_encryption_payload: Vec<u8>,
    /// Seed-derived runtime names. Private mapping; never embed this in the APK.
    #[serde(default)]
    pub polymorphism: PolymorphismStats,
    pub notes: Vec<String>,
}

/// Per-build synthetic names recorded only in the private report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PolymorphismStats {
    pub seed_source: String,
    pub decoder_class: String,
    pub decoder_method: String,
    pub vault_class: String,
    pub vault_field_key: String,
    pub vault_field_payload: String,
    pub vault_field_nonce: String,
    pub vault_field_bind: String,
    pub vault_field_mode: String,
    pub vault_shards: u64,
}

/// Resource-obfuscation counters written by Stage 4.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ResourceStats {
    pub format: String,
    pub dry_run: bool,
    pub analyzed: u64,
    pub entries_obfuscated: u64,
    pub paths_renamed: u64,
    pub excluded: u64,
    pub excluded_by_reason: BTreeMap<String, u64>,
    pub warnings: Vec<String>,
}

/// One DEX digest recorded by the Stage 5 integrity pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct IntegrityDexHash {
    pub name: String,
    pub sha256: String,
    pub size: u64,
}

/// Runtime-integrity counters written by Stage 5.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct IntegrityStats {
    pub enabled: bool,
    pub policy: String,
    pub expected_cert_sha256: Option<String>,
    pub dex_count: u64,
    pub dex: Vec<IntegrityDexHash>,
    pub check_signature: bool,
    pub check_dex: bool,
    pub check_debug: bool,
    pub enable_jni: bool,
    #[serde(default)]
    pub check_root: bool,
    #[serde(default)]
    pub check_hooking: bool,
    #[serde(default)]
    pub check_emulator: bool,
    #[serde(default)]
    pub check_overlay: bool,
    #[serde(default)]
    pub check_accessibility: bool,
    #[serde(default)]
    pub check_screen_capture: bool,
    #[serde(default)]
    pub check_app_clone: bool,
    #[serde(default)]
    pub check_developer_options: bool,
    #[serde(default)]
    pub check_vpn: bool,
    #[serde(default)]
    pub check_root_hiding: bool,
    #[serde(default)]
    pub check_malware: bool,
    #[serde(default)]
    pub malware_list_entries: u64,
    #[serde(default)]
    pub telemetry_enabled: bool,
    #[serde(default)]
    pub telemetry_endpoint: Option<String>,
    pub manifest_path: String,
    pub warnings: Vec<String>,
}

/// Heuristic or operational warning recorded during protection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportWarning {
    pub category: String,
    pub message: String,
    pub class: Option<String>,
    pub method: Option<String>,
}

/// DEX table sizes captured before or after a pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DexStats {
    pub name: String,
    pub strings: u64,
    pub types: u64,
    pub protos: u64,
    pub fields: u64,
    pub methods: u64,
    pub classes: u64,
    pub file_size: u64,
}

impl TakyaReport {
    pub fn new() -> Self {
        Self {
            schema: "takya-report/v1".into(),
            stage: "2-string-encryption".into(),
            strings_analyzed: 0,
            strings_encrypted: 0,
            strings_excluded: 0,
            excluded_by_reason: BTreeMap::new(),
            warnings: Vec::new(),
            dex_before: Vec::new(),
            dex_after: Vec::new(),
            resources: ResourceStats::default(),
            integrity: IntegrityStats::default(),
            methods_flattened: 0,
            static_strings_encrypted: 0,
            integrity_probes_injected: 0,
            integrity_probes_pinned: 0,
            integrity_probes_skipped: 0,
            assets_encrypted: 0,
            assets_skipped: 0,
            methods_virtualized: 0,
            methods_arithmetic_obfuscated: 0,
            calls_hidden: 0,
            classes_encrypted: 0,
            class_encryption_payload: Vec::new(),
            polymorphism: PolymorphismStats::default(),
            notes: Vec::new(),
        }
    }

    pub fn exclude(&mut self, reason: &str) {
        self.strings_excluded += 1;
        *self
            .excluded_by_reason
            .entry(reason.to_string())
            .or_insert(0) += 1;
    }

    pub fn warn(
        &mut self,
        category: &str,
        message: impl Into<String>,
        class: Option<String>,
        method: Option<String>,
    ) {
        let warning = ReportWarning {
            category: category.into(),
            message: message.into(),
            class,
            method,
        };
        // The same finding at ten call sites of one method is one thing to read.
        if !self.warnings.contains(&warning) {
            self.warnings.push(warning);
        }
    }
}

impl Default for TakyaReport {
    fn default() -> Self {
        Self::new()
    }
}

/// Serialize a report as pretty JSON.
pub fn write_report(path: &Path, report: &TakyaReport) -> Result<()> {
    let json =
        serde_json::to_string_pretty(report).map_err(|e| MappingError::Report(e.to_string()))?;
    fs::write(path, json).map_err(|e| MappingError::Report(e.to_string()))?;
    Ok(())
}

/// Parse a previously written report.
pub fn read_report(path: &Path) -> Result<TakyaReport> {
    let text = fs::read_to_string(path).map_err(|e| MappingError::Report(e.to_string()))?;
    serde_json::from_str(&text).map_err(|e| MappingError::Report(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_warning_is_kept_once() {
        let mut report = TakyaReport::new();
        for _ in 0..3 {
            report.warn(
                "reflection",
                "wrapper keeps literals",
                Some("a.B".into()),
                None,
            );
        }
        report.warn(
            "reflection",
            "wrapper keeps literals",
            Some("a.C".into()),
            None,
        );
        report.warn("jni", "wrapper keeps literals", Some("a.B".into()), None);
        assert_eq!(report.warnings.len(), 3);
    }
}
