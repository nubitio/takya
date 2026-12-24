//! Structural verification of an embedded integrity manifest.

use std::path::Path;

use crate::apk_sig::apk_signing_cert_sha256;
use crate::cert::{constant_time_eq_hex, normalize_cert_sha256};
use crate::error::{IntegrityError, Result};
use crate::hash::{ArchiveKind, hash_dex_entries};
use crate::manifest::IntegrityManifest;
use crate::pin::{pin_findings, pinned_config};
use crate::ziprw::{find_entry, read_zip};

/// Outcome of comparing an archive against its embedded manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrityVerification {
    pub manifest_present: bool,
    pub dex_matches: bool,
    pub signature_matches: Option<bool>,
    pub findings: Vec<String>,
}

impl IntegrityVerification {
    pub fn is_valid(&self) -> bool {
        self.manifest_present
            && self.dex_matches
            && self.signature_matches.unwrap_or(true)
            && self.findings.is_empty()
    }
}

/// Verify DEX hashes (and optionally the APK signing certificate).
pub fn verify_archive_bytes(
    archive: &[u8],
    kind: ArchiveKind,
    expected_cert_sha256: Option<&str>,
) -> Result<IntegrityVerification> {
    let entries = read_zip(archive)?;
    let manifest_path = kind.manifest_entry();
    let Some(manifest_entry) = find_entry(&entries, manifest_path) else {
        return Ok(IntegrityVerification {
            manifest_present: false,
            dex_matches: false,
            signature_matches: None,
            findings: vec![format!("missing integrity manifest {manifest_path}")],
        });
    };
    let manifest = IntegrityManifest::parse(&manifest_entry.data)?;
    let named: Vec<(String, Vec<u8>)> = entries
        .iter()
        .map(|e| (e.name.clone(), e.data.clone()))
        .collect();
    let actual = hash_dex_entries(kind, &named)?;
    let mut findings = Vec::new();

    if actual.len() != manifest.dex.len() {
        findings.push(format!(
            "DEX count mismatch: manifest lists {}, archive contains {}",
            manifest.dex.len(),
            actual.len()
        ));
    }
    for expected in &manifest.dex {
        match actual.iter().find(|d| d.name == expected.name) {
            Some(found) if found.sha256 == expected.sha256 && found.size == expected.size => {}
            Some(found) => findings.push(format!(
                "DEX tamper detected for {}: expected {} ({} bytes), found {} ({} bytes)",
                expected.name, expected.sha256, expected.size, found.sha256, found.size
            )),
            None => findings.push(format!(
                "DEX {} listed in the manifest is missing from the archive",
                expected.name
            )),
        }
    }
    for found in &actual {
        if !manifest.dex.iter().any(|d| d.name == found.name) {
            findings.push(format!(
                "archive contains extra DEX {} that is not in the integrity manifest",
                found.name
            ));
        }
    }
    let dex_matches = findings.is_empty();

    let expected_cert = match expected_cert_sha256 {
        Some(value) => Some(normalize_cert_sha256(value)?),
        None => None,
    };
    let pin = pinned_config(kind, &entries);
    findings.extend(pin_findings(
        pin.as_ref(),
        &manifest,
        expected_cert.as_deref(),
    )?);
    let expected_cert =
        expected_cert.or_else(|| pin.as_ref().and_then(|p| p.cert_sha256).map(hex::encode));
    let mut signature_matches = None;
    if pin.as_ref().is_some_and(|p| p.check_signature)
        && let Some(expected) = expected_cert.as_deref()
        && kind == ArchiveKind::Apk
    {
        match apk_signing_cert_sha256(archive)? {
            Some(actual_cert) => {
                let matches = constant_time_eq_hex(&actual_cert, expected);
                signature_matches = Some(matches);
                if !matches {
                    findings.push(format!(
                        "APK signing certificate SHA-256 {actual_cert} does not match expected {expected}"
                    ));
                }
            }
            None => {
                // Protect runs before zipalign/apksigner. Unsigned archives still
                // get a DEX-hash check; certificate comparison waits until signing.
            }
        }
    }

    Ok(IntegrityVerification {
        manifest_present: true,
        dex_matches,
        signature_matches,
        findings,
    })
}

/// Verify a base APK plus optional split APKs (`splitSourceDirs`).
///
/// Play-delivered installs keep `classes*.dex` in the base APK and may place
/// feature DEX files in split APKs. Hashes are matched by digest so two splits
/// that both contain `classes.dex` still verify.
pub fn verify_split_apks(
    base_apk: &[u8],
    split_apks: &[&[u8]],
    expected_cert_sha256: Option<&str>,
) -> Result<IntegrityVerification> {
    if split_apks.is_empty() {
        return verify_archive_bytes(base_apk, ArchiveKind::Apk, expected_cert_sha256);
    }
    let entries = read_zip(base_apk)?;
    let Some(manifest_entry) = find_entry(&entries, ArchiveKind::Apk.manifest_entry()) else {
        return Ok(IntegrityVerification {
            manifest_present: false,
            dex_matches: false,
            signature_matches: None,
            findings: vec!["missing integrity manifest assets/takya-integrity.json".into()],
        });
    };
    let manifest = IntegrityManifest::parse(&manifest_entry.data)?;
    let mut actual = Vec::new();
    let base_named: Vec<(String, Vec<u8>)> = entries
        .iter()
        .map(|e| (e.name.clone(), e.data.clone()))
        .collect();
    if let Ok(hashes) = hash_dex_entries(ArchiveKind::Apk, &base_named) {
        actual.extend(hashes);
    }
    let mut findings = Vec::new();
    let mut signature_matches = None;
    let expected_cert = match expected_cert_sha256 {
        Some(value) => Some(normalize_cert_sha256(value)?),
        None => None,
    };
    let mut pin = pinned_config(ArchiveKind::Apk, &entries);

    let mut archives = vec![base_apk];
    archives.extend(split_apks.iter().copied());
    for (i, split) in split_apks.iter().enumerate() {
        let split_entries = read_zip(split)?;
        if pin.is_none() {
            pin = pinned_config(ArchiveKind::Apk, &split_entries);
        }
        let named: Vec<(String, Vec<u8>)> = split_entries
            .iter()
            .map(|e| (e.name.clone(), e.data.clone()))
            .collect();
        if let Ok(hashes) = hash_dex_entries(ArchiveKind::Apk, &named) {
            actual.extend(hashes);
        }
        let _ = i;
    }
    let pinned_cert = pin.as_ref().and_then(|p| p.cert_sha256).map(hex::encode);
    if pin.as_ref().is_some_and(|p| p.check_signature)
        && let Some(expected) = expected_cert.as_deref().or(pinned_cert.as_deref())
    {
        let mut all_match = true;
        let mut saw_cert = false;
        for archive in archives {
            if let Some(cert) = apk_signing_cert_sha256(archive)? {
                saw_cert = true;
                if !constant_time_eq_hex(&cert, expected) {
                    all_match = false;
                    findings.push(format!(
                        "APK signing certificate SHA-256 {cert} does not match expected {expected}"
                    ));
                }
            }
        }
        if saw_cert {
            signature_matches = Some(all_match);
        }
    }

    for expected in &manifest.dex {
        if !actual.iter().any(|d| d.sha256 == expected.sha256) {
            findings.push(format!(
                "DEX {} listed in the manifest is missing from the base APK and splitSourceDirs",
                expected.name
            ));
        }
    }
    for found in &actual {
        if !manifest.dex.iter().any(|d| d.sha256 == found.sha256) {
            findings.push(format!(
                "installed splits contain extra DEX {} that is not in the integrity manifest",
                found.name
            ));
        }
    }
    let dex_matches = !findings
        .iter()
        .any(|f| f.contains("DEX") || f.contains("splits contain extra"));
    findings.extend(pin_findings(
        pin.as_ref(),
        &manifest,
        expected_cert.as_deref(),
    )?);
    Ok(IntegrityVerification {
        manifest_present: true,
        dex_matches,
        signature_matches,
        findings,
    })
}

/// Verify an APK or AAB on disk.
pub fn verify_archive_file(
    path: &Path,
    expected_cert_sha256: Option<&str>,
) -> Result<IntegrityVerification> {
    let kind = ArchiveKind::from_path(path).ok_or_else(|| {
        IntegrityError::msg(format!(
            "integrity verification requires an .apk or .aab: {}",
            path.display()
        ))
    })?;
    let bytes = std::fs::read(path)?;
    verify_archive_bytes(&bytes, kind, expected_cert_sha256)
}
