//! Embed an integrity manifest after string-encryption and resource passes.

use std::fs;
use std::path::Path;

use crate::cert::normalize_cert_sha256;
use crate::error::{IntegrityError, Result};
use crate::hash::{ArchiveKind, hash_dex_entries};
use crate::malware_list::{BUNDLED_MALWARE_LIST, bundled_malware_entry_count};
use crate::manifest::IntegrityManifest;
use crate::pin::{pin_config, pin_entries, pin_head};
use crate::policy::{IntegrityChecks, IntegrityPolicy, TelemetryManifest};
use crate::verify::verify_archive_bytes;
use crate::ziprw::{find_entry, read_zip, write_zip_with_entries, write_zip_with_entry};

/// Inputs for the Stage 5 integrity pass.
#[derive(Debug, Clone)]
pub struct IntegrityOptions {
    pub policy: IntegrityPolicy,
    pub expected_cert_sha256: Option<String>,
    pub checks: IntegrityChecks,
    pub telemetry: TelemetryManifest,
}

impl Default for IntegrityOptions {
    fn default() -> Self {
        Self {
            policy: IntegrityPolicy::ReportOnly,
            expected_cert_sha256: None,
            checks: IntegrityChecks::default(),
            telemetry: TelemetryManifest::default(),
        }
    }
}

/// Auditable counters written into `takya-report.json`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct IntegrityReport {
    pub enabled: bool,
    pub policy: String,
    pub expected_cert_sha256: Option<String>,
    pub dex_count: u64,
    pub dex: Vec<crate::hash::DexDigest>,
    pub checks: IntegrityChecks,
    pub telemetry: TelemetryManifest,
    pub manifest_path: String,
    pub warnings: Vec<String>,
}

/// The certificate `options` expects, normalized.
fn expected_cert(options: &IntegrityOptions) -> Result<Option<String>> {
    let expected = match options.expected_cert_sha256.as_deref() {
        Some(value) if !value.trim().is_empty() => Some(normalize_cert_sha256(value)?),
        _ => None,
    };
    if options.checks.check_signature && expected.is_none() {
        return Err(IntegrityError::msg(
            "integrity.checkSignature=true requires expectedCertSha256 (Play App Signing or local keystore SHA-256)",
        ));
    }
    Ok(expected)
}

/// The first bytes of the pin that [`protect_integrity_bytes`] installs for `options`:
/// `TKI1 | policy | flags | cert`. The probes of `distributedIntegrity` carry bytes of it, so
/// the DEX passes ask for it before the pin exists.
pub fn pinned_head(options: &IntegrityOptions) -> Result<[u8; takya_passes::PIN_HEAD_LEN]> {
    let expected = expected_cert(options)?;
    let pin = pin_config(
        options.policy,
        &options.checks,
        &options.telemetry,
        expected.as_deref(),
    )?;
    Ok(pin_head(&pin))
}

/// Hash final DEX files, embed the manifest and re-verify the archive.
pub fn protect_integrity_bytes(
    archive: &[u8],
    kind: ArchiveKind,
    options: &IntegrityOptions,
) -> Result<(Vec<u8>, IntegrityReport)> {
    let expected = expected_cert(options)?;

    let mut entries = read_zip(archive)?;
    if options.telemetry.enabled {
        let endpoint = options.telemetry.endpoint.as_deref().unwrap_or("").trim();
        if endpoint.is_empty() {
            return Err(IntegrityError::msg(
                "telemetry.enabled=true requires telemetry.endpoint (HTTPS URL owned by the app developer)",
            ));
        }
        if !endpoint.starts_with("https://") {
            return Err(IntegrityError::msg(
                "telemetry.endpoint must be an https:// URL; cleartext HTTP is rejected",
            ));
        }
    }

    let pin = pin_config(
        options.policy,
        &options.checks,
        &options.telemetry,
        expected.as_deref(),
    )?;
    pin_entries(kind, &mut entries, &pin)?;
    let named: Vec<(String, Vec<u8>)> = entries
        .iter()
        .map(|e| (e.name.clone(), e.data.clone()))
        .collect();
    let dex = hash_dex_entries(kind, &named)?;
    let manifest = IntegrityManifest::with_telemetry(
        options.policy,
        expected.clone(),
        options.checks.clone(),
        options.telemetry.clone(),
        dex.clone(),
    );
    let json = manifest.to_compact_json()?;
    let manifest_path = kind.manifest_entry().to_string();
    let malware_path = kind.malware_list_entry().to_string();
    let rewritten = if options.checks.check_malware {
        write_zip_with_entries(
            &entries,
            &[
                (&manifest_path, json.as_bytes()),
                (&malware_path, BUNDLED_MALWARE_LIST.as_bytes()),
            ],
        )?
    } else {
        write_zip_with_entry(&entries, &manifest_path, json.as_bytes())?
    };

    let verification = verify_archive_bytes(&rewritten, kind, expected.as_deref())?;
    if !verification.dex_matches {
        return Err(IntegrityError::msg(
            "integrity manifest DEX hashes do not match the rewritten archive",
        ));
    }

    let mut warnings = honest_warnings(kind, options, expected.as_deref());
    if find_entry(&entries, &manifest_path).is_some() {
        warnings.push(format!(
            "replaced existing {manifest_path} with a freshly hashed manifest"
        ));
    }

    let report = IntegrityReport {
        enabled: true,
        policy: options.policy.as_str().into(),
        expected_cert_sha256: expected,
        dex_count: dex.len() as u64,
        dex,
        checks: options.checks.clone(),
        telemetry: options.telemetry.clone(),
        manifest_path,
        warnings,
    };
    Ok((rewritten, report))
}

/// File-level wrapper around [`protect_integrity_bytes`].
pub fn protect_integrity_file(
    input: &Path,
    output: &Path,
    kind: ArchiveKind,
    options: &IntegrityOptions,
) -> Result<IntegrityReport> {
    let bytes = fs::read(input)?;
    let (rewritten, report) = protect_integrity_bytes(&bytes, kind, options)?;
    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(output, rewritten)?;
    Ok(report)
}

fn honest_warnings(
    kind: ArchiveKind,
    options: &IntegrityOptions,
    expected: Option<&str>,
) -> Vec<String> {
    let mut warnings = Vec::new();
    warnings.push(
        "Client-side integrity can be patched on a rooted or instrumented device. Takya does not replace Play Integrity API or server-side checks."
            .into(),
    );
    if options.checks.check_signature {
        warnings.push(
            "With Google Play App Signing, expectedCertSha256 must be the App Signing Key certificate, not the upload keystore used in CI."
                .into(),
        );
    } else {
        warnings
            .push("checkSignature=false; certificate pinning is disabled, so a repackaged app can regenerate the DEX hashes and pass.".into());
    }
    if expected.is_none() {
        warnings.push(
            "expectedCertSha256 is unset; runtime signature comparison will be skipped.".into(),
        );
    }
    if kind == ArchiveKind::Aab {
        warnings.push(
            "Play re-packages AAB splits. Runtime DEX hashing covers the installed base APK (sourceDir classes*.dex), not every Play-generated split."
                .into(),
        );
    }
    if options.checks.enable_jni {
        warnings.push(
            "enableJni=true: native TracerPid/maps checks run only when libtakya_runtime_jni.so is packaged for the device ABI; otherwise the runtime records nativeAvailable=false."
                .into(),
        );
    }
    if options.checks.check_root || options.checks.check_hooking || options.checks.check_emulator {
        warnings.push(
            "checkRoot/checkHooking/checkEmulator are client-side heuristics. They raise the cost of casual analysis and can false-positive on custom ROMs, corporate emulators, GLib thread names (gmain/gdbus) and userdebug builds. They do not replace Play Integrity."
                .into(),
        );
    }
    if options.checks.check_overlay
        || options.checks.check_accessibility
        || options.checks.check_screen_capture
        || options.checks.check_app_clone
        || options.checks.check_developer_options
        || options.checks.check_vpn
    {
        warnings.push(
            "On-screen malware checks (overlay, accessibility, screen capture, app clone, developer options, VPN) are client-side heuristics aimed at fintech abuse. They can false-positive on TalkBack-like tools that are not allowlisted, work-profile displays, corporate VPNs and developer devices. QUERY_ALL_PACKAGES is not required. They do not replace Play Integrity."
                .into(),
        );
    }
    if options.telemetry.enabled {
        warnings.push(
            "telemetry.enabled=true: threat events are sent only to the pinned HTTPS endpoint. A compromised device can suppress reports; absence of events is itself a signal. Takya does not operate a collector."
                .into(),
        );
    }
    if options.checks.check_root_hiding || options.checks.check_malware {
        warnings.push(
            "checkRootHiding/checkMalware are client-side heuristics. Hidden Magisk/Zygisk/Shamiko and sideloaded bankers can evade them. QUERY_ALL_PACKAGES stays off by default. Package names are personal data: telemetry must send hashed matches, not the full installed-package list. They do not replace Key Attestation or Play Integrity."
                .into(),
        );
    }
    if options.checks.check_malware {
        warnings.push(format!(
            "checkMalware=true embeds the curated list ({} entries) and pins its SHA-256. A remote malwareListUrl must be HTTPS.",
            bundled_malware_entry_count()
        ));
    }
    warnings
}
