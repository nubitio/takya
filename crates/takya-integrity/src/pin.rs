//! Build-side handling of the settings pinned in the DEX.

use takya_dex::{DexFile, parse_container, verify_container, write_container};
use takya_passes::{
    PIN_CLASS, PIN_HEAD_LEN, PinConfig, TelemetryPin, install_pin, probes_contradicting, read_pin,
};

use crate::cert::decode_sha256_hex;
use crate::error::{IntegrityError, Result};
use crate::hash::{ArchiveKind, is_archive_dex};
use crate::manifest::IntegrityManifest;
use crate::policy::{IntegrityChecks, IntegrityPolicy, TelemetryManifest};
use crate::ziprw::ZipEntry;

fn policy_code(policy: IntegrityPolicy) -> u8 {
    match policy {
        IntegrityPolicy::ReportOnly => 0,
        IntegrityPolicy::Callback => 1,
        IntegrityPolicy::FailFast => 2,
    }
}

pub(crate) fn pin_config(
    policy: IntegrityPolicy,
    checks: &IntegrityChecks,
    telemetry: &TelemetryManifest,
    expected_cert_sha256: Option<&str>,
) -> Result<PinConfig> {
    Ok(PinConfig {
        policy: policy_code(policy),
        check_signature: checks.check_signature,
        check_dex: checks.check_dex,
        check_debug: checks.check_debug,
        enable_jni: checks.enable_jni,
        check_root: checks.check_root,
        check_hooking: checks.check_hooking,
        check_emulator: checks.check_emulator,
        check_overlay: checks.check_overlay,
        check_accessibility: checks.check_accessibility,
        check_screen_capture: checks.check_screen_capture,
        check_app_clone: checks.check_app_clone,
        check_developer_options: checks.check_developer_options,
        check_vpn: checks.check_vpn,
        check_root_hiding: checks.check_root_hiding,
        check_malware: checks.check_malware,
        accessibility_allowlist: checks.accessibility_allowlist.clone(),
        cert_sha256: expected_cert_sha256.map(decode_sha256_hex).transpose()?,
        root_hiding_threshold: if checks.check_root_hiding || checks.check_malware {
            if checks.root_hiding_threshold == 0 {
                takya_passes::DEFAULT_ROOT_HIDING_THRESHOLD
            } else {
                checks.root_hiding_threshold
            }
        } else {
            0
        },
        malware_list_sha256: if checks.check_malware {
            crate::malware_list::bundled_malware_list_sha256()
        } else {
            [0u8; 32]
        },
        malware_list_url: checks.malware_list_url.clone().unwrap_or_default(),
        malware_allowlist: checks.malware_allowlist.clone(),
        telemetry: TelemetryPin {
            enabled: telemetry.enabled,
            include_device_model: telemetry.include_device_model,
            attest_signing_key: telemetry.attest_signing_key,
            sampling_percent: telemetry.sampling,
            batch_size: telemetry.batch_size,
            max_queue: telemetry.max_queue,
            endpoint: telemetry.endpoint.clone().unwrap_or_default(),
        },
    })
}

fn parse_dex(entry: &ZipEntry) -> Result<Vec<DexFile>> {
    parse_container(&entry.data)
        .map_err(|e| IntegrityError::msg(format!("cannot parse {}: {e}", entry.name)))
}

/// `TKI1 | policy | flags | cert`: the bytes of the pin that integrity probes may expect.
pub(crate) fn pin_head(config: &PinConfig) -> [u8; PIN_HEAD_LEN] {
    let mut head = [0u8; PIN_HEAD_LEN];
    head.copy_from_slice(&config.encode()[..PIN_HEAD_LEN]);
    head
}

/// Rewrite the DEX that holds the pin class. Must run before the DEX files are hashed.
pub(crate) fn pin_entries(
    kind: ArchiveKind,
    entries: &mut [ZipEntry],
    config: &PinConfig,
) -> Result<()> {
    let head = pin_head(config);
    let mut pinned = false;
    for entry in entries.iter_mut() {
        if !is_archive_dex(kind, &entry.name) {
            continue;
        }
        let mut container = parse_dex(entry)?;
        let mut changed = false;
        for dex in &mut container {
            let contradicting = probes_contradicting(dex, &head)
                .map_err(|e| IntegrityError::msg(format!("reading {}: {e}", entry.name)))?;
            if contradicting > 0 {
                return Err(IntegrityError::msg(format!(
                    "{} integrity probes in {} expect another policy, other checks or another \
                     certificate than the ones given now, and the app would fail them: it was \
                     protected with distributedIntegrity under other integrity settings. \
                     Protect the build that R8 wrote again with the new settings",
                    contradicting, entry.name
                )));
            }
            if dex.class_by_descriptor(PIN_CLASS).is_some() {
                install_pin(dex, config).map_err(|e| IntegrityError::msg(e.to_string()))?;
                changed = true;
            }
        }
        if changed {
            let written = write_container(&container)
                .and_then(|bytes| verify_container(&bytes).map(|_| bytes))
                .map_err(|e| IntegrityError::msg(format!("rewriting {}: {e}", entry.name)))?;
            entry.data = written;
            pinned = true;
        }
    }
    if pinned {
        Ok(())
    } else {
        Err(IntegrityError::msg(
            "integrity needs io.nubit.takya.runtime.TakyaIntegrityPin in the app: add \
             takya-runtime-android of the same version as the CLI",
        ))
    }
}

/// The settings pinned in the archive, if any. A DEX that does not parse is skipped, so that the
/// verifier reports it as tampered instead of stopping here.
pub(crate) fn pinned_config(kind: ArchiveKind, entries: &[ZipEntry]) -> Option<PinConfig> {
    entries
        .iter()
        .filter(|entry| is_archive_dex(kind, &entry.name))
        .filter_map(|entry| parse_dex(entry).ok())
        .find_map(|container| container.iter().find_map(read_pin))
}

/// Findings for an archive whose manifest or expected certificate disagree with the pin.
pub(crate) fn pin_findings(
    pin: Option<&PinConfig>,
    manifest: &IntegrityManifest,
    expected_cert_sha256: Option<&str>,
) -> Result<Vec<String>> {
    let Some(pin) = pin else {
        return Ok(vec!["integrity settings are not pinned in the DEX".into()]);
    };
    let mut findings = Vec::new();
    let declared = pin_config(
        manifest.policy,
        &manifest.checks,
        &manifest.telemetry,
        manifest.expected_cert_sha256.as_deref(),
    )?;
    if *pin != declared {
        findings.push("integrity manifest does not match the settings pinned in the DEX".into());
    }
    if let Some(expected) = expected_cert_sha256
        && pin.cert_sha256 != Some(decode_sha256_hex(expected)?)
    {
        findings.push("the certificate pinned in the DEX is not the expected one".into());
    }
    Ok(findings)
}
