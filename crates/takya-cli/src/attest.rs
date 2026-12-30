//! `takya verify-attestation` support.

use std::fs;
use std::path::Path;

use takya_attestation::{
    AttestationPolicy, RevocationList, SecurityLevel, VerificationMode, VerifiedBootState,
    decode_certificate_chain, decode_pem_certificates, verify_attestation,
};

use crate::exit::{CliError, CliResult};

pub struct VerifyAttestationArgs {
    pub chain: std::path::PathBuf,
    pub challenge: String,
    pub challenge_hex: bool,
    pub expected_package: Vec<String>,
    pub expected_cert_sha256: Vec<String>,
    pub allow_any_app: bool,
    pub min_security_level: String,
    pub revocation_list: Option<std::path::PathBuf>,
    pub allow_unlocked: bool,
    pub allow_boot_state: Vec<String>,
    pub at_timestamp: Option<u64>,
    pub report_only: bool,
    pub json: bool,
    pub trust_anchor: Vec<std::path::PathBuf>,
}

pub fn verify_attestation_path(args: &VerifyAttestationArgs) -> CliResult<()> {
    if !args.chain.exists() {
        return Err(CliError::input(format!(
            "input not found: {}",
            args.chain.display()
        )));
    }
    let chain_bytes = fs::read(&args.chain)
        .map_err(|e| CliError::io(format!("reading {}: {e}", args.chain.display())))?;
    let chain = decode_certificate_chain(&chain_bytes)
        .map_err(|e| CliError::input(format!("invalid certificate chain: {e}")))?;

    let mut policy = AttestationPolicy {
        min_security_level: SecurityLevel::parse_name(&args.min_security_level)
            .map_err(|e| CliError::config(format!("{e}")))?,
        require_device_locked: !args.allow_unlocked,
        expected_package_names: args.expected_package.clone(),
        expected_cert_sha256: args.expected_cert_sha256.clone(),
        allow_unbound_app: args.allow_any_app,
        expected_challenge: decode_challenge(&args.challenge, args.challenge_hex)?,
        mode: if args.report_only {
            VerificationMode::ReportOnly
        } else {
            VerificationMode::Strict
        },
        check_validity_at: args.at_timestamp,
        ..AttestationPolicy::default()
    };
    if !args.allow_boot_state.is_empty() {
        policy.allowed_boot_states = args
            .allow_boot_state
            .iter()
            .map(|value| {
                VerifiedBootState::parse_name(value).map_err(|e| CliError::config(format!("{e}")))
            })
            .collect::<CliResult<Vec<_>>>()?;
    }
    if let Some(path) = &args.revocation_list {
        policy.revocation_list = Some(load_revocation_list(path)?);
    }
    if !args.trust_anchor.is_empty() {
        let mut anchors = Vec::new();
        for path in &args.trust_anchor {
            let pem = fs::read_to_string(path)
                .map_err(|e| CliError::io(format!("reading {}: {e}", path.display())))?;
            anchors.extend(
                decode_pem_certificates(&pem)
                    .map_err(|e| CliError::input(format!("invalid trust anchor: {e}")))?,
            );
        }
        policy.trust_anchors = anchors;
    }

    let report = verify_attestation(&chain, &policy);
    if args.json {
        let json = serde_json::to_string_pretty(&report)
            .map_err(|e| CliError::io(format!("serializing attestation report: {e}")))?;
        println!("{json}");
    } else {
        print_summary(&report);
    }

    if report.valid {
        if !args.json {
            println!("OK {}", args.chain.display());
        }
        return Ok(());
    }
    if args.report_only {
        if !args.json {
            eprintln!("attestation findings recorded (report_only)");
        }
        return Ok(());
    }
    Err(CliError::protect(format!(
        "attestation verification failed: {}",
        report.findings.join("; ")
    )))
}

fn load_revocation_list(path: &Path) -> CliResult<RevocationList> {
    let text = fs::read_to_string(path)
        .map_err(|e| CliError::io(format!("reading {}: {e}", path.display())))?;
    RevocationList::parse_json(&text)
        .map_err(|e| CliError::input(format!("invalid revocation list: {e}")))
}

fn decode_challenge(value: &str, force_hex: bool) -> CliResult<Vec<u8>> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(CliError::config("challenge must not be empty"));
    }
    if force_hex || looks_like_hex(trimmed) {
        return hex::decode(trimmed).map_err(|e| {
            CliError::config(format!(
                "challenge is not valid hex ({e}); pass --challenge-hex only for hex bytes"
            ))
        });
    }
    Ok(trimmed.as_bytes().to_vec())
}

fn looks_like_hex(value: &str) -> bool {
    value.len() >= 2 && value.len() % 2 == 0 && value.chars().all(|c| c.is_ascii_hexdigit())
}

fn print_summary(report: &takya_attestation::AttestationReport) {
    println!("valid: {}", report.valid);
    println!(
        "mode: {}",
        match report.mode {
            VerificationMode::Strict => "strict",
            VerificationMode::ReportOnly => "report_only",
        }
    );
    if let Some(description) = &report.key_description {
        println!(
            "attestation_security_level: {}",
            description.attestation_security_level.as_str()
        );
        println!("attestation_version: {}", description.attestation_version);
        println!("keymaster_version: {}", description.keymaster_version);
        if let Some(root) = description.root_of_trust() {
            println!("device_locked: {}", root.device_locked);
            println!("verified_boot_state: {}", root.verified_boot_state.as_str());
        }
        if let Some(app) = description.application_id() {
            for info in &app.package_infos {
                println!("package: {} version={}", info.package_name, info.version);
            }
        }
        if let Some(patch) = description.os_patch_level() {
            println!("os_patch_level: {patch}");
        }
    }
    for finding in &report.findings {
        println!("finding: {finding}");
    }
}
