//! Attestation policy engine and structured verification report.

use serde::Serialize;

use crate::chain::{ChainVerifyOptions, verify_certificate_chain};
use crate::error::{AttestationError, Result};
use crate::key_description::{KeyDescription, SecurityLevel, VerifiedBootState};
use crate::revocation::RevocationList;

/// Strict verification fails the report; report-only still returns findings.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationMode {
    #[default]
    Strict,
    ReportOnly,
}

/// Caller-supplied policy for `verify_attestation`.
#[derive(Clone, Debug)]
pub struct AttestationPolicy {
    /// The single-use nonce the backend issued for this attestation. Mandatory: an
    /// empty value is reported as a finding, because without it a chain captured
    /// from another device or session would be accepted.
    pub expected_challenge: Vec<u8>,
    pub min_security_level: SecurityLevel,
    pub require_device_locked: bool,
    pub allowed_boot_states: Vec<VerifiedBootState>,
    pub expected_package_names: Vec<String>,
    /// Lowercase hex SHA-256 of the APK signing certificate.
    pub expected_cert_sha256: Vec<String>,
    /// Accept a chain without checking `attestationApplicationId`. Off by default:
    /// a policy with no expected package and no expected signing certificate is
    /// reported as a finding, since any app on a genuine device would pass.
    pub allow_unbound_app: bool,
    pub min_os_patch_level: Option<u64>,
    pub revocation_list: Option<RevocationList>,
    pub mode: VerificationMode,
    pub check_validity_at: Option<u64>,
    /// Custom trust anchors (DER). Empty uses the embedded Google roots.
    pub trust_anchors: Vec<Vec<u8>>,
}

impl Default for AttestationPolicy {
    fn default() -> Self {
        Self {
            expected_challenge: Vec::new(),
            min_security_level: SecurityLevel::TrustedEnvironment,
            require_device_locked: true,
            allowed_boot_states: vec![VerifiedBootState::Verified],
            expected_package_names: Vec::new(),
            expected_cert_sha256: Vec::new(),
            allow_unbound_app: false,
            min_os_patch_level: None,
            revocation_list: None,
            mode: VerificationMode::Strict,
            check_validity_at: None,
            trust_anchors: Vec::new(),
        }
    }
}

/// Structured outcome of attestation verification.
#[derive(Clone, Debug, Serialize)]
pub struct AttestationReport {
    pub valid: bool,
    pub mode: VerificationMode,
    pub findings: Vec<String>,
    pub key_description: Option<KeyDescription>,
    /// Leaf SubjectPublicKeyInfo (DER), hex-encoded in JSON.
    #[serde(serialize_with = "serialize_hex_opt")]
    pub leaf_public_key_der: Option<Vec<u8>>,
}

/// Verify a leaf-first DER certificate chain against `policy`.
pub fn verify_attestation(chain: &[Vec<u8>], policy: &AttestationPolicy) -> AttestationReport {
    let mut findings = Vec::new();
    let options = ChainVerifyOptions {
        check_validity_at: policy.check_validity_at,
        trust_anchors: policy.trust_anchors.clone(),
        revocation_list: policy.revocation_list.clone(),
    };
    match verify_certificate_chain(chain, &options) {
        Ok(verified) => {
            evaluate_policy(&verified.key_description, policy, &mut findings);
            AttestationReport {
                valid: findings.is_empty(),
                mode: policy.mode,
                findings,
                key_description: Some(verified.key_description),
                leaf_public_key_der: Some(verified.leaf_spki_der),
            }
        }
        Err(err) => {
            findings.push(err.to_string());
            AttestationReport {
                valid: false,
                mode: policy.mode,
                findings,
                key_description: None,
                leaf_public_key_der: chain.first().and_then(|leaf| leaf_spki(leaf)),
            }
        }
    }
}

/// Verify and, in [`VerificationMode::Strict`], return an error when invalid.
pub fn verify_attestation_strict(
    chain: &[Vec<u8>],
    policy: &AttestationPolicy,
) -> Result<AttestationReport> {
    let report = verify_attestation(chain, policy);
    if policy.mode == VerificationMode::Strict && !report.valid {
        return Err(AttestationError::msg(report.findings.join("; ")));
    }
    Ok(report)
}

fn evaluate_policy(
    description: &KeyDescription,
    policy: &AttestationPolicy,
    findings: &mut Vec<String>,
) {
    if policy.expected_challenge.is_empty() {
        findings.push(
            "no expected challenge was supplied; the attestation cannot be tied to this session"
                .into(),
        );
    } else if !constant_time_eq(
        &description.attestation_challenge,
        &policy.expected_challenge,
    ) {
        findings.push("attestationChallenge does not match the expected challenge".into());
    }
    if description.attestation_security_level < policy.min_security_level {
        findings.push(format!(
            "attestationSecurityLevel {} is below minimum {}",
            description.attestation_security_level.as_str(),
            policy.min_security_level.as_str()
        ));
    }
    match description.root_of_trust() {
        Some(root) => {
            if policy.require_device_locked && !root.device_locked {
                findings.push("device bootloader is unlocked".into());
            }
            if !policy.allowed_boot_states.is_empty()
                && !policy
                    .allowed_boot_states
                    .contains(&root.verified_boot_state)
            {
                findings.push(format!(
                    "verifiedBootState {} is not allowed",
                    root.verified_boot_state.as_str()
                ));
            }
        }
        None => findings.push("rootOfTrust is missing from the attestation extension".into()),
    }
    let binds_app =
        !policy.expected_package_names.is_empty() || !policy.expected_cert_sha256.is_empty();
    if !binds_app && !policy.allow_unbound_app {
        findings.push(
            "no expected package or signing certificate was supplied; the chain is not bound to an app"
                .into(),
        );
    }
    if binds_app {
        match description.application_id() {
            Some(app) => {
                for expected in &policy.expected_package_names {
                    if !app
                        .package_infos
                        .iter()
                        .any(|info| info.package_name == *expected)
                    {
                        findings.push(format!(
                            "attestationApplicationId does not include package '{expected}'"
                        ));
                    }
                }
                for expected in &policy.expected_cert_sha256 {
                    let normalized = expected.trim().to_ascii_lowercase().replace(':', "");
                    if !app
                        .signature_digests
                        .iter()
                        .any(|digest| digest.eq_ignore_ascii_case(&normalized))
                    {
                        findings.push(
                            "attestationApplicationId signature_digests do not include expected_cert_sha256"
                                .into(),
                        );
                    }
                }
            }
            None => findings.push(
                "attestationApplicationId is missing; cannot bind the chain to the app".into(),
            ),
        }
    }
    if let Some(min_patch) = policy.min_os_patch_level {
        match description.os_patch_level() {
            Some(actual) if actual >= min_patch => {}
            Some(actual) => findings.push(format!(
                "osPatchLevel {actual} is below minimum {min_patch}"
            )),
            None => findings.push("osPatchLevel is missing from the attestation extension".into()),
        }
    }
}

/// Compare a client-reported `ro.boot.verifiedbootstate` with attested `RootOfTrust`.
///
/// Returns a finding when the client claims `green` / verified while the attested
/// boot state is not [`VerifiedBootState::Verified`], or when the client reports
/// `orange` / `red` while attestation says the bootloader is locked and verified.
/// Missing client values are ignored: the attested state remains authoritative.
pub fn boot_state_cross_check(
    client_verifiedbootstate: Option<&str>,
    attested: VerifiedBootState,
    device_locked: bool,
) -> Option<String> {
    let client = client_verifiedbootstate?.trim().to_ascii_lowercase();
    if client.is_empty() {
        return None;
    }
    let client_claims_green = client == "green";
    let client_claims_unlocked = client == "orange" || client == "red" || client == "yellow";
    if client_claims_green && (attested != VerifiedBootState::Verified || !device_locked) {
        return Some(format!(
            "client verifiedbootstate=green disagrees with attestation ({}, locked={device_locked})",
            attested.as_str()
        ));
    }
    if client_claims_unlocked && attested == VerifiedBootState::Verified && device_locked {
        return Some(format!(
            "client verifiedbootstate={client} disagrees with attested verified/locked boot"
        ));
    }
    None
}

/// Constant-time equality of two byte slices.
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn leaf_spki(leaf_der: &[u8]) -> Option<Vec<u8>> {
    use x509_parser::prelude::FromDer;
    let (_, cert) = x509_parser::prelude::X509Certificate::from_der(leaf_der).ok()?;
    Some(cert.tbs_certificate.subject_pki.raw.to_vec())
}

fn serialize_hex_opt<S: serde::Serializer>(
    bytes: &Option<Vec<u8>>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    match bytes {
        Some(value) => serializer.serialize_some(&hex::encode(value)),
        None => serializer.serialize_none(),
    }
}
