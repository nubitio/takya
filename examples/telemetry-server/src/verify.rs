//! Signature, canonical payload and optional Key Attestation checks.

use base64::Engine;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::pkcs8::DecodePublicKey;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use takya_attestation::{AttestationPolicy, decode_pem_certificates, verify_attestation};

pub const SCHEMA: &str = "takya-telemetry/v1";

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TelemetryEvent {
    #[serde(rename = "type")]
    pub event_type: String,
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub bits: i64,
    #[serde(default)]
    pub timestamp: i64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TelemetryBatch {
    pub schema: String,
    pub install_id: String,
    pub seq: i64,
    pub nonce: String,
    pub timestamp: i64,
    #[serde(default)]
    pub app_version: String,
    #[serde(default)]
    pub app_build: String,
    #[serde(default)]
    pub takya_version: String,
    #[serde(default)]
    pub policy: String,
    #[serde(default)]
    pub sdk_int: i64,
    #[serde(default)]
    pub manufacturer: String,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub user_id: String,
    #[serde(default)]
    pub events: Vec<TelemetryEvent>,
    pub public_key: String,
    pub signature: String,
    #[serde(default)]
    pub attestation_chain: Vec<String>,
    #[serde(default)]
    pub attestation_challenge: String,
}

pub fn canonical_bytes(batch: &TelemetryBatch) -> Vec<u8> {
    let mut out = String::new();
    out.push_str(SCHEMA);
    out.push('\n');
    out.push_str(&batch.install_id);
    out.push('\n');
    out.push_str(&batch.seq.to_string());
    out.push('\n');
    out.push_str(&batch.nonce);
    out.push('\n');
    out.push_str(&batch.timestamp.to_string());
    out.push('\n');
    out.push_str(&batch.app_version);
    out.push('\n');
    out.push_str(&batch.app_build);
    out.push('\n');
    out.push_str(&batch.takya_version);
    out.push('\n');
    out.push_str(&batch.policy);
    out.push('\n');
    out.push_str(&batch.sdk_int.to_string());
    out.push('\n');
    out.push_str(&batch.manufacturer);
    out.push('\n');
    out.push_str(&batch.model);
    out.push('\n');
    out.push_str(&batch.user_id);
    out.push('\n');
    out.push_str(&batch.events.len().to_string());
    out.push('\n');
    for event in &batch.events {
        out.push_str(&event.event_type);
        out.push('\t');
        out.push_str(&event.detail);
        out.push('\t');
        out.push_str(&event.bits.to_string());
        out.push('\t');
        out.push_str(&event.timestamp.to_string());
        out.push('\n');
    }
    out.push_str(&batch.public_key);
    out.push('\n');
    out.into_bytes()
}

pub fn verify_batch_signature(batch: &TelemetryBatch) -> Result<(), String> {
    if batch.schema != SCHEMA {
        return Err(format!("unsupported schema '{}'", batch.schema));
    }
    if batch.install_id.is_empty() || batch.nonce.is_empty() {
        return Err("installId and nonce are required".into());
    }
    if batch.seq < 1 {
        return Err("seq must be >= 1".into());
    }
    if batch.events.is_empty() {
        return Err("batch has no events".into());
    }
    let spki = base64::engine::general_purpose::STANDARD
        .decode(batch.public_key.as_bytes())
        .map_err(|_| "publicKey is not Base64".to_string())?;
    let signature = base64::engine::general_purpose::STANDARD
        .decode(batch.signature.as_bytes())
        .map_err(|_| "signature is not Base64".to_string())?;
    let key = VerifyingKey::from_public_key_der(&spki)
        .map_err(|_| "publicKey is not an EC P-256 SPKI".to_string())?;
    let sig = Signature::from_der(&signature)
        .or_else(|_| Signature::from_slice(&signature))
        .map_err(|_| "signature is not ECDSA DER or P1363".to_string())?;
    key.verify(&canonical_bytes(batch), &sig)
        .map_err(|_| "signature does not match the canonical payload".to_string())?;
    Ok(())
}

pub fn maybe_verify_attestation(
    batch: &TelemetryBatch,
    expected_package: Option<&str>,
    expected_cert: Option<&str>,
) -> Result<Option<String>, String> {
    if batch.attestation_chain.is_empty() {
        return Ok(None);
    }
    let pem: String = batch.attestation_chain.concat();
    let ders = decode_pem_certificates(&pem).map_err(|e| e.to_string())?;
    let mut policy = AttestationPolicy::default();
    if !batch.attestation_challenge.is_empty() {
        policy.expected_challenge = hex::decode(&batch.attestation_challenge)
            .unwrap_or_else(|_| batch.attestation_challenge.as_bytes().to_vec());
    }
    if let Some(package) = expected_package {
        policy.expected_package_names = vec![package.to_owned()];
    }
    if let Some(cert) = expected_cert {
        policy.expected_cert_sha256 = vec![cert.to_owned()];
    }
    if expected_package.is_none() && expected_cert.is_none() {
        policy.allow_unbound_app = true;
    }
    let verdict = verify_attestation(&ders, &policy);
    if !verdict.valid {
        return Err(format!(
            "attestation chain rejected: {:?}",
            verdict.findings
        ));
    }
    let level = verdict
        .key_description
        .as_ref()
        .map(|desc| format!("{:?}", desc.attestation_security_level))
        .unwrap_or_else(|| "unknown".into());
    Ok(Some(level))
}

pub fn payload_digest(batch: &TelemetryBatch) -> String {
    hex::encode(Sha256::digest(canonical_bytes(batch)))
}
