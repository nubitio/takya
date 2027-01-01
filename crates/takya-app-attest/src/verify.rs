//! Attestation and assertion verification per Apple's App Attest specification.

use crate::auth_data::{AAGUID_DEVELOPMENT, AAGUID_PRODUCTION, parse_authenticator_data};
use crate::cbor::{decode_assertion_object, decode_attestation_object};
use crate::chain::verify_x5c_chain;
use crate::crypto::{
    constant_time_eq, sha256, spki_from_uncompressed, uncompressed_from_spki,
    verify_assertion_signature,
};
use crate::error::{AppAttestError, Result};

/// App Attest environment, selected by the `aaguid` and the entitlement
/// `com.apple.developer.devicecheck.appattest-environment`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Environment {
    Development,
    Production,
}

impl Environment {
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "development" | "sandbox" => Ok(Self::Development),
            "production" => Ok(Self::Production),
            other => Err(AppAttestError::msg(format!(
                "unknown App Attest environment {other}"
            ))),
        }
    }

    pub fn aaguid(self) -> &'static [u8; 16] {
        match self {
            Self::Development => AAGUID_DEVELOPMENT,
            Self::Production => AAGUID_PRODUCTION,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Development => "development",
            Self::Production => "production",
        }
    }
}

/// Inputs for attestation verification.
#[derive(Clone, Debug)]
pub struct AttestationPolicy {
    pub team_id: String,
    pub bundle_id: String,
    pub environment: Environment,
    /// Raw challenge / client data. The verifier hashes it with SHA-256.
    pub client_data: Vec<u8>,
    /// Key identifier from `DCAppAttestService.generateKey` (raw 32 bytes).
    pub key_id: Vec<u8>,
    /// Unix timestamp for certificate validity. `None` means now.
    pub check_validity_at: Option<u64>,
    /// Custom trust anchors (DER). Empty means the embedded Apple root.
    pub trust_anchors: Vec<Vec<u8>>,
}

/// Server-side state extracted from a verified attestation.
#[derive(Clone, Debug)]
pub struct AttestedKey {
    pub key_id: Vec<u8>,
    pub public_key_uncompressed: Vec<u8>,
    pub public_key_spki: Vec<u8>,
    pub counter: u32,
    pub receipt: Vec<u8>,
    pub environment: Environment,
    pub aaguid: [u8; 16],
}

/// Inputs for assertion verification.
#[derive(Clone, Debug)]
pub struct AssertionPolicy {
    pub team_id: String,
    pub bundle_id: String,
    /// Raw client data / request payload. The verifier hashes it with SHA-256.
    pub client_data: Vec<u8>,
    /// Stored public key: uncompressed point or SPKI DER.
    pub public_key: Vec<u8>,
    /// Last accepted counter. The assertion counter must be strictly greater.
    pub previous_counter: u32,
}

/// Result of a verified assertion.
#[derive(Clone, Debug)]
pub struct VerifiedAssertion {
    pub counter: u32,
}

/// App ID used as WebAuthn RP ID: `teamId.bundleId`.
pub fn app_id(team_id: &str, bundle_id: &str) -> String {
    format!("{team_id}.{bundle_id}")
}

/// Verify an attestation object and return the key material to store.
pub fn verify_attestation(object: &[u8], policy: &AttestationPolicy) -> Result<AttestedKey> {
    if policy.team_id.is_empty() || policy.bundle_id.is_empty() {
        return Err(AppAttestError::msg("team_id and bundle_id are required"));
    }
    if policy.key_id.len() != 32 {
        return Err(AppAttestError::msg("key_id must be 32 bytes"));
    }
    let decoded = decode_attestation_object(object)?;
    let chain = verify_x5c_chain(
        &decoded.x5c,
        &policy.trust_anchors,
        policy.check_validity_at,
    )?;

    let client_data_hash = sha256(&policy.client_data);
    let mut composite = decoded.auth_data.clone();
    composite.extend_from_slice(&client_data_hash);
    let nonce = sha256(&composite);
    if !constant_time_eq(&nonce, &chain.nonce) {
        return Err(AppAttestError::msg(
            "attestation nonce does not match SHA256(authData || SHA256(clientData))",
        ));
    }

    let key_id_from_cert = sha256(&chain.leaf_uncompressed_public_key);
    if !constant_time_eq(&key_id_from_cert, &policy.key_id) {
        return Err(AppAttestError::msg(
            "keyId does not match SHA256 of credCert public key",
        ));
    }

    let auth = parse_authenticator_data(&decoded.auth_data, true)?;
    let expected_rp = sha256(app_id(&policy.team_id, &policy.bundle_id).as_bytes());
    if !constant_time_eq(&auth.rp_id_hash, &expected_rp) {
        return Err(AppAttestError::msg(
            "rpIdHash does not match SHA256(teamId.bundleId)",
        ));
    }
    if auth.counter != 0 {
        return Err(AppAttestError::msg(format!(
            "attestation counter must be 0, got {}",
            auth.counter
        )));
    }
    let attested = auth
        .attested
        .as_ref()
        .ok_or_else(|| AppAttestError::msg("missing attested credential data"))?;
    if attested.aaguid != *policy.environment.aaguid() {
        return Err(AppAttestError::msg(format!(
            "aaguid does not match {} environment",
            policy.environment.as_str()
        )));
    }
    if !constant_time_eq(&attested.credential_id, &policy.key_id) {
        return Err(AppAttestError::msg("credentialId does not match keyId"));
    }
    if !constant_time_eq(
        &attested.uncompressed_public_key,
        &chain.leaf_uncompressed_public_key,
    ) {
        return Err(AppAttestError::msg(
            "COSE public key does not match credCert public key",
        ));
    }

    Ok(AttestedKey {
        key_id: policy.key_id.clone(),
        public_key_uncompressed: chain.leaf_uncompressed_public_key.clone(),
        public_key_spki: spki_from_uncompressed(&chain.leaf_uncompressed_public_key)?,
        counter: 0,
        receipt: decoded.receipt,
        environment: policy.environment,
        aaguid: attested.aaguid,
    })
}

/// Verify an assertion against a previously attested public key.
pub fn verify_assertion(object: &[u8], policy: &AssertionPolicy) -> Result<VerifiedAssertion> {
    if policy.team_id.is_empty() || policy.bundle_id.is_empty() {
        return Err(AppAttestError::msg("team_id and bundle_id are required"));
    }
    let decoded = decode_assertion_object(object)?;
    let client_data_hash = sha256(&policy.client_data);
    let mut composite = decoded.authenticator_data.clone();
    composite.extend_from_slice(&client_data_hash);
    let nonce = sha256(&composite);
    let public_key = uncompressed_from_spki(&policy.public_key)?;
    verify_assertion_signature(&public_key, &nonce, &decoded.signature)?;

    let auth = parse_authenticator_data(&decoded.authenticator_data, false)?;
    let expected_rp = sha256(app_id(&policy.team_id, &policy.bundle_id).as_bytes());
    if !constant_time_eq(&auth.rp_id_hash, &expected_rp) {
        return Err(AppAttestError::msg(
            "assertion rpIdHash does not match SHA256(teamId.bundleId)",
        ));
    }
    if auth.counter <= policy.previous_counter {
        return Err(AppAttestError::msg(format!(
            "assertion counter {} is not strictly greater than {}",
            auth.counter, policy.previous_counter
        )));
    }
    Ok(VerifiedAssertion {
        counter: auth.counter,
    })
}
