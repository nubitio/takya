//! HTTP routes: issue a nonce, verify a chain, combine Play Integrity.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use takya_attestation::{
    AttestationPolicy, RevocationFailureMode, SecurityLevel, boot_state_cross_check,
    decode_certificate_chain, decode_json_certificate_array, decode_pem_certificates,
    verify_attestation,
};

use takya_app_attest::{
    AssertionPolicy, AttestationPolicy as AppAttestPolicy, Environment, verify_assertion,
    verify_attestation as verify_app_attest,
};

use crate::ios::{
    AppAttestStore, DeviceCheckClient, StoredAppAttestKey, UnconfiguredDeviceCheckClient,
};
use crate::play_integrity::{GooglePlayIntegrityClient, PlayIntegrityClient};
use crate::policy::{CombinedPolicy, Decision, combine};
use crate::revocation::{RevocationStore, unix_now};

const NONCE_TTL_SECS: u64 = 300;

#[derive(Clone)]
pub struct AppState {
    pub inner: Arc<AppStateInner>,
}

pub struct AppStateInner {
    pub package_name: String,
    pub cert_sha256: String,
    pub min_os_patch_level: Option<u64>,
    pub min_security_level: SecurityLevel,
    pub require_play_integrity: bool,
    pub now: fn() -> u64,
    nonces: Mutex<HashMap<String, NonceRecord>>,
    pub revocation: RevocationStore,
    pub integrity: Box<dyn PlayIntegrityClient>,
    pub google_integrity: Option<GooglePlayIntegrityClient>,
    pub ios_team_id: String,
    pub ios_bundle_id: String,
    pub ios_environment: Environment,
    pub ios_keys: AppAttestStore,
    pub device_check: Box<dyn DeviceCheckClient>,
    pub now_override: Option<u64>,
}

impl AppStateInner {
    fn unix_now(&self) -> u64 {
        self.now_override.unwrap_or_else(|| (self.now)())
    }
}

#[derive(Clone)]
struct NonceRecord {
    expires_at: u64,
    consumed: bool,
}

impl AppState {
    pub fn new(
        package_name: String,
        cert_sha256: String,
        revocation: RevocationStore,
        integrity: Box<dyn PlayIntegrityClient>,
    ) -> Self {
        Self {
            inner: Arc::new(AppStateInner {
                package_name,
                cert_sha256,
                min_os_patch_level: None,
                min_security_level: SecurityLevel::TrustedEnvironment,
                require_play_integrity: false,
                now: unix_now,
                nonces: Mutex::new(HashMap::new()),
                revocation,
                integrity,
                google_integrity: None,
                ios_team_id: "TEAMID1234".into(),
                ios_bundle_id: "com.example.app".into(),
                ios_environment: Environment::Production,
                ios_keys: AppAttestStore::default(),
                device_check: Box::new(UnconfiguredDeviceCheckClient),
                now_override: None,
            }),
        }
    }

    pub fn with_google_integrity(mut self, client: GooglePlayIntegrityClient) -> Self {
        let inner = Arc::get_mut(&mut self.inner).expect("unique AppState");
        inner.google_integrity = Some(client);
        self
    }

    pub fn with_ios(
        mut self,
        team_id: String,
        bundle_id: String,
        environment: Environment,
        device_check: Box<dyn DeviceCheckClient>,
    ) -> Self {
        let inner = Arc::get_mut(&mut self.inner).expect("unique AppState");
        inner.ios_team_id = team_id;
        inner.ios_bundle_id = bundle_id;
        inner.ios_environment = environment;
        inner.device_check = device_check;
        self
    }

    pub fn with_now_override(mut self, now: u64) -> Self {
        let inner = Arc::get_mut(&mut self.inner).expect("unique AppState");
        inner.now_override = Some(now);
        self
    }

    /// Test helper: remember a challenge that was not issued by `/v1/ios/challenge`.
    pub fn seed_challenge(&self, challenge_hex: &str, expires_at: u64) {
        self.inner.nonces.lock().expect("nonce lock").insert(
            challenge_hex.to_string(),
            NonceRecord {
                expires_at,
                consumed: false,
            },
        );
    }
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/v1/nonce", post(issue_nonce))
        .route("/v1/attest", post(attest))
        .route("/v1/ios/challenge", post(issue_ios_challenge))
        .route("/v1/ios/attest", post(ios_attest))
        .route("/v1/ios/assert", post(ios_assert))
        .route("/v1/ios/devicecheck", post(ios_devicecheck))
        .with_state(state)
}

#[derive(Serialize)]
struct NonceResponse {
    nonce: String,
    expires_at: u64,
}

async fn issue_nonce(State(state): State<AppState>) -> Json<NonceResponse> {
    let now = state.inner.unix_now();
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes).expect("OS RNG");
    let nonce = hex::encode(bytes);
    state.inner.nonces.lock().expect("nonce lock").insert(
        nonce.clone(),
        NonceRecord {
            expires_at: now + NONCE_TTL_SECS,
            consumed: false,
        },
    );
    Json(NonceResponse {
        nonce,
        expires_at: now + NONCE_TTL_SECS,
    })
}

#[derive(Deserialize)]
struct AttestRequest {
    nonce: String,
    chain_pem: Option<String>,
    chain_base64: Option<Vec<String>>,
    integrity_token: Option<String>,
    /// Optional client `ro.boot.verifiedbootstate` for a server-side cross-check.
    client_verified_boot_state: Option<String>,
}

#[derive(Serialize)]
struct AttestResponse {
    decision: Decision,
    reasons: Vec<String>,
    attestation_valid: bool,
}

async fn attest(
    State(state): State<AppState>,
    Json(body): Json<AttestRequest>,
) -> Result<Json<AttestResponse>, (StatusCode, String)> {
    let now = state.inner.unix_now();
    consume_nonce(&state, &body.nonce, now)?;
    let chain = decode_chain(&body)?;
    let challenge = hex::decode(&body.nonce).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("nonce must be hex issued by /v1/nonce: {e}"),
        )
    })?;

    let revocation = match state.inner.revocation.load(now).await {
        Ok(fetch) => fetch,
        Err(err) => {
            return Ok(Json(AttestResponse {
                decision: Decision::Deny,
                reasons: vec![format!("revocation: {err}")],
                attestation_valid: false,
            }));
        }
    };

    let policy = AttestationPolicy {
        expected_challenge: challenge,
        expected_package_names: vec![state.inner.package_name.clone()],
        expected_cert_sha256: vec![state.inner.cert_sha256.clone()],
        min_security_level: state.inner.min_security_level,
        min_os_patch_level: state.inner.min_os_patch_level,
        revocation_list: Some(revocation.list),
        check_validity_at: Some(now),
        ..AttestationPolicy::default()
    };
    let report = verify_attestation(&chain, &policy);
    let mut reasons = Vec::new();
    if let Some(warning) = revocation.warning {
        reasons.push(warning);
    }

    let integrity = match &body.integrity_token {
        Some(token) if !token.is_empty() => {
            let decoded = if let Some(google) = &state.inner.google_integrity {
                google.decode_async(&state.inner.package_name, token).await
            } else {
                state
                    .inner
                    .integrity
                    .decode(&state.inner.package_name, token)
            };
            match decoded {
                Ok(verdict) => Some(verdict),
                Err(err) => {
                    reasons.push(format!("Play Integrity decode failed: {err}"));
                    return Ok(Json(AttestResponse {
                        decision: Decision::Deny,
                        reasons,
                        attestation_valid: report.valid,
                    }));
                }
            }
        }
        _ => None,
    };

    if let Some(description) = &report.key_description
        && let Some(root) = description.root_of_trust()
        && let Some(finding) = boot_state_cross_check(
            body.client_verified_boot_state.as_deref(),
            root.verified_boot_state,
            root.device_locked,
        )
    {
        reasons.push(finding);
    }

    let combined = combine(
        &CombinedPolicy {
            require_play_integrity: state.inner.require_play_integrity,
            min_security_level: state.inner.min_security_level,
        },
        &report,
        integrity.as_ref(),
        &body.nonce,
        &state.inner.package_name,
    );
    reasons.extend(combined.reasons);
    let boot_mismatch = reasons
        .iter()
        .any(|reason| reason.contains("disagrees with"));
    let decision = if !report.valid || boot_mismatch {
        Decision::Deny
    } else if state.inner.revocation.failure_mode() == RevocationFailureMode::FailOpen
        && reasons.iter().any(|r| r.contains("fail-open"))
        && combined.decision == Decision::Allow
    {
        Decision::StepUp
    } else {
        combined.decision
    };
    Ok(Json(AttestResponse {
        decision,
        reasons,
        attestation_valid: report.valid,
    }))
}

fn consume_nonce(state: &AppState, nonce: &str, now: u64) -> Result<(), (StatusCode, String)> {
    let mut store = state.inner.nonces.lock().expect("nonce lock");
    match store.get_mut(nonce) {
        Some(record) if record.consumed => Err((StatusCode::CONFLICT, "nonce already used".into())),
        Some(record) if now > record.expires_at => Err((StatusCode::GONE, "nonce expired".into())),
        Some(record) => {
            record.consumed = true;
            Ok(())
        }
        None => Err((StatusCode::UNAUTHORIZED, "unknown nonce".into())),
    }
}

fn decode_chain(body: &AttestRequest) -> Result<Vec<Vec<u8>>, (StatusCode, String)> {
    if let Some(pem) = &body.chain_pem {
        return decode_pem_certificates(pem).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()));
    }
    if let Some(items) = &body.chain_base64 {
        let json = serde_json::to_string(items)
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("chain_base64: {e}")))?;
        return decode_json_certificate_array(&json)
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()));
    }
    Err((
        StatusCode::BAD_REQUEST,
        "chain_pem or chain_base64 is required".into(),
    ))
}

#[derive(Serialize)]
struct IosChallengeResponse {
    challenge: String,
    nonce: String,
    expires_at: u64,
}

async fn issue_ios_challenge(State(state): State<AppState>) -> Json<IosChallengeResponse> {
    let issued = issue_nonce(State(state)).await.0;
    Json(IosChallengeResponse {
        challenge: issued.nonce.clone(),
        nonce: issued.nonce,
        expires_at: issued.expires_at,
    })
}

#[derive(Deserialize)]
struct IosAttestRequest {
    challenge: String,
    key_id: String,
    attestation: String,
}

#[derive(Serialize)]
struct IosAttestResponse {
    decision: Decision,
    reasons: Vec<String>,
    attestation_valid: bool,
    key_id: String,
}

async fn ios_attest(
    State(state): State<AppState>,
    Json(body): Json<IosAttestRequest>,
) -> Result<Json<IosAttestResponse>, (StatusCode, String)> {
    let now = state.inner.unix_now();
    consume_nonce(&state, &body.challenge, now)?;
    let client_data = decode_challenge_bytes(&body.challenge)?;
    let key_id = decode_b64_or_hex(&body.key_id)?;
    let object = decode_b64_or_hex(&body.attestation)?;
    let policy = AppAttestPolicy {
        team_id: state.inner.ios_team_id.clone(),
        bundle_id: state.inner.ios_bundle_id.clone(),
        environment: state.inner.ios_environment,
        client_data,
        key_id: key_id.clone(),
        check_validity_at: Some(now),
        trust_anchors: Vec::new(),
    };
    match verify_app_attest(&object, &policy) {
        Ok(attested) => {
            state.inner.ios_keys.insert(StoredAppAttestKey {
                key_id: attested.key_id.clone(),
                public_key: attested.public_key_uncompressed,
                counter: attested.counter,
                receipt: attested.receipt,
            });
            Ok(Json(IosAttestResponse {
                decision: Decision::Allow,
                reasons: vec!["app attest verified".into()],
                attestation_valid: true,
                key_id: body.key_id,
            }))
        }
        Err(err) => Ok(Json(IosAttestResponse {
            decision: Decision::Deny,
            reasons: vec![err.to_string()],
            attestation_valid: false,
            key_id: body.key_id,
        })),
    }
}

#[derive(Deserialize)]
struct IosAssertRequest {
    challenge: String,
    key_id: String,
    assertion: String,
    client_data: Option<String>,
}

#[derive(Serialize)]
struct IosAssertResponse {
    decision: Decision,
    reasons: Vec<String>,
    assertion_valid: bool,
    counter: Option<u32>,
}

async fn ios_assert(
    State(state): State<AppState>,
    Json(body): Json<IosAssertRequest>,
) -> Result<Json<IosAssertResponse>, (StatusCode, String)> {
    let now = state.inner.unix_now();
    consume_nonce(&state, &body.challenge, now)?;
    let challenge_bytes = decode_challenge_bytes(&body.challenge)?;
    let client_data = match &body.client_data {
        Some(value) if !value.is_empty() => decode_b64_or_hex(value)?,
        _ => challenge_bytes.clone(),
    };
    if client_data != challenge_bytes && !contains_bytes(&client_data, &challenge_bytes) {
        return Ok(Json(IosAssertResponse {
            decision: Decision::Deny,
            reasons: vec!["client_data does not bind the issued challenge".into()],
            assertion_valid: false,
            counter: None,
        }));
    }
    let key_id = decode_b64_or_hex(&body.key_id)?;
    let stored = state.inner.ios_keys.get(&key_id).ok_or((
        StatusCode::UNAUTHORIZED,
        "unknown App Attest key; attest first".into(),
    ))?;
    let object = decode_b64_or_hex(&body.assertion)?;
    let policy = AssertionPolicy {
        team_id: state.inner.ios_team_id.clone(),
        bundle_id: state.inner.ios_bundle_id.clone(),
        client_data,
        public_key: stored.public_key,
        previous_counter: stored.counter,
    };
    match verify_assertion(&object, &policy) {
        Ok(verified) => {
            if !state
                .inner
                .ios_keys
                .update_counter(&key_id, verified.counter)
            {
                return Ok(Json(IosAssertResponse {
                    decision: Decision::Deny,
                    reasons: vec!["assertion counter was not stored".into()],
                    assertion_valid: false,
                    counter: Some(verified.counter),
                }));
            }
            Ok(Json(IosAssertResponse {
                decision: Decision::Allow,
                reasons: vec!["assertion verified".into()],
                assertion_valid: true,
                counter: Some(verified.counter),
            }))
        }
        Err(err) => Ok(Json(IosAssertResponse {
            decision: Decision::Deny,
            reasons: vec![err.to_string()],
            assertion_valid: false,
            counter: None,
        })),
    }
}

#[derive(Deserialize)]
struct IosDeviceCheckRequest {
    challenge: String,
    device_token: String,
}

#[derive(Serialize)]
struct IosDeviceCheckResponse {
    decision: Decision,
    reasons: Vec<String>,
}

async fn ios_devicecheck(
    State(state): State<AppState>,
    Json(body): Json<IosDeviceCheckRequest>,
) -> Result<Json<IosDeviceCheckResponse>, (StatusCode, String)> {
    let now = state.inner.unix_now();
    consume_nonce(&state, &body.challenge, now)?;
    let token = decode_b64_or_hex(&body.device_token)?;
    match state.inner.device_check.validate_token(&token) {
        Ok(_) => Ok(Json(IosDeviceCheckResponse {
            decision: Decision::StepUp,
            reasons: vec![
                "DeviceCheck token accepted; App Attest is preferred when the device supports it"
                    .into(),
            ],
        })),
        Err(err) => Ok(Json(IosDeviceCheckResponse {
            decision: Decision::Deny,
            reasons: vec![err],
        })),
    }
}

fn decode_challenge_bytes(challenge: &str) -> Result<Vec<u8>, (StatusCode, String)> {
    hex::decode(challenge).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("challenge must be hex issued by /v1/ios/challenge: {e}"),
        )
    })
}

fn decode_b64_or_hex(value: &str) -> Result<Vec<u8>, (StatusCode, String)> {
    use base64::Engine;
    if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(value.as_bytes())
        && !bytes.is_empty()
    {
        return Ok(bytes);
    }
    if let Ok(bytes) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(value.as_bytes())
        && !bytes.is_empty()
    {
        return Ok(bytes);
    }
    hex::decode(value).map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid base64/hex: {e}")))
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

#[allow(dead_code)]
fn _decode_auto(bytes: &[u8]) -> takya_attestation::Result<Vec<Vec<u8>>> {
    decode_certificate_chain(bytes)
}
