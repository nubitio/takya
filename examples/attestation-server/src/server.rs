//! HTTP routes: issue a nonce, verify a chain, combine Play Integrity.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use takya_attestation::{
    AttestationPolicy, RevocationFailureMode, SecurityLevel, decode_certificate_chain,
    decode_json_certificate_array, decode_pem_certificates, verify_attestation,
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
            }),
        }
    }

    pub fn with_google_integrity(mut self, client: GooglePlayIntegrityClient) -> Self {
        let inner = Arc::get_mut(&mut self.inner).expect("unique AppState");
        inner.google_integrity = Some(client);
        self
    }
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/v1/nonce", post(issue_nonce))
        .route("/v1/attest", post(attest))
        .with_state(state)
}

#[derive(Serialize)]
struct NonceResponse {
    nonce: String,
    expires_at: u64,
}

async fn issue_nonce(State(state): State<AppState>) -> Json<NonceResponse> {
    let now = (state.inner.now)();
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
    let now = (state.inner.now)();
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
    let decision = if !report.valid {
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

#[allow(dead_code)]
fn _decode_auto(bytes: &[u8]) -> takya_attestation::Result<Vec<Vec<u8>>> {
    decode_certificate_chain(bytes)
}
