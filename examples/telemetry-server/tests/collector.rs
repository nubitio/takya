use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine;
use http_body_util::BodyExt;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::EncodePublicKey;
use takya_telemetry_server::store::Store;
use takya_telemetry_server::verify::{TelemetryBatch, canonical_bytes};
use takya_telemetry_server::{AppState, router};
use tower::ServiceExt;

fn signing_key() -> SigningKey {
    let bytes = hex::decode("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721")
        .expect("test scalar");
    SigningKey::from_slice(&bytes).expect("P-256 scalar")
}

fn public_key_b64(key: &SigningKey) -> String {
    let der = key
        .verifying_key()
        .to_public_key_der()
        .unwrap()
        .as_bytes()
        .to_vec();
    base64::engine::general_purpose::STANDARD.encode(der)
}

fn signed_batch(key: &SigningKey, seq: i64, nonce: &str) -> serde_json::Value {
    let public_key = public_key_b64(key);
    let mut batch = TelemetryBatch {
        schema: "takya-telemetry/v1".into(),
        install_id: "install-1".into(),
        seq,
        nonce: nonce.into(),
        timestamp: 1_700_000_000,
        app_version: "1.0".into(),
        app_build: "2".into(),
        takya_version: "1.1.0".into(),
        policy: "report_only".into(),
        sdk_int: 34,
        manufacturer: String::new(),
        model: String::new(),
        user_id: String::new(),
        events: vec![takya_telemetry_server::verify::TelemetryEvent {
            event_type: "ROOT_DETECTED".into(),
            detail: "su_path".into(),
            bits: 1,
            timestamp: 1_700_000_000,
        }],
        public_key: public_key.clone(),
        signature: String::new(),
        attestation_chain: Vec::new(),
        attestation_challenge: String::new(),
    };
    let signature: Signature = key.sign(&canonical_bytes(&batch));
    batch.signature = base64::engine::general_purpose::STANDARD.encode(signature.to_der());
    serde_json::json!({
        "schema": batch.schema,
        "installId": batch.install_id,
        "seq": batch.seq,
        "nonce": batch.nonce,
        "timestamp": batch.timestamp,
        "appVersion": batch.app_version,
        "appBuild": batch.app_build,
        "takyaVersion": batch.takya_version,
        "policy": batch.policy,
        "sdkInt": batch.sdk_int,
        "manufacturer": batch.manufacturer,
        "model": batch.model,
        "userId": batch.user_id,
        "events": [{
            "type": "ROOT_DETECTED",
            "detail": "su_path",
            "bits": 1,
            "timestamp": 1_700_000_000
        }],
        "publicKey": batch.public_key,
        "signature": batch.signature,
        "attestationChain": [],
        "attestationChallenge": ""
    })
}

async fn post(app: axum::Router, body: serde_json::Value) -> (StatusCode, String) {
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/events")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

fn app() -> (axum::Router, SigningKey) {
    let store = Store::memory(90).unwrap();
    let state = AppState::new(store, "secret".into());
    (router(state), signing_key())
}

#[tokio::test]
async fn accepts_a_valid_signature_and_rejects_forgery() {
    let (app, key) = app();
    let (status, body) = post(app.clone(), signed_batch(&key, 1, "n1")).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let mut forged = signed_batch(&key, 2, "n2");
    forged["signature"] = serde_json::Value::String("AAAA".into());
    let (status, _) = post(app, forged).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn rejects_replayed_sequence_and_nonce() {
    let (app, key) = app();
    let first = signed_batch(&key, 1, "nonce-a");
    assert_eq!(post(app.clone(), first.clone()).await.0, StatusCode::OK);
    let (status, body) = post(app.clone(), first).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");

    let replay_seq = signed_batch(&key, 1, "nonce-b");
    let (status, body) = post(app, replay_seq).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
}

#[tokio::test]
async fn deduplicates_identical_events_in_a_later_batch() {
    let store = Store::memory(90).unwrap();
    let key = signing_key();
    let public_key = public_key_b64(&key);
    let mut batch = TelemetryBatch {
        schema: "takya-telemetry/v1".into(),
        install_id: "install-1".into(),
        seq: 1,
        nonce: "n1".into(),
        timestamp: 10,
        app_version: "1".into(),
        app_build: "1".into(),
        takya_version: "1.1.0".into(),
        policy: "report_only".into(),
        sdk_int: 34,
        manufacturer: String::new(),
        model: String::new(),
        user_id: String::new(),
        events: vec![takya_telemetry_server::verify::TelemetryEvent {
            event_type: "VPN_DETECTED".into(),
            detail: "tun0".into(),
            bits: 1,
            timestamp: 10,
        }],
        public_key,
        signature: String::new(),
        attestation_chain: Vec::new(),
        attestation_challenge: String::new(),
    };
    assert_eq!(store.ingest(&batch, 100).unwrap(), 1);
    batch.seq = 2;
    batch.nonce = "n2".into();
    // Same event type + timestamp is ignored by UNIQUE, but seq advanced.
    assert_eq!(store.ingest(&batch, 101).unwrap(), 0);
}

#[tokio::test]
async fn retention_drops_expired_events() {
    let store = Store::memory(1).unwrap();
    let batch = TelemetryBatch {
        schema: "takya-telemetry/v1".into(),
        install_id: "install-1".into(),
        seq: 1,
        nonce: "n1".into(),
        timestamp: 10,
        app_version: "1".into(),
        app_build: "1".into(),
        takya_version: "1.1.0".into(),
        policy: "report_only".into(),
        sdk_int: 34,
        manufacturer: String::new(),
        model: String::new(),
        user_id: String::new(),
        events: vec![takya_telemetry_server::verify::TelemetryEvent {
            event_type: "DEBUG_DETECTED".into(),
            detail: "adb".into(),
            bits: 0,
            timestamp: 10,
        }],
        public_key: "x".into(),
        signature: "y".into(),
        attestation_chain: Vec::new(),
        attestation_challenge: String::new(),
    };
    store.ingest(&batch, 1_000).unwrap();
    assert_eq!(store.stats().unwrap().total, 1);
    store.purge(1_000 + 2 * 86_400).unwrap();
    assert_eq!(store.stats().unwrap().total, 0);
}

#[tokio::test]
async fn dashboard_requires_the_token() {
    let store = Store::memory(90).unwrap();
    let app = router(AppState::new(store, "secret".into()));
    let denied = app
        .clone()
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
    let allowed = app
        .oneshot(
            Request::builder()
                .uri("/?token=secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(allowed.status(), StatusCode::OK);
}

#[test]
fn store_is_send_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Store>();
    let _ = Arc::new(1);
}
