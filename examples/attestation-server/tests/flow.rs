use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use takya_attestation::fixtures::{FixtureSpec, generate_chain};
use takya_attestation::{RevocationFailureMode, encode_pem_certificate};
use takya_attestation_server::play_integrity::IntegrityVerdict;
use takya_attestation_server::policy::{CombinedPolicy, Decision, combine};
use takya_attestation_server::revocation::RevocationStore;
use takya_attestation_server::{
    AppState, FakePlayIntegrityClient, PlayIntegrityClient, parse_integrity_payload, router,
};
use tower::ServiceExt;

fn pem_chain(chain: &[Vec<u8>]) -> String {
    chain
        .iter()
        .map(|der| encode_pem_certificate(der))
        .collect()
}

async fn json_body(response: axum::response::Response) -> serde_json::Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

fn test_state(
    generated: &takya_attestation::fixtures::GeneratedChain,
    integrity: FakePlayIntegrityClient,
) -> AppState {
    let snapshot = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../crates/takya-attestation/testdata/revocation/google-sample-status.json");
    let store = RevocationStore::new(None, Some(snapshot), RevocationFailureMode::FailOpen)
        .with_status_url("http://127.0.0.1:1/status");
    let state = AppState::new(
        generated.package_name.clone(),
        generated.cert_sha256_hex.clone(),
        store,
        Box::new(integrity),
    );
    // Tests mint chains with a custom root; the HTTP handler uses Google roots
    // by default. Drive the policy through combine() for custom anchors, and
    // keep HTTP tests focused on nonce/replay. See custom_anchor_policy below.
    let _ = generated;
    state
}

#[tokio::test]
async fn nonce_is_single_use_and_replay_is_rejected() {
    let generated = generate_chain(&FixtureSpec::default());
    let state = test_state(
        &generated,
        FakePlayIntegrityClient::allowing(&generated.package_name, "unused"),
    );
    let app = router(state);
    let nonce_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/nonce")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(nonce_res.status(), StatusCode::OK);
    let nonce_json = json_body(nonce_res).await;
    let nonce = nonce_json["nonce"].as_str().unwrap().to_string();

    let body = serde_json::json!({
        "nonce": nonce,
        "chain_pem": pem_chain(&generated.chain_der),
    });
    let first = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/attest")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::OK);
    let first_json = json_body(first).await;
    // Custom test roots are not Google roots, so the reference server denies.
    assert_eq!(first_json["decision"], "deny");

    let replay = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/attest")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::CONFLICT);
}

#[test]
fn fake_integrity_payload_and_combined_policy() {
    let raw = serde_json::json!({
        "tokenPayloadExternal": {
            "requestDetails": {
                "requestPackageName": "com.example.app",
                "nonce": "abc",
                "requestHash": "abc"
            },
            "appIntegrity": { "appRecognitionVerdict": "PLAY_RECOGNIZED" },
            "deviceIntegrity": { "deviceRecognitionVerdict": ["MEETS_DEVICE_INTEGRITY"] },
            "accountDetails": { "appLicensingVerdict": "LICENSED" }
        }
    });
    let verdict = parse_integrity_payload(&raw);
    assert_eq!(
        verdict.app_recognition_verdict.as_deref(),
        Some("PLAY_RECOGNIZED")
    );

    let generated = generate_chain(&FixtureSpec::default());
    let report = takya_attestation::verify_attestation(
        &generated.chain_der,
        &takya_attestation::AttestationPolicy {
            expected_challenge: generated.challenge.clone(),
            expected_package_names: vec![generated.package_name.clone()],
            expected_cert_sha256: vec![generated.cert_sha256_hex.clone()],
            trust_anchors: vec![generated.root_der.clone()],
            check_validity_at: Some(1_800_000_000),
            ..takya_attestation::AttestationPolicy::default()
        },
    );
    assert!(report.valid, "{:?}", report.findings);

    let allow = combine(
        &CombinedPolicy::default(),
        &report,
        Some(
            &FakePlayIntegrityClient::allowing(&generated.package_name, "abc")
                .response
                .clone()
                .unwrap(),
        ),
        "abc",
        &generated.package_name,
    );
    assert_eq!(allow.decision, Decision::Allow, "{:?}", allow.reasons);

    let mut basic = verdict.clone();
    basic.request_package_name = Some(generated.package_name.clone());
    basic.device_recognition_verdict = vec!["MEETS_BASIC_INTEGRITY".into()];
    let step = combine(
        &CombinedPolicy::default(),
        &report,
        Some(&basic),
        "abc",
        &generated.package_name,
    );
    assert_eq!(step.decision, Decision::StepUp);

    let missing = combine(
        &CombinedPolicy::default(),
        &report,
        None,
        "abc",
        &generated.package_name,
    );
    assert_eq!(missing.decision, Decision::StepUp);

    let bad_nonce = combine(
        &CombinedPolicy::default(),
        &report,
        Some(&verdict),
        "other",
        "com.example.app",
    );
    assert_eq!(bad_nonce.decision, Decision::Deny);
}

#[test]
fn fake_client_returns_configured_error() {
    let client = FakePlayIntegrityClient {
        response: Err("boom".into()),
    };
    assert!(client.decode("pkg", "token").is_err());
}

#[tokio::test]
async fn revocation_fail_closed_without_snapshot() {
    let store = RevocationStore::new(None, None, RevocationFailureMode::FailClosed)
        .with_status_url("http://127.0.0.1:1/status");
    assert!(store.load(1_800_000_000).await.is_err());
}

#[tokio::test]
async fn revocation_fail_open_without_snapshot() {
    let store = RevocationStore::new(None, None, RevocationFailureMode::FailOpen)
        .with_status_url("http://127.0.0.1:1/status");
    let fetch = store.load(1_800_000_000).await.unwrap();
    assert!(fetch.warning.unwrap().contains("fail-open"));
}

#[tokio::test]
async fn revocation_offline_snapshot_loads() {
    let snapshot = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../crates/takya-attestation/testdata/revocation/google-sample-status.json");
    let store = RevocationStore::new(None, Some(snapshot), RevocationFailureMode::FailClosed)
        .with_status_url("http://127.0.0.1:1/status");
    let fetch = store.load(1_800_000_000).await.unwrap();
    assert!(!fetch.list.entries.is_empty());
}

#[tokio::test]
async fn ios_challenge_is_single_use() {
    let generated = generate_chain(&FixtureSpec::default());
    let state = test_state(
        &generated,
        FakePlayIntegrityClient::allowing(&generated.package_name, "unused"),
    );
    let app = router(state);
    let challenge_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/ios/challenge")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(challenge_res.status(), StatusCode::OK);
    let challenge = json_body(challenge_res).await["challenge"]
        .as_str()
        .unwrap()
        .to_string();

    let body = serde_json::json!({
        "challenge": challenge,
        "key_id": "YQ==",
        "attestation": "YQ==",
    });
    let first = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/ios/attest")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::OK);
    let first_json = json_body(first).await;
    assert_eq!(first_json["decision"], "deny");

    let replay = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/ios/attest")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn ios_real_fixture_attest_and_assert() {
    use base64::Engine;
    use takya_app_attest::Environment;

    let generated = generate_chain(&FixtureSpec::default());
    let state = test_state(
        &generated,
        FakePlayIntegrityClient::allowing(&generated.package_name, "unused"),
    )
    .with_ios(
        "6MURL8TA57".into(),
        "de.vincent-haupert.apple-appattest-poc".into(),
        Environment::Development,
        Box::new(takya_attestation_server::FakeDeviceCheckClient {
            response: Ok(takya_attestation_server::DeviceCheckVerdict {
                bit0: Some(false),
                bit1: Some(false),
                last_update_time: None,
            }),
        }),
    )
    .with_now_override(1_611_404_013);

    let fixture: serde_json::Value = serde_json::from_slice(
        &std::fs::read(
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../crates/takya-app-attest/testdata/real/veehaitch-ios-14.4.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let client_data = base64::engine::general_purpose::STANDARD
        .decode(fixture["attestation"]["clientDataBase64"].as_str().unwrap())
        .unwrap();
    let challenge = hex::encode(&client_data);
    state.seed_challenge(&challenge, 1_611_404_013 + 300);

    let app = router(state.clone());
    let attest_body = serde_json::json!({
        "challenge": challenge,
        "key_id": fixture["attestation"]["keyIdBase64"],
        "attestation": fixture["attestation"]["attestationBase64"],
    });
    let attest = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/ios/attest")
                .header("content-type", "application/json")
                .body(Body::from(attest_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(attest.status(), StatusCode::OK);
    let attest_json = json_body(attest).await;
    assert_eq!(attest_json["decision"], "allow", "{attest_json}");

    let assert_challenge = hex::encode(&client_data);
    state.seed_challenge(&assert_challenge, 1_611_404_013 + 300);
    let assert_body = serde_json::json!({
        "challenge": assert_challenge,
        "key_id": fixture["assertion"]["keyIdBase64"],
        "assertion": fixture["assertion"]["assertionBase64"],
        "client_data": fixture["assertion"]["clientDataBase64"],
    });
    let asserted = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/ios/assert")
                .header("content-type", "application/json")
                .body(Body::from(assert_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(asserted.status(), StatusCode::OK);
    let assert_json = json_body(asserted).await;
    assert_eq!(assert_json["decision"], "allow", "{assert_json}");
    assert_eq!(assert_json["counter"], 1);
}

#[tokio::test]
async fn ios_devicecheck_fallback_without_apple_credentials_denies() {
    let generated = generate_chain(&FixtureSpec::default());
    let state = test_state(
        &generated,
        FakePlayIntegrityClient::allowing(&generated.package_name, "unused"),
    );
    let app = router(state);
    let challenge_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/ios/challenge")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let challenge = json_body(challenge_res).await["challenge"]
        .as_str()
        .unwrap()
        .to_string();
    let body = serde_json::json!({
        "challenge": challenge,
        "device_token": "dG9rZW4=",
    });
    let res = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/ios/devicecheck")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let json = json_body(res).await;
    assert_eq!(json["decision"], "deny");
}

#[allow(dead_code)]
fn _keep() {
    let _ = Arc::new(1);
    let _: Option<IntegrityVerdict> = None;
}
