//! Real Apple-rooted fixtures plus negative cases.

use std::fs;
use std::path::PathBuf;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use takya_app_attest::{
    AssertionPolicy, AttestationPolicy, Environment, apple_app_attestation_root, verify_assertion,
    verify_attestation,
};

#[derive(Deserialize)]
struct FixtureFile {
    attestation: AttestationFixture,
    assertion: AssertionFixture,
}

#[derive(Deserialize)]
struct AttestationFixture {
    #[serde(rename = "attestationBase64")]
    attestation_base64: String,
    #[serde(rename = "bundleIdentifier")]
    bundle_identifier: String,
    #[serde(rename = "clientDataBase64")]
    client_data_base64: String,
    environment: String,
    #[serde(rename = "keyIdBase64")]
    key_id_base64: String,
    #[serde(rename = "teamIdentifier")]
    team_identifier: String,
}

#[derive(Deserialize)]
struct AssertionFixture {
    #[serde(rename = "assertionBase64")]
    assertion_base64: String,
    #[serde(rename = "bundleIdentifier")]
    bundle_identifier: String,
    #[serde(rename = "clientDataBase64")]
    client_data_base64: String,
    counter: u32,
    #[serde(rename = "teamIdentifier")]
    team_identifier: String,
}

fn fixture() -> FixtureFile {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/real/veehaitch-ios-14.4.json");
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

/// 2021-01-23T12:13:33Z, inside the leaf validity window.
const FIXTURE_NOW: u64 = 1_611_404_013;

fn decode_b64(value: &str) -> Vec<u8> {
    STANDARD.decode(value.as_bytes()).unwrap()
}

fn attestation_policy(fix: &FixtureFile) -> AttestationPolicy {
    AttestationPolicy {
        team_id: fix.attestation.team_identifier.clone(),
        bundle_id: fix.attestation.bundle_identifier.clone(),
        environment: Environment::parse(&fix.attestation.environment).unwrap(),
        client_data: decode_b64(&fix.attestation.client_data_base64),
        key_id: decode_b64(&fix.attestation.key_id_base64),
        check_validity_at: Some(FIXTURE_NOW),
        trust_anchors: Vec::new(),
    }
}

#[test]
fn apple_root_embeds_and_parses() {
    let der = apple_app_attestation_root().unwrap();
    assert!(der.len() > 200);
}

#[test]
fn real_attestation_and_assertion_verify() {
    let fix = fixture();
    let object = decode_b64(&fix.attestation.attestation_base64);
    let attested = verify_attestation(&object, &attestation_policy(&fix)).unwrap();
    assert_eq!(attested.counter, 0);
    assert_eq!(attested.environment, Environment::Development);
    assert!(!attested.receipt.is_empty());
    assert_eq!(attested.key_id, decode_b64(&fix.attestation.key_id_base64));

    let assertion = decode_b64(&fix.assertion.assertion_base64);
    let verified = verify_assertion(
        &assertion,
        &AssertionPolicy {
            team_id: fix.assertion.team_identifier.clone(),
            bundle_id: fix.assertion.bundle_identifier.clone(),
            client_data: decode_b64(&fix.assertion.client_data_base64),
            public_key: attested.public_key_uncompressed.clone(),
            previous_counter: 0,
        },
    )
    .unwrap();
    assert_eq!(verified.counter, fix.assertion.counter);
}

#[test]
fn real_fixture_rejects_wrong_nonce_app_id_and_env() {
    let fix = fixture();
    let object = decode_b64(&fix.attestation.attestation_base64);

    let mut wrong_nonce = attestation_policy(&fix);
    wrong_nonce.client_data = b"not-the-challenge".to_vec();
    let err = verify_attestation(&object, &wrong_nonce).unwrap_err();
    assert!(err.to_string().contains("nonce"), "{err}");

    let mut wrong_app = attestation_policy(&fix);
    wrong_app.bundle_id = "com.example.other".into();
    let err = verify_attestation(&object, &wrong_app).unwrap_err();
    assert!(err.to_string().contains("rpIdHash"), "{err}");

    let mut wrong_env = attestation_policy(&fix);
    wrong_env.environment = Environment::Production;
    let err = verify_attestation(&object, &wrong_env).unwrap_err();
    assert!(err.to_string().contains("aaguid"), "{err}");
}

#[test]
fn real_fixture_rejects_bad_chain_and_expired_leaf() {
    let fix = fixture();
    let object = decode_b64(&fix.attestation.attestation_base64);

    let mut bad_chain = attestation_policy(&fix);
    bad_chain.trust_anchors = vec![vec![0x30, 0x00]];
    assert!(verify_attestation(&object, &bad_chain).is_err());

    let mut expired = attestation_policy(&fix);
    expired.check_validity_at = Some(1_800_000_000);
    let err = verify_attestation(&object, &expired).unwrap_err();
    assert!(err.to_string().contains("expired"), "{err}");
}

#[test]
fn real_assertion_rejects_replayed_counter_and_wrong_app() {
    let fix = fixture();
    let object = decode_b64(&fix.attestation.attestation_base64);
    let attested = verify_attestation(&object, &attestation_policy(&fix)).unwrap();
    let assertion = decode_b64(&fix.assertion.assertion_base64);

    let replay = verify_assertion(
        &assertion,
        &AssertionPolicy {
            team_id: fix.assertion.team_identifier.clone(),
            bundle_id: fix.assertion.bundle_identifier.clone(),
            client_data: decode_b64(&fix.assertion.client_data_base64),
            public_key: attested.public_key_uncompressed.clone(),
            previous_counter: 1,
        },
    )
    .unwrap_err();
    assert!(replay.to_string().contains("counter"), "{replay}");

    let wrong_app = verify_assertion(
        &assertion,
        &AssertionPolicy {
            team_id: fix.assertion.team_identifier.clone(),
            bundle_id: "com.example.other".into(),
            client_data: decode_b64(&fix.assertion.client_data_base64),
            public_key: attested.public_key_uncompressed.clone(),
            previous_counter: 0,
        },
    )
    .unwrap_err();
    assert!(wrong_app.to_string().contains("rpIdHash"), "{wrong_app}");
}
