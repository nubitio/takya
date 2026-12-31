use std::fs;
use std::path::PathBuf;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;
use takya_attestation::{
    AttestationPolicy, ChainVerifyOptions, ProvisioningMethod, RevocationList, SecurityLevel,
    VerifiedBootState, decode_pem_certificates, google_software_attestation_roots,
    verify_attestation, verify_certificate_chain,
};
use x509_parser::prelude::FromDer;

fn testdata(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/real")
        .join(rel)
}

fn load_chain(rel: &str) -> Vec<Vec<u8>> {
    decode_pem_certificates(&fs::read_to_string(testdata(rel)).unwrap()).unwrap()
}

fn load_json(rel: &str) -> Value {
    serde_json::from_str(&fs::read_to_string(testdata(rel)).unwrap()).unwrap()
}

fn creation_unix(json: &Value) -> u64 {
    let ms = json["softwareEnforced"]["creationDateTime"]
        .as_str()
        .or_else(|| json["hardwareEnforced"]["creationDateTime"].as_str())
        .expect("creationDateTime");
    ms.parse::<u64>().unwrap() / 1000
}

fn challenge_bytes(json: &Value) -> Vec<u8> {
    STANDARD
        .decode(json["attestationChallenge"].as_str().unwrap())
        .unwrap()
}

fn expected_level(json: &Value) -> SecurityLevel {
    match json["attestationSecurityLevel"].as_str().unwrap() {
        "SOFTWARE" => SecurityLevel::Software,
        "TRUSTED_ENVIRONMENT" => SecurityLevel::TrustedEnvironment,
        "STRONG_BOX" => SecurityLevel::StrongBox,
        other => panic!("unknown level {other}"),
    }
}

fn verify_hardware(pem: &str, json_rel: &str) {
    let json = load_json(json_rel);
    let chain = load_chain(pem);
    let at = creation_unix(&json);
    let verified = verify_certificate_chain(
        &chain,
        &ChainVerifyOptions {
            check_validity_at: Some(at),
            ..ChainVerifyOptions::default()
        },
    )
    .unwrap_or_else(|e| panic!("{pem}: {e}"));
    let description = verified.key_description;
    assert_eq!(
        description.attestation_challenge,
        challenge_bytes(&json),
        "{pem} challenge"
    );
    assert_eq!(
        description.attestation_security_level,
        expected_level(&json),
        "{pem} level"
    );
    assert_eq!(
        description.attestation_version,
        json["attestationVersion"]
            .as_str()
            .unwrap()
            .parse::<u64>()
            .unwrap(),
        "{pem} version"
    );
    if let Some(app) = json["softwareEnforced"]["attestationApplicationId"].as_object() {
        let parsed = description.application_id().expect("application id");
        let expected_pkg = app["packages"][0]["name"].as_str().unwrap();
        assert!(
            parsed
                .package_infos
                .iter()
                .any(|info| info.package_name == expected_pkg),
            "{pem} package {expected_pkg}"
        );
        let digest = hex::encode(
            STANDARD
                .decode(app["signatures"][0].as_str().unwrap())
                .unwrap(),
        );
        assert!(
            parsed.signature_digests.iter().any(|got| got == &digest),
            "{pem} signature digest"
        );
    }
    if let Some(rot) = json["hardwareEnforced"]["rootOfTrust"].as_object() {
        let parsed = description.root_of_trust().expect("rootOfTrust");
        assert_eq!(parsed.device_locked, rot["deviceLocked"].as_bool().unwrap());
        let boot = rot["verifiedBootState"].as_str().unwrap();
        let expected = match boot {
            "VERIFIED" | "Verified" => VerifiedBootState::Verified,
            "UNVERIFIED" | "Unverified" => VerifiedBootState::Unverified,
            "SELF_SIGNED" | "SelfSigned" => VerifiedBootState::SelfSigned,
            "FAILED" | "Failed" => VerifiedBootState::Failed,
            other => panic!("boot {other}"),
        };
        assert_eq!(parsed.verified_boot_state, expected, "{pem} boot");
    }
}

#[test]
fn factory_tee_ec_rsa_and_strongbox_chains_verify() {
    verify_hardware(
        "factory/blueline-sdk28-tee-ec.pem",
        "factory/blueline-sdk28-tee-ec.json",
    );
    verify_hardware(
        "factory/blueline-sdk28-tee-rsa.pem",
        "factory/blueline-sdk28-tee-rsa.json",
    );
    verify_hardware(
        "factory/blueline-sdk28-strongbox-rsa.pem",
        "factory/blueline-sdk28-strongbox-rsa.json",
    );
}

#[test]
fn factory_chains_with_expired_intermediates_still_verify() {
    verify_hardware(
        "factory/walleye-sdk27-tee-ec.pem",
        "factory/walleye-sdk27-tee-ec.json",
    );
    verify_hardware(
        "factory/sony-xperia10-iii-sdk33-tee-ec.pem",
        "factory/sony-xperia10-iii-sdk33-tee-ec.json",
    );
    let chain = load_chain("factory/walleye-sdk27-tee-ec.pem");
    let verified = verify_certificate_chain(
        &chain,
        &ChainVerifyOptions {
            check_validity_at: Some(1_798_733_544),
            ..ChainVerifyOptions::default()
        },
    )
    .unwrap();
    assert_eq!(verified.provisioning, ProvisioningMethod::Factory);
}

#[test]
fn google_sample_concatenated_pem_and_keymaster4_parse() {
    for pem in [
        "google-sample/ec-tee-chain.pem",
        "google-sample/rsa-tee-chain.pem",
    ] {
        let chain = load_chain(pem);
        let verified = verify_certificate_chain(
            &chain,
            &ChainVerifyOptions {
                check_validity_at: Some(1_567_000_000),
                ..ChainVerifyOptions::default()
            },
        )
        .unwrap_or_else(|e| panic!("{pem}: {e}"));
        assert_eq!(verified.key_description.attestation_challenge, b"abc");
        assert_eq!(
            verified.key_description.attestation_security_level,
            SecurityLevel::TrustedEnvironment
        );
        assert!(verified.key_description.application_id().is_some());
    }
}

#[test]
fn rkp_keymint_chains_verify_at_creation_time_and_expire_later() {
    for (pem, json) in [
        ("rkp/akita-sdk34-tee-ec.pem", "rkp/akita-sdk34-tee-ec.json"),
        (
            "rkp/akita-sdk34-tee-rsa.pem",
            "rkp/akita-sdk34-tee-rsa.json",
        ),
        (
            "rkp/akita-sdk34-strongbox-rsa.pem",
            "rkp/akita-sdk34-strongbox-rsa.json",
        ),
        (
            "rkp/caiman-sdk36-tee-ec-rkp.pem",
            "rkp/caiman-sdk36-tee-ec-rkp.json",
        ),
        (
            "rkp/caiman-sdk36-strongbox-ec-rkp.pem",
            "rkp/caiman-sdk36-strongbox-ec-rkp.json",
        ),
    ] {
        verify_hardware(pem, json);
        let chain = load_chain(pem);
        let err = verify_certificate_chain(
            &chain,
            &ChainVerifyOptions {
                check_validity_at: Some(1_798_733_544),
                ..ChainVerifyOptions::default()
            },
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("expired"),
            "{pem} should expire: {err}"
        );
        let verified = verify_certificate_chain(
            &chain,
            &ChainVerifyOptions {
                check_validity_at: Some(creation_unix(&load_json(json))),
                ..ChainVerifyOptions::default()
            },
        )
        .unwrap();
        assert_eq!(verified.provisioning, ProvisioningMethod::Remote);
    }
}

#[test]
fn rkp_2026_ecdsa_root_and_keymint_500_verify() {
    verify_hardware(
        "rkp-2026/tegu-sdk36-tee-ec-2026.pem",
        "rkp-2026/tegu-sdk36-tee-ec-2026.json",
    );
    verify_hardware(
        "rkp-2026/tegu-sdk36-strongbox-ec-2026.pem",
        "rkp-2026/tegu-sdk36-strongbox-ec-2026.json",
    );
    verify_hardware(
        "rkp-2026/frankel-sdk37-tee-ec-keymint500.pem",
        "rkp-2026/frankel-sdk37-tee-ec-keymint500.json",
    );
    let json = load_json("rkp-2026/frankel-sdk37-tee-ec-keymint500.json");
    assert_eq!(json["attestationVersion"], "500");
}

#[test]
fn software_chains_are_rejected_by_hardware_roots_and_parse_with_software_roots() {
    for (pem, json_rel) in [
        (
            "software/marlin-sdk29-software-ec.pem",
            "software/marlin-sdk29-software-ec.json",
        ),
        (
            "software/marlin-sdk29-software-rsa.pem",
            "software/marlin-sdk29-software-rsa.json",
        ),
    ] {
        let chain = load_chain(pem);
        let json = load_json(json_rel);
        let at = creation_unix(&json);
        let err = verify_certificate_chain(
            &chain,
            &ChainVerifyOptions {
                check_validity_at: Some(at),
                ..ChainVerifyOptions::default()
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("trusted Google"), "{err}");

        let verified = verify_certificate_chain(
            &chain,
            &ChainVerifyOptions {
                check_validity_at: Some(at),
                trust_anchors: google_software_attestation_roots().unwrap(),
                ..ChainVerifyOptions::default()
            },
        )
        .unwrap_or_else(|e| panic!("{pem}: {e}"));
        assert_eq!(
            verified.key_description.attestation_security_level,
            SecurityLevel::Software
        );
        assert_eq!(
            verified.key_description.attestation_challenge,
            challenge_bytes(&json)
        );
    }
}

#[test]
fn locked_rkp_device_passes_strict_fintech_policy() {
    let pem = "rkp/caiman-sdk36-tee-ec-rkp.pem";
    let json = load_json("rkp/caiman-sdk36-tee-ec-rkp.json");
    let digest = STANDARD
        .decode(
            json["softwareEnforced"]["attestationApplicationId"]["signatures"][0]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    let policy = AttestationPolicy {
        expected_challenge: challenge_bytes(&json),
        expected_package_names: vec!["com.google.android.attestation".into()],
        expected_cert_sha256: vec![hex::encode(digest)],
        min_os_patch_level: Some(202501),
        check_validity_at: Some(creation_unix(&json)),
        ..AttestationPolicy::default()
    };
    let report = verify_attestation(&load_chain(pem), &policy);
    assert!(report.valid, "{:?}", report.findings);
    let description = report.key_description.unwrap();
    assert!(description.can_sign());
    assert_eq!(description.tee_enforced.algorithm, Some(3));
}

#[test]
fn revoked_serial_from_google_sample_list_is_rejected() {
    let pem = "google-sample/ec-tee-chain.pem";
    let chain = load_chain(pem);
    let list = RevocationList::parse_json(
        &fs::read_to_string(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("testdata/revocation/google-sample-status.json"),
        )
        .unwrap(),
    )
    .unwrap();
    // Mark the factory batch serial from the sample chain as revoked.
    let serial = {
        use x509_parser::prelude::{FromDer, X509Certificate};
        let (_, cert) = X509Certificate::from_der(&chain[1]).unwrap();
        takya_attestation::serial_bytes_to_hex(cert.raw_serial())
    };
    let json =
        format!(r#"{{"entries":{{"{serial}":{{"status":"REVOKED","reason":"KEY_COMPROMISE"}}}}}}"#);
    let mut policy = AttestationPolicy {
        expected_challenge: b"abc".to_vec(),
        allow_unbound_app: true,
        require_device_locked: false,
        allowed_boot_states: vec![VerifiedBootState::Unverified, VerifiedBootState::Verified],
        check_validity_at: Some(1_567_000_000),
        revocation_list: Some(RevocationList::parse_json(&json).unwrap()),
        ..AttestationPolicy::default()
    };
    let report = verify_attestation(&chain, &policy);
    assert!(!report.valid);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.contains("REVOKED") || f.contains("Revoked")),
        "{:?}",
        report.findings
    );

    policy.revocation_list = Some(list);
    let report = verify_attestation(&chain, &policy);
    assert!(report.valid, "{:?}", report.findings);
}

#[test]
fn invalid_leaf_signature_is_rejected() {
    let chain = load_chain("invalid/tags-not-in-ascending-order.pem");
    let err = verify_certificate_chain(
        &chain,
        &ChainVerifyOptions {
            check_validity_at: Some(1_700_000_000),
            ..ChainVerifyOptions::default()
        },
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("signature") || err.to_string().contains("signed"),
        "{err}"
    );
}

#[test]
fn malformed_root_of_trust_boolean_still_reports_locked() {
    let chain = load_chain("invalid/malformed-rot-device-locked.pem");
    let verified = verify_certificate_chain(
        &chain,
        &ChainVerifyOptions {
            check_validity_at: Some(1_640_000_000),
            ..ChainVerifyOptions::default()
        },
    )
    .unwrap();
    assert!(
        verified
            .key_description
            .root_of_trust()
            .unwrap()
            .device_locked
    );
}

#[test]
fn current_google_hardware_roots_include_rsa_and_2026_ecdsa() {
    let roots = takya_attestation::google_hardware_attestation_roots().unwrap();
    assert!(roots.len() >= 2);
    let mut saw_rsa = false;
    let mut saw_ca1 = false;
    for der in roots {
        let (_, cert) = x509_parser::prelude::X509Certificate::from_der(&der).unwrap();
        let subject = cert.subject().to_string();
        if subject.contains("f92009e853b6b045") {
            saw_rsa = true;
        }
        if subject.contains("Key Attestation CA1") {
            saw_ca1 = true;
        }
    }
    assert!(saw_rsa && saw_ca1);
}
