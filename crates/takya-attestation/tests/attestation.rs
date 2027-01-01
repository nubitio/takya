use takya_attestation::fixtures::{FixtureSpec, generate_chain, serial_hex, sign_with_leaf};
use takya_attestation::{
    AttestationPolicy, RevocationList, SecurityLevel, VerificationMode, VerifiedBootState,
    boot_state_cross_check, verify_attestation, verify_attested_signature,
};

fn policy_for(chain: &takya_attestation::fixtures::GeneratedChain) -> AttestationPolicy {
    AttestationPolicy {
        expected_challenge: chain.challenge.clone(),
        expected_package_names: vec![chain.package_name.clone()],
        expected_cert_sha256: vec![chain.cert_sha256_hex.clone()],
        trust_anchors: vec![chain.root_der.clone()],
        check_validity_at: Some(1_800_000_000),
        ..AttestationPolicy::default()
    }
}

#[test]
fn valid_tee_chain_passes_strict_policy() {
    let generated = generate_chain(&FixtureSpec::default());
    let report = verify_attestation(&generated.chain_der, &policy_for(&generated));
    assert!(report.valid, "{:?}", report.findings);
    let description = report.key_description.expect("parsed KeyDescription");
    assert_eq!(
        description.attestation_security_level,
        SecurityLevel::TrustedEnvironment
    );
    assert_eq!(description.attestation_version, 300);
    let root = description.root_of_trust().expect("rootOfTrust");
    assert!(root.device_locked);
    assert_eq!(root.verified_boot_state, VerifiedBootState::Verified);
    assert!(root.verified_boot_hash.is_some());
    assert_eq!(description.os_patch_level(), Some(202612));
    assert!(report.leaf_public_key_der.is_some());
}

#[test]
fn valid_strongbox_chain_passes() {
    let generated = generate_chain(&FixtureSpec {
        security_level: SecurityLevel::StrongBox,
        ..FixtureSpec::default()
    });
    let mut policy = policy_for(&generated);
    policy.min_security_level = SecurityLevel::StrongBox;
    let report = verify_attestation(&generated.chain_der, &policy);
    assert!(report.valid, "{:?}", report.findings);
}

#[test]
fn keymaster_and_keymint_versions_parse() {
    for (attestation_version, keymaster_version) in [
        (1, 2),
        (2, 3),
        (3, 4),
        (4, 41),
        (100, 100),
        (200, 200),
        (300, 300),
    ] {
        let generated = generate_chain(&FixtureSpec {
            attestation_version,
            keymaster_version,
            ..FixtureSpec::default()
        });
        let report = verify_attestation(&generated.chain_der, &policy_for(&generated));
        assert!(
            report.valid,
            "version {attestation_version}: {:?}",
            report.findings
        );
        let description = report.key_description.unwrap();
        assert_eq!(description.attestation_version, attestation_version);
        assert_eq!(description.keymaster_version, keymaster_version);
    }
}

#[test]
fn wrong_challenge_is_rejected() {
    let generated = generate_chain(&FixtureSpec::default());
    let mut policy = policy_for(&generated);
    policy.expected_challenge = b"other-challenge".to_vec();
    let report = verify_attestation(&generated.chain_der, &policy);
    assert!(!report.valid);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.contains("attestationChallenge"))
    );
}

#[test]
fn missing_expected_challenge_is_rejected() {
    let generated = generate_chain(&FixtureSpec::default());
    let mut policy = policy_for(&generated);
    policy.expected_challenge = Vec::new();
    let report = verify_attestation(&generated.chain_der, &policy);
    assert!(!report.valid);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.contains("no expected challenge"))
    );
}

#[test]
fn policy_without_app_binding_is_rejected_unless_allowed() {
    let generated = generate_chain(&FixtureSpec::default());
    let mut policy = policy_for(&generated);
    policy.expected_package_names = Vec::new();
    policy.expected_cert_sha256 = Vec::new();
    let report = verify_attestation(&generated.chain_der, &policy);
    assert!(!report.valid);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.contains("not bound to an app"))
    );

    policy.allow_unbound_app = true;
    let report = verify_attestation(&generated.chain_der, &policy);
    assert!(report.valid, "{:?}", report.findings);
}

#[test]
fn unlocked_bootloader_is_rejected() {
    let generated = generate_chain(&FixtureSpec {
        device_locked: false,
        boot_state: VerifiedBootState::Unverified,
        ..FixtureSpec::default()
    });
    let report = verify_attestation(&generated.chain_der, &policy_for(&generated));
    assert!(!report.valid);
    assert!(report.findings.iter().any(|f| f.contains("unlocked")));
}

#[test]
fn unverified_boot_state_is_rejected() {
    let generated = generate_chain(&FixtureSpec {
        boot_state: VerifiedBootState::Unverified,
        ..FixtureSpec::default()
    });
    let report = verify_attestation(&generated.chain_der, &policy_for(&generated));
    assert!(!report.valid);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.contains("verifiedBootState"))
    );
}

#[test]
fn software_only_is_rejected_under_tee_policy() {
    let generated = generate_chain(&FixtureSpec {
        security_level: SecurityLevel::Software,
        ..FixtureSpec::default()
    });
    let report = verify_attestation(&generated.chain_der, &policy_for(&generated));
    assert!(!report.valid);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.contains("attestationSecurityLevel"))
    );
}

#[test]
fn wrong_package_or_cert_sha256_is_rejected() {
    let generated = generate_chain(&FixtureSpec::default());
    let mut policy = policy_for(&generated);
    policy.expected_package_names = vec!["com.other.app".into()];
    let report = verify_attestation(&generated.chain_der, &policy);
    assert!(!report.valid);
    assert!(report.findings.iter().any(|f| f.contains("package")));

    let mut policy = policy_for(&generated);
    policy.expected_cert_sha256 =
        vec!["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()];
    let report = verify_attestation(&generated.chain_der, &policy);
    assert!(!report.valid);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.contains("expected_cert_sha256"))
    );
}

#[test]
fn revoked_intermediate_or_leaf_serial_is_rejected() {
    let generated = generate_chain(&FixtureSpec::default());
    let leaf_json = format!(
        r#"{{"entries":{{"{}":{{"status":"REVOKED","reason":"KEY_COMPROMISE"}}}}}}"#,
        serial_hex(0x1001)
    );
    let mut policy = policy_for(&generated);
    policy.revocation_list = Some(RevocationList::parse_json(&leaf_json).unwrap());
    let report = verify_attestation(&generated.chain_der, &policy);
    assert!(!report.valid);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.contains("REVOKED") || f.contains("Revoked"))
    );

    let intermediate_json = format!(
        r#"{{"entries":{{"{}":{{"status":"SUSPENDED","reason":"SOFTWARE_FLAW"}}}}}}"#,
        serial_hex(0x1002)
    );
    let mut policy = policy_for(&generated);
    policy.revocation_list = Some(RevocationList::parse_json(&intermediate_json).unwrap());
    let report = verify_attestation(&generated.chain_der, &policy);
    assert!(!report.valid);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.contains("SUSPENDED") || f.contains("Suspended"))
    );
}

#[test]
fn expired_leaf_is_ignored_because_the_device_sets_that_period() {
    let generated = generate_chain(&FixtureSpec {
        expired_leaf: true,
        ..FixtureSpec::default()
    });
    let report = verify_attestation(&generated.chain_der, &policy_for(&generated));
    assert!(report.valid, "{:?}", report.findings);
}

/// Subject `SERIALNUMBER` of the Google factory roots, which are exempt from expiry.
const FACTORY_SERIAL: &str = "f92009e853b6b045";

#[test]
fn expired_leaf_naming_the_factory_root_does_not_change_leaf_handling() {
    let generated = generate_chain(&FixtureSpec {
        expired_leaf: true,
        leaf_common_name: FACTORY_SERIAL.into(),
        ..FixtureSpec::default()
    });
    let report = verify_attestation(&generated.chain_der, &policy_for(&generated));
    assert!(report.valid, "{:?}", report.findings);
}

#[test]
fn expired_factory_root_is_accepted_only_as_a_trust_anchor() {
    let generated = generate_chain(&FixtureSpec {
        expired_root: true,
        root_common_name: FACTORY_SERIAL.into(),
        ..FixtureSpec::default()
    });
    let report = verify_attestation(&generated.chain_der, &policy_for(&generated));
    assert!(report.valid, "{:?}", report.findings);

    let ordinary = generate_chain(&FixtureSpec {
        expired_root: true,
        ..FixtureSpec::default()
    });
    let report = verify_attestation(&ordinary.chain_der, &policy_for(&ordinary));
    assert!(!report.valid);
    assert!(report.findings.iter().any(|f| f.contains("expired")));
}

#[test]
fn tampered_signature_is_rejected() {
    let generated = generate_chain(&FixtureSpec {
        tamper_leaf_signature: true,
        ..FixtureSpec::default()
    });
    let report = verify_attestation(&generated.chain_der, &policy_for(&generated));
    assert!(!report.valid);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.contains("signature") || f.contains("signed"))
    );
}

#[test]
fn report_only_mode_keeps_findings_without_being_valid() {
    let generated = generate_chain(&FixtureSpec::default());
    let mut policy = policy_for(&generated);
    policy.expected_challenge = b"mismatch".to_vec();
    policy.mode = VerificationMode::ReportOnly;
    let report = verify_attestation(&generated.chain_der, &policy);
    assert!(!report.valid);
    assert_eq!(report.mode, VerificationMode::ReportOnly);
    assert!(!report.findings.is_empty());
    assert!(report.key_description.is_some());
}

#[test]
fn attested_key_signs_and_verifies_payload() {
    let generated = generate_chain(&FixtureSpec::default());
    let report = verify_attestation(&generated.chain_der, &policy_for(&generated));
    assert!(report.valid, "{:?}", report.findings);
    let payload = b"challenge-and-request-binding";
    let signature = sign_with_leaf(&generated, payload);
    verify_attested_signature(
        report.leaf_public_key_der.as_ref().unwrap(),
        payload,
        &signature,
    )
    .unwrap();
    assert!(
        verify_attested_signature(
            report.leaf_public_key_der.as_ref().unwrap(),
            b"tampered",
            &signature,
        )
        .is_err()
    );
}

#[test]
fn google_roots_are_embedded_and_parse() {
    let roots = takya_attestation::google_hardware_attestation_roots().unwrap();
    assert!(roots.len() >= 2);
}

#[test]
fn boot_state_cross_check_flags_client_attestation_mismatch() {
    assert!(boot_state_cross_check(Some("green"), VerifiedBootState::Verified, true).is_none());
    assert!(
        boot_state_cross_check(Some("green"), VerifiedBootState::Unverified, false)
            .unwrap()
            .contains("disagrees")
    );
    assert!(boot_state_cross_check(None, VerifiedBootState::Verified, true).is_none());
}
