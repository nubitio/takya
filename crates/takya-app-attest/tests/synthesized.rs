//! Synthesized App Attest chains with a test root.
//!
//! Real Apple fixtures cover the production path. These helpers mint a custom
//! root so negative cases can change nonce, aaguid or counter without breaking
//! Apple's signature.

use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, DnType, IsCa, Issuer, KeyPair,
    PKCS_ECDSA_P256_SHA256,
};
use sha2::{Digest, Sha256};
use takya_app_attest::{
    AAGUID_DEVELOPMENT, AAGUID_PRODUCTION, AssertionPolicy, AttestationPolicy, Environment,
    verify_assertion, verify_attestation,
};

struct Synth {
    root_der: Vec<u8>,
    attestation: Vec<u8>,
    assertion: Vec<u8>,
    key_id: Vec<u8>,
    public_key: Vec<u8>,
    client_data: Vec<u8>,
    team_id: String,
    bundle_id: String,
}

fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn nonce_extension(nonce: &[u8; 32]) -> Vec<u8> {
    // SEQUENCE { [1] EXPLICIT OCTET STRING nonce }
    let mut octet = vec![0x04, 0x20];
    octet.extend_from_slice(nonce);
    let mut explicit = vec![0xa1, octet.len() as u8];
    explicit.extend(octet);
    let mut seq = vec![0x30, explicit.len() as u8];
    seq.extend(explicit);
    seq
}

fn cose_key(point: &[u8]) -> Vec<u8> {
    let mut map = Vec::new();
    ciborium::into_writer(
        &ciborium::Value::Map(vec![
            (
                ciborium::Value::Integer(1.into()),
                ciborium::Value::Integer(2.into()),
            ),
            (
                ciborium::Value::Integer(3.into()),
                ciborium::Value::Integer((-7).into()),
            ),
            (
                ciborium::Value::Integer((-1).into()),
                ciborium::Value::Integer(1.into()),
            ),
            (
                ciborium::Value::Integer((-2).into()),
                ciborium::Value::Bytes(point[1..33].to_vec()),
            ),
            (
                ciborium::Value::Integer((-3).into()),
                ciborium::Value::Bytes(point[33..65].to_vec()),
            ),
        ]),
        &mut map,
    )
    .unwrap();
    map
}

fn encode_attestation(auth_data: &[u8], x5c: Vec<Vec<u8>>, receipt: &[u8]) -> Vec<u8> {
    let value = ciborium::Value::Map(vec![
        (
            ciborium::Value::Text("fmt".into()),
            ciborium::Value::Text("apple-appattest".into()),
        ),
        (
            ciborium::Value::Text("attStmt".into()),
            ciborium::Value::Map(vec![
                (
                    ciborium::Value::Text("x5c".into()),
                    ciborium::Value::Array(x5c.into_iter().map(ciborium::Value::Bytes).collect()),
                ),
                (
                    ciborium::Value::Text("receipt".into()),
                    ciborium::Value::Bytes(receipt.to_vec()),
                ),
            ]),
        ),
        (
            ciborium::Value::Text("authData".into()),
            ciborium::Value::Bytes(auth_data.to_vec()),
        ),
    ]);
    let mut out = Vec::new();
    ciborium::into_writer(&value, &mut out).unwrap();
    out
}

fn encode_assertion(signature: &[u8], auth_data: &[u8]) -> Vec<u8> {
    let value = ciborium::Value::Map(vec![
        (
            ciborium::Value::Text("signature".into()),
            ciborium::Value::Bytes(signature.to_vec()),
        ),
        (
            ciborium::Value::Text("authenticatorData".into()),
            ciborium::Value::Bytes(auth_data.to_vec()),
        ),
    ]);
    let mut out = Vec::new();
    ciborium::into_writer(&value, &mut out).unwrap();
    out
}

fn uncompressed_from_keypair(key: &KeyPair) -> Vec<u8> {
    // rcgen exposes the public key as SEC1; P-256 uncompressed is 65 bytes.
    let raw = key.public_key_raw();
    if raw.len() == 65 {
        raw.to_vec()
    } else {
        panic!("unexpected public key length {}", raw.len());
    }
}

fn mint(environment: Environment, counter: u32, tamper_nonce: bool) -> Synth {
    let team_id = "TEAMID1234".to_string();
    let bundle_id = "com.example.app".to_string();
    let client_data = b"challenge-bytes-32!!!!!!!!!!!!".to_vec();

    let root_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut root_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_params
        .distinguished_name
        .push(DnType::CommonName, "Takya Test App Attest Root");
    let root_cert = root_params.self_signed(&root_key).unwrap();
    let root_issuer = Issuer::new(root_params, root_key);

    let inter_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut inter_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    inter_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    inter_params
        .distinguished_name
        .push(DnType::CommonName, "Takya Test App Attest CA");
    let inter_cert = inter_params.signed_by(&inter_key, &root_issuer).unwrap();
    let inter_issuer = Issuer::new(inter_params, inter_key);

    let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let public_key = uncompressed_from_keypair(&leaf_key);
    let key_id = sha256(&public_key).to_vec();

    let aaguid = match environment {
        Environment::Development => AAGUID_DEVELOPMENT,
        Environment::Production => AAGUID_PRODUCTION,
    };
    let rp_id_hash = sha256(format!("{team_id}.{bundle_id}").as_bytes());
    let cose = cose_key(&public_key);
    let mut auth_data = Vec::new();
    auth_data.extend_from_slice(&rp_id_hash);
    auth_data.push(0x40);
    auth_data.extend_from_slice(&0u32.to_be_bytes());
    auth_data.extend_from_slice(aaguid);
    auth_data.extend_from_slice(&(key_id.len() as u16).to_be_bytes());
    auth_data.extend_from_slice(&key_id);
    auth_data.extend_from_slice(&cose);

    let client_hash = sha256(&client_data);
    let mut composite = auth_data.clone();
    composite.extend_from_slice(&client_hash);
    let mut nonce = sha256(&composite);
    if tamper_nonce {
        nonce[0] ^= 0xff;
    }

    let mut leaf_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, "Takya Test credCert");
    leaf_params
        .custom_extensions
        .push(CustomExtension::from_oid_content(
            &[1, 2, 840, 113635, 100, 8, 2],
            nonce_extension(&nonce),
        ));
    let leaf_cert = leaf_params.signed_by(&leaf_key, &inter_issuer).unwrap();

    let attestation = encode_attestation(
        &auth_data,
        vec![leaf_cert.der().to_vec(), inter_cert.der().to_vec()],
        b"receipt",
    );

    let mut assert_auth = Vec::new();
    assert_auth.extend_from_slice(&rp_id_hash);
    assert_auth.push(0x00);
    assert_auth.extend_from_slice(&counter.to_be_bytes());
    let assert_client = b"request-payload".to_vec();
    let mut assert_comp = assert_auth.clone();
    assert_comp.extend_from_slice(&sha256(&assert_client));
    let assert_nonce = sha256(&assert_comp);
    // App Attest signs the nonce as the ECDSA message (SHA256(nonce)).
    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::{Signature, SigningKey};
    use p256::pkcs8::DecodePrivateKey;
    let signing = SigningKey::from_pkcs8_der(&leaf_key.serialize_der()).unwrap();
    let sig: Signature = signing.sign(&assert_nonce);
    let assertion = encode_assertion(sig.to_der().as_bytes(), &assert_auth);

    Synth {
        root_der: root_cert.der().to_vec(),
        attestation,
        assertion,
        key_id,
        public_key,
        client_data,
        team_id,
        bundle_id,
    }
}

fn policy(s: &Synth, env: Environment) -> AttestationPolicy {
    AttestationPolicy {
        team_id: s.team_id.clone(),
        bundle_id: s.bundle_id.clone(),
        environment: env,
        client_data: s.client_data.clone(),
        key_id: s.key_id.clone(),
        check_validity_at: None,
        trust_anchors: vec![s.root_der.clone()],
    }
}

#[test]
fn synthesized_development_chain_verifies() {
    let s = mint(Environment::Development, 1, false);
    let attested =
        verify_attestation(&s.attestation, &policy(&s, Environment::Development)).unwrap();
    assert_eq!(attested.public_key_uncompressed, s.public_key);
    let verified = verify_assertion(
        &s.assertion,
        &AssertionPolicy {
            team_id: s.team_id.clone(),
            bundle_id: s.bundle_id.clone(),
            client_data: b"request-payload".to_vec(),
            public_key: s.public_key.clone(),
            previous_counter: 0,
        },
    )
    .unwrap();
    assert_eq!(verified.counter, 1);
}

#[test]
fn synthesized_rejects_tampered_nonce_and_wrong_env() {
    let s = mint(Environment::Development, 1, true);
    let err =
        verify_attestation(&s.attestation, &policy(&s, Environment::Development)).unwrap_err();
    assert!(err.to_string().contains("nonce"), "{err}");

    let good = mint(Environment::Development, 1, false);
    let err =
        verify_attestation(&good.attestation, &policy(&good, Environment::Production)).unwrap_err();
    assert!(err.to_string().contains("aaguid"), "{err}");
}

#[test]
fn synthesized_rejects_replayed_counter() {
    let s = mint(Environment::Production, 2, false);
    verify_attestation(&s.attestation, &policy(&s, Environment::Production)).unwrap();
    let err = verify_assertion(
        &s.assertion,
        &AssertionPolicy {
            team_id: s.team_id.clone(),
            bundle_id: s.bundle_id.clone(),
            client_data: b"request-payload".to_vec(),
            public_key: s.public_key.clone(),
            previous_counter: 2,
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("counter"), "{err}");
}
