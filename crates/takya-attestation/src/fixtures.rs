//! Dynamically generated X.509 attestation chains for unit and CLI tests.
//!
//! These helpers mint a custom root → intermediate → leaf chain. They are not a
//! substitute for Google-rooted device attestations.

use p256::Sec1Point;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use sha2::{Digest, Sha256};

use crate::der::{
    TAG_PRINTABLE_STRING, TAG_UTCTIME, Tag, encode_bit_string, encode_bool, encode_enumerated,
    encode_explicit, encode_integer_u64, encode_octet_string, encode_oid, encode_sequence,
    encode_set, encode_tlv,
};
use crate::key_description::{KEY_ATTESTATION_OID_DER, SecurityLevel, VerifiedBootState};

const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];

/// Parameters for a generated attestation chain.
#[derive(Clone, Debug)]
pub struct FixtureSpec {
    pub challenge: Vec<u8>,
    pub security_level: SecurityLevel,
    pub device_locked: bool,
    pub boot_state: VerifiedBootState,
    pub package_name: String,
    pub cert_sha256: [u8; 32],
    pub os_patch_level: u64,
    pub attestation_version: u64,
    pub keymaster_version: u64,
    pub leaf_serial: u64,
    pub intermediate_serial: u64,
    pub expired_leaf: bool,
    pub tamper_leaf_signature: bool,
    /// Common name of the leaf subject, which a real app chooses for itself.
    pub leaf_common_name: String,
    pub root_common_name: String,
    pub expired_root: bool,
}

impl Default for FixtureSpec {
    fn default() -> Self {
        Self {
            challenge: b"takya-challenge-1".to_vec(),
            security_level: SecurityLevel::TrustedEnvironment,
            device_locked: true,
            boot_state: VerifiedBootState::Verified,
            package_name: "io.nubit.takya.sample".into(),
            cert_sha256: [0x11; 32],
            os_patch_level: 202612,
            attestation_version: 300,
            keymaster_version: 300,
            leaf_serial: 0x1001,
            intermediate_serial: 0x1002,
            expired_leaf: false,
            tamper_leaf_signature: false,
            leaf_common_name: "Takya Test Leaf".into(),
            root_common_name: "Takya Test Root".into(),
            expired_root: false,
        }
    }
}

/// Generated chain plus the keys needed to sign payloads with the leaf.
#[derive(Clone, Debug)]
pub struct GeneratedChain {
    pub chain_der: Vec<Vec<u8>>,
    pub root_der: Vec<u8>,
    pub leaf_signing_key: SigningKey,
    pub challenge: Vec<u8>,
    pub package_name: String,
    pub cert_sha256_hex: String,
}

/// Mint a root → intermediate → leaf chain with a valid attestation extension.
pub fn generate_chain(spec: &FixtureSpec) -> GeneratedChain {
    let root_key = random_signing_key();
    let intermediate_key = random_signing_key();
    let leaf_key = random_signing_key();

    let root_name = distinguished_name(&spec.root_common_name);
    let intermediate_name = distinguished_name("Takya Test Intermediate");
    let leaf_name = distinguished_name(&spec.leaf_common_name);
    let root_not_after = if spec.expired_root {
        "210101000000Z"
    } else {
        "400101000000Z"
    };

    let root_der = issue_certificate(IssueParams {
        subject_key: &root_key,
        issuer_key: &root_key,
        serial: 1,
        subject: &root_name,
        issuer: &root_name,
        not_before: "200101000000Z",
        not_after: root_not_after,
        is_ca: true,
        attestation_extension: None,
    });
    let intermediate_der = issue_certificate(IssueParams {
        subject_key: &intermediate_key,
        issuer_key: &root_key,
        serial: spec.intermediate_serial,
        subject: &intermediate_name,
        issuer: &root_name,
        not_before: "200101000000Z",
        not_after: "400101000000Z",
        is_ca: true,
        attestation_extension: None,
    });
    let key_description = encode_key_description(spec);
    let (not_before, not_after) = if spec.expired_leaf {
        ("200101000000Z", "210101000000Z")
    } else {
        ("200101000000Z", "400101000000Z")
    };
    let mut leaf_der = issue_certificate(IssueParams {
        subject_key: &leaf_key,
        issuer_key: &intermediate_key,
        serial: spec.leaf_serial,
        subject: &leaf_name,
        issuer: &intermediate_name,
        not_before,
        not_after,
        is_ca: false,
        attestation_extension: Some(&key_description),
    });
    if spec.tamper_leaf_signature {
        if let Some(last) = leaf_der.last_mut() {
            *last ^= 0xff;
        }
    }

    GeneratedChain {
        chain_der: vec![leaf_der, intermediate_der, root_der.clone()],
        root_der,
        leaf_signing_key: leaf_key,
        challenge: spec.challenge.clone(),
        package_name: spec.package_name.clone(),
        cert_sha256_hex: hex::encode(spec.cert_sha256),
    }
}

/// Sign `payload` with the leaf attested key (DER ECDSA signature).
pub fn sign_with_leaf(chain: &GeneratedChain, payload: &[u8]) -> Vec<u8> {
    let signature: Signature = chain.leaf_signing_key.sign(payload);
    signature.to_der().as_bytes().to_vec()
}

fn random_signing_key() -> SigningKey {
    loop {
        let mut bytes = [0u8; 32];
        getrandom::getrandom(&mut bytes).expect("OS RNG");
        if let Ok(key) = SigningKey::from_bytes((&bytes).into()) {
            return key;
        }
    }
}

struct IssueParams<'a> {
    subject_key: &'a SigningKey,
    issuer_key: &'a SigningKey,
    serial: u64,
    subject: &'a [u8],
    issuer: &'a [u8],
    not_before: &'a str,
    not_after: &'a str,
    is_ca: bool,
    attestation_extension: Option<&'a [u8]>,
}

fn issue_certificate(params: IssueParams<'_>) -> Vec<u8> {
    let IssueParams {
        subject_key,
        issuer_key,
        serial,
        subject,
        issuer,
        not_before,
        not_after,
        is_ca,
        attestation_extension,
    } = params;
    let spki = encode_spki(subject_key.verifying_key());
    let mut tbs_body = Vec::new();
    tbs_body.extend(encode_tlv(
        Tag {
            class: crate::der::Class::ContextSpecific,
            constructed: true,
            number: 0,
        },
        &encode_integer_u64(2),
    ));
    tbs_body.extend(encode_integer_u64(serial));
    tbs_body.extend(ecdsa_sha256_alg());
    tbs_body.extend(issuer);
    tbs_body.extend(encode_sequence(
        &[encode_utc_time(not_before), encode_utc_time(not_after)].concat(),
    ));
    tbs_body.extend(subject);
    tbs_body.extend(spki);
    tbs_body.extend(encode_tlv(
        Tag {
            class: crate::der::Class::ContextSpecific,
            constructed: true,
            number: 3,
        },
        &encode_extensions(is_ca, attestation_extension),
    ));
    let tbs = encode_sequence(&tbs_body);
    let signature: Signature = issuer_key.sign(&tbs);
    let mut cert_body = tbs;
    cert_body.extend(ecdsa_sha256_alg());
    cert_body.extend(encode_bit_string(0, signature.to_der().as_bytes()));
    encode_sequence(&cert_body)
}

fn encode_extensions(is_ca: bool, attestation: Option<&[u8]>) -> Vec<u8> {
    let mut extensions = Vec::new();
    let bc_inner = if is_ca {
        encode_sequence(&encode_bool(true))
    } else {
        encode_sequence(&[])
    };
    extensions.extend(encode_extension(OID_BASIC_CONSTRAINTS, true, &bc_inner));
    if let Some(key_description) = attestation {
        extensions.extend(encode_extension(
            KEY_ATTESTATION_OID_DER,
            false,
            key_description,
        ));
    }
    encode_sequence(&extensions)
}

fn encode_extension(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let mut body = encode_oid(oid);
    if critical {
        body.extend(encode_bool(true));
    }
    body.extend(encode_octet_string(value));
    encode_sequence(&body)
}

fn encode_key_description(spec: &FixtureSpec) -> Vec<u8> {
    let software = encode_authorization_list(None, Some(&encode_application_id(spec)), None);
    let tee = encode_authorization_list(
        Some(&encode_root_of_trust(spec)),
        None,
        Some(spec.os_patch_level),
    );
    let mut body = Vec::new();
    body.extend(encode_integer_u64(spec.attestation_version));
    body.extend(encode_enumerated(spec.security_level as u64));
    body.extend(encode_integer_u64(spec.keymaster_version));
    body.extend(encode_enumerated(spec.security_level as u64));
    body.extend(encode_octet_string(&spec.challenge));
    body.extend(encode_octet_string(&[]));
    body.extend(software);
    body.extend(tee);
    encode_sequence(&body)
}

fn encode_authorization_list(
    root_of_trust: Option<&[u8]>,
    application_id: Option<&[u8]>,
    os_patch_level: Option<u64>,
) -> Vec<u8> {
    let mut body = Vec::new();
    if let Some(rot) = root_of_trust {
        body.extend(encode_explicit(704, rot));
    }
    if let Some(patch) = os_patch_level {
        body.extend(encode_explicit(705, &encode_integer_u64(140000)));
        body.extend(encode_explicit(706, &encode_integer_u64(patch)));
        body.extend(encode_explicit(718, &encode_integer_u64(20261201)));
        body.extend(encode_explicit(719, &encode_integer_u64(20261201)));
    }
    if let Some(app) = application_id {
        body.extend(encode_explicit(709, &encode_octet_string(app)));
    }
    encode_sequence(&body)
}

fn encode_root_of_trust(spec: &FixtureSpec) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend(encode_octet_string(&[0x42; 32]));
    body.extend(encode_bool(spec.device_locked));
    body.extend(encode_enumerated(spec.boot_state as u64));
    body.extend(encode_octet_string(&[0x24; 32]));
    encode_sequence(&body)
}

fn encode_application_id(spec: &FixtureSpec) -> Vec<u8> {
    let mut pkg = Vec::new();
    pkg.extend(encode_octet_string(spec.package_name.as_bytes()));
    pkg.extend(encode_integer_u64(1));
    let package_info = encode_sequence(&pkg);
    let packages = encode_set(&package_info);
    let digest = encode_set(&encode_octet_string(&spec.cert_sha256));
    encode_sequence(&[packages, digest].concat())
}

fn encode_spki(key: &p256::ecdsa::VerifyingKey) -> Vec<u8> {
    let point: Sec1Point = key.to_sec1_point(false);
    let mut alg = encode_oid(OID_EC_PUBLIC_KEY);
    alg.extend(encode_oid(OID_PRIME256V1));
    let mut body = encode_sequence(&alg);
    body.extend(encode_bit_string(0, point.as_bytes()));
    encode_sequence(&body)
}

fn ecdsa_sha256_alg() -> Vec<u8> {
    encode_sequence(&encode_oid(OID_ECDSA_SHA256))
}

fn distinguished_name(cn: &str) -> Vec<u8> {
    let mut atv = encode_oid(OID_CN);
    atv.extend(encode_tlv(TAG_PRINTABLE_STRING, cn.as_bytes()));
    let rdn = encode_set(&encode_sequence(&atv));
    encode_sequence(&rdn)
}

fn encode_utc_time(value: &str) -> Vec<u8> {
    encode_tlv(TAG_UTCTIME, value.as_bytes())
}

/// SHA-256 helper kept so tests can mint matching package digests.
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Encode a serial the same way the revocation checker does.
pub fn serial_hex(serial: u64) -> String {
    crate::revocation::serial_bytes_to_hex(&serial.to_be_bytes())
}
