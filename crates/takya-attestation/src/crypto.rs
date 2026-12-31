//! Signature verification for X.509 certificates and attested keys.

use p256::ecdsa::signature::hazmat::PrehashVerifier as _;
use rsa::{Pkcs1v15Sign, PublicKey};
use sha2::{Digest, Sha256, Sha384, Sha512};
use x509_parser::prelude::*;

use crate::error::{AttestationError, Result};

const OID_SHA256_RSA: &str = "1.2.840.113549.1.1.11";
const OID_SHA384_RSA: &str = "1.2.840.113549.1.1.12";
const OID_SHA512_RSA: &str = "1.2.840.113549.1.1.13";
const OID_ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";
const OID_ECDSA_SHA384: &str = "1.2.840.10045.4.3.3";
const OID_ECDSA_SHA512: &str = "1.2.840.10045.4.3.4";

/// Verify that `issuer` signed `cert`.
pub fn verify_certificate_signature(
    cert: &X509Certificate<'_>,
    issuer: &X509Certificate<'_>,
) -> Result<()> {
    let alg = cert.signature_algorithm.algorithm.to_id_string();
    verify_signature(
        issuer.public_key().raw,
        &alg,
        cert.tbs_certificate.as_ref(),
        cert.signature_value.data.as_ref(),
    )
}

/// Verify a signature over `payload` with the given SPKI DER and algorithm OID.
pub fn verify_signature(
    spki_der: &[u8],
    alg_oid: &str,
    payload: &[u8],
    signature: &[u8],
) -> Result<()> {
    match alg_oid {
        OID_SHA256_RSA => verify_rsa_sha256(spki_der, payload, signature),
        OID_SHA384_RSA => verify_rsa_sha384(spki_der, payload, signature),
        OID_SHA512_RSA => verify_rsa_sha512(spki_der, payload, signature),
        OID_ECDSA_SHA256 => verify_ecdsa(spki_der, payload, signature, HashAlg::Sha256),
        OID_ECDSA_SHA384 => verify_ecdsa(spki_der, payload, signature, HashAlg::Sha384),
        OID_ECDSA_SHA512 => verify_ecdsa(spki_der, payload, signature, HashAlg::Sha512),
        other => Err(AttestationError::msg(format!(
            "unsupported signature algorithm {other}"
        ))),
    }
}

/// Verify an attested-key signature. ECDSA signatures may be DER or raw `r||s`.
pub fn verify_attested_signature(spki_der: &[u8], payload: &[u8], signature: &[u8]) -> Result<()> {
    if rsa_public_key(spki_der).is_ok() {
        return verify_rsa_sha256(spki_der, payload, signature);
    }
    if p256_public_key(spki_der).is_ok() {
        return verify_ecdsa(spki_der, payload, signature, HashAlg::Sha256);
    }
    if p384_public_key(spki_der).is_ok() {
        return verify_ecdsa(spki_der, payload, signature, HashAlg::Sha384);
    }
    Err(AttestationError::msg(
        "attested public key is neither RSA nor ECDSA P-256/P-384",
    ))
}

fn rsa_public_key(spki_der: &[u8]) -> Result<PublicKey> {
    rsa::pkcs8::DecodePublicKey::from_public_key_der(spki_der)
        .map_err(|e| AttestationError::msg(format!("invalid RSA SPKI: {e}")))
}

fn p256_public_key(spki_der: &[u8]) -> Result<p256::PublicKey> {
    p256::pkcs8::DecodePublicKey::from_public_key_der(spki_der)
        .map_err(|e| AttestationError::msg(format!("invalid P-256 SPKI: {e}")))
}

fn p384_public_key(spki_der: &[u8]) -> Result<p384::PublicKey> {
    p384::pkcs8::DecodePublicKey::from_public_key_der(spki_der)
        .map_err(|e| AttestationError::msg(format!("invalid P-384 SPKI: {e}")))
}

fn verify_rsa_sha256(spki_der: &[u8], payload: &[u8], signature: &[u8]) -> Result<()> {
    let key = rsa_public_key(spki_der)?;
    let digest = Sha256::digest(payload);
    key.verify(
        Pkcs1v15Sign::new::<rsa::sha2::Sha256>(),
        digest.as_slice(),
        signature,
    )
    .map_err(|_| AttestationError::msg("RSA signature verification failed"))
}

fn verify_rsa_sha384(spki_der: &[u8], payload: &[u8], signature: &[u8]) -> Result<()> {
    let key = rsa_public_key(spki_der)?;
    let digest = Sha384::digest(payload);
    key.verify(
        Pkcs1v15Sign::new::<rsa::sha2::Sha384>(),
        digest.as_slice(),
        signature,
    )
    .map_err(|_| AttestationError::msg("RSA signature verification failed"))
}

fn verify_rsa_sha512(spki_der: &[u8], payload: &[u8], signature: &[u8]) -> Result<()> {
    let key = rsa_public_key(spki_der)?;
    let digest = Sha512::digest(payload);
    key.verify(
        Pkcs1v15Sign::new::<rsa::sha2::Sha512>(),
        digest.as_slice(),
        signature,
    )
    .map_err(|_| AttestationError::msg("RSA signature verification failed"))
}

#[derive(Clone, Copy)]
enum HashAlg {
    Sha256,
    Sha384,
    Sha512,
}

fn verify_ecdsa(spki_der: &[u8], payload: &[u8], signature: &[u8], hash: HashAlg) -> Result<()> {
    if let Ok(key) = p256::pkcs8::DecodePublicKey::from_public_key_der(spki_der) {
        let key: p256::ecdsa::VerifyingKey = key;
        let digest = hash_payload(payload, hash, 32)?;
        let sig = parse_p256_signature(signature)?;
        return key
            .verify_prehash(&digest, &sig)
            .map_err(|_| AttestationError::msg("ECDSA P-256 signature verification failed"));
    }
    if let Ok(key) = p384::pkcs8::DecodePublicKey::from_public_key_der(spki_der) {
        let key: p384::ecdsa::VerifyingKey = key;
        let digest = hash_payload(payload, hash, 48)?;
        let sig = parse_p384_signature(signature)?;
        return key
            .verify_prehash(&digest, &sig)
            .map_err(|_| AttestationError::msg("ECDSA P-384 signature verification failed"));
    }
    Err(AttestationError::msg(
        "ECDSA public key is not P-256 or P-384",
    ))
}

fn hash_payload(payload: &[u8], hash: HashAlg, curve_len: usize) -> Result<Vec<u8>> {
    let digest = match hash {
        HashAlg::Sha256 => Sha256::digest(payload).to_vec(),
        HashAlg::Sha384 => Sha384::digest(payload).to_vec(),
        HashAlg::Sha512 => Sha512::digest(payload).to_vec(),
    };
    // ECDSA treats the hash as an integer modulo the curve order (FIPS 186-4).
    // A P-384 issuer signing with SHA-256 is common on factory Pixel chains:
    // left-pad a short digest, and keep the leftmost bytes when the digest is
    // longer than the curve.
    if digest.len() >= curve_len {
        return Ok(digest[..curve_len].to_vec());
    }
    let mut padded = vec![0u8; curve_len];
    padded[curve_len - digest.len()..].copy_from_slice(&digest);
    Ok(padded)
}

fn parse_p256_signature(signature: &[u8]) -> Result<p256::ecdsa::Signature> {
    if let Ok(sig) = p256::ecdsa::Signature::from_der(signature) {
        return Ok(sig);
    }
    p256::ecdsa::Signature::from_slice(signature)
        .map_err(|e| AttestationError::msg(format!("invalid ECDSA P-256 signature: {e}")))
}

fn parse_p384_signature(signature: &[u8]) -> Result<p384::ecdsa::Signature> {
    if let Ok(sig) = p384::ecdsa::Signature::from_der(signature) {
        return Ok(sig);
    }
    p384::ecdsa::Signature::from_slice(signature)
        .map_err(|e| AttestationError::msg(format!("invalid ECDSA P-384 signature: {e}")))
}
