//! ECDSA helpers for App Attest certificates (P-256 / P-384) and assertions (P-256).

use p256::ecdsa::signature::hazmat::PrehashVerifier as _;
use sha2::{Digest, Sha256, Sha384};
use x509_parser::prelude::*;

use crate::error::{AppAttestError, Result};

const OID_ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";
const OID_ECDSA_SHA384: &str = "1.2.840.10045.4.3.3";

/// SHA-256 digest.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Constant-time equality for equal-length slices.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Verify that `issuer` signed `cert`.
///
/// Apple's App Attestation Root CA and intermediate are P-384. The leaf
/// credential certificate is P-256. A P-384 issuer may sign with SHA-256;
/// the short digest is left-padded (FIPS 186-4).
pub fn verify_certificate_signature(
    cert: &X509Certificate<'_>,
    issuer: &X509Certificate<'_>,
) -> Result<()> {
    let alg = cert.signature_algorithm.algorithm.to_id_string();
    let digest = match alg.as_str() {
        OID_ECDSA_SHA256 => Sha256::digest(cert.tbs_certificate.as_ref()).to_vec(),
        OID_ECDSA_SHA384 => Sha384::digest(cert.tbs_certificate.as_ref()).to_vec(),
        other => {
            return Err(AppAttestError::msg(format!(
                "unsupported certificate signature algorithm {other}"
            )));
        }
    };
    verify_ecdsa_prehash(
        issuer.public_key().subject_public_key.data.as_ref(),
        &digest,
        cert.signature_value.data.as_ref(),
    )
}

/// Verify an assertion signature.
///
/// Apple's `generateAssertion` signs the 32-byte nonce as the ECDSA message,
/// so the verifier hashes the nonce again (`SHA256(nonce)`). Real device
/// fixtures fail if the nonce is treated as a prehash.
pub fn verify_assertion_signature(
    uncompressed_or_spki: &[u8],
    nonce: &[u8; 32],
    signature: &[u8],
) -> Result<()> {
    let point = if uncompressed_or_spki.len() == 65 && uncompressed_or_spki[0] == 0x04 {
        uncompressed_or_spki.to_vec()
    } else {
        uncompressed_from_spki(uncompressed_or_spki)?
    };
    let digest = sha256(nonce);
    verify_ecdsa_prehash(&point, &digest, signature)
}

fn verify_ecdsa_prehash(sec1: &[u8], digest: &[u8], signature: &[u8]) -> Result<()> {
    if let Ok(key) = p256::ecdsa::VerifyingKey::from_sec1_bytes(sec1) {
        let sig = parse_p256_signature(signature)?;
        let prehash = curve_prehash(digest, 32);
        return key
            .verify_prehash(&prehash, &sig)
            .map_err(|_| AppAttestError::msg("ECDSA P-256 signature verification failed"));
    }
    if let Ok(key) = p384::ecdsa::VerifyingKey::from_sec1_bytes(sec1) {
        let sig = parse_p384_signature(signature)?;
        let prehash = curve_prehash(digest, 48);
        return key
            .verify_prehash(&prehash, &sig)
            .map_err(|_| AppAttestError::msg("ECDSA P-384 signature verification failed"));
    }
    Err(AppAttestError::msg(
        "ECDSA public key is not P-256 or P-384",
    ))
}

fn curve_prehash(digest: &[u8], curve_len: usize) -> Vec<u8> {
    if digest.len() >= curve_len {
        return digest[..curve_len].to_vec();
    }
    let mut padded = vec![0u8; curve_len];
    padded[curve_len - digest.len()..].copy_from_slice(digest);
    padded
}

fn parse_p256_signature(signature: &[u8]) -> Result<p256::ecdsa::Signature> {
    if let Ok(sig) = p256::ecdsa::Signature::from_der(signature) {
        return Ok(sig);
    }
    p256::ecdsa::Signature::from_slice(signature)
        .map_err(|e| AppAttestError::msg(format!("invalid ECDSA P-256 signature: {e}")))
}

fn parse_p384_signature(signature: &[u8]) -> Result<p384::ecdsa::Signature> {
    if let Ok(sig) = p384::ecdsa::Signature::from_der(signature) {
        return Ok(sig);
    }
    p384::ecdsa::Signature::from_slice(signature)
        .map_err(|e| AppAttestError::msg(format!("invalid ECDSA P-384 signature: {e}")))
}

/// Uncompressed X9.62 point from a SEC1 point or SPKI DER.
pub fn uncompressed_from_spki(spki_or_point: &[u8]) -> Result<Vec<u8>> {
    if spki_or_point.len() == 65 && spki_or_point[0] == 0x04 {
        return Ok(spki_or_point.to_vec());
    }
    let (_, spki) = SubjectPublicKeyInfo::from_der(spki_or_point)
        .map_err(|e| AppAttestError::msg(format!("invalid SPKI: {e}")))?;
    let point = spki.subject_public_key.data;
    if point.len() == 65 && point[0] == 0x04 {
        Ok(point.into_owned())
    } else {
        Err(AppAttestError::msg(
            "SPKI does not contain an uncompressed P-256 point",
        ))
    }
}

/// SPKI DER for an uncompressed P-256 point.
pub fn spki_from_uncompressed(point: &[u8]) -> Result<Vec<u8>> {
    if point.len() != 65 || point[0] != 0x04 {
        return Err(AppAttestError::msg("expected uncompressed P-256 point"));
    }
    // Fixed P-256 SPKI prefix (id-ecPublicKey + prime256v1) + BIT STRING.
    let mut der = vec![
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    der.extend_from_slice(point);
    Ok(der)
}
