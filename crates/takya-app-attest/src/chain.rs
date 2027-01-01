//! X.509 path validation for App Attest `x5c` chains.

use x509_parser::prelude::*;

use crate::crypto::verify_certificate_signature;
use crate::error::{AppAttestError, Result};
use crate::roots::default_trust_anchors;

/// OID of the App Attest nonce extension: `1.2.840.113635.100.8.2`.
pub const APPLE_NONCE_OID: &str = "1.2.840.113635.100.8.2";

/// Successfully parsed App Attest certificate chain.
#[derive(Clone, Debug)]
pub struct VerifiedAppAttestChain {
    pub leaf_der: Vec<u8>,
    pub leaf_uncompressed_public_key: Vec<u8>,
    pub nonce: [u8; 32],
}

/// Verify `x5c` (leaf first) against Apple or custom anchors and extract the nonce.
pub fn verify_x5c_chain(
    x5c: &[Vec<u8>],
    trust_anchors: &[Vec<u8>],
    check_validity_at: Option<u64>,
) -> Result<VerifiedAppAttestChain> {
    if x5c.is_empty() {
        return Err(AppAttestError::msg("x5c chain is empty"));
    }
    let parsed = parse_chain(x5c)?;
    let anchors = if trust_anchors.is_empty() {
        default_trust_anchors()?
    } else {
        trust_anchors.to_vec()
    };
    verify_signatures(&parsed, &anchors)?;
    let now = check_validity_at.unwrap_or_else(unix_now);
    verify_validity(&parsed, now)?;
    let nonce = extract_nonce(&parsed[0])?;
    let leaf_uncompressed_public_key = parsed[0]
        .public_key()
        .subject_public_key
        .data
        .as_ref()
        .to_vec();
    if leaf_uncompressed_public_key.len() != 65 || leaf_uncompressed_public_key[0] != 0x04 {
        return Err(AppAttestError::msg(
            "credCert public key is not an uncompressed P-256 point",
        ));
    }
    Ok(VerifiedAppAttestChain {
        leaf_der: x5c[0].clone(),
        leaf_uncompressed_public_key,
        nonce,
    })
}

fn parse_chain(chain: &[Vec<u8>]) -> Result<Vec<X509Certificate<'_>>> {
    let mut parsed = Vec::with_capacity(chain.len());
    for (i, der) in chain.iter().enumerate() {
        let (rest, cert) = X509Certificate::from_der(der).map_err(|e| {
            AppAttestError::msg(format!("certificate {i} is not valid X.509 DER: {e}"))
        })?;
        if !rest.is_empty() {
            return Err(AppAttestError::msg(format!(
                "certificate {i} has trailing bytes after DER"
            )));
        }
        parsed.push(cert);
    }
    Ok(parsed)
}

fn verify_signatures(chain: &[X509Certificate<'_>], anchors: &[Vec<u8>]) -> Result<()> {
    for i in 0..chain.len().saturating_sub(1) {
        verify_certificate_signature(&chain[i], &chain[i + 1]).map_err(|e| {
            AppAttestError::msg(format!(
                "certificate {i} is not signed by certificate {}: {e}",
                i + 1
            ))
        })?;
    }
    let last = chain.last().expect("non-empty");
    if anchor_matches(last, anchors)? {
        if last.subject() == last.issuer() {
            verify_certificate_signature(last, last).map_err(|e| {
                AppAttestError::msg(format!("trust anchor is not self-signed: {e}"))
            })?;
        }
        return Ok(());
    }
    for anchor_der in anchors {
        let (_, anchor) = X509Certificate::from_der(anchor_der).map_err(|e| {
            AppAttestError::msg(format!("trust anchor is not valid X.509 DER: {e}"))
        })?;
        if last.issuer() == anchor.subject() && verify_certificate_signature(last, &anchor).is_ok()
        {
            return Ok(());
        }
    }
    Err(AppAttestError::msg(
        "certificate chain does not terminate at the Apple App Attestation Root CA or a custom root",
    ))
}

fn anchor_matches(cert: &X509Certificate<'_>, anchors: &[Vec<u8>]) -> Result<bool> {
    let der = cert.as_ref();
    for anchor in anchors {
        if der == anchor.as_slice() {
            return Ok(true);
        }
        let (_, parsed) = X509Certificate::from_der(anchor).map_err(|e| {
            AppAttestError::msg(format!("trust anchor is not valid X.509 DER: {e}"))
        })?;
        if cert.subject() == parsed.subject()
            && cert.public_key().raw == parsed.public_key().raw
            && cert.serial == parsed.serial
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn verify_validity(chain: &[X509Certificate<'_>], now: u64) -> Result<()> {
    let now_i = i64::try_from(now).unwrap_or(i64::MAX);
    for (i, cert) in chain.iter().enumerate() {
        let not_before = cert.validity().not_before.timestamp();
        let not_after = cert.validity().not_after.timestamp();
        if now_i < not_before {
            return Err(AppAttestError::msg(format!(
                "certificate {i} is not yet valid (notBefore={not_before}, now={now})"
            )));
        }
        if now_i > not_after {
            return Err(AppAttestError::msg(format!(
                "certificate {i} has expired (notAfter={not_after}, now={now})"
            )));
        }
    }
    Ok(())
}

fn extract_nonce(leaf: &X509Certificate<'_>) -> Result<[u8; 32]> {
    let ext = leaf
        .extensions()
        .iter()
        .find(|ext| ext.oid.to_id_string() == APPLE_NONCE_OID)
        .ok_or_else(|| {
            AppAttestError::msg(
                "credCert missing App Attest nonce extension 1.2.840.113635.100.8.2",
            )
        })?;
    parse_nonce_extension(ext.value)
}

/// Parse `SEQUENCE { [1] EXPLICIT OCTET STRING nonce }`.
pub fn parse_nonce_extension(der: &[u8]) -> Result<[u8; 32]> {
    let octet = find_octet_string(der).ok_or_else(|| {
        AppAttestError::msg("App Attest nonce extension is not a DER sequence with an octet string")
    })?;
    if octet.len() != 32 {
        return Err(AppAttestError::msg(format!(
            "App Attest nonce must be 32 bytes, got {}",
            octet.len()
        )));
    }
    let mut nonce = [0u8; 32];
    nonce.copy_from_slice(octet);
    Ok(nonce)
}

fn find_octet_string(der: &[u8]) -> Option<&[u8]> {
    let mut i = 0;
    while i < der.len() {
        let tag = der[i];
        i += 1;
        if i >= der.len() {
            return None;
        }
        let (len, hdr) = read_len(&der[i..])?;
        i += hdr;
        if i + len > der.len() {
            return None;
        }
        let body = &der[i..i + len];
        if tag == 0x04 {
            return Some(body);
        }
        if tag == 0x30 || tag == 0xa1 || tag & 0x20 != 0 {
            if let Some(found) = find_octet_string(body) {
                return Some(found);
            }
        }
        i += len;
    }
    None
}

fn read_len(bytes: &[u8]) -> Option<(usize, usize)> {
    if bytes.is_empty() {
        return None;
    }
    if bytes[0] < 0x80 {
        return Some((usize::from(bytes[0]), 1));
    }
    let n = usize::from(bytes[0] & 0x7f);
    if n == 0 || n > 2 || bytes.len() < 1 + n {
        return None;
    }
    let mut len = 0usize;
    for b in &bytes[1..1 + n] {
        len = (len << 8) | usize::from(*b);
    }
    Some((len, 1 + n))
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
