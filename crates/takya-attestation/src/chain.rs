//! X.509 path validation for Android Key Attestation certificate chains.

use x509_parser::prelude::*;

use crate::crypto::verify_certificate_signature;
use crate::error::{AttestationError, Result};
use crate::key_description::{KEY_ATTESTATION_OID, KeyDescription, parse_key_description};
use crate::revocation::RevocationList;
use crate::roots::{GOOGLE_FACTORY_RSA_SERIAL, google_hardware_attestation_roots};

/// Options for path validation.
#[derive(Clone, Debug, Default)]
pub struct ChainVerifyOptions {
    /// Unix timestamp used for validity checks. `None` means "now".
    pub check_validity_at: Option<u64>,
    /// Custom trust anchors (DER). Empty means the embedded Google roots.
    pub trust_anchors: Vec<Vec<u8>>,
    /// Optional parsed revocation list.
    pub revocation_list: Option<RevocationList>,
}

/// Successfully parsed attestation chain.
#[derive(Clone, Debug)]
pub struct VerifiedChain {
    pub certificates_der: Vec<Vec<u8>>,
    pub key_description: KeyDescription,
    pub leaf_spki_der: Vec<u8>,
    pub attestation_cert_index: usize,
}

/// Verify leaf → intermediate(s) → root and extract the Key Attestation extension.
///
/// `chain` is leaf-first, matching `KeyStore.getCertificateChain()`.
pub fn verify_certificate_chain(
    chain: &[Vec<u8>],
    options: &ChainVerifyOptions,
) -> Result<VerifiedChain> {
    if chain.is_empty() {
        return Err(AttestationError::msg("certificate chain is empty"));
    }
    let parsed = parse_chain(chain)?;
    let anchors = load_anchors(&options.trust_anchors)?;
    let now = options.check_validity_at.unwrap_or_else(unix_now);

    verify_signatures(&parsed, &anchors)?;
    verify_validity(&parsed, &anchors, now)?;
    verify_basic_constraints(&parsed)?;
    if let Some(list) = &options.revocation_list {
        verify_revocation(&parsed, list)?;
    }

    let attestation_cert_index = find_attestation_certificate(&parsed)?;
    let ext = parsed[attestation_cert_index]
        .tbs_certificate
        .extensions()
        .iter()
        .find(|ext| ext.oid.to_id_string() == KEY_ATTESTATION_OID)
        .ok_or_else(|| AttestationError::msg("attestation extension disappeared after lookup"))?;
    let key_description = parse_key_description(ext.value)?;
    let leaf_spki_der = parsed[0].tbs_certificate.subject_pki.raw.to_vec();

    Ok(VerifiedChain {
        certificates_der: chain.to_vec(),
        key_description,
        leaf_spki_der,
        attestation_cert_index,
    })
}

fn parse_chain(chain: &[Vec<u8>]) -> Result<Vec<X509Certificate<'_>>> {
    let mut parsed = Vec::with_capacity(chain.len());
    for (i, der) in chain.iter().enumerate() {
        let (rest, cert) = X509Certificate::from_der(der).map_err(|e| {
            AttestationError::msg(format!("certificate {i} is not valid X.509 DER: {e}"))
        })?;
        if !rest.is_empty() {
            return Err(AttestationError::msg(format!(
                "certificate {i} has trailing bytes after DER"
            )));
        }
        parsed.push(cert);
    }
    Ok(parsed)
}

fn load_anchors(custom: &[Vec<u8>]) -> Result<Vec<Vec<u8>>> {
    if custom.is_empty() {
        google_hardware_attestation_roots()
    } else {
        Ok(custom.to_vec())
    }
}

fn verify_signatures(chain: &[X509Certificate<'_>], anchors: &[Vec<u8>]) -> Result<()> {
    for i in 0..chain.len().saturating_sub(1) {
        verify_certificate_signature(&chain[i], &chain[i + 1]).map_err(|e| {
            AttestationError::msg(format!(
                "certificate {i} is not signed by certificate {}: {e}",
                i + 1
            ))
        })?;
    }
    let last = chain.last().expect("non-empty");
    if anchor_matches(last, anchors)? {
        // Root is included in the chain; still verify it is self-signed when possible.
        if last.subject() == last.issuer() {
            verify_certificate_signature(last, last).map_err(|e| {
                AttestationError::msg(format!("trust anchor is not self-signed: {e}"))
            })?;
        }
        return Ok(());
    }
    for anchor_der in anchors {
        let (_, anchor) = X509Certificate::from_der(anchor_der).map_err(|e| {
            AttestationError::msg(format!("trust anchor is not valid X.509 DER: {e}"))
        })?;
        if verify_certificate_signature(last, &anchor).is_ok() && last.issuer() == anchor.subject()
        {
            return Ok(());
        }
    }
    Err(AttestationError::msg(
        "certificate chain does not terminate at a trusted Google or custom root",
    ))
}

fn anchor_matches(cert: &X509Certificate<'_>, anchors: &[Vec<u8>]) -> Result<bool> {
    let der = cert.as_ref();
    for anchor in anchors {
        if der == anchor.as_slice() {
            return Ok(true);
        }
        let (_, parsed) = X509Certificate::from_der(anchor).map_err(|e| {
            AttestationError::msg(format!("trust anchor is not valid X.509 DER: {e}"))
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

fn verify_validity(chain: &[X509Certificate<'_>], anchors: &[Vec<u8>], now: u64) -> Result<()> {
    let now_i = i64::try_from(now).unwrap_or(i64::MAX);
    let root_index = chain.len() - 1;
    for (i, cert) in chain.iter().enumerate() {
        // Factory attestation roots issued before 2021 remain trustworthy after
        // certificate expiry unless they appear on the revocation list. The
        // exemption is for a trust anchor only: an app chooses the subject of its
        // own leaf, so the subject alone must never switch the check off.
        if i == root_index && has_factory_google_rsa_subject(cert) && anchor_matches(cert, anchors)?
        {
            continue;
        }
        let not_before = cert.validity().not_before.timestamp();
        let not_after = cert.validity().not_after.timestamp();
        if now_i < not_before {
            return Err(AttestationError::msg(format!(
                "certificate {i} is not yet valid (notBefore={not_before}, now={now})"
            )));
        }
        if now_i > not_after {
            return Err(AttestationError::msg(format!(
                "certificate {i} is expired (notAfter={not_after}, now={now})"
            )));
        }
    }
    Ok(())
}

fn has_factory_google_rsa_subject(cert: &X509Certificate<'_>) -> bool {
    cert.subject()
        .to_string()
        .to_ascii_lowercase()
        .contains(GOOGLE_FACTORY_RSA_SERIAL)
}

fn verify_basic_constraints(chain: &[X509Certificate<'_>]) -> Result<()> {
    if chain.len() == 1 {
        return Ok(());
    }
    for (i, cert) in chain.iter().enumerate().skip(1) {
        match cert.basic_constraints() {
            Ok(Some(bc)) if bc.value.ca => {}
            Ok(Some(_)) => {
                return Err(AttestationError::msg(format!(
                    "certificate {i} is not a CA but issued another certificate"
                )));
            }
            Ok(None) => {
                return Err(AttestationError::msg(format!(
                    "certificate {i} is missing BasicConstraints CA:TRUE"
                )));
            }
            Err(e) => {
                return Err(AttestationError::msg(format!(
                    "certificate {i} has invalid BasicConstraints: {e}"
                )));
            }
        }
    }
    Ok(())
}

fn verify_revocation(chain: &[X509Certificate<'_>], list: &RevocationList) -> Result<()> {
    for (i, cert) in chain.iter().enumerate() {
        if let Some(entry) = list.lookup(cert.raw_serial()) {
            return Err(AttestationError::msg(format!(
                "certificate {i} serial {} is {:?}",
                crate::revocation::serial_bytes_to_hex(cert.raw_serial()),
                entry.status
            )));
        }
    }
    Ok(())
}

/// Google: only the occurrence closest to the root can be trusted.
fn find_attestation_certificate(chain: &[X509Certificate<'_>]) -> Result<usize> {
    for i in (0..chain.len()).rev() {
        if chain[i]
            .tbs_certificate
            .extensions()
            .iter()
            .any(|ext| ext.oid.to_id_string() == KEY_ATTESTATION_OID)
        {
            return Ok(i);
        }
    }
    Err(AttestationError::msg(
        "no certificate in the chain contains the Key Attestation extension",
    ))
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
