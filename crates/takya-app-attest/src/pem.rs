//! Minimal PEM certificate decoder.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use crate::error::{AppAttestError, Result};

const PEM_BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const PEM_END: &str = "-----END CERTIFICATE-----";

/// Parse a PEM certificate bundle (one or more `BEGIN CERTIFICATE` blocks).
pub fn decode_pem_certificates(pem: &str) -> Result<Vec<Vec<u8>>> {
    let mut certs = Vec::new();
    let mut rest = pem;
    while let Some(begin) = rest.find(PEM_BEGIN) {
        rest = &rest[begin + PEM_BEGIN.len()..];
        let end = rest
            .find(PEM_END)
            .ok_or_else(|| AppAttestError::msg("unterminated PEM certificate"))?;
        let body: String = rest[..end].chars().filter(|c| !c.is_whitespace()).collect();
        let der = STANDARD
            .decode(body.as_bytes())
            .map_err(|e| AppAttestError::msg(format!("invalid PEM Base64: {e}")))?;
        certs.push(der);
        rest = &rest[end + PEM_END.len()..];
    }
    if certs.is_empty() {
        return Err(AppAttestError::msg("no certificates found in PEM bundle"));
    }
    Ok(certs)
}
