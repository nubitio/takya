//! Decode PEM bundles and JSON arrays of Base64 DER certificates.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use crate::error::{AttestationError, Result};

const PEM_BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const PEM_END: &str = "-----END CERTIFICATE-----";

/// Parse a PEM certificate bundle (one or more `BEGIN CERTIFICATE` blocks).
///
/// Markers may share a line (`-----END CERTIFICATE----------BEGIN CERTIFICATE-----`),
/// which appears in some published Google sample chains.
pub fn decode_pem_certificates(pem: &str) -> Result<Vec<Vec<u8>>> {
    let mut certs = Vec::new();
    let mut rest = pem;
    while let Some(begin) = rest.find(PEM_BEGIN) {
        rest = &rest[begin + PEM_BEGIN.len()..];
        let end = rest
            .find(PEM_END)
            .ok_or_else(|| AttestationError::msg("unterminated PEM certificate"))?;
        let body: String = rest[..end].chars().filter(|c| !c.is_whitespace()).collect();
        let der = STANDARD
            .decode(body.as_bytes())
            .map_err(|e| AttestationError::msg(format!("invalid PEM Base64: {e}")))?;
        certs.push(der);
        rest = &rest[end + PEM_END.len()..];
    }
    if certs.is_empty() {
        if pem.contains(PEM_END) {
            return Err(AttestationError::msg("PEM end marker without begin"));
        }
        return Err(AttestationError::msg("no certificates found in PEM bundle"));
    }
    Ok(certs)
}

/// Parse a JSON array of Base64-encoded DER certificates.
pub fn decode_json_certificate_array(json: &str) -> Result<Vec<Vec<u8>>> {
    let values: Vec<String> = serde_json::from_str(json)?;
    if values.is_empty() {
        return Err(AttestationError::msg(
            "JSON certificate array must not be empty",
        ));
    }
    let mut certs = Vec::with_capacity(values.len());
    for (i, value) in values.iter().enumerate() {
        let der = STANDARD.decode(value.trim().as_bytes()).map_err(|e| {
            AttestationError::msg(format!("certificate {i} is not valid Base64: {e}"))
        })?;
        certs.push(der);
    }
    Ok(certs)
}

/// Auto-detect PEM or a JSON array of Base64 DER certificates.
pub fn decode_certificate_chain(bytes: &[u8]) -> Result<Vec<Vec<u8>>> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| AttestationError::msg("certificate chain is not valid UTF-8 text"))?;
    let trimmed = text.trim_start();
    if trimmed.starts_with('[') {
        decode_json_certificate_array(text)
    } else {
        decode_pem_certificates(text)
    }
}

/// Encode a DER certificate as a PEM block.
pub fn encode_pem_certificate(der: &[u8]) -> String {
    let b64 = STANDARD.encode(der);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pem_roundtrip_and_json_array() {
        let der = vec![0x30, 0x03, 0x02, 0x01, 0x01];
        let pem = encode_pem_certificate(&der);
        assert_eq!(decode_pem_certificates(&pem).unwrap(), vec![der.clone()]);
        let json = serde_json::to_string(&vec![STANDARD.encode(&der)]).unwrap();
        assert_eq!(decode_json_certificate_array(&json).unwrap(), vec![der]);
    }

    #[test]
    fn concatenated_pem_markers_on_one_line() {
        let der = vec![0x30, 0x03, 0x02, 0x01, 0x01];
        let pem = encode_pem_certificate(&der);
        let glued = format!("{}{}", pem.trim_end(), pem);
        assert_eq!(
            decode_pem_certificates(&glued).unwrap(),
            vec![der.clone(), der]
        );
    }
}
