//! Normalize and compare SHA-256 certificate fingerprints.
//!
//! Play App Signing and local keystores both expose the signing certificate as
//! a 32-byte SHA-256 digest. Operators paste that digest as 64 hex characters,
//! optionally grouped with `:`. Takya stores the lowercase hex form.

use sha2::{Digest, Sha256};

use crate::error::{IntegrityError, Result};

/// Length of a SHA-256 digest in bytes.
pub const SHA256_LEN: usize = 32;
/// Length of a SHA-256 digest encoded as lowercase hex.
pub const SHA256_HEX_LEN: usize = 64;

/// Accept `AA:BB:…` or 64 hex characters and return lowercase hex without separators.
pub fn normalize_cert_sha256(input: &str) -> Result<String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(IntegrityError::msg(
            "expected_cert_sha256 is empty; paste the Play App Signing or local keystore SHA-256",
        ));
    }
    let mut hex = String::with_capacity(SHA256_HEX_LEN);
    for ch in trimmed.chars() {
        if ch == ':' || ch == ' ' {
            continue;
        }
        if !ch.is_ascii_hexdigit() {
            return Err(IntegrityError::msg(format!(
                "expected_cert_sha256 contains invalid character '{ch}'; use 64 hex digits or colon-separated bytes"
            )));
        }
        hex.push(ch.to_ascii_lowercase());
    }
    if hex.len() != SHA256_HEX_LEN {
        return Err(IntegrityError::msg(format!(
            "expected_cert_sha256 must be 64 hex characters after removing ':'; got {} characters",
            hex.len()
        )));
    }
    Ok(hex)
}

/// SHA-256 of `bytes` as lowercase hex.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Decode a normalized 64-character hex digest.
pub fn decode_sha256_hex(hex_digest: &str) -> Result<[u8; SHA256_LEN]> {
    let normalized = normalize_cert_sha256(hex_digest)?;
    let bytes = hex::decode(&normalized)
        .map_err(|e| IntegrityError::msg(format!("invalid SHA-256 hex: {e}")))?;
    let mut out = [0u8; SHA256_LEN];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Constant-time equality of two hex digests after normalization.
pub fn constant_time_eq_hex(left: &str, right: &str) -> bool {
    let Ok(a) = decode_sha256_hex(left) else {
        return false;
    };
    let Ok(b) = decode_sha256_hex(right) else {
        return false;
    };
    constant_time_eq(&a, &b)
}

/// Constant-time equality of two equal-length byte slices.
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_colon_and_plain_hex() {
        let plain = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let colon = "01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF";
        assert_eq!(normalize_cert_sha256(plain).unwrap(), plain);
        assert_eq!(normalize_cert_sha256(colon).unwrap(), plain);
        assert_eq!(
            normalize_cert_sha256(&plain.to_ascii_uppercase()).unwrap(),
            plain
        );
    }

    #[test]
    fn rejects_short_or_invalid_fingerprints() {
        assert!(normalize_cert_sha256("abcd").is_err());
        assert!(
            normalize_cert_sha256(
                "zz23456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            )
            .is_err()
        );
        assert!(normalize_cert_sha256("").is_err());
    }

    #[test]
    fn constant_time_compare_matches_and_mismatches() {
        let a = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let b = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdee";
        assert!(constant_time_eq_hex(a, a));
        assert!(constant_time_eq_hex(
            a,
            "01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF"
        ));
        assert!(!constant_time_eq_hex(a, b));
    }
}
