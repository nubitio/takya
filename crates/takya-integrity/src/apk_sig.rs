//! Minimal APK Signature Scheme v2/v3 certificate extraction.
//!
//! Takya hashes the first signing certificate so `takya verify-integrity` can
//! compare a signed APK against `expected_cert_sha256`. Unsigned APKs skip this
//! check and report that the archive must be signed first.

use crate::cert::sha256_hex;
use crate::error::{IntegrityError, Result};

const APK_SIG_BLOCK_MAGIC: &[u8; 16] = b"APK Sig Block 42";
const APK_SIGNATURE_SCHEME_V2_BLOCK_ID: u32 = 0x7109_871a;
const APK_SIGNATURE_SCHEME_V3_BLOCK_ID: u32 = 0xf053_68c0;
const EOCD_MAGIC: u32 = 0x0605_4b50;

/// SHA-256 hex of the first APK signing certificate, if a v2/v3 block is present.
pub fn apk_signing_cert_sha256(apk: &[u8]) -> Result<Option<String>> {
    let Some(block) = find_apk_sig_block(apk)? else {
        return Ok(None);
    };
    if let Some(cert) = first_cert_from_scheme(block, APK_SIGNATURE_SCHEME_V3_BLOCK_ID)
        .or_else(|| first_cert_from_scheme(block, APK_SIGNATURE_SCHEME_V2_BLOCK_ID))
    {
        return Ok(Some(sha256_hex(cert)));
    }
    Ok(None)
}

fn find_apk_sig_block(apk: &[u8]) -> Result<Option<&[u8]>> {
    let eocd = find_eocd(apk)?;
    let cd_offset = u32::from_le_bytes(apk[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
    if cd_offset < 32 || cd_offset > apk.len() {
        return Ok(None);
    }
    let magic_start = cd_offset - 16;
    if magic_start < 8 || &apk[magic_start..cd_offset] != APK_SIG_BLOCK_MAGIC {
        return Ok(None);
    }
    let size_end = u64::from_le_bytes(apk[cd_offset - 24..cd_offset - 16].try_into().unwrap());
    let block_start = cd_offset
        .checked_sub(8 + size_end as usize)
        .ok_or_else(|| IntegrityError::msg("APK signing block size underflows"))?;
    if block_start + 8 > apk.len() {
        return Err(IntegrityError::msg("APK signing block is truncated"));
    }
    let size_start = u64::from_le_bytes(apk[block_start..block_start + 8].try_into().unwrap());
    if size_start != size_end {
        return Err(IntegrityError::msg(
            "APK signing block size fields do not match",
        ));
    }
    Ok(Some(&apk[block_start + 8..cd_offset - 24]))
}

fn find_eocd(apk: &[u8]) -> Result<usize> {
    if apk.len() < 22 {
        return Err(IntegrityError::msg("APK is too small to contain an EOCD"));
    }
    let max_comment = 0xffff;
    let start = apk.len().saturating_sub(22 + max_comment);
    for i in (start..=apk.len() - 22).rev() {
        let magic = u32::from_le_bytes(apk[i..i + 4].try_into().unwrap());
        if magic == EOCD_MAGIC {
            return Ok(i);
        }
    }
    Err(IntegrityError::msg(
        "APK End of Central Directory not found",
    ))
}

fn first_cert_from_scheme(pairs: &[u8], scheme_id: u32) -> Option<&[u8]> {
    let value = find_id_value(pairs, scheme_id)?;
    first_certificate(value)
}

fn find_id_value(pairs: &[u8], wanted: u32) -> Option<&[u8]> {
    let mut offset = 0;
    while offset + 12 <= pairs.len() {
        let len = u64::from_le_bytes(pairs[offset..offset + 8].try_into().ok()?) as usize;
        if len < 4 || offset + 8 + len > pairs.len() {
            return None;
        }
        let id = u32::from_le_bytes(pairs[offset + 8..offset + 12].try_into().ok()?);
        let value = &pairs[offset + 12..offset + 8 + len];
        if id == wanted {
            return Some(value);
        }
        offset += 8 + len;
    }
    None
}

/// Parse the v2/v3 signer block and return the first certificate DER.
fn first_certificate(scheme_block: &[u8]) -> Option<&[u8]> {
    let signers = length_prefixed(scheme_block, 0)?.0;
    let signer = length_prefixed(signers, 0)?.0;
    let signed_data = length_prefixed(signer, 0)?.0;
    // signed data: digests, certificates, additional attributes
    let (_digests, after_digests) = length_prefixed(signed_data, 0)?;
    let (certs, _) = length_prefixed(signed_data, after_digests)?;
    let (cert, _) = length_prefixed(certs, 0)?;
    Some(cert)
}

fn length_prefixed(buf: &[u8], offset: usize) -> Option<(&[u8], usize)> {
    if offset + 4 > buf.len() {
        return None;
    }
    let len = u32::from_le_bytes(buf[offset..offset + 4].try_into().ok()?) as usize;
    let start = offset + 4;
    let end = start.checked_add(len)?;
    if end > buf.len() {
        return None;
    }
    Some((&buf[start..end], end))
}
