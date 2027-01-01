//! Native APK signing-certificate digest (ADR-015).
//!
//! The digest is taken from the APK Signing Block (v2 / v3 / v3.1) of the
//! installed package, not from `PackageManager`. A re-signed APK therefore
//! yields a different SHA-256 even if Java APIs are hooked.

use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

const EOCD_SIG: u32 = 0x0605_4b50;
const APK_SIG_BLOCK_MAGIC: &[u8; 16] = b"APK Sig Block 42";
const APK_SIGNATURE_SCHEME_V2_ID: u32 = 0x7109_871a;
const APK_SIGNATURE_SCHEME_V3_ID: u32 = 0xf053_68c0;
const APK_SIGNATURE_SCHEME_V31_ID: u32 = 0x1b93_ad61;

/// SHA-256 of the first signing certificate of the running app's APK.
pub fn own_apk_cert_sha256() -> Option<[u8; 32]> {
    for path in candidate_apk_paths() {
        if let Some(digest) = cert_sha256_from_apk_path(&path) {
            return Some(digest);
        }
    }
    None
}

/// SHA-256 of the first v2/v3 certificate in `path`.
pub fn cert_sha256_from_apk_path(path: &Path) -> Option<[u8; 32]> {
    let mut file = fs::File::open(path).ok()?;
    let der = first_signing_cert_der(&mut file)?;
    Some(Sha256::digest(&der).into())
}

/// Parse a complete APK image (tests / fixtures).
pub fn cert_sha256_from_apk_bytes(apk: &[u8]) -> Option<[u8; 32]> {
    let der = first_signing_cert_der_from_bytes(apk)?;
    Some(Sha256::digest(&der).into())
}

fn candidate_apk_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Ok(maps) = fs::read_to_string("/proc/self/maps") {
        for line in maps.lines() {
            if let Some(path) = maps_apk_path(line) {
                if !paths.iter().any(|existing| existing == &path) {
                    paths.push(path);
                }
            }
        }
    }
    paths.sort_by_key(|path| apk_path_rank(path));
    paths
}

fn maps_apk_path(line: &str) -> Option<PathBuf> {
    let path = line.split_whitespace().last()?;
    if path.ends_with(".apk")
        && (path.contains("/data/app/") || path.contains("/mnt/") || path.ends_with("base.apk"))
    {
        Some(PathBuf::from(path))
    } else {
        None
    }
}

fn apk_path_rank(path: &Path) -> u8 {
    let text = path.to_string_lossy();
    if text.ends_with("base.apk") {
        0
    } else if text.contains("/data/app/") {
        1
    } else {
        2
    }
}

fn first_signing_cert_der(file: &mut fs::File) -> Option<Vec<u8>> {
    let len = file.seek(SeekFrom::End(0)).ok()?;
    if len < 22 {
        return None;
    }
    let tail_len = len.min(22 + 65535) as usize;
    file.seek(SeekFrom::End(-(tail_len as i64))).ok()?;
    let mut tail = vec![0u8; tail_len];
    file.read_exact(&mut tail).ok()?;
    let eocd = find_eocd(&tail)?;
    let cd_offset = u32::from_le_bytes(tail[eocd + 16..eocd + 20].try_into().ok()?) as u64;
    if cd_offset < 32 || cd_offset > len {
        return None;
    }
    file.seek(SeekFrom::Start(cd_offset - 24)).ok()?;
    let mut footer = [0u8; 24];
    file.read_exact(&mut footer).ok()?;
    if &footer[8..24] != APK_SIG_BLOCK_MAGIC {
        return None;
    }
    let block_size = u64::from_le_bytes(footer[0..8].try_into().ok()?);
    if block_size < 24 || block_size + 8 > cd_offset {
        return None;
    }
    let block_start = cd_offset - block_size - 8;
    let block_len = (block_size + 8) as usize;
    file.seek(SeekFrom::Start(block_start)).ok()?;
    let mut block = vec![0u8; block_len];
    file.read_exact(&mut block).ok()?;
    first_cert_from_signing_block(&block)
}

fn first_signing_cert_der_from_bytes(apk: &[u8]) -> Option<Vec<u8>> {
    if apk.len() < 22 {
        return None;
    }
    let eocd = find_eocd(apk)?;
    let cd_offset = u32::from_le_bytes(apk[eocd + 16..eocd + 20].try_into().ok()?) as usize;
    if cd_offset < 32 || cd_offset > apk.len() {
        return None;
    }
    let footer = apk.get(cd_offset.checked_sub(24)?..cd_offset)?;
    if &footer[8..24] != APK_SIG_BLOCK_MAGIC {
        return None;
    }
    let block_size = u64::from_le_bytes(footer[0..8].try_into().ok()?) as usize;
    if block_size < 24 || block_size + 8 > cd_offset {
        return None;
    }
    let block_start = cd_offset - block_size - 8;
    first_cert_from_signing_block(apk.get(block_start..cd_offset)?)
}

fn find_eocd(data: &[u8]) -> Option<usize> {
    if data.len() < 22 {
        return None;
    }
    let max_comment = data.len().saturating_sub(22).min(65535);
    for comment in 0..=max_comment {
        let start = data.len() - 22 - comment;
        if u32::from_le_bytes(data[start..start + 4].try_into().ok()?) == EOCD_SIG {
            let declared =
                u16::from_le_bytes(data[start + 20..start + 22].try_into().ok()?) as usize;
            if declared == comment {
                return Some(start);
            }
        }
    }
    None
}

fn first_cert_from_signing_block(block: &[u8]) -> Option<Vec<u8>> {
    if block.len() < 32 {
        return None;
    }
    let mut cursor = 8usize;
    let end = block.len().checked_sub(24)?;
    while cursor + 12 <= end {
        let pair_len = u64::from_le_bytes(block[cursor..cursor + 8].try_into().ok()?) as usize;
        cursor += 8;
        if pair_len < 4 || cursor + pair_len > end {
            return None;
        }
        let id = u32::from_le_bytes(block[cursor..cursor + 4].try_into().ok()?);
        let value = &block[cursor + 4..cursor + pair_len];
        cursor += pair_len;
        if id == APK_SIGNATURE_SCHEME_V2_ID
            || id == APK_SIGNATURE_SCHEME_V3_ID
            || id == APK_SIGNATURE_SCHEME_V31_ID
        {
            if let Some(cert) = first_cert_from_scheme_value(value) {
                return Some(cert);
            }
        }
    }
    None
}

fn first_cert_from_scheme_value(value: &[u8]) -> Option<Vec<u8>> {
    let signers = length_prefixed(value, 0)?.0;
    let signer = length_prefixed(signers, 0)?.0;
    let signed_data = length_prefixed(signer, 0)?.0;
    // signed data: digests, certificates, ...
    let (_digests, after_digests) = length_prefixed(signed_data, 0)?;
    let certs = length_prefixed(signed_data, after_digests)?.0;
    let cert = length_prefixed(certs, 0)?.0;
    if cert.is_empty() {
        None
    } else {
        Some(cert.to_vec())
    }
}

fn length_prefixed(data: &[u8], offset: usize) -> Option<(&[u8], usize)> {
    let len_bytes = data.get(offset..offset + 4)?;
    let len = u32::from_le_bytes(len_bytes.try_into().ok()?) as usize;
    let start = offset + 4;
    let end = start.checked_add(len)?;
    Some((data.get(start..end)?, end))
}

/// Build a tiny ZIP-like image with a v2 signing block. Used by unit tests.
#[cfg(test)]
pub fn fixture_apk_with_cert(cert_der: &[u8]) -> Vec<u8> {
    let scheme = encode_v2_scheme(cert_der);
    let mut pair = Vec::new();
    let pair_len = 4 + scheme.len();
    pair.extend_from_slice(&(pair_len as u64).to_le_bytes());
    pair.extend_from_slice(&APK_SIGNATURE_SCHEME_V2_ID.to_le_bytes());
    pair.extend_from_slice(&scheme);

    let block_size = (pair.len() + 8 + 16) as u64;
    let mut block = Vec::new();
    block.extend_from_slice(&block_size.to_le_bytes());
    block.extend_from_slice(&pair);
    block.extend_from_slice(&block_size.to_le_bytes());
    block.extend_from_slice(APK_SIG_BLOCK_MAGIC);

    let mut apk = Vec::new();
    apk.extend_from_slice(b"PK\x03\x04fixture");
    let cd_offset = (apk.len() + block.len()) as u32;
    apk.extend_from_slice(&block);
    apk.extend_from_slice(b"PK\x01\x02cd");
    let cd_size = 6u32;
    apk.extend_from_slice(&EOCD_SIG.to_le_bytes());
    apk.extend_from_slice(&0u16.to_le_bytes());
    apk.extend_from_slice(&0u16.to_le_bytes());
    apk.extend_from_slice(&1u16.to_le_bytes());
    apk.extend_from_slice(&1u16.to_le_bytes());
    apk.extend_from_slice(&cd_size.to_le_bytes());
    apk.extend_from_slice(&cd_offset.to_le_bytes());
    apk.extend_from_slice(&0u16.to_le_bytes());
    apk
}

#[cfg(test)]
fn encode_v2_scheme(cert_der: &[u8]) -> Vec<u8> {
    let mut certs = Vec::new();
    certs.extend_from_slice(&(cert_der.len() as u32).to_le_bytes());
    certs.extend_from_slice(cert_der);

    let mut signed = Vec::new();
    signed.extend_from_slice(&0u32.to_le_bytes()); // empty digests
    signed.extend_from_slice(&(certs.len() as u32).to_le_bytes());
    signed.extend_from_slice(&certs);
    signed.extend_from_slice(&0u32.to_le_bytes()); // empty attributes

    let mut signer = Vec::new();
    signer.extend_from_slice(&(signed.len() as u32).to_le_bytes());
    signer.extend_from_slice(&signed);
    signer.extend_from_slice(&0u32.to_le_bytes()); // signatures
    signer.extend_from_slice(&0u32.to_le_bytes()); // public key

    let mut signers = Vec::new();
    signers.extend_from_slice(&(signer.len() as u32).to_le_bytes());
    signers.extend_from_slice(&signer);

    let mut value = Vec::new();
    value.extend_from_slice(&(signers.len() as u32).to_le_bytes());
    value.extend_from_slice(&signers);
    value
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_sha256_of_the_v2_signing_certificate() {
        let cert = b"takya-test-cert-der";
        let apk = fixture_apk_with_cert(cert);
        let digest = cert_sha256_from_apk_bytes(&apk).expect("digest");
        let expected: [u8; 32] = Sha256::digest(cert).into();
        assert_eq!(digest, expected);
    }

    #[test]
    fn a_different_certificate_changes_the_digest() {
        let a = cert_sha256_from_apk_bytes(&fixture_apk_with_cert(b"cert-a")).unwrap();
        let b = cert_sha256_from_apk_bytes(&fixture_apk_with_cert(b"cert-b")).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn unsigned_bytes_yield_no_digest() {
        assert!(cert_sha256_from_apk_bytes(b"not-an-apk").is_none());
    }
}
