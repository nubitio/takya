//! Deterministic string encryption shared with `TakyaStrings` (Java).
//!
//! Algorithm (Takya string cipher v1):
//! 1. Build key: 32-byte ChaCha20 key, random per build or `SHA-256(seed)`.
//! 2. For string index `i`, nonce = first 12 bytes of
//!    `SHA-256(key || b"takya-string-v1" || i_le32)`.
//! 3. Encrypt UTF-8 plaintext with IETF ChaCha20 (RFC 8439), counter starting at 0.
//! 4. Payload blob:
//!    magic `TKY1` | count:u32le | repeated { len:u32le | ciphertext }.

use sha2::{Digest, Sha256};

use crate::error::{PassError, Result};

pub const PAYLOAD_MAGIC: &[u8; 4] = b"TKY1";
const NONCE_DOMAIN: &[u8] = b"takya-string-v1";

/// Derive a 32-byte build key from an optional seed.
pub fn derive_key(seed: Option<&[u8]>) -> Result<[u8; 32]> {
    if let Some(seed) = seed {
        let digest = Sha256::digest(seed);
        let mut key = [0u8; 32];
        key.copy_from_slice(&digest);
        return Ok(key);
    }
    let mut key = [0u8; 32];
    getrandom::getrandom(&mut key)
        .map_err(|e| PassError::Message(format!("CSPRNG failed: {e}")))?;
    Ok(key)
}

/// Parse `--seed` hex (optional `0x` prefix) into raw bytes.
pub fn parse_seed_hex(text: &str) -> Result<Vec<u8>> {
    let trimmed = text.trim().strip_prefix("0x").unwrap_or(text.trim());
    hex::decode(trimmed).map_err(|e| PassError::Message(format!("invalid --seed hex: {e}")))
}

/// IETF ChaCha20 XOR of `input` with the keystream for `(key, nonce, counter=0)`.
pub fn chacha20_xor(key: &[u8; 32], nonce: &[u8; 12], input: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; input.len()];
    let mut counter = 0u32;
    let mut offset = 0usize;
    while offset < input.len() {
        let block = chacha20_block(key, counter, nonce);
        let take = (input.len() - offset).min(64);
        for i in 0..take {
            out[offset + i] = input[offset + i] ^ block[i];
        }
        offset += take;
        counter = counter.wrapping_add(1);
    }
    out
}

/// Nonce for vault entry `index`.
pub fn nonce_for_index(key: &[u8; 32], index: u32) -> [u8; 12] {
    let mut hasher = Sha256::new();
    hasher.update(key);
    hasher.update(NONCE_DOMAIN);
    hasher.update(index.to_le_bytes());
    let digest = hasher.finalize();
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&digest[..12]);
    nonce
}

/// Encrypt one UTF-8 string for vault index `index`.
pub fn encrypt_string(key: &[u8; 32], index: u32, plaintext: &str) -> Vec<u8> {
    let nonce = nonce_for_index(key, index);
    chacha20_xor(key, &nonce, plaintext.as_bytes())
}

/// Decrypt one vault entry back to UTF-8.
pub fn decrypt_string(key: &[u8; 32], index: u32, ciphertext: &[u8]) -> Result<String> {
    let nonce = nonce_for_index(key, index);
    let plain = chacha20_xor(key, &nonce, ciphertext);
    String::from_utf8(plain).map_err(|e| PassError::Message(format!("utf-8 decrypt failed: {e}")))
}

/// Serialize encrypted strings into the vault payload blob.
pub fn encode_payload(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(PAYLOAD_MAGIC);
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for entry in entries {
        out.extend_from_slice(&(entry.len() as u32).to_le_bytes());
        out.extend_from_slice(entry);
    }
    out
}

/// Parse a vault payload blob.
pub fn decode_payload(blob: &[u8]) -> Result<Vec<Vec<u8>>> {
    if blob.len() < 8 || &blob[..4] != PAYLOAD_MAGIC {
        return Err(PassError::Message("invalid Takya payload magic".into()));
    }
    let count = u32::from_le_bytes(blob[4..8].try_into().unwrap()) as usize;
    let mut cursor = 8usize;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        if cursor + 4 > blob.len() {
            return Err(PassError::Message("truncated payload length".into()));
        }
        let len = u32::from_le_bytes(blob[cursor..cursor + 4].try_into().unwrap()) as usize;
        cursor += 4;
        if cursor + len > blob.len() {
            return Err(PassError::Message("truncated payload entry".into()));
        }
        entries.push(blob[cursor..cursor + len].to_vec());
        cursor += len;
    }
    Ok(entries)
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut state = [0u32; 16];
    state[0] = 0x6170_7865;
    state[1] = 0x3320_646e;
    state[2] = 0x7962_2d32;
    state[3] = 0x6b20_6574;
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
    }
    state[12] = counter;
    state[13] = u32::from_le_bytes(nonce[0..4].try_into().unwrap());
    state[14] = u32::from_le_bytes(nonce[4..8].try_into().unwrap());
    state[15] = u32::from_le_bytes(nonce[8..12].try_into().unwrap());

    let mut working = state;
    for _ in 0..10 {
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);
        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = working[i].wrapping_add(state[i]);
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc8439_chacha20_block_vector() {
        // RFC 8439 §2.3.2
        let key: [u8; 32] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let nonce: [u8; 12] = [
            0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
        ];
        let block = chacha20_block(&key, 1, &nonce);
        let expected: [u8; 16] = [
            0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15, 0x50, 0x0f, 0xdd, 0x1f, 0xa3, 0x20,
            0x71, 0xc4,
        ];
        assert_eq!(&block[..16], &expected);
    }

    #[test]
    fn encrypt_decrypt_utf8_spanish_and_emoji() {
        let key = derive_key(Some(b"stage2-seed")).unwrap();
        for (i, text) in ["secreto", "canción española", "clave-🔐-takya"]
            .iter()
            .enumerate()
        {
            let ct = encrypt_string(&key, i as u32, text);
            let pt = decrypt_string(&key, i as u32, &ct).unwrap();
            assert_eq!(&pt, text);
            assert_ne!(ct, text.as_bytes());
        }
    }

    #[test]
    fn payload_roundtrip() {
        let entries = vec![b"abc".to_vec(), b"".to_vec(), b"xyzxyz".to_vec()];
        let blob = encode_payload(&entries);
        assert_eq!(decode_payload(&blob).unwrap(), entries);
    }
}
