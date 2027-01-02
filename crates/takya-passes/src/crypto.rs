//! String encryption shared with `TakyaStrings` (Java) and `takya-runtime-jni`.
//!
//! Algorithm (Takya string cipher v2):
//! 1. Master seed: 32 bytes from OS CSPRNG, or `SHA-256(explicit seed)`.
//! 2. Per-shard key: `SHA-256(master || b"takya-shard-v2" || shard_le32)`.
//! 3. Nonce for `(shard, local, salt)`: first 12 bytes of
//!    `SHA-256(shard_key || b"takya-string-v2" || local_le32 || salt_le32)`.
//! 4. Encrypt UTF-8 with IETF ChaCha20 (RFC 8439), counter 0.
//! 5. Payload blob `TKY2`:
//!    magic | count:u32le | mix:u32le | shard_count:u32le |
//!    repeated { shard:u32le | local:u32le | len:u32le | ciphertext }.

use sha2::{Digest, Sha256};

/// The one ChaCha20 of the workspace: the runtime decrypts with the same function.
pub use takya_vm::chacha20_xor;

use crate::error::{PassError, Result};
use crate::seed::derive_key_bytes;

pub const PAYLOAD_MAGIC: &[u8; 4] = b"TKY2";
const NONCE_DOMAIN: &[u8] = b"takya-string-v2";
const SHARD_DOMAIN: &[u8] = b"takya-shard-v2";

/// Derive a 32-byte master key from an optional explicit seed.
///
/// Prefer [`crate::seed::BuildSeed::resolve`] in the protect pipeline: it draws
/// OS entropy when `seed` is absent. This helper stays for tests that pass a
/// fixed seed and for callers that already resolved a master.
pub fn derive_key(seed: Option<&[u8]>) -> Result<[u8; 32]> {
    Ok(crate::seed::BuildSeed::resolve(seed)?.master)
}

/// Parse `--seed` hex (optional `0x` prefix) into raw bytes.
pub fn parse_seed_hex(text: &str) -> Result<Vec<u8>> {
    crate::seed::parse_seed_hex(text)
}

/// Independent ChaCha20 key for vault shard `shard`.
pub fn shard_key(master: &[u8; 32], shard: u32) -> [u8; 32] {
    let mut domain = Vec::from(SHARD_DOMAIN);
    domain.extend_from_slice(&shard.to_le_bytes());
    derive_key_bytes(master, &domain)
}

/// Nonce for one vault entry.
pub fn nonce_for_entry(shard_key: &[u8; 32], local: u32, salt: u32) -> [u8; 12] {
    let mut hasher = Sha256::new();
    hasher.update(shard_key);
    hasher.update(NONCE_DOMAIN);
    hasher.update(local.to_le_bytes());
    hasher.update(salt.to_le_bytes());
    let digest = hasher.finalize();
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&digest[..12]);
    nonce
}

/// Encrypt one UTF-8 string for `(master, shard, local, salt)`.
pub fn encrypt_string(
    master: &[u8; 32],
    shard: u32,
    local: u32,
    salt: u32,
    plaintext: &str,
) -> Vec<u8> {
    let key = shard_key(master, shard);
    let nonce = nonce_for_entry(&key, local, salt);
    chacha20_xor(&key, &nonce, plaintext.as_bytes())
}

/// Decrypt one vault entry back to UTF-8.
pub fn decrypt_string(
    master: &[u8; 32],
    shard: u32,
    local: u32,
    salt: u32,
    ciphertext: &[u8],
) -> Result<String> {
    let key = shard_key(master, shard);
    let nonce = nonce_for_entry(&key, local, salt);
    let plain = chacha20_xor(&key, &nonce, ciphertext);
    String::from_utf8(plain).map_err(|e| PassError::Message(format!("utf-8 decrypt failed: {e}")))
}

/// One ciphertext record in physical-index order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayloadEntry {
    pub shard: u32,
    pub local: u32,
    pub ciphertext: Vec<u8>,
}

/// Parsed `TKY2` vault payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultPayload {
    pub mix: u32,
    pub shard_count: u32,
    pub entries: Vec<PayloadEntry>,
}

/// Serialize encrypted strings into the vault payload blob.
pub fn encode_payload(payload: &VaultPayload) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(PAYLOAD_MAGIC);
    out.extend_from_slice(&(payload.entries.len() as u32).to_le_bytes());
    out.extend_from_slice(&payload.mix.to_le_bytes());
    out.extend_from_slice(&payload.shard_count.to_le_bytes());
    for entry in &payload.entries {
        out.extend_from_slice(&entry.shard.to_le_bytes());
        out.extend_from_slice(&entry.local.to_le_bytes());
        out.extend_from_slice(&(entry.ciphertext.len() as u32).to_le_bytes());
        out.extend_from_slice(&entry.ciphertext);
    }
    out
}

/// Parse a vault payload blob.
pub fn decode_payload(blob: &[u8]) -> Result<VaultPayload> {
    if blob.len() < 16 || &blob[..4] != PAYLOAD_MAGIC {
        return Err(PassError::Message("invalid Takya payload magic".into()));
    }
    let count = u32::from_le_bytes(blob[4..8].try_into().unwrap()) as usize;
    let mix = u32::from_le_bytes(blob[8..12].try_into().unwrap());
    let shard_count = u32::from_le_bytes(blob[12..16].try_into().unwrap());
    let mut cursor = 16usize;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        if cursor + 12 > blob.len() {
            return Err(PassError::Message("truncated payload header".into()));
        }
        let shard = u32::from_le_bytes(blob[cursor..cursor + 4].try_into().unwrap());
        let local = u32::from_le_bytes(blob[cursor + 4..cursor + 8].try_into().unwrap());
        let len = u32::from_le_bytes(blob[cursor + 8..cursor + 12].try_into().unwrap()) as usize;
        cursor += 12;
        if cursor + len > blob.len() {
            return Err(PassError::Message("truncated payload entry".into()));
        }
        entries.push(PayloadEntry {
            shard,
            local,
            ciphertext: blob[cursor..cursor + len].to_vec(),
        });
        cursor += len;
    }
    Ok(VaultPayload {
        mix,
        shard_count,
        entries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_utf8_spanish_and_emoji() {
        let key = derive_key(Some(b"stage2-seed")).unwrap();
        for (i, text) in ["secreto", "canción española", "clave-🔐-takya"]
            .iter()
            .enumerate()
        {
            let ct = encrypt_string(&key, 0, i as u32, 7, text);
            let pt = decrypt_string(&key, 0, i as u32, 7, &ct).unwrap();
            assert_eq!(&pt, text);
            assert_ne!(ct, text.as_bytes());
            assert!(
                decrypt_string(&key, 0, i as u32, 8, &ct)
                    .map(|wrong| wrong != *text)
                    .unwrap_or(true)
            );
        }
    }

    #[test]
    fn payload_roundtrip() {
        let payload = VaultPayload {
            mix: 0x1111_2222,
            shard_count: 2,
            entries: vec![
                PayloadEntry {
                    shard: 0,
                    local: 0,
                    ciphertext: b"abc".to_vec(),
                },
                PayloadEntry {
                    shard: 1,
                    local: 0,
                    ciphertext: b"".to_vec(),
                },
            ],
        };
        let blob = encode_payload(&payload);
        assert_eq!(decode_payload(&blob).unwrap(), payload);
    }
}
