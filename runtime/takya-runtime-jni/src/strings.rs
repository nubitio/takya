//! Native ChaCha20 string vault decoder. Matches `TakyaStrings` / `takya-passes`.

use sha2::{Digest, Sha256};

use crate::vault::unmask_vault_key;
use crate::wipe::{wipe_bytes, wipe_key};

const PAYLOAD_MAGIC: &[u8; 4] = b"TKY1";
const NONCE_DOMAIN: &[u8] = b"takya-string-v1";

/// Decrypt vault entry `index` using the 32-byte key and `TKY1` payload blob.
pub fn decrypt_vault_entry(key: &[u8], payload: &[u8], index: i32) -> Result<String, String> {
    decrypt_with_key_bytes(key, payload, index)
}

/// Unmask `masked_key` with `vault_nonce`, then decrypt. Wipes recovered key material.
pub fn decrypt_masked_vault_entry(
    masked_key: &[u8],
    vault_nonce: &[u8],
    payload: &[u8],
    index: i32,
) -> Result<String, String> {
    let mut key = unmask_vault_key(masked_key, vault_nonce)?;
    let result = decrypt_with_key_bytes(&key, payload, index);
    wipe_key(&mut key);
    result
}

fn decrypt_with_key_bytes(key: &[u8], payload: &[u8], index: i32) -> Result<String, String> {
    if key.len() != 32 {
        return Err("Takya vault key is missing".into());
    }
    if index < 0 {
        return Err(format!("Takya string id out of range: {index}"));
    }
    let entries = decode_payload(payload)?;
    let id = index as usize;
    let ciphertext = entries
        .get(id)
        .ok_or_else(|| format!("Takya string id out of range: {index}"))?;
    let mut key_bytes = [0u8; 32];
    key_bytes.copy_from_slice(key);
    let nonce = nonce_for_index(&key_bytes, id as u32);
    let mut plain = chacha20_xor(&key_bytes, &nonce, ciphertext);
    wipe_key(&mut key_bytes);
    let text = String::from_utf8(plain.clone()).map_err(|e| format!("utf-8 decrypt failed: {e}"));
    wipe_bytes(&mut plain);
    text
}

fn decode_payload(blob: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    if blob.len() < 8 || &blob[..4] != PAYLOAD_MAGIC {
        return Err("Takya payload magic mismatch".into());
    }
    let count = u32::from_le_bytes(blob[4..8].try_into().unwrap()) as usize;
    let mut cursor = 8usize;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        if cursor + 4 > blob.len() {
            return Err("truncated payload length".into());
        }
        let len = u32::from_le_bytes(blob[cursor..cursor + 4].try_into().unwrap()) as usize;
        cursor += 4;
        if cursor + len > blob.len() {
            return Err("truncated payload entry".into());
        }
        entries.push(blob[cursor..cursor + len].to_vec());
        cursor += len;
    }
    Ok(entries)
}

fn nonce_for_index(key: &[u8; 32], index: u32) -> [u8; 12] {
    let mut hasher = Sha256::new();
    hasher.update(key);
    hasher.update(NONCE_DOMAIN);
    hasher.update(index.to_le_bytes());
    let digest = hasher.finalize();
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&digest[..12]);
    nonce
}

fn chacha20_xor(key: &[u8; 32], nonce: &[u8; 12], input: &[u8]) -> Vec<u8> {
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

    fn encode_payload(entries: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(PAYLOAD_MAGIC);
        out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        for entry in entries {
            out.extend_from_slice(&(entry.len() as u32).to_le_bytes());
            out.extend_from_slice(entry);
        }
        out
    }

    #[test]
    fn decrypts_roundtrip_utf8() {
        let key = [7u8; 32];
        let text = "canción-🔐";
        let nonce = nonce_for_index(&key, 0);
        let cipher = chacha20_xor(&key, &nonce, text.as_bytes());
        let payload = encode_payload(&[cipher]);
        assert_eq!(decrypt_vault_entry(&key, &payload, 0).unwrap(), text);
    }

    #[test]
    fn decrypts_masked_native_key() {
        let key = [7u8; 32];
        let text = "native-plain";
        let nonce = nonce_for_index(&key, 0);
        let cipher = chacha20_xor(&key, &nonce, text.as_bytes());
        let payload = encode_payload(&[cipher]);
        use sha2::Digest;
        let mut hasher = sha2::Sha256::new();
        hasher.update(key);
        hasher.update(b"takya-native-vault-nonce-v1");
        let vault_nonce: [u8; 32] = hasher.finalize().into();
        let mut mask_hasher = sha2::Sha256::new();
        mask_hasher.update(sha2::Sha256::digest(b"takya-runtime-jni-vault-pepper-v1"));
        mask_hasher.update(vault_nonce);
        mask_hasher.update(b"takya-native-vault-mask-v1");
        let mask: [u8; 32] = mask_hasher.finalize().into();
        let mut masked = [0u8; 32];
        for i in 0..32 {
            masked[i] = key[i] ^ mask[i];
        }
        assert_eq!(
            decrypt_masked_vault_entry(&masked, &vault_nonce, &payload, 0).unwrap(),
            text
        );
    }
}
