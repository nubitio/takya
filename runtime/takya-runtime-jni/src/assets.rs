//! Native asset decryption. Keys stay in the `.so`; Java only sees plaintext.

use sha2::{Digest, Sha256};

use crate::strings::recover_master_key;
use crate::wipe::{wipe_bytes, wipe_key};

const MAGIC: &[u8; 4] = b"TKA1";
const KEY_DOMAIN: &[u8] = b"takya-asset-key-v1";
const NONCE_DOMAIN: &[u8] = b"takya-asset-v1";

/// Decrypt a `TKA1` asset blob. `path` is the archive-relative asset name.
pub fn decrypt_asset(
    blob: &[u8],
    path: &str,
    bind_table: &[u8],
    vault_key: &[u8],
    vault_nonce: &[u8],
    native_mode: bool,
    signature_bound: bool,
) -> Result<Vec<u8>, String> {
    if blob.len() < 8 || &blob[..4] != MAGIC {
        return Err("Takya asset magic mismatch".into());
    }
    let mut master = recover_master_key(
        bind_table,
        vault_key,
        vault_nonce,
        native_mode,
        signature_bound,
    )?;
    let key = asset_key(&master, path);
    wipe_key(&mut master);
    let nonce = asset_nonce(&key, path);
    let mut plain = chacha20_xor(&key, &nonce, &blob[8..]);
    let mut key_wipe = key;
    wipe_key(&mut key_wipe);
    if plain.is_empty() && blob.len() > 8 {
        wipe_bytes(&mut plain);
        return Err("Takya asset decrypt produced empty output".into());
    }
    Ok(plain)
}

pub fn looks_encrypted(blob: &[u8]) -> bool {
    blob.len() >= 4 && &blob[..4] == MAGIC
}

fn asset_key(master: &[u8; 32], path: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(master);
    hasher.update(KEY_DOMAIN);
    hasher.update(path.as_bytes());
    hasher.finalize().into()
}

fn asset_nonce(key: &[u8; 32], path: &str) -> [u8; 12] {
    let mut hasher = Sha256::new();
    hasher.update(key);
    hasher.update(NONCE_DOMAIN);
    hasher.update(path.as_bytes());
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

    #[test]
    fn unbound_roundtrip_hides_plaintext() {
        let master = [3u8; 32];
        let path = "secret/config.json";
        let plain = br#"{"token":"abc"}"#;
        let key = asset_key(&master, path);
        let nonce = asset_nonce(&key, path);
        let mut blob = MAGIC.to_vec();
        blob.extend_from_slice(&0u32.to_le_bytes());
        blob.extend_from_slice(&chacha20_xor(&key, &nonce, plain));
        assert!(looks_encrypted(&blob));
        assert!(!blob.windows(plain.len()).any(|w| w == plain));
        let decoded = decrypt_asset(&blob, path, &[], &master, &[], false, false).unwrap();
        assert_eq!(decoded, plain);
    }
}
