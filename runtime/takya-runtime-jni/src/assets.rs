//! Native asset decryption. Keys stay in the `.so`; Java only sees plaintext.

use sha2::{Digest, Sha256};
use takya_vm::chacha20_xor;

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
