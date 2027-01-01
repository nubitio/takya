//! Vault key unmasking. Same domains as `takya-runtime-jni` so a later iOS
//! string pass can reuse the Android vault layout.

use sha2::{Digest, Sha256};

use crate::wipe::{wipe_bytes, wipe_key};

const PEPPER_DOMAIN: &[u8] = b"takya-runtime-jni-vault-pepper-v1";
const MASK_DOMAIN: &[u8] = b"takya-native-vault-mask-v1";

fn vault_pepper() -> [u8; 32] {
    Sha256::digest(PEPPER_DOMAIN).into()
}

fn native_vault_mask(nonce: &[u8; 32]) -> [u8; 32] {
    let pepper = vault_pepper();
    let mut hasher = Sha256::new();
    hasher.update(pepper);
    hasher.update(nonce);
    hasher.update(MASK_DOMAIN);
    hasher.finalize().into()
}

/// Unmask the per-build vault key. Both inputs must be 32 bytes.
///
/// # Errors
///
/// Returns an error when `masked` or `nonce` is not 32 bytes.
pub fn unmask_vault_key(masked: &[u8], nonce: &[u8]) -> Result<[u8; 32], String> {
    if masked.len() != 32 {
        return Err("Takya vault key is missing".into());
    }
    if nonce.len() != 32 {
        return Err("Takya vault nonce is missing".into());
    }
    let mut nonce_bytes = [0u8; 32];
    nonce_bytes.copy_from_slice(nonce);
    let mut mask = native_vault_mask(&nonce_bytes);
    let mut key = [0u8; 32];
    for i in 0..32 {
        key[i] = masked[i] ^ mask[i];
    }
    wipe_key(&mut mask);
    wipe_bytes(&mut nonce_bytes);
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mask_for_test(key: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
        let mut hasher = Sha256::new();
        hasher.update(key);
        hasher.update(b"takya-native-vault-nonce-v1");
        let nonce: [u8; 32] = hasher.finalize().into();
        let mask = native_vault_mask(&nonce);
        let mut masked = [0u8; 32];
        for i in 0..32 {
            masked[i] = key[i] ^ mask[i];
        }
        (masked, nonce)
    }

    #[test]
    fn unmask_recovers_the_build_key() {
        let key = [3u8; 32];
        let (masked, nonce) = mask_for_test(&key);
        assert_ne!(masked, key);
        assert_eq!(unmask_vault_key(&masked, &nonce).unwrap(), key);
    }
}
