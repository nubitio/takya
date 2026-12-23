//! Per-build masking for `vaultMode = "native"`.
//!
//! The ChaCha20 key is never written in the clear when decryption runs in
//! `takya-runtime-jni`. A deterministic nonce is derived from the build key so
//! a fixed `--seed` still produces a reproducible artifact, while two builds
//! with different seeds store different masked material. The native library
//! unmasks with a compile-time pepper; dumping the DEX alone is not enough.

use sha2::{Digest, Sha256};

const PEPPER_DOMAIN: &[u8] = b"takya-runtime-jni-vault-pepper-v1";
const NONCE_DOMAIN: &[u8] = b"takya-native-vault-nonce-v1";
const MASK_DOMAIN: &[u8] = b"takya-native-vault-mask-v1";

/// Compile-time pepper shared with `takya-runtime-jni`. Not a runtime secret.
pub fn vault_pepper() -> [u8; 32] {
    Sha256::digest(PEPPER_DOMAIN).into()
}

/// Deterministic nonce derived from the build key.
pub fn native_vault_nonce(key: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(key);
    hasher.update(NONCE_DOMAIN);
    hasher.finalize().into()
}

/// XOR mask for the native vault key.
pub fn native_vault_mask(nonce: &[u8; 32]) -> [u8; 32] {
    let pepper = vault_pepper();
    let mut hasher = Sha256::new();
    hasher.update(pepper);
    hasher.update(nonce);
    hasher.update(MASK_DOMAIN);
    hasher.finalize().into()
}

/// Mask `key` for storage in `TakyaStringVault.KEY` under native mode.
pub fn mask_native_key(key: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let nonce = native_vault_nonce(key);
    let mask = native_vault_mask(&nonce);
    let mut masked = [0u8; 32];
    for i in 0..32 {
        masked[i] = key[i] ^ mask[i];
    }
    (masked, nonce)
}

/// Recover the ChaCha20 key from masked material. Used by tests.
pub fn unmask_native_key(masked: &[u8], nonce: &[u8]) -> Option<[u8; 32]> {
    if masked.len() != 32 || nonce.len() != 32 {
        return None;
    }
    let mut nonce_bytes = [0u8; 32];
    nonce_bytes.copy_from_slice(nonce);
    let mask = native_vault_mask(&nonce_bytes);
    let mut key = [0u8; 32];
    for i in 0..32 {
        key[i] = masked[i] ^ mask[i];
    }
    Some(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_roundtrip_is_deterministic_and_hides_the_raw_key() {
        let key = [9u8; 32];
        let (masked, nonce) = mask_native_key(&key);
        assert_ne!(masked, key);
        assert_eq!(mask_native_key(&key), (masked, nonce));
        assert_eq!(unmask_native_key(&masked, &nonce).unwrap(), key);
        let other = [8u8; 32];
        assert_ne!(mask_native_key(&other).0, masked);
    }
}
