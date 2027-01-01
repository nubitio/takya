//! Opt-in encryption of selected `assets/` files (ADR-015).
//!
//! Each matching file is replaced with `TKA1 | flags:u32le | ciphertext`.
//! The per-asset key is `SHA-256(master || "takya-asset-key-v1" || path)` and
//! the nonce is the first 12 bytes of `SHA-256(asset_key || "takya-asset-v1" || path)`.
//! The master is the same per-build vault key used for strings, so
//! `signatureBinding` also gates asset decryption.

use sha2::{Digest, Sha256};

use crate::crypto::chacha20_xor;

pub const ASSET_MAGIC: &[u8; 4] = b"TKA1";
const KEY_DOMAIN: &[u8] = b"takya-asset-key-v1";
const NONCE_DOMAIN: &[u8] = b"takya-asset-v1";

/// Encrypt `plain` for archive-relative asset `path`.
pub fn encrypt_asset(master: &[u8; 32], path: &str, plain: &[u8]) -> Vec<u8> {
    let key = asset_key(master, path);
    let nonce = asset_nonce(&key, path);
    let mut out = Vec::with_capacity(8 + plain.len());
    out.extend_from_slice(ASSET_MAGIC);
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&chacha20_xor(&key, &nonce, plain));
    out
}

/// Decrypt a `TKA1` blob. Returns `None` when the magic does not match.
pub fn decrypt_asset(master: &[u8; 32], path: &str, blob: &[u8]) -> Option<Vec<u8>> {
    if blob.len() < 8 || &blob[..4] != ASSET_MAGIC {
        return None;
    }
    let key = asset_key(master, path);
    let nonce = asset_nonce(&key, path);
    Some(chacha20_xor(&key, &nonce, &blob[8..]))
}

pub fn looks_encrypted(blob: &[u8]) -> bool {
    blob.len() >= 4 && &blob[..4] == ASSET_MAGIC
}

/// Match `path` against a glob. `*` is one segment, `**` is any suffix.
pub fn glob_match(pattern: &str, path: &str) -> bool {
    glob_match_inner(pattern.as_bytes(), path.as_bytes())
}

fn glob_match_inner(pattern: &[u8], path: &[u8]) -> bool {
    match pattern.first() {
        None => path.is_empty(),
        Some(b'*') if pattern.get(1) == Some(&b'*') => {
            let rest = if pattern.get(2) == Some(&b'/') {
                &pattern[3..]
            } else {
                &pattern[2..]
            };
            if glob_match_inner(rest, path) {
                return true;
            }
            for i in 0..path.len() {
                if glob_match_inner(pattern, &path[i + 1..]) {
                    return true;
                }
            }
            false
        }
        Some(b'*') => {
            let rest = &pattern[1..];
            for i in 0..=path.len() {
                if path.get(i) == Some(&b'/') {
                    break;
                }
                if glob_match_inner(rest, &path[i..]) {
                    return true;
                }
            }
            false
        }
        Some(b'?') => {
            if path.is_empty() || path[0] == b'/' {
                false
            } else {
                glob_match_inner(&pattern[1..], &path[1..])
            }
        }
        Some(&ch) => path.first() == Some(&ch) && glob_match_inner(&pattern[1..], &path[1..]),
    }
}

/// Archive entry is an encryptable asset (APK `assets/` or AAB `module/assets/`).
pub fn asset_logical_path(entry: &str) -> Option<&str> {
    if let Some(rest) = entry.strip_prefix("assets/") {
        return Some(rest);
    }
    let mut parts = entry.splitn(3, '/');
    let _module = parts.next()?;
    if parts.next() == Some("assets") {
        parts.next()
    } else {
        None
    }
}

pub fn should_encrypt_asset(entry: &str, globs: &[String]) -> bool {
    let Some(logical) = asset_logical_path(entry) else {
        return false;
    };
    if logical.is_empty()
        || logical == "takya-integrity.json"
        || logical == "takya-classes.tkc"
        || logical.starts_with("dexopt/")
        || logical.ends_with('/')
    {
        return false;
    }
    globs.iter().any(|pattern| glob_match(pattern, logical))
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
    fn roundtrip_and_hides_plaintext() {
        let master = [4u8; 32];
        let path = "secret/config.json";
        let plain = br#"{"api":"https://example"}"#;
        let blob = encrypt_asset(&master, path, plain);
        assert!(looks_encrypted(&blob));
        assert!(!blob.windows(plain.len()).any(|w| w == plain.as_slice()));
        assert_eq!(decrypt_asset(&master, path, &blob).unwrap(), plain);
        assert!(decrypt_asset(&master, "other.json", &blob).unwrap() != plain);
    }

    #[test]
    fn globs_select_nested_assets() {
        assert!(glob_match("secret/**", "secret/config.json"));
        assert!(glob_match("*.json", "config.json"));
        assert!(!glob_match("*.json", "secret/config.json"));
        assert!(should_encrypt_asset(
            "assets/secret/config.json",
            &["secret/**".into()]
        ));
        assert!(should_encrypt_asset(
            "base/assets/secret/config.json",
            &["secret/**".into()]
        ));
        assert!(!should_encrypt_asset(
            "assets/takya-integrity.json",
            &["**".into()]
        ));
    }
}
