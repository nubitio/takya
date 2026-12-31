//! Signature-bound vault key (ADR-011).
//!
//! When enabled, the value that would be stored in `TakyaStringVault.KEY` is
//! not stored at all. Instead, for each accepted signing-certificate SHA-256
//! fingerprint, the vault stores a wrapped copy
//! `wrapped = stored_key XOR bind(cert)` and a short authenticator
//! `auth = SHA-256("takya-sig-auth-v1" || stored_key || cert)[..16]`.
//!
//! At runtime the app reads its own signing certificate, recomputes `bind`,
//! XORs it against each wrapped copy and keeps the candidate whose `auth`
//! matches. A re-signed APK derives a different `bind`, so no authenticator
//! matches and the key is never recovered — there is no boolean check to flip.
//!
//! The fingerprint is public, so this raises the cost of re-signing rather than
//! hiding the key: an attacker who reads the original APK can still recover the
//! key offline and patch the runtime. See ADR-011 for the honest threat model.
//!
//! `bind` and `auth` are plain domain-separated SHA-256, so Java
//! (`MessageDigest`) and the Rust runtime can reproduce them without HKDF.

use sha2::{Digest, Sha256};

const BIND_DOMAIN: &[u8] = b"takya-sig-bind-v1";
const AUTH_DOMAIN: &[u8] = b"takya-sig-auth-v1";

/// Bytes per wrapped entry in the serialized `BIND` table: 32 wrapped + 16 auth.
pub const ENTRY_LEN: usize = 48;
/// Length of the authenticator kept per entry.
pub const AUTH_LEN: usize = 16;

/// Mask derived from a 32-byte certificate fingerprint.
pub fn bind_mask(cert_sha256: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(BIND_DOMAIN);
    hasher.update(cert_sha256);
    hasher.finalize().into()
}

/// `stored_key XOR bind(cert)`.
pub fn wrap_key(stored_key: &[u8; 32], cert_sha256: &[u8; 32]) -> [u8; 32] {
    let mask = bind_mask(cert_sha256);
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = stored_key[i] ^ mask[i];
    }
    out
}

/// Authenticator tying `stored_key` to `cert`: `SHA-256(domain || key || cert)[..16]`.
pub fn auth_tag(stored_key: &[u8; 32], cert_sha256: &[u8; 32]) -> [u8; AUTH_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(AUTH_DOMAIN);
    hasher.update(stored_key);
    hasher.update(cert_sha256);
    let digest = hasher.finalize();
    let mut tag = [0u8; AUTH_LEN];
    tag.copy_from_slice(&digest[..AUTH_LEN]);
    tag
}

/// Serialize the `BIND` table: for each accepted fingerprint, `wrapped || auth`.
///
/// Entry order is shuffled deterministically from `stored_key` so the table
/// does not reveal the order fingerprints were supplied in.
pub fn build_bind_table(stored_key: &[u8; 32], certs: &[[u8; 32]]) -> Vec<u8> {
    let mut order: Vec<usize> = (0..certs.len()).collect();
    // Fisher–Yates driven by SHA-256(stored_key || "order" || i).
    for i in (1..order.len()).rev() {
        let mut hasher = Sha256::new();
        hasher.update(stored_key);
        hasher.update(b"takya-sig-bind-order-v1");
        hasher.update((i as u32).to_le_bytes());
        let digest = hasher.finalize();
        let j = (u32::from_le_bytes(digest[..4].try_into().unwrap()) as usize) % (i + 1);
        order.swap(i, j);
    }
    let mut out = Vec::with_capacity(certs.len() * ENTRY_LEN);
    for &idx in &order {
        let cert = &certs[idx];
        out.extend_from_slice(&wrap_key(stored_key, cert));
        out.extend_from_slice(&auth_tag(stored_key, cert));
    }
    out
}

/// Recover the stored key from a `BIND` table given one certificate fingerprint.
/// Returns `None` when no entry authenticates (app signed with another key).
/// Mirrors the runtime (`TakyaStrings.recoverBoundKey`); kept for parity tests.
#[cfg(test)]
pub fn recover_stored_key(table: &[u8], cert_sha256: &[u8; 32]) -> Option<[u8; 32]> {
    if table.is_empty() || table.len() % ENTRY_LEN != 0 {
        return None;
    }
    let mask = bind_mask(cert_sha256);
    for chunk in table.chunks_exact(ENTRY_LEN) {
        let mut candidate = [0u8; 32];
        for i in 0..32 {
            candidate[i] = chunk[i] ^ mask[i];
        }
        if auth_tag(&candidate, cert_sha256) == chunk[32..ENTRY_LEN] {
            return Some(candidate);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cert(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    #[test]
    fn recovers_the_key_with_an_accepted_fingerprint() {
        let key = [7u8; 32];
        let certs = [cert(1), cert(2), cert(3)];
        let table = build_bind_table(&key, &certs);
        assert_eq!(table.len(), 3 * ENTRY_LEN);
        for c in &certs {
            assert_eq!(recover_stored_key(&table, c), Some(key));
        }
    }

    #[test]
    fn a_different_fingerprint_recovers_nothing() {
        let key = [7u8; 32];
        let certs = [cert(1), cert(2)];
        let table = build_bind_table(&key, &certs);
        assert_eq!(recover_stored_key(&table, &cert(9)), None);
    }

    #[test]
    fn the_table_stores_neither_the_key_nor_the_fingerprint() {
        let key = [0xABu8; 32];
        let only = cert(0x5A);
        let table = build_bind_table(&key, &[only]);
        // The raw key never appears.
        assert!(!table.windows(32).any(|w| w == key));
        // The fingerprint never appears.
        assert!(!table.windows(32).any(|w| w == only));
    }

    #[test]
    fn order_is_independent_of_input_order() {
        let key = [3u8; 32];
        let a = build_bind_table(&key, &[cert(1), cert(2), cert(3)]);
        let b = build_bind_table(&key, &[cert(3), cert(1), cert(2)]);
        // Same set of entries regardless of the order supplied.
        let mut ea: Vec<_> = a.chunks_exact(ENTRY_LEN).collect();
        let mut eb: Vec<_> = b.chunks_exact(ENTRY_LEN).collect();
        ea.sort();
        eb.sort();
        assert_eq!(ea, eb);
    }
}
