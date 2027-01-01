//! Signature-bound vault key recovery. Must stay in lockstep with `takya-passes`.

use sha2::{Digest, Sha256};

use crate::wipe::wipe_key;

const BIND_DOMAIN: &[u8] = b"takya-sig-bind-v1";
const AUTH_DOMAIN: &[u8] = b"takya-sig-auth-v1";
const ENTRY_LEN: usize = 48;
const AUTH_LEN: usize = 16;

/// Recover the stored vault key from a `BIND` table and a certificate digest.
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
        let tag = auth_tag(&candidate, cert_sha256);
        if constant_time_eq(&tag, &chunk[32..ENTRY_LEN]) {
            return Some(candidate);
        }
        wipe_key(&mut candidate);
    }
    None
}

fn bind_mask(cert_sha256: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(BIND_DOMAIN);
    hasher.update(cert_sha256);
    hasher.finalize().into()
}

fn auth_tag(stored_key: &[u8; 32], cert_sha256: &[u8; 32]) -> [u8; AUTH_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(AUTH_DOMAIN);
    hasher.update(stored_key);
    hasher.update(cert_sha256);
    let digest = hasher.finalize();
    let mut tag = [0u8; AUTH_LEN];
    tag.copy_from_slice(&digest[..AUTH_LEN]);
    tag
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wrap(stored: &[u8; 32], cert: &[u8; 32]) -> Vec<u8> {
        let mask = bind_mask(cert);
        let mut out = Vec::new();
        for i in 0..32 {
            out.push(stored[i] ^ mask[i]);
        }
        out.extend_from_slice(&auth_tag(stored, cert));
        out
    }

    #[test]
    fn recovers_with_the_accepted_fingerprint() {
        let key = [7u8; 32];
        let cert = [1u8; 32];
        let table = wrap(&key, &cert);
        assert_eq!(recover_stored_key(&table, &cert), Some(key));
    }

    #[test]
    fn a_resigned_fingerprint_recovers_nothing() {
        let key = [7u8; 32];
        let table = wrap(&key, &[1u8; 32]);
        assert_eq!(recover_stored_key(&table, &[9u8; 32]), None);
    }
}
