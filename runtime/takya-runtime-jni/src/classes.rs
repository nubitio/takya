//! Native decryption of `TKC1` class payloads. Java only sees the plaintext DEX.

use sha2::{Digest, Sha256};

use crate::wipe::{wipe_bytes, wipe_key};

const MAGIC: &[u8; 4] = b"TKC1";

/// Decrypt a `TKC1` blob with the class-payload key, or recover that key from `BIND`.
pub fn decrypt_class_payload(
    blob: &[u8],
    key: &[u8],
    bind_table: &[u8],
    signature_bound: bool,
) -> Result<Vec<u8>, String> {
    if blob.len() < 56 || &blob[..4] != MAGIC {
        return Err("Takya class payload magic mismatch".into());
    }
    let mut class_key = if signature_bound {
        let cert = crate::apk_cert::own_apk_cert_sha256().ok_or_else(|| {
            "Takya could not read the APK signing certificate natively".to_string()
        })?;
        crate::sig_bind::recover_stored_key(bind_table, &cert)
            .ok_or_else(|| "Takya class key is not bound to this app's signature".to_string())?
    } else if key.len() == 32 {
        let mut out = [0u8; 32];
        out.copy_from_slice(key);
        out
    } else {
        return Err("Takya class payload key is missing".into());
    };

    let mut expected = [0u8; 32];
    expected.copy_from_slice(&blob[8..40]);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&blob[40..52]);
    let len = u32::from_le_bytes(blob[52..56].try_into().unwrap()) as usize;
    if blob.len() != 56 + len {
        wipe_key(&mut class_key);
        return Err("Takya class payload length mismatch".into());
    }
    let mut plain = chacha20_xor(&class_key, &nonce, &blob[56..]);
    wipe_key(&mut class_key);
    let digest = Sha256::digest(&plain);
    if digest.as_slice() != expected {
        wipe_bytes(&mut plain);
        return Err("Takya class payload integrity check failed".into());
    }
    Ok(plain)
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
    for i in 0..3 {
        state[13 + i] = u32::from_le_bytes(nonce[i * 4..i * 4 + 4].try_into().unwrap());
    }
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
    fn rejects_truncated_blob() {
        let err = decrypt_class_payload(b"TKC1", &[0u8; 32], &[], false).unwrap_err();
        assert!(err.contains("magic") || err.contains("mismatch"));
    }
}
