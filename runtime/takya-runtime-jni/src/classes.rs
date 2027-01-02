//! Native decryption of `TKC1` class payloads. Java only sees the plaintext DEX.

use sha2::{Digest, Sha256};
use takya_vm::chacha20_xor;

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_truncated_blob() {
        let err = decrypt_class_payload(b"TKC1", &[0u8; 32], &[], false).unwrap_err();
        assert!(err.contains("magic") || err.contains("mismatch"));
    }
}
