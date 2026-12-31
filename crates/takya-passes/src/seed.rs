//! Per-build master seed and derived polymorphism material.
//!
//! Kerckhoffs: the algorithms are public. Security of a given APK rests on a
//! fresh master seed. Without an explicit seed the protector draws 32 bytes
//! from the OS CSPRNG so two consecutive builds of the same input diverge.
//! An explicit `--seed` / `TAKYA_BUILD_SEED` keeps the artifact reproducible.
//! The seed is never written into the APK and must not be printed in logs.

use sha2::{Digest, Sha256};

use crate::error::{PassError, Result};

/// Where the master seed came from. Safe to record in `takya-report.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeedSource {
    Explicit,
    OsRng,
}

impl SeedSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Explicit => "explicit",
            Self::OsRng => "osrng",
        }
    }
}

/// Resolved 32-byte master seed for one protect invocation.
#[derive(Debug, Clone, Copy)]
pub struct BuildSeed {
    pub master: [u8; 32],
    pub source: SeedSource,
}

impl BuildSeed {
    /// Resolve an optional explicit seed. `None` draws fresh OS entropy.
    pub fn resolve(explicit: Option<&[u8]>) -> Result<Self> {
        if let Some(seed) = explicit {
            return Ok(Self {
                master: sha256_32(seed),
                source: SeedSource::Explicit,
            });
        }
        let mut master = [0u8; 32];
        getrandom::getrandom(&mut master)
            .map_err(|e| PassError::Message(format!("CSPRNG failed: {e}")))?;
        Ok(Self {
            master,
            source: SeedSource::OsRng,
        })
    }

    pub fn derive(&self, domain: &[u8]) -> [u8; 32] {
        derive_key_bytes(&self.master, domain)
    }

    pub fn derive_u32(&self, domain: &[u8]) -> u32 {
        let bytes = self.derive(domain);
        u32::from_le_bytes(bytes[..4].try_into().unwrap())
    }

    pub fn resource_seed(&self) -> Vec<u8> {
        self.derive(b"takya-res-v2").to_vec()
    }
}

/// Domain-separated SHA-256 of `master || domain`.
pub fn derive_key_bytes(master: &[u8; 32], domain: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(master);
    hasher.update(domain);
    hasher.finalize().into()
}

fn sha256_32(input: &[u8]) -> [u8; 32] {
    Sha256::digest(input).into()
}

/// Parse `--seed` / `TAKYA_BUILD_SEED` hex (optional `0x` prefix).
pub fn parse_seed_hex(text: &str) -> Result<Vec<u8>> {
    let trimmed = text.trim().strip_prefix("0x").unwrap_or(text.trim());
    if trimmed.is_empty() {
        return Err(PassError::Message("invalid --seed hex: empty".into()));
    }
    hex::decode(trimmed).map_err(|e| PassError::Message(format!("invalid --seed hex: {e}")))
}

/// Synthetic runtime names derived from the master seed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeNames {
    pub decoder_class: String,
    pub decoder_method: String,
    pub vault_class: String,
    pub field_key: String,
    pub field_payload: String,
    pub field_nonce: String,
    pub field_bind: String,
    pub field_mode: String,
}

impl RuntimeNames {
    pub fn from_master(master: &[u8; 32]) -> Self {
        Self {
            decoder_class: format!(
                "Lio/nubit/takya/runtime/{};",
                ident(master, b"decoder-class")
            ),
            decoder_method: ident(master, b"decoder-method"),
            vault_class: format!("Lio/nubit/takya/runtime/{};", ident(master, b"vault-class")),
            field_key: ident(master, b"vault-field-key"),
            field_payload: ident(master, b"vault-field-payload"),
            field_nonce: ident(master, b"vault-field-nonce"),
            field_bind: ident(master, b"vault-field-bind"),
            field_mode: ident(master, b"vault-field-mode"),
        }
    }
}

fn ident(master: &[u8; 32], label: &[u8]) -> String {
    let digest = derive_key_bytes(master, label);
    const ALPH: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
    const ALPHNUM: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut out = String::with_capacity(10);
    out.push(ALPH[(digest[0] as usize) % ALPH.len()] as char);
    for byte in digest.iter().skip(1).take(9) {
        out.push(ALPHNUM[(*byte as usize) % ALPHNUM.len()] as char);
    }
    out
}

/// Call-site salt from master seed and a stable site label.
pub fn call_site_salt(master: &[u8; 32], label: &str) -> u32 {
    let mut hasher = Sha256::new();
    hasher.update(master);
    hasher.update(b"takya-call-salt-v2");
    hasher.update(label.as_bytes());
    let digest = hasher.finalize();
    u32::from_le_bytes(digest[..4].try_into().unwrap())
}

/// Mix a physical vault index with the call-site salt.
pub fn mix_index(physical: u32, salt: u32, mix: u32) -> i32 {
    (physical ^ salt ^ mix) as i32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_seed_is_deterministic_and_osrng_is_not() {
        let a = BuildSeed::resolve(Some(b"abc")).unwrap();
        let b = BuildSeed::resolve(Some(b"abc")).unwrap();
        assert_eq!(a.master, b.master);
        assert_eq!(a.source, SeedSource::Explicit);
        let r1 = BuildSeed::resolve(None).unwrap();
        let r2 = BuildSeed::resolve(None).unwrap();
        assert_eq!(r1.source, SeedSource::OsRng);
        assert_ne!(r1.master, r2.master);
    }

    #[test]
    fn runtime_names_are_java_identifiers_and_seed_dependent() {
        let a = RuntimeNames::from_master(&BuildSeed::resolve(Some(b"n1")).unwrap().master);
        let b = RuntimeNames::from_master(&BuildSeed::resolve(Some(b"n2")).unwrap().master);
        assert_ne!(a.decoder_class, b.decoder_class);
        assert_ne!(a.decoder_method, b.decoder_method);
        assert!(
            a.decoder_method
                .chars()
                .next()
                .unwrap()
                .is_ascii_lowercase()
        );
        assert_ne!(a.decoder_class, "Lio/nubit/takya/runtime/TakyaStrings;");
    }
}
