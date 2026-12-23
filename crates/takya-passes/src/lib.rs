//! Modular Takya hardening passes.

#![forbid(unsafe_code)]

mod crypto;
mod error;
mod pass;
mod strings;
mod vault;

pub use crypto::{
    decode_payload, decrypt_string, derive_key, encode_payload, encrypt_string, parse_seed_hex,
};
pub use error::{PassError, Result};
pub use pass::{Pass, PassConfig, PassContext, PassReport};
pub use strings::StringEncryptionPass;
pub use vault::{KEEP_DESC, STRINGS_CLASS, VAULT_CLASS};

use takya_dex::{DexFile, parse_dex, verify_dex, write_dex};
use takya_mapping::{DexStats, MappingFile, TakyaReport};

/// Protect one DEX buffer: parse, run string encryption, write and verify.
pub fn protect_dex(
    bytes: &[u8],
    dex_name: &str,
    mapping: Option<&MappingFile>,
    config: &PassConfig,
    report: &mut TakyaReport,
) -> Result<Vec<u8>> {
    let mut dex = parse_dex(bytes)?;
    report
        .dex_before
        .push(stats(dex_name, &dex, bytes.len() as u64));
    let mut ctx = PassContext {
        dex: &mut dex,
        mapping,
        config,
        report,
        dex_name: dex_name.to_string(),
    };
    StringEncryptionPass.run(&mut ctx)?;
    let written = write_dex(&dex)?;
    verify_dex(&written)?;
    let parsed = parse_dex(&written)?;
    report
        .dex_after
        .push(stats(dex_name, &parsed, written.len() as u64));
    Ok(written)
}

fn stats(name: &str, dex: &DexFile, file_size: u64) -> DexStats {
    DexStats {
        name: name.to_string(),
        strings: dex.strings.len() as u64,
        types: dex.types.len() as u64,
        protos: dex.protos.len() as u64,
        fields: dex.fields.len() as u64,
        methods: dex.methods.len() as u64,
        classes: dex.classes.len() as u64,
        file_size,
    }
}
