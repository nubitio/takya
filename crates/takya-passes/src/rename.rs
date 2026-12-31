//! Rename the injected decoder/vault to seed-derived synthetic names.
//!
//! R8 still sees the canonical AAR names (`TakyaStrings`, `TakyaStringVault`).
//! After protect, every DEX type/method/field reference is retargeted so a
//! generic unpacker cannot key off the public runtime identifiers. The mapping
//! lives only in `takya-report.json`.

use takya_dex::DexFile;

use crate::error::Result;
use crate::seed::RuntimeNames;
use crate::vault::{STRINGS_CLASS, VAULT_CLASS};

/// Apply synthetic names to one DEX. Missing runtime classes are ignored.
pub fn rename_runtime(dex: &mut DexFile, names: &RuntimeNames) -> Result<()> {
    retarget_type(dex, STRINGS_CLASS, &names.decoder_class);
    retarget_type(dex, VAULT_CLASS, &names.vault_class);
    retarget_method_name(dex, &names.decoder_class, "d", &names.decoder_method);
    retarget_field_name(dex, &names.vault_class, "KEY", &names.field_key);
    retarget_field_name(dex, &names.vault_class, "PAYLOAD", &names.field_payload);
    retarget_field_name(dex, &names.vault_class, "NONCE", &names.field_nonce);
    retarget_field_name(dex, &names.vault_class, "BIND", &names.field_bind);
    retarget_field_name(dex, &names.vault_class, "MODE", &names.field_mode);
    let _ = dex.gc_unused_strings()?;
    Ok(())
}

fn retarget_type(dex: &mut DexFile, from: &str, to: &str) {
    let Some(old_str) = dex.strings.iter().position(|s| s.to_string_lossy() == from) else {
        return;
    };
    let new_idx = dex.intern_string(to);
    for ty in &mut dex.types {
        if *ty == old_str as u32 {
            *ty = new_idx;
        }
    }
}

fn retarget_method_name(dex: &mut DexFile, class_desc: &str, from: &str, to: &str) {
    let Some(class_idx) = dex.types.iter().position(|&s| {
        dex.strings
            .get(s as usize)
            .is_some_and(|name| name.to_string_lossy() == class_desc)
    }) else {
        return;
    };
    let new_name = dex.intern_string(to);
    let matches: Vec<usize> = dex
        .methods
        .iter()
        .enumerate()
        .filter(|(_, method)| {
            u32::from(method.class_idx) == class_idx as u32
                && dex.string_lossy(method.name_idx).as_deref() == Some(from)
        })
        .map(|(i, _)| i)
        .collect();
    for idx in matches {
        dex.methods[idx].name_idx = new_name;
    }
}

fn retarget_field_name(dex: &mut DexFile, class_desc: &str, from: &str, to: &str) {
    let Some(class_idx) = dex.types.iter().position(|&s| {
        dex.strings
            .get(s as usize)
            .is_some_and(|name| name.to_string_lossy() == class_desc)
    }) else {
        return;
    };
    let new_name = dex.intern_string(to);
    let matches: Vec<usize> = dex
        .fields
        .iter()
        .enumerate()
        .filter(|(_, field)| {
            u32::from(field.class_idx) == class_idx as u32
                && dex.string_lossy(field.name_idx).as_deref() == Some(from)
        })
        .map(|(i, _)| i)
        .collect();
    for idx in matches {
        dex.fields[idx].name_idx = new_name;
    }
}
