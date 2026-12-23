use takya_dex::{DexString, build_stage1_dex, parse_dex, verify_dex, write_dex};
use takya_mapping::{TakyaReport, parse_mapping};
use takya_passes::{PassConfig, decode_payload, derive_key, protect_app, protect_dex};

#[test]
fn stage1_fixture_encrypts_app_strings_and_verifies() {
    let bytes = build_stage1_dex().unwrap();
    let original = parse_dex(&bytes).unwrap();
    let original_texts: Vec<_> = original
        .strings
        .iter()
        .map(|s| s.to_string_lossy())
        .collect();
    assert!(original_texts.iter().any(|s| s == "hello-takya"));

    let mut report = TakyaReport::new();
    let config = PassConfig {
        seed: Some(b"unit-seed".to_vec()),
        min_length: 1,
        ..PassConfig::default()
    };
    let protected = protect_dex(&bytes, "classes.dex", None, &config, &mut report).unwrap();
    verify_dex(&protected).unwrap();
    let parsed = parse_dex(&protected).unwrap();
    let texts: Vec<_> = parsed.strings.iter().map(|s| s.to_string_lossy()).collect();
    let const_strings = collect_const_strings(&parsed);
    assert!(
        !const_strings
            .iter()
            .any(|s| s == "hello-takya" || s == "boom"),
        "encrypted literals must leave const-string operands: {const_strings:?}"
    );
    assert!(
        texts.iter().any(|s| s == "kotlin-like"),
        "annotation values must stay in clear text"
    );
    // GREETING is a static encoded value; ADR-004 keeps compile-time constants.
    assert!(texts.iter().any(|s| s == "hello-takya"));
    assert!(report.strings_encrypted >= 1);
    assert!(
        parsed
            .classes
            .iter()
            .any(|c| parsed.type_descriptor(c.class_idx).as_deref()
                == Some(report.polymorphism.vault_class.as_str()))
    );
    assert_ne!(
        report.polymorphism.vault_class,
        "Lio/nubit/takya/runtime/TakyaStringVault;"
    );
}

#[test]
fn deterministic_seed_roundtrip_payload() {
    let key = derive_key(Some(b"abc")).unwrap();
    let again = derive_key(Some(b"abc")).unwrap();
    assert_eq!(key, again);
}

#[test]
fn rewrite_preserves_try_catch_fixture() {
    let bytes = build_stage1_dex().unwrap();
    let mut report = TakyaReport::new();
    let config = PassConfig {
        seed: Some(b"try-seed".to_vec()),
        ..PassConfig::default()
    };
    let protected = protect_dex(&bytes, "classes.dex", None, &config, &mut report).unwrap();
    verify_dex(&protected).unwrap();
    let parsed = parse_dex(&protected).unwrap();
    let rewritten = write_dex(&parsed).unwrap();
    verify_dex(&rewritten).unwrap();
}

#[test]
fn vault_payload_decrypts_with_same_seed() {
    let bytes = build_stage1_dex().unwrap();
    let mut report = TakyaReport::new();
    let seed = b"vault-seed";
    let config = PassConfig {
        seed: Some(seed.to_vec()),
        ..PassConfig::default()
    };
    let protected = protect_dex(&bytes, "classes.dex", None, &config, &mut report).unwrap();
    let parsed = parse_dex(&protected).unwrap();
    let vault = parsed
        .class_by_descriptor(&report.polymorphism.vault_class)
        .expect("vault class");
    let data = parsed.classes[vault].class_data.as_ref().unwrap();
    let clinit = data
        .direct_methods
        .iter()
        .find(|m| {
            parsed
                .string_lossy(parsed.methods[m.method_idx as usize].name_idx)
                .as_deref()
                == Some("<clinit>")
        })
        .unwrap();
    let insns = &clinit.code.as_ref().unwrap().insns;
    let payloads = extract_fill_array_payloads(insns);
    assert_eq!(payloads.len(), 2);
    assert_eq!(payloads[0].len(), 32);
    let key = derive_key(Some(seed)).unwrap();
    assert_eq!(&payloads[0], &key);
    let payload = decode_payload(&payloads[1]).unwrap();
    assert!(!payload.entries.is_empty());
    assert!(payload.shard_count >= 1);
    let _ = key;
}

#[test]
fn mapping_resolves_obfuscated_class_for_include_packages() {
    let bytes = build_stage1_dex().unwrap();
    let mut dex = parse_dex(&bytes).unwrap();
    for s in &mut dex.strings {
        if s.to_string_lossy() == "Ltakya/fixtures/Stage1;" {
            *s = DexString::from_utf8("La/a;");
        }
    }
    let renamed = write_dex(&dex).unwrap();
    let mapping = parse_mapping("takya.fixtures.Stage1 -> a.a:\n").unwrap();
    let mut report = TakyaReport::new();
    let config = PassConfig {
        include_packages: vec!["takya.fixtures".into()],
        seed: Some(b"map-seed".to_vec()),
        ..PassConfig::default()
    };
    let protected = protect_dex(
        &renamed,
        "classes.dex",
        Some(&mapping),
        &config,
        &mut report,
    )
    .unwrap();
    verify_dex(&protected).unwrap();
    assert!(
        report.strings_encrypted >= 1,
        "mapping should allow include_packages to match obfuscated class a.a"
    );
}

fn collect_const_strings(dex: &takya_dex::DexFile) -> Vec<String> {
    let mut out = Vec::new();
    for class in &dex.classes {
        let Some(data) = &class.class_data else {
            continue;
        };
        for method in data
            .direct_methods
            .iter()
            .chain(data.virtual_methods.iter())
        {
            let Some(code) = &method.code else {
                continue;
            };
            let decoded = takya_dex::walk_instructions(&code.insns).unwrap();
            for insn in decoded {
                if insn.opcode == 0x1a || insn.opcode == 0x1b {
                    if let Some(idx) = insn.index {
                        out.push(dex.string_lossy(idx).unwrap_or_default());
                    }
                }
            }
        }
    }
    out
}

fn extract_fill_array_payloads(insns: &[u16]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let decoded = takya_dex::walk_instructions(insns).unwrap();
    for insn in decoded {
        if insn.opcode != 0x26 {
            continue;
        }
        let rel = {
            let pc = insn.pc as usize;
            let lo = u32::from(insns[pc + 1]);
            let hi = u32::from(insns[pc + 2]);
            (lo | (hi << 16)) as i32
        };
        let payload = (insn.pc as i32 + rel) as usize;
        let width = insns[payload + 1] as usize;
        let size = insns[payload + 2] as usize | ((insns[payload + 3] as usize) << 16);
        let mut bytes = Vec::new();
        let units = (width * size).div_ceil(2);
        for i in 0..units {
            let unit = insns[payload + 4 + i];
            bytes.push((unit & 0xff) as u8);
            bytes.push((unit >> 8) as u8);
        }
        bytes.truncate(width * size);
        out.push(bytes);
    }
    out
}

/// ART loads one `TakyaStringVault` per app, so the ids of every DEX must point into it.
#[test]
fn multidex_app_shares_one_vault() {
    let first = build_stage1_dex().unwrap();
    // The same code under another class name and with one more string to encrypt.
    let mut dex = parse_dex(&first).unwrap();
    for string in &mut dex.strings {
        let text = string.to_string_lossy();
        if text.starts_with("Ltakya/") {
            *string = DexString::from_utf8(&text.replace("Ltakya/", "Lsecond/"));
        }
    }
    let second = write_dex(&dex).unwrap();
    let files = [
        ("classes.dex".to_string(), first),
        ("classes2.dex".to_string(), second),
    ];
    let config = PassConfig {
        seed: Some(b"multidex".to_vec()),
        ..PassConfig::default()
    };
    let mut report = TakyaReport::new();
    let out = protect_app(&files, None, &config, &mut report).unwrap();
    let parsed: Vec<_> = out.iter().map(|bytes| parse_dex(bytes).unwrap()).collect();
    let vaults = parsed
        .iter()
        .filter(|dex| {
            dex.class_by_descriptor(&report.polymorphism.vault_class)
                .is_some()
        })
        .count();
    assert_eq!(vaults, 1);
    assert!(parsed.iter().all(|dex| dex.has_method(
        &report.polymorphism.decoder_class,
        &report.polymorphism.decoder_method
    )));
    // The fixture has no runtime, and a real app like this would crash.
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.message.contains("add the Takya runtime"))
    );
}
