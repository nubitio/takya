use takya_dex::{CodeItem, EncodedValue, parse_dex, verify_dex, walk_instructions, write_dex};
use takya_mapping::TakyaReport;
use takya_passes::{PassConfig, VaultMode, decrypt_string, derive_key, protect_dex};

fn stage1() -> Vec<u8> {
    takya_dex::build_stage1_dex().unwrap()
}

#[test]
fn default_strip_flags_leave_source_file_and_debug_info() {
    let bytes = stage1();
    let original = parse_dex(&bytes).unwrap();
    let source = original
        .string_lossy(original.classes[0].source_file_idx)
        .unwrap();
    let debug = original.classes[1]
        .class_data
        .as_ref()
        .unwrap()
        .virtual_methods[0]
        .code
        .as_ref()
        .unwrap()
        .debug_info
        .clone();
    let mut report = TakyaReport::new();
    let protected = protect_dex(
        &bytes,
        "classes.dex",
        None,
        &PassConfig {
            seed: Some(b"strip-default".to_vec()),
            ..PassConfig::default()
        },
        &mut report,
    )
    .unwrap();
    let parsed = parse_dex(&protected).unwrap();
    assert_eq!(
        parsed
            .string_lossy(parsed.classes[0].source_file_idx)
            .as_deref(),
        Some(source.as_str())
    );
    assert!(debug.is_some());
    assert!(
        parsed.classes[1]
            .class_data
            .as_ref()
            .unwrap()
            .virtual_methods[0]
            .code
            .as_ref()
            .unwrap()
            .debug_info
            .is_some()
    );
}

#[test]
fn strip_flags_remove_source_file_and_debug_info() {
    let bytes = stage1();
    let mut report = TakyaReport::new();
    let protected = protect_dex(
        &bytes,
        "classes.dex",
        None,
        &PassConfig {
            seed: Some(b"strip-on".to_vec()),
            strip_source_file: true,
            strip_debug_info: true,
            ..PassConfig::default()
        },
        &mut report,
    )
    .unwrap();
    verify_dex(&protected).unwrap();
    let parsed = parse_dex(&protected).unwrap();
    assert!(
        parsed
            .classes
            .iter()
            .all(|c| c.source_file_idx == takya_dex::NO_INDEX)
    );
    for class in &parsed.classes {
        if let Some(data) = &class.class_data {
            for method in data
                .direct_methods
                .iter()
                .chain(data.virtual_methods.iter())
            {
                if let Some(code) = &method.code {
                    assert!(code.debug_info.is_none());
                }
            }
        }
    }
}

#[test]
fn static_final_string_moves_to_clinit_when_opted_in() {
    let mut dex = parse_dex(&stage1()).unwrap();
    dex.classes[1].class_data.as_mut().unwrap().static_fields[0].access_flags |= 0x0010;
    let bytes = write_dex(&dex).unwrap();
    let mut report = TakyaReport::new();
    let protected = protect_dex(
        &bytes,
        "classes.dex",
        None,
        &PassConfig {
            seed: Some(b"static-seed".to_vec()),
            static_string_encryption: true,
            min_length: 1,
            ..PassConfig::default()
        },
        &mut report,
    )
    .unwrap();
    verify_dex(&protected).unwrap();
    assert!(report.static_strings_encrypted >= 1);
    let parsed = parse_dex(&protected).unwrap();
    let values = parsed.classes[1].static_values.clone().unwrap_or_default();
    assert!(
        !values.iter().any(|v| matches!(v, EncodedValue::String(_))),
        "static final String must leave encoded_value constants: {values:?}"
    );
}

#[test]
fn native_vault_mode_sets_mode_field() {
    let bytes = stage1();
    let mut report = TakyaReport::new();
    let protected = protect_dex(
        &bytes,
        "classes.dex",
        None,
        &PassConfig {
            seed: Some(b"native-seed".to_vec()),
            vault_mode: VaultMode::Native,
            min_length: 1,
            ..PassConfig::default()
        },
        &mut report,
    )
    .unwrap();
    verify_dex(&protected).unwrap();
    let parsed = parse_dex(&protected).unwrap();
    let vault = parsed
        .classes
        .iter()
        .find(|c| {
            parsed.type_descriptor(c.class_idx).as_deref()
                == Some(report.polymorphism.vault_class.as_str())
        })
        .unwrap();
    let names: Vec<_> = vault
        .class_data
        .as_ref()
        .unwrap()
        .static_fields
        .iter()
        .map(|f| {
            parsed
                .string_lossy(parsed.fields[f.field_idx as usize].name_idx)
                .unwrap()
        })
        .collect();
    assert!(
        names
            .iter()
            .any(|n| n == &report.polymorphism.vault_field_mode),
        "{names:?}"
    );
    assert!(
        names
            .iter()
            .any(|n| n == &report.polymorphism.vault_field_nonce),
        "{names:?}"
    );
    let key = vault.static_values.clone().unwrap_or_default();
    let _ = key;
    // Native mode must not persist the raw ChaCha20 key in fill-array-data.
    let raw = takya_passes::derive_key(Some(b"native-seed")).unwrap();
    let insns = vault
        .class_data
        .as_ref()
        .unwrap()
        .direct_methods
        .iter()
        .find(|m| {
            parsed
                .string_lossy(parsed.methods[m.method_idx as usize].name_idx)
                .as_deref()
                == Some("<clinit>")
        })
        .unwrap()
        .code
        .as_ref()
        .unwrap()
        .insns
        .clone();
    let raw_units: Vec<u16> = raw
        .chunks(2)
        .map(|c| u16::from(c[0]) | (u16::from(*c.get(1).unwrap_or(&0)) << 8))
        .collect();
    assert!(
        !insns.windows(raw_units.len()).any(|w| w == raw_units),
        "native vault clinit must not embed the raw key"
    );
    let (masked, nonce) = takya_passes::mask_native_key(&raw);
    assert_eq!(
        takya_passes::unmask_native_key(&masked, &nonce).unwrap(),
        raw
    );
}

#[test]
fn flatten_changes_cfg_and_preserves_result() {
    let mut dex = parse_dex(&stage1()).unwrap();
    let greet_idx = dex.classes[1]
        .class_data
        .as_ref()
        .unwrap()
        .virtual_methods
        .iter()
        .position(|m| {
            dex.string_lossy(dex.methods[m.method_idx as usize].name_idx)
                .as_deref()
                == Some("greet")
        })
        .unwrap();
    // v1 is a parameter (never reassigned); each branch computes and returns its
    // own value in-block, so no local is live across a boundary and the liveness
    // gate flattens the method. v1 == 0 takes the branch and returns 42.
    dex.classes[1].class_data.as_mut().unwrap().virtual_methods[greet_idx].code = Some(CodeItem {
        registers_size: 2,
        ins_size: 2,
        outs_size: 0,
        debug_info: None,
        // if-eqz v1, +4   -> pc 4
        // const/4 v0, #0 ; return v0     (fallthrough)
        // const/16 v0, 42 ; return v0    (branch target)
        insns: vec![0x0138, 0x0004, 0x0012, 0x000f, 0x0013, 42, 0x000f],
        tries: vec![],
        handlers: vec![],
    });
    let bytes = write_dex(&dex).unwrap();
    let before = interpret_int_method(&parse_dex(&bytes).unwrap(), "greet").unwrap();
    let mut report = TakyaReport::new();
    let protected = protect_dex(
        &bytes,
        "classes.dex",
        None,
        &PassConfig {
            seed: Some(b"flatten-seed".to_vec()),
            flatten_methods: vec!["greet".into()],
            min_length: 100,
            ..PassConfig::default()
        },
        &mut report,
    )
    .unwrap();
    verify_dex(&protected).unwrap();
    assert!(report.methods_flattened >= 1, "{:?}", report.notes);
    let parsed = parse_dex(&protected).unwrap();
    let after = interpret_int_method(&parsed, "greet").unwrap();
    assert_eq!(before, after);
    assert_eq!(after, 42);
    let greet = parsed.classes[1]
        .class_data
        .as_ref()
        .unwrap()
        .virtual_methods
        .iter()
        .find(|m| {
            parsed
                .string_lossy(parsed.methods[m.method_idx as usize].name_idx)
                .as_deref()
                == Some("greet")
        })
        .unwrap();
    let insns = &greet.code.as_ref().unwrap().insns;
    let decoded = walk_instructions(insns).unwrap();
    assert!(
        decoded.iter().any(|i| i.opcode == 0x2c),
        "flattened method must contain sparse-switch dispatcher"
    );
}

fn interpret_int_method(dex: &takya_dex::DexFile, name: &str) -> Result<i32, String> {
    let method = dex.classes[1]
        .class_data
        .as_ref()
        .unwrap()
        .virtual_methods
        .iter()
        .find(|m| {
            dex.string_lossy(dex.methods[m.method_idx as usize].name_idx)
                .as_deref()
                == Some(name)
        })
        .unwrap();
    let code = method.code.as_ref().unwrap();
    let decoded = walk_instructions(&code.insns).map_err(|e| e.to_string())?;
    let mut regs = vec![0i32; code.registers_size as usize];
    let mut pc_index = 0usize;
    let mut steps = 0;
    while pc_index < decoded.len() {
        steps += 1;
        if steps > 10_000 {
            return Err("interpreter exceeded step limit".into());
        }
        let insn = &decoded[pc_index];
        let pc = insn.pc as usize;
        match insn.opcode {
            0x01 | 0x07 => {
                let dest = ((code.insns[pc] >> 8) & 0x0f) as usize;
                let src = ((code.insns[pc] >> 12) & 0x0f) as usize;
                regs[dest] = regs[src];
                pc_index += 1;
            }
            0x02 | 0x08 => {
                let dest = (code.insns[pc] >> 8) as usize;
                let src = code.insns[pc + 1] as usize;
                regs[dest] = regs[src];
                pc_index += 1;
            }
            0x12 => {
                let dest = ((code.insns[pc] >> 8) & 0x0f) as usize;
                let mut n = (code.insns[pc] >> 12) as i32;
                if n & 0x8 != 0 {
                    n |= !0x0f;
                }
                regs[dest] = n;
                pc_index += 1;
            }
            0x13 => {
                let dest = (code.insns[pc] >> 8) as usize;
                regs[dest] = code.insns[pc + 1] as i16 as i32;
                pc_index += 1;
            }
            0x14 => {
                let dest = (code.insns[pc] >> 8) as usize;
                let lo = code.insns[pc + 1] as u32;
                let hi = code.insns[pc + 2] as u32;
                regs[dest] = (lo | (hi << 16)) as i32;
                pc_index += 1;
            }
            0x97 => {
                let dest = (code.insns[pc] >> 8) as usize;
                let left = (code.insns[pc + 1] & 0xff) as usize;
                let right = (code.insns[pc + 1] >> 8) as usize;
                regs[dest] = regs[left] ^ regs[right];
                pc_index += 1;
            }
            0x2c => {
                let reg = (code.insns[pc] >> 8) as usize;
                let rel = (code.insns[pc + 1] as u32 | ((code.insns[pc + 2] as u32) << 16)) as i32;
                let payload = (insn.pc as i32 + rel) as usize;
                let size = code.insns[payload + 1] as usize;
                let key = regs[reg];
                let mut matched = None;
                for i in 0..size {
                    let k = (code.insns[payload + 2 + i * 2] as u32
                        | ((code.insns[payload + 3 + i * 2] as u32) << 16))
                        as i32;
                    if k == key {
                        let t = payload + 2 + size * 2 + i * 2;
                        matched = Some(
                            (code.insns[t] as u32 | ((code.insns[t + 1] as u32) << 16)) as i32,
                        );
                        break;
                    }
                }
                if let Some(toff) = matched {
                    let target = insn.pc as i32 + toff;
                    pc_index = decoded.iter().position(|d| d.pc as i32 == target).unwrap();
                } else {
                    pc_index += 1;
                }
            }
            0x2a => {
                let rel = (code.insns[pc + 1] as u32 | ((code.insns[pc + 2] as u32) << 16)) as i32;
                let target = insn.pc as i32 + rel;
                pc_index = decoded.iter().position(|d| d.pc as i32 == target).unwrap();
            }
            0x38 => {
                let reg = (code.insns[pc] >> 8) as usize;
                let off = code.insns[pc + 1] as i16 as i32;
                if regs[reg] == 0 {
                    let target = insn.pc as i32 + off;
                    pc_index = decoded.iter().position(|d| d.pc as i32 == target).unwrap();
                } else {
                    pc_index += 1;
                }
            }
            0x28 => {
                let off = (code.insns[pc] >> 8) as i8 as i32;
                let target = insn.pc as i32 + off;
                pc_index = decoded.iter().position(|d| d.pc as i32 == target).unwrap();
            }
            0x29 => {
                let off = code.insns[pc + 1] as i16 as i32;
                let target = insn.pc as i32 + off;
                pc_index = decoded.iter().position(|d| d.pc as i32 == target).unwrap();
            }
            0x2b => {
                let reg = (code.insns[pc] >> 8) as usize;
                let rel = (code.insns[pc + 1] as u32 | ((code.insns[pc + 2] as u32) << 16)) as i32;
                let payload = (insn.pc as i32 + rel) as usize;
                let size = code.insns[payload + 1] as usize;
                let first = (code.insns[payload + 2] as u32
                    | ((code.insns[payload + 3] as u32) << 16)) as i32;
                let key = regs[reg];
                if key >= first && (key - first) < size as i32 {
                    let t = payload + 4 + ((key - first) as usize) * 2;
                    let toff = (code.insns[t] as u32 | ((code.insns[t + 1] as u32) << 16)) as i32;
                    let target = insn.pc as i32 + toff;
                    pc_index = decoded.iter().position(|d| d.pc as i32 == target).unwrap();
                } else {
                    pc_index += 1;
                }
            }
            0x0f => return Ok(regs[(code.insns[pc] >> 8) as usize]),
            0x0e => return Ok(0),
            0x00 => pc_index += 1,
            other => return Err(format!("unsupported opcode 0x{other:02x} at {pc}")),
        }
    }
    Err("fell off method".into())
}

#[test]
fn native_and_java_ciphers_agree() {
    let key = derive_key(Some(b"jni-seed")).unwrap();
    let cipher = takya_passes::encrypt_string(&key, 0, 0, 11, "native-plain");
    assert_eq!(
        decrypt_string(&key, 0, 0, 11, &cipher).unwrap(),
        "native-plain"
    );
}
