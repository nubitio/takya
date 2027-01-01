use takya_dex::{parse_dex, verify_dex, walk_instructions, write_dex};
use takya_mapping::TakyaReport;
use takya_passes::{PassConfig, TRAMPOLINE_CLASS, protect_dex};

fn stage1() -> Vec<u8> {
    takya_dex::build_stage1_dex().unwrap()
}

fn dex_with_hidden_target() -> Vec<u8> {
    let mut dex = parse_dex(&stage1()).unwrap();
    let secret = dex.intern_method("Ltakya/fixtures/Stage1;", "secretApi", "I", &["I"]);
    let choose = dex.classes[1]
        .class_data
        .as_ref()
        .unwrap()
        .direct_methods
        .iter()
        .position(|m| {
            dex.string_lossy(dex.methods[m.method_idx as usize].name_idx)
                .as_deref()
                == Some("choose")
        })
        .unwrap();
    dex.classes[1]
        .class_data
        .as_mut()
        .unwrap()
        .direct_methods
        .push(takya_dex::EncodedMethod {
            method_idx: secret,
            access_flags: 0x0001 | 0x0008,
            code: Some(takya_dex::CodeItem {
                registers_size: 2,
                ins_size: 1,
                outs_size: 0,
                debug_info: None,
                insns: vec![
                    0x0013, 1,      // const/16 v0, 1
                    0x00b0, // add-int/2addr v0, v1
                    0x000f,
                ],
                tries: vec![],
                handlers: vec![],
            }),
        });
    dex.classes[1].class_data.as_mut().unwrap().direct_methods[choose].code =
        Some(takya_dex::CodeItem {
            registers_size: 2,
            ins_size: 1,
            outs_size: 1,
            debug_info: None,
            // invoke-static {v1}, secretApi; move-result v0; return v0
            insns: vec![0x1071, secret as u16, 0x0001, 0x000a, 0x000f],
            tries: vec![],
            handlers: vec![],
        });
    write_dex(&dex).unwrap()
}

#[test]
fn call_hiding_rewrites_invoke_to_trampoline() {
    let bytes = dex_with_hidden_target();
    let mut report = TakyaReport::new();
    let protected = protect_dex(
        &bytes,
        "classes.dex",
        None,
        &PassConfig {
            seed: Some(b"hide-calls-seed".to_vec()),
            string_encryption_enabled: true,
            min_length: 100,
            call_hiding_enabled: true,
            call_hiding_targets: vec!["takya.fixtures.Stage1.secretApi".into()],
            ..PassConfig::default()
        },
        &mut report,
    )
    .unwrap();
    verify_dex(&protected).unwrap();
    assert!(report.calls_hidden >= 1, "{:?}", report);
    let parsed = parse_dex(&protected).unwrap();
    assert!(
        parsed.class_by_descriptor(TRAMPOLINE_CLASS).is_some(),
        "trampoline class missing"
    );
    let choose = parsed.classes[1]
        .class_data
        .as_ref()
        .unwrap()
        .direct_methods
        .iter()
        .find(|m| {
            parsed
                .string_lossy(parsed.methods[m.method_idx as usize].name_idx)
                .as_deref()
                == Some("choose")
        })
        .unwrap();
    let code = choose.code.as_ref().unwrap();
    let decoded = walk_instructions(&code.insns).unwrap();
    let invokes: Vec<_> = decoded
        .iter()
        .filter(|i| matches!(i.opcode, 0x71 | 0x77))
        .collect();
    assert!(!invokes.is_empty());
    for invoke in invokes {
        let idx = invoke.index.unwrap() as usize;
        let class = parsed
            .type_descriptor(u32::from(parsed.methods[idx].class_idx))
            .unwrap();
        assert_eq!(class, TRAMPOLINE_CLASS);
    }
    assert!(
        report
            .notes
            .iter()
            .any(|n| n.contains("secretApi") && n.contains("TakyaCallTrampoline")),
        "{:?}",
        report.notes
    );
}

/// ART rejects a class when a `move-result*` does not match what the call before it
/// returns, and a rejected trampoline class takes down every hidden call site.
#[test]
fn trampolines_read_each_result_with_the_matching_move_result() {
    let bytes = dex_with_hidden_target();
    let mut report = TakyaReport::new();
    let protected = protect_dex(
        &bytes,
        "classes.dex",
        None,
        &PassConfig {
            seed: Some(b"hide-calls-seed".to_vec()),
            string_encryption_enabled: true,
            min_length: 100,
            call_hiding_enabled: true,
            call_hiding_targets: vec!["takya.fixtures.Stage1.secretApi".into()],
            ..PassConfig::default()
        },
        &mut report,
    )
    .unwrap();
    let parsed = parse_dex(&protected).unwrap();
    let trampolines = parsed.class_by_descriptor(TRAMPOLINE_CLASS).unwrap();
    let data = parsed.classes[trampolines].class_data.as_ref().unwrap();
    let mut checked = 0;
    for method in data
        .direct_methods
        .iter()
        .chain(data.virtual_methods.iter())
    {
        let Some(code) = method.code.as_ref() else {
            continue;
        };
        let decoded = walk_instructions(&code.insns).unwrap();
        for pair in decoded.windows(2) {
            let (call, next) = (&pair[0], &pair[1]);
            if !matches!(call.opcode, 0x6e..=0x72 | 0x74..=0x78) {
                continue;
            }
            let callee = &parsed.methods[call.index.unwrap() as usize];
            let returns = parsed
                .type_descriptor(parsed.protos[callee.proto_idx as usize].return_type_idx)
                .unwrap();
            let expected = match returns.as_str() {
                "V" => continue,
                "J" | "D" => 0x0b,
                desc if desc.starts_with('L') || desc.starts_with('[') => 0x0c,
                _ => 0x0a,
            };
            if matches!(next.opcode, 0x0a..=0x0c) {
                assert_eq!(
                    next.opcode, expected,
                    "the result of a call returning {returns} is read with opcode {:#04x}",
                    next.opcode
                );
                checked += 1;
            }
        }
    }
    assert!(checked >= 2, "expected the invoke and the unboxing call");
}

#[test]
fn call_hiding_requires_targets() {
    let bytes = dex_with_hidden_target();
    let mut report = TakyaReport::new();
    let protected = protect_dex(
        &bytes,
        "classes.dex",
        None,
        &PassConfig {
            seed: Some(b"hide-none".to_vec()),
            string_encryption_enabled: false,
            call_hiding_enabled: true,
            call_hiding_targets: vec![],
            min_length: 100,
            ..PassConfig::default()
        },
        &mut report,
    )
    .unwrap();
    verify_dex(&protected).unwrap();
    assert_eq!(report.calls_hidden, 0);
}
