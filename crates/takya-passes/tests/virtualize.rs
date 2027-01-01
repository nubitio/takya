use takya_dex::{CodeItem, EncodedMethod, parse_dex, verify_dex, walk_instructions, write_dex};
use takya_mapping::TakyaReport;
use takya_passes::{PassConfig, protect_dex};

fn dex_with_add() -> Vec<u8> {
    let mut dex = takya_dex::build_stage1_ir();
    let method_idx = dex.intern_method("Ltakya/fixtures/Stage1;", "add", "I", &["I", "I"]);
    let class_i = dex
        .classes
        .iter()
        .position(|c| {
            dex.type_descriptor(c.class_idx).as_deref() == Some("Ltakya/fixtures/Stage1;")
        })
        .unwrap();
    dex.classes[class_i]
        .class_data
        .as_mut()
        .unwrap()
        .direct_methods
        .push(EncodedMethod {
            method_idx,
            access_flags: 0x0001 | 0x0008,
            code: Some(CodeItem {
                registers_size: 2,
                ins_size: 2,
                outs_size: 0,
                debug_info: None,
                insns: vec![0x0090, 0x0100, 0x000f],
                tries: vec![],
                handlers: vec![],
            }),
        });
    write_dex(&dex).unwrap()
}

#[test]
fn virtualize_static_add_rewrites_stub_and_verifies() {
    let bytes = dex_with_add();
    let mut report = TakyaReport::new();
    let protected = protect_dex(
        &bytes,
        "classes.dex",
        None,
        &PassConfig {
            seed: Some(b"vm-phase1".to_vec()),
            string_encryption_enabled: false,
            virtualize_methods: vec!["takya.fixtures.Stage1.add".into()],
            min_length: 100,
            ..PassConfig::default()
        },
        &mut report,
    )
    .unwrap();
    verify_dex(&protected).unwrap();
    assert_eq!(report.methods_virtualized, 1);
    assert!(
        protected.len() > bytes.len(),
        "virtualizing one method must grow the DEX (stub + vault)"
    );
    eprintln!(
        "virtualize-size before={} after={} delta={}",
        bytes.len(),
        protected.len(),
        protected.len() as i64 - bytes.len() as i64
    );
    let parsed = parse_dex(&protected).unwrap();
    assert!(
        parsed
            .class_by_descriptor("Lio/nubit/takya/runtime/TakyaVmVault;")
            .is_some()
    );
    let class = parsed
        .classes
        .iter()
        .find(|c| parsed.type_descriptor(c.class_idx).as_deref() == Some("Ltakya/fixtures/Stage1;"))
        .unwrap();
    let method = class
        .class_data
        .as_ref()
        .unwrap()
        .direct_methods
        .iter()
        .find(|m| {
            parsed
                .string_lossy(parsed.methods[m.method_idx as usize].name_idx)
                .as_deref()
                == Some("add")
        })
        .unwrap();
    let insns = &method.code.as_ref().unwrap().insns;
    let decoded = walk_instructions(insns).unwrap();
    assert!(
        decoded
            .iter()
            .any(|insn| insn.opcode == 0x71 || insn.opcode == 0x77),
        "stub must invoke TakyaVm.exec*"
    );
}

#[test]
fn virtualization_wins_over_mba_on_the_same_method() {
    let bytes = dex_with_add();
    let mut report = TakyaReport::new();
    let protected = protect_dex(
        &bytes,
        "classes.dex",
        None,
        &PassConfig {
            seed: Some(b"vm-phase1".to_vec()),
            string_encryption_enabled: false,
            virtualize_methods: vec!["takya.fixtures.Stage1.add".into()],
            arithmetic_enabled: true,
            arithmetic_methods: vec!["takya.fixtures.Stage1.add".into()],
            min_length: 100,
            ..PassConfig::default()
        },
        &mut report,
    )
    .unwrap();
    verify_dex(&protected).unwrap();
    assert_eq!(report.methods_virtualized, 1);
    assert_eq!(report.methods_arithmetic_obfuscated, 0);
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.message.contains("virtualization wins over MBA"))
    );
}

#[test]
fn virtualize_instance_greet_rewrites_stub() {
    let bytes = takya_dex::build_stage1_dex().unwrap();
    let mut report = TakyaReport::new();
    let protected = protect_dex(
        &bytes,
        "classes.dex",
        None,
        &PassConfig {
            seed: Some(b"vm-phase2".to_vec()),
            string_encryption_enabled: false,
            virtualize_methods: vec!["takya.fixtures.Stage1.greet".into()],
            min_length: 100,
            ..PassConfig::default()
        },
        &mut report,
    )
    .unwrap();
    verify_dex(&protected).unwrap();
    assert_eq!(report.methods_virtualized, 1);
}

#[test]
fn unsupported_selected_method_fails_by_default() {
    let bytes = takya_dex::build_stage1_dex().unwrap();
    let mut report = TakyaReport::new();
    let err = protect_dex(
        &bytes,
        "classes.dex",
        None,
        &PassConfig {
            seed: Some(b"vm-phase1".to_vec()),
            string_encryption_enabled: false,
            virtualize_methods: vec!["takya.fixtures.Stage1.nativeHook".into()],
            min_length: 100,
            ..PassConfig::default()
        },
        &mut report,
    )
    .unwrap_err();
    assert!(err.to_string().contains("cannot virtualize"));
}

#[test]
fn unsupported_selected_method_warns_when_configured() {
    let bytes = takya_dex::build_stage1_dex().unwrap();
    let mut report = TakyaReport::new();
    let protected = protect_dex(
        &bytes,
        "classes.dex",
        None,
        &PassConfig {
            seed: Some(b"vm-phase1".to_vec()),
            string_encryption_enabled: false,
            virtualize_methods: vec!["takya.fixtures.Stage1.nativeHook".into()],
            virtualize_on_unsupported: "warn".into(),
            min_length: 100,
            ..PassConfig::default()
        },
        &mut report,
    )
    .unwrap();
    verify_dex(&protected).unwrap();
    assert_eq!(report.methods_virtualized, 0);
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.category == "code_virtualization")
    );
}
