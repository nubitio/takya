use takya_dex::{CodeItem, EncodedMethod, parse_dex, verify_dex, walk_instructions, write_dex};
use takya_mapping::TakyaReport;
use takya_passes::{PassConfig, protect_dex};

fn dex_with_add() -> Vec<u8> {
    // add-int v0, v0, v1; return v0
    dex_with_static("add", "I", &["I", "I"], 2, vec![0x0090, 0x0100, 0x000f])
}

/// The stage-1 fixture plus one static method whose registers are all parameters.
fn dex_with_static(name: &str, ret: &str, params: &[&str], ins: u16, insns: Vec<u16>) -> Vec<u8> {
    let mut dex = takya_dex::build_stage1_ir();
    let method_idx = dex.intern_method("Ltakya/fixtures/Stage1;", name, ret, params);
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
                registers_size: ins,
                ins_size: ins,
                outs_size: 0,
                debug_info: None,
                insns,
                tries: vec![],
                handlers: vec![],
            }),
        });
    write_dex(&dex).unwrap()
}

/// One call of a stub: the callee as `Class.name` and the registers it passes, in order.
type Call = (String, Vec<u16>);

/// Virtualize `Stage1.<name>` and return its stub with the calls it makes.
fn virtualized_stub(bytes: &[u8], name: &str) -> (Vec<u16>, Vec<Call>) {
    let mut report = TakyaReport::new();
    let protected = protect_dex(
        bytes,
        "classes.dex",
        None,
        &PassConfig {
            seed: Some(b"vm-stub".to_vec()),
            string_encryption_enabled: false,
            virtualize_methods: vec![format!("takya.fixtures.Stage1.{name}")],
            min_length: 100,
            ..PassConfig::default()
        },
        &mut report,
    )
    .unwrap();
    verify_dex(&protected).unwrap();
    assert_eq!(report.methods_virtualized, 1);
    let dex = parse_dex(&protected).unwrap();
    let class = dex
        .classes
        .iter()
        .find(|c| dex.type_descriptor(c.class_idx).as_deref() == Some("Ltakya/fixtures/Stage1;"))
        .unwrap();
    let data = class.class_data.as_ref().unwrap();
    let method = data
        .direct_methods
        .iter()
        .chain(&data.virtual_methods)
        .find(|m| {
            dex.string_lossy(dex.methods[m.method_idx as usize].name_idx)
                .as_deref()
                == Some(name)
        })
        .unwrap();
    let insns = method.code.as_ref().unwrap().insns.clone();
    let mut calls = Vec::new();
    for insn in walk_instructions(&insns).unwrap() {
        let at = insn.pc as usize;
        let regs: Vec<u16> = match insn.opcode {
            // 35c: the count sits in the top nibble, registers C..F in the third unit, G in the first.
            0x71 => {
                let count = (insns[at] >> 12) as usize;
                let list = insns[at + 2];
                let all = [
                    list & 0xf,
                    (list >> 4) & 0xf,
                    (list >> 8) & 0xf,
                    list >> 12,
                    (insns[at] >> 8) & 0xf,
                ];
                all[..count].to_vec()
            }
            // 3rc: a count and the first register of a run.
            0x77 => (0..insns[at] >> 8).map(|i| insns[at + 2] + i).collect(),
            _ => continue,
        };
        let id = &dex.methods[insns[at + 1] as usize];
        let class = dex.type_descriptor(u32::from(id.class_idx)).unwrap();
        let class = class
            .trim_end_matches(';')
            .rsplit('/')
            .next()
            .unwrap()
            .to_string();
        calls.push((
            format!("{class}.{}", dex.string_lossy(id.name_idx).unwrap()),
            regs,
        ));
    }
    (insns, calls)
}

fn call<'a>(calls: &'a [Call], callee: &str) -> &'a [u16] {
    &calls
        .iter()
        .find(|(name, _)| name == callee)
        .unwrap_or_else(|| panic!("the stub does not call {callee}: {calls:?}"))
        .1
}

#[test]
fn object_stub_passes_the_id_then_the_primitives_then_the_objects() {
    // v0 holds the method id, v1 the long[] of primitives and v5 the Object[]: execO2(int,
    // long[], Object[]) must receive them in that order.
    let (insns, calls) = virtualized_stub(&takya_dex::build_stage1_dex().unwrap(), "greet");
    assert_eq!(call(&calls, "TakyaVm.execO2"), [0, 1, 5]);

    // execO2 returns Object and greet is declared to return String: without the cast the
    // verifier rejects the return.
    let tail: Vec<u8> = walk_instructions(&insns)
        .unwrap()
        .iter()
        .rev()
        .take(3)
        .rev()
        .map(|insn| insn.opcode)
        .collect();
    assert_eq!(
        tail,
        [0x0c, 0x1f, 0x11],
        "move-result-object, check-cast, return-object"
    );
}

#[test]
fn stubs_pass_both_registers_of_a_double_argument() {
    // static double half(double) { return p0; }
    let bytes = dex_with_static("half", "D", &["D"], 2, vec![0x0010]);
    let (_, calls) = virtualized_stub(&bytes, "half");
    let regs = call(&calls, "Double.doubleToRawLongBits");
    assert_eq!(regs.len(), 2, "a double takes its register pair");
    assert_eq!(regs[1], regs[0] + 1);

    // static double pick(Object, double) { return p1; } goes through the object stub.
    let bytes = dex_with_static("pick", "D", &["Ljava/lang/Object;", "D"], 3, vec![0x0110]);
    let (_, calls) = virtualized_stub(&bytes, "pick");
    let regs = call(&calls, "Double.doubleToRawLongBits");
    assert_eq!(regs.len(), 2, "a double takes its register pair");
    assert_eq!(regs[1], regs[0] + 1);
}

#[test]
fn a_virtualized_body_calls_the_string_decoder_by_its_final_name() {
    // greet holds string literals. Encrypting them makes its body call the decoder, and the
    // decoder is renamed per build: the blob must name the class that exists at run time.
    let mut report = TakyaReport::new();
    let protected = protect_dex(
        &takya_dex::build_stage1_dex().unwrap(),
        "classes.dex",
        None,
        &PassConfig {
            seed: Some(b"vm-strings".to_vec()),
            min_length: 1,
            virtualize_methods: vec!["takya.fixtures.Stage1.greet".into()],
            // Stored in the clear so that the names in the blob can be read from the file.
            virtualize_encrypt: false,
            ..PassConfig::default()
        },
        &mut report,
    )
    .unwrap();
    verify_dex(&protected).unwrap();
    assert_eq!(report.methods_virtualized, 1);
    assert!(
        report.strings_encrypted >= 1,
        "greet's literals were not encrypted"
    );

    let count = |needle: &str| {
        protected
            .windows(needle.len())
            .filter(|window| *window == needle.as_bytes())
            .count()
    };
    assert_eq!(
        count("io/nubit/takya/runtime/TakyaStrings"),
        0,
        "the canonical decoder name survives in the protected DEX"
    );
    let decoder = report
        .polymorphism
        .decoder_class
        .trim_start_matches('L')
        .trim_end_matches(';');
    let decoder = decoder.replace('.', "/");
    assert!(
        count(&decoder) >= 2,
        "the decoder {decoder} is named by the DEX but not by the blob"
    );
}

#[test]
fn a_method_of_primitives_that_calls_another_gets_the_entry_with_a_host() {
    // static int twice(int x) { return add(x, x); }: nothing in the signature is an object,
    // but the call is served by the object host, which only the `*2` entries have.
    let mut dex = takya_dex::build_stage1_ir();
    let add = dex.intern_method("Ltakya/fixtures/Stage1;", "add", "I", &["I", "I"]) as u16;
    let bytes = {
        let twice = dex.intern_method("Ltakya/fixtures/Stage1;", "twice", "I", &["I"]);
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
                method_idx: twice,
                access_flags: 0x0001 | 0x0008,
                code: Some(CodeItem {
                    registers_size: 1,
                    ins_size: 1,
                    outs_size: 2,
                    debug_info: None,
                    // invoke-static {v0, v0}, add; move-result v0; return v0
                    insns: vec![0x2071, add, 0x0000, 0x000a, 0x000f],
                    tries: vec![],
                    handlers: vec![],
                }),
            });
        write_dex(&dex).unwrap()
    };
    let (_, calls) = virtualized_stub(&bytes, "twice");
    assert_eq!(call(&calls, "TakyaVm.execI2"), [0, 1, 5]);
}

#[test]
fn object_stub_widens_an_int_argument_from_its_own_register() {
    // static int second(Object, int) { return p1; }: the int is copied to v6 and widened
    // into the v2/v3 pair that aput-wide stores.
    let bytes = dex_with_static("second", "I", &["Ljava/lang/Object;", "I"], 2, vec![0x010f]);
    let (insns, _) = virtualized_stub(&bytes, "second");
    let widen: Vec<u16> = walk_instructions(&insns)
        .unwrap()
        .iter()
        .filter(|insn| insn.opcode == 0x81)
        .map(|insn| insns[insn.pc as usize])
        .collect();
    assert_eq!(widen, [0x6281], "int-to-long v2, v6");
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
