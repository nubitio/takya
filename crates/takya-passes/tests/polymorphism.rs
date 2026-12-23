use takya_dex::{build_stage1_dex, parse_dex, verify_dex};
use takya_mapping::TakyaReport;
use takya_passes::{PassConfig, protect_dex};

fn protect(seed: Option<&[u8]>) -> (Vec<u8>, TakyaReport) {
    let bytes = build_stage1_dex().unwrap();
    let mut report = TakyaReport::new();
    let protected = protect_dex(
        &bytes,
        "classes.dex",
        None,
        &PassConfig {
            seed: seed.map(|s| s.to_vec()),
            min_length: 1,
            flatten_methods: vec!["greet".into()],
            ..PassConfig::default()
        },
        &mut report,
    )
    .unwrap();
    verify_dex(&protected).unwrap();
    (protected, report)
}

#[test]
fn unseeded_builds_differ_but_same_seed_is_bit_identical() {
    let (a, report_a) = protect(None);
    let (b, report_b) = protect(None);
    assert_ne!(a, b, "two OsRng builds of the same DEX must diverge");
    assert_eq!(report_a.polymorphism.seed_source, "osrng");
    assert_eq!(report_b.polymorphism.seed_source, "osrng");
    assert_ne!(
        report_a.polymorphism.decoder_class,
        report_b.polymorphism.decoder_class
    );
    assert_eq!(report_a.strings_encrypted, report_b.strings_encrypted);

    let seed = b"reproducible-seed";
    let (c, report_c) = protect(Some(seed));
    let (d, report_d) = protect(Some(seed));
    assert_eq!(
        c, d,
        "the same explicit seed must reproduce the DEX bit-for-bit"
    );
    assert_eq!(report_c.polymorphism.seed_source, "explicit");
    assert_eq!(
        report_c.polymorphism.decoder_method,
        report_d.polymorphism.decoder_method
    );

    let parsed = parse_dex(&c).unwrap();
    let texts: Vec<_> = parsed.strings.iter().map(|s| s.to_string_lossy()).collect();
    assert!(
        !texts
            .iter()
            .any(|s| s == "Lio/nubit/takya/runtime/TakyaStrings;"
                || s == "Lio/nubit/takya/runtime/TakyaStringVault;"),
        "canonical runtime names must not remain in the protected DEX: {texts:?}"
    );
}

#[test]
fn flattened_dispatcher_uses_sparse_switch_and_non_sequential_ids() {
    let (protected, report) = protect(Some(b"flatten-poly"));
    assert!(report.methods_flattened >= 1, "{:?}", report.warnings);
    let parsed = parse_dex(&protected).unwrap();
    let mut saw_sparse = false;
    for class in &parsed.classes {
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
            if decoded.iter().any(|i| i.opcode == 0x2c) {
                saw_sparse = true;
            }
        }
    }
    assert!(
        saw_sparse,
        "polymorphic flatten must emit a sparse-switch dispatcher"
    );
}
