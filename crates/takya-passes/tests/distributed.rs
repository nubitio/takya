use takya_dex::{
    add_static_int_stubs, build_stage1_ir, parse_dex, verify_dex, walk_instructions, write_dex,
};
use takya_mapping::TakyaReport;
use takya_passes::{
    EXPECTED_PROBE, INTEGRITY_CLASS, PIN_HEAD_LEN, PassConfig, probes_contradicting, protect_dex,
};

fn stage1() -> Vec<u8> {
    takya_dex::build_stage1_dex().unwrap()
}

#[test]
fn distributed_probes_are_injected_and_verify() {
    let bytes = stage1();
    let mut report = TakyaReport::new();
    let protected = protect_dex(
        &bytes,
        "classes.dex",
        None,
        &PassConfig {
            seed: Some(b"probe-seed".to_vec()),
            string_encryption_enabled: false,
            distributed_integrity_enabled: true,
            distributed_integrity_density: 100,
            distributed_integrity_hot_path_avoidance: true,
            ..PassConfig::default()
        },
        &mut report,
    )
    .unwrap();
    verify_dex(&protected).unwrap();
    assert!(
        report.integrity_probes_injected > 0,
        "expected at least one probe, skipped={}",
        report.integrity_probes_skipped
    );
    let parsed = parse_dex(&protected).unwrap();
    let has_probe = parsed.methods.iter().any(|method| {
        parsed
            .string_lossy(method.name_idx)
            .is_some_and(|name| name == "probe")
    });
    assert!(has_probe, "TakyaIntegrity.probe must be referenced");
}

/// How many probes the fixture gets with this include list, at full density.
fn probes_with_include(include: &[&str]) -> u64 {
    let mut report = TakyaReport::new();
    let protected = protect_dex(
        &stage1(),
        "classes.dex",
        None,
        &PassConfig {
            seed: Some(b"probe-seed".to_vec()),
            string_encryption_enabled: false,
            distributed_integrity_enabled: true,
            distributed_integrity_density: 100,
            distributed_integrity_include_packages: include.iter().map(|p| p.to_string()).collect(),
            ..PassConfig::default()
        },
        &mut report,
    )
    .unwrap();
    verify_dex(&protected).unwrap();
    report.integrity_probes_injected
}

#[test]
fn only_the_listed_packages_get_probes() {
    let everywhere = probes_with_include(&[]);
    assert!(everywhere > 0);
    // The fixture's classes are all in `takya.fixtures`.
    for same in [
        "takya.fixtures",
        "takya.fixtures.*",
        "takya.fixtures.",
        "takya",
    ] {
        assert_eq!(probes_with_include(&[same]), everywhere, "{same}");
    }
    for other in ["takya.fix", "takya.fixtures.ui", "com.example"] {
        assert_eq!(probes_with_include(&[other]), 0, "{other}");
    }
    assert_eq!(
        probes_with_include(&["com.example", "takya.fixtures"]),
        everywhere
    );
}

#[test]
fn probes_are_polymorphic_across_seeds() {
    let bytes = stage1();
    let protect = |seed: &[u8]| {
        let mut report = TakyaReport::new();
        protect_dex(
            &bytes,
            "classes.dex",
            None,
            &PassConfig {
                seed: Some(seed.to_vec()),
                string_encryption_enabled: false,
                distributed_integrity_enabled: true,
                distributed_integrity_density: 100,
                ..PassConfig::default()
            },
            &mut report,
        )
        .unwrap()
    };
    let a = protect(b"seed-aaaa");
    let b = protect(b"seed-bbbb");
    assert_ne!(a, b);
}

#[test]
fn disabled_pass_leaves_methods_unchanged() {
    let bytes = stage1();
    let original = parse_dex(&bytes).unwrap();
    let mut report = TakyaReport::new();
    let protected = protect_dex(
        &bytes,
        "classes.dex",
        None,
        &PassConfig {
            seed: Some(b"no-probe".to_vec()),
            string_encryption_enabled: false,
            distributed_integrity_enabled: false,
            ..PassConfig::default()
        },
        &mut report,
    )
    .unwrap();
    assert_eq!(report.integrity_probes_injected, 0);
    let parsed = parse_dex(&protected).unwrap();
    let greet = parsed
        .classes
        .iter()
        .find(|class| {
            parsed
                .type_descriptor(class.class_idx)
                .is_some_and(|d| d.contains("Stage1"))
        })
        .unwrap();
    let method = greet
        .class_data
        .as_ref()
        .unwrap()
        .virtual_methods
        .iter()
        .chain(greet.class_data.as_ref().unwrap().direct_methods.iter())
        .find(|method| {
            parsed
                .string_lossy(parsed.methods[method.method_idx as usize].name_idx)
                .as_deref()
                == Some("greet")
        })
        .unwrap();
    let original_greet = original
        .classes
        .iter()
        .find(|class| {
            original
                .type_descriptor(class.class_idx)
                .is_some_and(|d| d.contains("Stage1"))
        })
        .unwrap()
        .class_data
        .as_ref()
        .unwrap()
        .virtual_methods
        .iter()
        .chain(
            original
                .classes
                .iter()
                .find(|class| {
                    original
                        .type_descriptor(class.class_idx)
                        .is_some_and(|d| d.contains("Stage1"))
                })
                .unwrap()
                .class_data
                .as_ref()
                .unwrap()
                .direct_methods
                .iter(),
        )
        .find(|method| {
            original
                .string_lossy(original.methods[method.method_idx as usize].name_idx)
                .as_deref()
                == Some("greet")
        })
        .unwrap();
    let after = walk_instructions(&method.code.as_ref().unwrap().insns).unwrap();
    let before = walk_instructions(&original_greet.code.as_ref().unwrap().insns).unwrap();
    assert_eq!(after.len(), before.len());
}

fn pin_head() -> [u8; PIN_HEAD_LEN] {
    let mut head = [0u8; PIN_HEAD_LEN];
    head[..4].copy_from_slice(b"TKI1");
    head[4] = 2;
    head[5] = 0x03;
    for (i, byte) in head[6..].iter_mut().enumerate() {
        *byte = 0x40 + i as u8;
    }
    head
}

fn protect_with_pin_head(runtime_methods: &[&str], seed: &[u8]) -> (Vec<u8>, TakyaReport) {
    let mut ir = build_stage1_ir();
    add_static_int_stubs(&mut ir, INTEGRITY_CLASS, runtime_methods);
    let mut report = TakyaReport::new();
    let protected = protect_dex(
        &write_dex(&ir).unwrap(),
        "classes.dex",
        None,
        &PassConfig {
            seed: Some(seed.to_vec()),
            string_encryption_enabled: false,
            distributed_integrity_enabled: true,
            distributed_integrity_density: 100,
            distributed_integrity_pin_head: Some(pin_head()),
            ..PassConfig::default()
        },
        &mut report,
    )
    .unwrap();
    verify_dex(&protected).unwrap();
    (protected, report)
}

#[test]
fn probes_carry_bytes_of_the_pin_the_build_installs() {
    // A pin without the signature check and one with another certificate: each probe that
    // carries what it expects tells exactly one of them apart, or expects the policy byte.
    // A pin with a softer policy is told apart by all of them, since all carry the policy.
    let mut softer = pin_head();
    softer[4] = 0;
    let mut unchecked = pin_head();
    unchecked[5] = 0x02;
    let mut resigned = pin_head();
    for byte in &mut resigned[6..] {
        *byte ^= 0xff;
    }
    // The fixture has few methods: several builds, so that every kind of probe shows up.
    let (mut injected, mut pinned, mut by_pin) = (0, 0, [0u64; 2]);
    for build in 0..24u8 {
        let (protected, report) =
            protect_with_pin_head(&["probe", EXPECTED_PROBE], &[b'p', b'r', b'o', b'b', build]);
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        let parsed = parse_dex(&protected).unwrap();
        assert_eq!(probes_contradicting(&parsed, &pin_head()).unwrap(), 0);
        assert_eq!(
            probes_contradicting(&parsed, &softer).unwrap(),
            report.integrity_probes_pinned,
            "build {build}"
        );
        let told_apart =
            [unchecked, resigned].map(|head| probes_contradicting(&parsed, &head).unwrap());
        assert!(
            told_apart.iter().sum::<u64>() <= report.integrity_probes_pinned,
            "build {build}"
        );
        injected += report.integrity_probes_injected;
        pinned += report.integrity_probes_pinned;
        for (total, found) in by_pin.iter_mut().zip(told_apart) {
            *total += found;
        }
    }
    assert!(pinned > 0 && pinned < injected, "{pinned} of {injected}");
    assert!(by_pin.iter().all(|found| *found > 0), "{by_pin:?}");
    assert!(
        by_pin.iter().sum::<u64>() < pinned,
        "some probe expects the policy byte"
    );
}

#[test]
fn a_runtime_without_probe_expected_keeps_the_probes_it_knows() {
    let (protected, report) = protect_with_pin_head(&["probe"], b"probe-seed");
    assert!(report.integrity_probes_injected > 0);
    assert_eq!(report.integrity_probes_pinned, 0);
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.message.contains("probeExpected")),
        "{:?}",
        report.warnings
    );
    let parsed = parse_dex(&protected).unwrap();
    assert!(!parsed.has_method(INTEGRITY_CLASS, EXPECTED_PROBE));
}

#[test]
fn without_a_pin_head_no_probe_expects_anything() {
    let mut ir = build_stage1_ir();
    add_static_int_stubs(&mut ir, INTEGRITY_CLASS, &["probe", EXPECTED_PROBE]);
    let mut report = TakyaReport::new();
    let protected = protect_dex(
        &write_dex(&ir).unwrap(),
        "classes.dex",
        None,
        &PassConfig {
            seed: Some(b"probe-seed".to_vec()),
            string_encryption_enabled: false,
            distributed_integrity_enabled: true,
            distributed_integrity_density: 100,
            ..PassConfig::default()
        },
        &mut report,
    )
    .unwrap();
    assert!(report.integrity_probes_injected > 0);
    assert_eq!(report.integrity_probes_pinned, 0);
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    let parsed = parse_dex(&protected).unwrap();
    assert_eq!(probes_contradicting(&parsed, &pin_head()).unwrap(), 0);
}
