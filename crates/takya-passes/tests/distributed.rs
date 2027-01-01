use takya_dex::{parse_dex, verify_dex, walk_instructions};
use takya_mapping::TakyaReport;
use takya_passes::{PassConfig, protect_dex};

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
