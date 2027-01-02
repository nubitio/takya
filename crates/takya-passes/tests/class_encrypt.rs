mod common;

use common::named_code;
use takya_dex::{DexFile, parse_dex, verify_dex, write_dex};
use takya_mapping::TakyaReport;
use takya_passes::{
    PassConfig, class_payload_key, decrypt_class_payload, encrypt_class_payload, protect_dex,
};

fn helper_only_config() -> PassConfig {
    PassConfig {
        seed: Some(b"class-enc".to_vec()),
        string_encryption_enabled: false,
        class_encryption_enabled: true,
        class_encryption_classes: vec!["takya.fixtures.Helper".into()],
        min_length: 100,
        ..PassConfig::default()
    }
}

#[test]
fn encrypts_unreferenced_helper_and_roundtrips_payload() {
    let bytes = takya_dex::build_stage1_dex().unwrap();
    let mut report = TakyaReport::new();
    let protected = protect_dex(
        &bytes,
        "classes.dex",
        None,
        &helper_only_config(),
        &mut report,
    )
    .unwrap();
    verify_dex(&protected).unwrap();
    assert_eq!(report.classes_encrypted, 1);
    assert!(!report.class_encryption_payload.is_empty());
    assert_eq!(&report.class_encryption_payload[..4], b"TKC1");

    let master = takya_passes::derive_key(Some(b"class-enc")).unwrap();
    let key = class_payload_key(&master);
    let plain = decrypt_class_payload(&key, &report.class_encryption_payload).unwrap();
    verify_dex(&plain).unwrap();
    let payload = parse_dex(&plain).unwrap();
    assert!(
        payload
            .class_by_descriptor("Ltakya/fixtures/Helper;")
            .is_some()
    );

    let app = parse_dex(&protected).unwrap();
    let helper = app
        .class_by_descriptor("Ltakya/fixtures/Helper;")
        .expect("stub remains");
    let data = app.classes[helper].class_data.as_ref().unwrap();
    assert_eq!(data.direct_methods.len(), 1);
    assert!(data.virtual_methods.is_empty());
    assert!(
        app.class_by_descriptor("Lio/nubit/takya/runtime/TakyaClassVault;")
            .is_some()
    );
}

#[test]
fn the_payload_carries_only_what_its_class_names() {
    let bytes = takya_dex::build_stage1_dex().unwrap();
    let original = parse_dex(&bytes).unwrap();
    let mut report = TakyaReport::new();
    protect_dex(
        &bytes,
        "classes.dex",
        None,
        &helper_only_config(),
        &mut report,
    )
    .unwrap();
    let master = takya_passes::derive_key(Some(b"class-enc")).unwrap();
    let plain = decrypt_class_payload(
        &class_payload_key(&master),
        &report.class_encryption_payload,
    )
    .unwrap();
    let payload = parse_dex(&plain).unwrap();

    let helper = "Ltakya/fixtures/Helper;";
    assert_eq!(named_code(&payload, helper), named_code(&original, helper));
    assert_eq!(payload.classes.len(), 1);
    let texts = |dex: &DexFile| -> Vec<String> {
        dex.strings.iter().map(|s| s.to_string_lossy()).collect()
    };
    assert_eq!(
        texts(&payload),
        [
            "<init>",
            "Ljava/lang/Object;",
            "Ltakya/fixtures/Helper;",
            "Stage1.java",
            "V"
        ],
        "the names of the rest of the app stay out of the payload"
    );
    assert!(payload.methods.len() < original.methods.len());
}

#[test]
fn rejects_direct_reference_from_plain_class() {
    let mut dex = takya_dex::build_stage1_ir();
    // Stage1.greet already exists; make Stage1 hold a Helper field so the scan fires.
    let field = dex.intern_field(
        "Ltakya/fixtures/Stage1;",
        "helper",
        "Ltakya/fixtures/Helper;",
    );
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
        .instance_fields
        .push(takya_dex::EncodedField {
            field_idx: field,
            access_flags: 0x0001,
        });
    let bytes = write_dex(&dex).unwrap();
    let mut report = TakyaReport::new();
    let err = protect_dex(
        &bytes,
        "classes.dex",
        None,
        &helper_only_config(),
        &mut report,
    )
    .unwrap_err();
    let text = err.to_string();
    assert!(
        text.contains("directly references encrypted class"),
        "{text}"
    );
}

#[test]
fn payload_helpers_match_pass_key() {
    let master = [9u8; 32];
    let blob = encrypt_class_payload(&master, b"abc");
    let key = class_payload_key(&master);
    assert_eq!(decrypt_class_payload(&key, &blob).unwrap(), b"abc");
}
