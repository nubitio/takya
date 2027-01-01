use takya_passes::{decrypt_asset, encrypt_asset, looks_encrypted, should_encrypt_asset};

#[test]
fn asset_roundtrip_is_path_bound() {
    let master = [0x42u8; 32];
    let plain = b"secret-bytes-not-in-clear";
    let blob = encrypt_asset(&master, "secret/config.json", plain);
    assert!(looks_encrypted(&blob));
    assert!(!blob.windows(plain.len()).any(|w| w == plain));
    assert_eq!(
        decrypt_asset(&master, "secret/config.json", &blob).unwrap(),
        plain
    );
    assert_ne!(decrypt_asset(&master, "other.json", &blob).unwrap(), plain);
}

#[test]
fn glob_selection_skips_integrity_manifest() {
    let globs = vec!["**".into()];
    assert!(should_encrypt_asset("assets/secret/a.bin", &globs));
    assert!(!should_encrypt_asset("assets/takya-integrity.json", &globs));
}
