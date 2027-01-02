use std::io::{Cursor, Write};

use takya_dex::write_dex;
use takya_dex::{add_static_int_stubs, build_stage1_dex, build_stage1_ir, parse_container};
use takya_integrity::{
    ArchiveKind, IntegrityChecks, IntegrityOptions, IntegrityPolicy, normalize_cert_sha256,
    protect_integrity_bytes, sha256_hex, verify_archive_bytes, verify_split_apks,
};
use takya_mapping::TakyaReport;
use takya_passes::{PassConfig, PinConfig, VaultMode, install_pin, protect_dex, read_pin};
use zip::CompressionMethod;
use zip::write::SimpleFileOptions;

/// A real DEX carrying the runtime pin class, as an app with the Takya runtime does.
fn app_dex() -> Vec<u8> {
    let mut dex = build_stage1_ir();
    install_pin(&mut dex, &PinConfig::default()).unwrap();
    write_dex(&dex).unwrap()
}

fn zip_apk(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = zip::ZipWriter::new(&mut cursor);
        for (name, data) in entries {
            let options =
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            writer.start_file(*name, options).unwrap();
            writer.write_all(data).unwrap();
        }
        writer.finish().unwrap();
    }
    cursor.into_inner()
}

fn zip_entry(archive: &[u8], name: &str) -> Vec<u8> {
    let mut zip = zip::ZipArchive::new(Cursor::new(archive)).unwrap();
    let mut file = zip.by_name(name).unwrap();
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut file, &mut bytes).unwrap();
    bytes
}

fn options() -> IntegrityOptions {
    IntegrityOptions {
        policy: IntegrityPolicy::FailFast,
        expected_cert_sha256: Some(
            "01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef"
                .into(),
        ),
        checks: IntegrityChecks::default(),
        telemetry: takya_integrity::TelemetryManifest::default(),
    }
}

fn pinned_from_apk(archive: &[u8]) -> PinConfig {
    let dex = zip_entry(archive, "classes.dex");
    parse_container(&dex)
        .unwrap()
        .iter()
        .find_map(read_pin)
        .expect("protected APK must pin TakyaIntegrityPin.CONFIG")
}

#[test]
fn embeds_manifest_and_detects_dex_tamper() {
    let apk = zip_apk(&[
        ("AndroidManifest.xml", b"manifest"),
        ("classes.dex", &app_dex()),
        ("classes2.dex", &build_stage1_dex().unwrap()),
    ]);
    let (protected, report) = protect_integrity_bytes(&apk, ArchiveKind::Apk, &options()).unwrap();
    assert_eq!(report.dex_count, 2);
    assert_eq!(
        report.expected_cert_sha256.as_deref(),
        Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
    );
    let manifest = zip_entry(&protected, "assets/takya-integrity.json");
    let text = String::from_utf8(manifest).unwrap();
    assert!(text.contains("takya-integrity/v1"));
    assert!(text.contains(&sha256_hex(&zip_entry(&protected, "classes.dex"))));

    let pin = pinned_from_apk(&protected);
    assert_eq!(pin.policy, 2);
    assert!(pin.check_signature && pin.check_dex && pin.check_debug && pin.enable_jni);
    assert!(!pin.check_root && !pin.check_hooking && !pin.check_emulator);
    assert_eq!(
        pin.cert_sha256.map(hex::encode).as_deref(),
        Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
    );

    let ok = verify_archive_bytes(&protected, ArchiveKind::Apk, None).unwrap();
    assert!(ok.manifest_present);
    assert!(ok.dex_matches, "{:?}", ok.findings);
    assert!(ok.is_valid(), "{:?}", ok.findings);

    let tampered = {
        let mut entries = takya_integrity_test_rewrite(&protected);
        for entry in &mut entries {
            if entry.0 == "classes.dex" {
                entry.1 = b"dex-one-tampered".to_vec();
            }
        }
        zip_apk(
            &entries
                .iter()
                .map(|(n, d)| (n.as_str(), d.as_slice()))
                .collect::<Vec<_>>(),
        )
    };
    let bad = verify_archive_bytes(&tampered, ArchiveKind::Apk, None).unwrap();
    assert!(!bad.dex_matches);
    assert!(
        bad.findings
            .iter()
            .any(|f| f.contains("DEX tamper detected") || f.contains("cannot parse")),
        "{:?}",
        bad.findings
    );
}

#[test]
fn aab_manifest_lives_under_base_assets() {
    let aab = zip_apk(&[
        ("BundleConfig.pb", b"cfg"),
        ("base/dex/classes.dex", &app_dex()),
        ("feature/dex/classes.dex", &build_stage1_dex().unwrap()),
    ]);
    let (protected, report) = protect_integrity_bytes(&aab, ArchiveKind::Aab, &options()).unwrap();
    assert_eq!(report.manifest_path, "base/assets/takya-integrity.json");
    assert_eq!(report.dex_count, 2);
    let manifest = zip_entry(&protected, "base/assets/takya-integrity.json");
    assert!(
        String::from_utf8(manifest)
            .unwrap()
            .contains("feature/dex/classes.dex")
    );
    let pin = parse_container(&zip_entry(&protected, "base/dex/classes.dex"))
        .unwrap()
        .iter()
        .find_map(read_pin)
        .unwrap();
    assert_eq!(pin.policy, 2);
    let ok = verify_archive_bytes(&protected, ArchiveKind::Aab, None).unwrap();
    assert!(ok.dex_matches, "{:?}", ok.findings);
}

#[test]
fn pins_opt_in_environment_checks_in_the_dex() {
    let apk = zip_apk(&[
        ("AndroidManifest.xml", b"manifest"),
        ("classes.dex", &app_dex()),
    ]);
    let mut opts = options();
    opts.checks.check_root = true;
    opts.checks.check_hooking = true;
    opts.checks.check_emulator = true;
    let (protected, report) = protect_integrity_bytes(&apk, ArchiveKind::Apk, &opts).unwrap();
    assert!(
        report.checks.check_root && report.checks.check_hooking && report.checks.check_emulator
    );
    let pin = pinned_from_apk(&protected);
    assert!(pin.check_root && pin.check_hooking && pin.check_emulator);
    let manifest = String::from_utf8(zip_entry(&protected, "assets/takya-integrity.json")).unwrap();
    assert!(manifest.contains("\"checkRoot\":true"));
    assert!(manifest.contains("\"checkHooking\":true"));
    assert!(manifest.contains("\"checkEmulator\":true"));
    let ok = verify_archive_bytes(&protected, ArchiveKind::Apk, None).unwrap();
    assert!(ok.is_valid(), "{:?}", ok.findings);

    // Rewriting the JSON cannot turn the pinned flags off: verification compares the pin.
    let forged = manifest
        .replace("\"checkRoot\":true", "\"checkRoot\":false")
        .replace("\"checkHooking\":true", "\"checkHooking\":false")
        .replace("\"checkEmulator\":true", "\"checkEmulator\":false");
    let tampered = zip_apk(&[
        ("AndroidManifest.xml", b"manifest"),
        ("classes.dex", &zip_entry(&protected, "classes.dex")),
        ("assets/takya-integrity.json", forged.as_bytes()),
    ]);
    let bad = verify_archive_bytes(&tampered, ArchiveKind::Apk, None).unwrap();
    assert!(
        bad.findings
            .iter()
            .any(|f| f.contains("does not match the settings pinned")),
        "{:?}",
        bad.findings
    );
}

#[test]
fn pins_opt_in_on_screen_checks_in_the_dex() {
    let apk = zip_apk(&[
        ("AndroidManifest.xml", b"manifest"),
        ("classes.dex", &app_dex()),
    ]);
    let mut opts = options();
    opts.checks.check_overlay = true;
    opts.checks.check_accessibility = true;
    opts.checks.check_screen_capture = true;
    opts.checks.check_app_clone = true;
    opts.checks.check_developer_options = true;
    opts.checks.check_vpn = true;
    opts.checks.accessibility_allowlist = vec!["com.example.reader".into()];
    let (protected, report) = protect_integrity_bytes(&apk, ArchiveKind::Apk, &opts).unwrap();
    assert!(
        report.checks.check_overlay && report.checks.check_accessibility && report.checks.check_vpn
    );
    let pin = pinned_from_apk(&protected);
    assert!(
        pin.check_overlay
            && pin.check_accessibility
            && pin.check_screen_capture
            && pin.check_app_clone
            && pin.check_developer_options
            && pin.check_vpn
    );
    assert_eq!(pin.accessibility_allowlist, vec!["com.example.reader"]);
    let manifest = String::from_utf8(zip_entry(&protected, "assets/takya-integrity.json")).unwrap();
    assert!(manifest.contains("\"checkOverlay\":true"));
    assert!(manifest.contains("\"accessibilityAllowlist\":[\"com.example.reader\"]"));
    let ok = verify_archive_bytes(&protected, ArchiveKind::Apk, None).unwrap();
    assert!(ok.is_valid(), "{:?}", ok.findings);

    let forged = manifest.replace("\"checkOverlay\":true", "\"checkOverlay\":false");
    let tampered = zip_apk(&[
        ("AndroidManifest.xml", b"manifest"),
        ("classes.dex", &zip_entry(&protected, "classes.dex")),
        ("assets/takya-integrity.json", forged.as_bytes()),
    ]);
    let bad = verify_archive_bytes(&tampered, ArchiveKind::Apk, None).unwrap();
    assert!(
        bad.findings
            .iter()
            .any(|f| f.contains("does not match the settings pinned")),
        "{:?}",
        bad.findings
    );
}

#[test]
fn rejects_missing_cert_when_signature_check_enabled() {
    let apk = zip_apk(&[("classes.dex", b"dex")]);
    let mut opts = options();
    opts.expected_cert_sha256 = None;
    let err = protect_integrity_bytes(&apk, ArchiveKind::Apk, &opts).unwrap_err();
    assert!(err.to_string().contains("expectedCertSha256"));
}

#[test]
fn colon_fingerprint_normalizes() {
    let hex = normalize_cert_sha256(
        "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99",
    )
    .unwrap();
    assert_eq!(hex.len(), 64);
    assert!(
        hex.chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    );
}

#[test]
fn split_apks_contribute_feature_dex_hashes() {
    let apk = zip_apk(&[
        ("classes.dex", &app_dex()),
        ("classes2.dex", &build_stage1_dex().unwrap()),
    ]);
    let (protected, _) = protect_integrity_bytes(&apk, ArchiveKind::Apk, &options()).unwrap();
    let manifest = zip_entry(&protected, "assets/takya-integrity.json");
    let base = zip_apk(&[
        ("classes.dex", &zip_entry(&protected, "classes.dex")),
        ("assets/takya-integrity.json", &manifest),
    ]);
    let split = zip_apk(&[("classes.dex", &zip_entry(&protected, "classes2.dex"))]);
    let only_base = verify_archive_bytes(&base, ArchiveKind::Apk, None).unwrap();
    assert!(!only_base.dex_matches);
    let split_ok = verify_split_apks(&base, &[&split], None).unwrap();
    assert!(split_ok.dex_matches, "{:?}", split_ok.findings);
    assert!(split_ok.is_valid(), "{:?}", split_ok.findings);
}

/// Repackaging that only rewrites the asset: swap the code, then make the manifest agree with it
/// and with the attacker's certificate. The settings pinned in the DEX must still give it away.
#[test]
fn a_rewritten_manifest_does_not_pass() {
    let apk = zip_apk(&[("classes.dex", &app_dex())]);
    let (protected, report) = protect_integrity_bytes(&apk, ArchiveKind::Apk, &options()).unwrap();
    let manifest = String::from_utf8(zip_entry(&protected, "assets/takya-integrity.json")).unwrap();
    let cert = report.expected_cert_sha256.unwrap();

    let forged = manifest
        .replace(&cert, &"b".repeat(64))
        .replace("fail_fast", "report_only");
    let repackaged = zip_apk(&[
        ("classes.dex", &zip_entry(&protected, "classes.dex")),
        ("assets/takya-integrity.json", forged.as_bytes()),
    ]);
    let result = verify_archive_bytes(&repackaged, ArchiveKind::Apk, None).unwrap();
    assert!(!result.is_valid());
    assert!(
        result.findings.iter().any(|f| f.contains("pinned")),
        "{:?}",
        result.findings
    );

    let ok = verify_archive_bytes(&protected, ArchiveKind::Apk, Some(&cert)).unwrap();
    assert!(ok.is_valid(), "{:?}", ok.findings);
    let wrong = verify_archive_bytes(&protected, ArchiveKind::Apk, Some(&"b".repeat(64))).unwrap();
    assert!(!wrong.is_valid());
    assert!(
        wrong
            .findings
            .iter()
            .any(|f| f.contains("certificate pinned")),
        "{:?}",
        wrong.findings
    );
}

#[test]
fn missing_manifest_is_reported() {
    let apk = zip_apk(&[("classes.dex", &app_dex())]);
    let (protected, _) = protect_integrity_bytes(&apk, ArchiveKind::Apk, &options()).unwrap();
    let stripped = zip_apk(&[("classes.dex", &zip_entry(&protected, "classes.dex"))]);
    let result = verify_archive_bytes(&stripped, ArchiveKind::Apk, None).unwrap();
    assert!(!result.manifest_present);
    assert!(!result.is_valid());
    assert!(
        result
            .findings
            .iter()
            .any(|f| f.contains("missing integrity manifest")),
        "{:?}",
        result.findings
    );
    // Runtime policy still comes from the pin, not from the missing JSON.
    assert_eq!(pinned_from_apk(&protected).policy, 2);
}

#[test]
fn refuses_an_app_without_the_pin_class() {
    let apk = zip_apk(&[("classes.dex", &build_stage1_dex().unwrap())]);
    let err = protect_integrity_bytes(&apk, ArchiveKind::Apk, &options()).unwrap_err();
    assert!(err.to_string().contains("TakyaIntegrityPin"), "{err}");
}

#[test]
fn pin_survives_unseeded_and_seeded_polymorphic_builds() {
    for (seed, vault_mode) in [
        (None, VaultMode::Dex),
        (
            Some(b"takya-pin-seed-0123456789abcdef".to_vec()),
            VaultMode::Dex,
        ),
        (None, VaultMode::Native),
        (
            Some(b"takya-pin-native-0123456789abcd".to_vec()),
            VaultMode::Native,
        ),
    ] {
        let mut config = PassConfig {
            include_packages: vec!["takya.fixtures".into()],
            min_length: 1,
            vault_mode,
            ..PassConfig::default()
        };
        if let Some(seed) = seed {
            config.seed = Some(seed);
        }
        let mut report = TakyaReport::new();
        let rewritten = protect_dex(&app_dex(), "classes.dex", None, &config, &mut report).unwrap();
        assert!(
            parse_container(&rewritten)
                .unwrap()
                .iter()
                .any(|dex| dex.class_by_descriptor(takya_passes::PIN_CLASS).is_some()),
            "polymorphic rename must leave TakyaIntegrityPin in place"
        );
        let apk = zip_apk(&[("classes.dex", &rewritten)]);
        let (protected, _) = protect_integrity_bytes(&apk, ArchiveKind::Apk, &options()).unwrap();
        let pin = pinned_from_apk(&protected);
        assert_eq!(pin.policy, 2, "vault_mode={vault_mode:?}");
        assert!(pin.check_signature);
        let ok = verify_archive_bytes(&protected, ArchiveKind::Apk, None).unwrap();
        assert!(ok.is_valid(), "{:?}", ok.findings);
    }
}

#[test]
fn a_pin_that_the_probes_of_the_app_contradict_is_refused() {
    let mut ir = build_stage1_ir();
    install_pin(&mut ir, &PinConfig::default()).unwrap();
    add_static_int_stubs(
        &mut ir,
        takya_passes::INTEGRITY_CLASS,
        &["probe", takya_passes::EXPECTED_PROBE],
    );
    let app = write_dex(&ir).unwrap();
    // Another policy, other checks and another certificate: whatever a probe expects, it is
    // not in this pin.
    let other = IntegrityOptions {
        policy: IntegrityPolicy::ReportOnly,
        expected_cert_sha256: Some("fedcba9876543210".repeat(4)),
        checks: IntegrityChecks {
            check_debug: !IntegrityChecks::default().check_debug,
            ..IntegrityChecks::default()
        },
        telemetry: takya_integrity::TelemetryManifest::default(),
    };
    let mut refused = 0;
    // The fixture has few methods: several builds, so that some probe carries what it expects.
    for build in 0..24u8 {
        let mut report = TakyaReport::new();
        let probed = protect_dex(
            &app,
            "classes.dex",
            None,
            &PassConfig {
                seed: Some(vec![b'p', b'i', b'n', build]),
                string_encryption_enabled: false,
                distributed_integrity_enabled: true,
                distributed_integrity_density: 100,
                distributed_integrity_pin_head: Some(
                    takya_integrity::pinned_head(&options()).unwrap(),
                ),
                ..PassConfig::default()
            },
            &mut report,
        )
        .unwrap();
        let apk = zip_apk(&[("classes.dex", &probed)]);

        // The settings the probes were written for, twice over.
        let (protected, _) = protect_integrity_bytes(&apk, ArchiveKind::Apk, &options()).unwrap();
        assert_eq!(pinned_from_apk(&protected).policy, 2);
        protect_integrity_bytes(&protected, ArchiveKind::Apk, &options()).unwrap();

        for archive in [&apk, &protected] {
            let again = protect_integrity_bytes(archive, ArchiveKind::Apk, &other);
            if report.integrity_probes_pinned == 0 {
                again.unwrap();
                continue;
            }
            let err = again.unwrap_err().to_string();
            assert!(
                err.starts_with(&format!(
                    "{} integrity probes in classes.dex expect",
                    report.integrity_probes_pinned
                )),
                "{err}"
            );
            refused += 1;
        }
    }
    assert!(
        refused > 0,
        "no build had a probe that carries what it expects"
    );
}

fn takya_integrity_test_rewrite(archive: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut zip = zip::ZipArchive::new(Cursor::new(archive)).unwrap();
    let mut entries = Vec::new();
    for i in 0..zip.len() {
        let mut file = zip.by_index(i).unwrap();
        if file.is_dir() {
            continue;
        }
        let name = file.name().unwrap().into_owned();
        let mut data = Vec::new();
        std::io::Read::read_to_end(&mut file, &mut data).unwrap();
        entries.push((name, data));
    }
    entries
}
