use std::io::{Cursor, Write};

use takya_integrity::{
    ArchiveKind, IntegrityChecks, IntegrityOptions, IntegrityPolicy, normalize_cert_sha256,
    protect_integrity_bytes, sha256_hex, verify_archive_bytes, verify_split_apks,
};
use zip::CompressionMethod;
use zip::write::SimpleFileOptions;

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
    }
}

#[test]
fn embeds_manifest_and_detects_dex_tamper() {
    let apk = zip_apk(&[
        ("AndroidManifest.xml", b"manifest"),
        ("classes.dex", b"dex-one"),
        ("classes2.dex", b"dex-two"),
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
    assert!(text.contains(&sha256_hex(b"dex-one")));

    let ok = verify_archive_bytes(&protected, ArchiveKind::Apk, None).unwrap();
    assert!(ok.manifest_present);
    assert!(ok.dex_matches, "{:?}", ok.findings);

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
            .any(|f| f.contains("DEX tamper detected")),
        "{:?}",
        bad.findings
    );
}

#[test]
fn aab_manifest_lives_under_base_assets() {
    let aab = zip_apk(&[
        ("BundleConfig.pb", b"cfg"),
        ("base/dex/classes.dex", b"base-dex"),
        ("feature/dex/classes.dex", b"feat-dex"),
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
    let ok = verify_archive_bytes(&protected, ArchiveKind::Aab, None).unwrap();
    assert!(ok.dex_matches, "{:?}", ok.findings);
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
        ("classes.dex", b"base-dex"),
        ("classes2.dex", b"feature-dex"),
    ]);
    let (protected, _) = protect_integrity_bytes(&apk, ArchiveKind::Apk, &options()).unwrap();
    let manifest = zip_entry(&protected, "assets/takya-integrity.json");
    let base = zip_apk(&[
        ("classes.dex", b"base-dex"),
        ("assets/takya-integrity.json", &manifest),
    ]);
    let split = zip_apk(&[("classes.dex", b"feature-dex")]);
    let only_base = verify_archive_bytes(&base, ArchiveKind::Apk, None).unwrap();
    assert!(!only_base.dex_matches);
    let split_ok = verify_split_apks(&base, &[&split], None).unwrap();
    assert!(split_ok.dex_matches, "{:?}", split_ok.findings);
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
