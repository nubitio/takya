use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use takya_dex::add_static_int_stubs;
use takya_dex::build_stage1_dex;
use takya_dex::build_stage1_ir;
use takya_dex::{parse_container, write_dex};
use takya_integrity::decode_sha256_hex;
use takya_passes::{PinConfig, install_pin, read_pin};
use takya_res::{build_fixture_aab, build_fixture_apk};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

fn takya_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_takya"))
}

fn temp_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("takya-cli-{}-{name}", std::process::id()))
}

fn run(args: &[&str]) -> std::process::Output {
    Command::new(takya_bin()).args(args).output().unwrap()
}

fn write_zip(path: &Path, entries: &[(&str, &[u8], CompressionMethod)]) {
    let file = fs::File::create(path).unwrap();
    let mut writer = ZipWriter::new(file);
    for (name, bytes, method) in entries {
        let options = SimpleFileOptions::default().compression_method(*method);
        writer.start_file(*name, options).unwrap();
        writer.write_all(bytes).unwrap();
    }
    writer.finish().unwrap();
}

fn zip_entry(path: &Path, name: &str) -> Vec<u8> {
    let file = fs::File::open(path).unwrap();
    let mut archive = zip::ZipArchive::new(file).unwrap();
    let mut entry = archive.by_name(name).unwrap();
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut entry, &mut bytes).unwrap();
    bytes
}

#[test]
fn cli_help_lists_stage1_commands() {
    let output = run(&["--help"]);
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("inspect"));
    assert!(stdout.contains("verify"));
    assert!(stdout.contains("roundtrip"));
    assert!(stdout.contains("protect"));
    assert!(stdout.contains("keep-rules"));
    assert!(stdout.contains("verify-attestation"));
}

#[test]
fn cli_inspect_verify_roundtrip_fixture() {
    let dex = build_stage1_dex().unwrap();
    let input = temp_path("in.dex");
    let output_dex = temp_path("out.dex");
    fs::write(&input, dex).unwrap();

    let inspect = run(&["inspect", input.to_str().unwrap()]);
    assert!(inspect.status.success(), "{inspect:?}");
    let stdout = String::from_utf8_lossy(&inspect.stdout);
    assert!(stdout.contains("dex_version:"));
    assert!(stdout.contains("native_methods:"));
    assert!(stdout.contains("kotlin_metadata: true"));
    assert!(stdout.contains("const_string_candidates:"));

    let verify = run(&["verify", input.to_str().unwrap()]);
    assert!(verify.status.success(), "{verify:?}");
    assert!(String::from_utf8_lossy(&verify.stdout).contains("OK"));

    let roundtrip = run(&[
        "roundtrip",
        input.to_str().unwrap(),
        "-o",
        output_dex.to_str().unwrap(),
    ]);
    assert!(roundtrip.status.success(), "{roundtrip:?}");
    assert!(output_dex.exists());
}

#[test]
fn usage_error_exits_with_code_2() {
    let output = run(&["protect"]);
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn missing_input_exits_with_code_4() {
    let missing = temp_path("does-not-exist.dex");
    let output = run(&["inspect", missing.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(4), "{output:?}");
}

#[test]
fn invalid_config_schema_exits_with_code_3() {
    let dex = build_stage1_dex().unwrap();
    let input = temp_path("cfg-in.dex");
    let output_dex = temp_path("cfg-out.dex");
    let config = temp_path("bad-config.json");
    fs::write(&input, dex).unwrap();
    fs::write(&config, r#"{"schema":"takya-config/v0"}"#).unwrap();
    let output = run(&[
        "protect",
        "--input",
        input.to_str().unwrap(),
        "--output",
        output_dex.to_str().unwrap(),
        "--config",
        config.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(3), "{output:?}");
}

#[test]
fn protect_writes_a_self_contained_html_report_without_private_names() {
    let input = temp_path("html-in.dex");
    let output = temp_path("html-out.dex");
    let report = temp_path("html-report.json");
    let html_path = temp_path("html-dir").join("takya-report.html");
    fs::write(&input, build_stage1_dex().unwrap()).unwrap();
    let run_output = run(&[
        "protect",
        "--input",
        input.to_str().unwrap(),
        "--output",
        output.to_str().unwrap(),
        "--report",
        report.to_str().unwrap(),
        "--report-html",
        html_path.to_str().unwrap(),
    ]);
    assert!(run_output.status.success(), "{run_output:?}");

    let html = fs::read_to_string(&html_path).unwrap();
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.contains("Takya protection report"));
    assert!(html.contains("Strings encrypted"));
    // Only the file name, never the build machine's directories.
    assert!(html.contains(output.file_name().unwrap().to_str().unwrap()));
    assert!(!html.contains(std::env::temp_dir().to_str().unwrap()));
    assert!(!html.contains("<script"));

    // The seed-derived names are in the private JSON and must not reach the page.
    let json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&report).unwrap()).unwrap();
    let decoder = json["polymorphism"]["decoder_class"].as_str().unwrap();
    assert!(!decoder.is_empty());
    assert!(!html.contains(decoder));
    for field in ["decoder_method", "vault_class", "vault_field_key"] {
        let name = json["polymorphism"][field].as_str().unwrap();
        assert!(!name.is_empty() && !html.contains(name), "{field}");
    }
}

#[test]
fn protect_reads_takya_config_json_and_cli_overrides_seed() {
    let dex = build_stage1_dex().unwrap();
    let input = temp_path("json-in.dex");
    let output_a = temp_path("json-out-a.dex");
    let output_b = temp_path("json-out-b.dex");
    let report_a = temp_path("json-report-a.json");
    let report_b = temp_path("json-report-b.json");
    let config = temp_path("takya-config.json");
    fs::write(&input, &dex).unwrap();
    fs::write(
        &config,
        r#"{
          "schema": "takya-config/v1",
          "variant": "release",
          "stringEncryption": {
            "enabled": true,
            "includePackages": ["takya.fixtures"],
            "excludePackages": [],
            "minLength": 1,
            "seed": "74616b79612d737461676532"
          },
          "resourceObfuscation": { "enabled": false, "whitelist": [] },
          "integrity": { "enabled": false }
        }"#,
    )
    .unwrap();

    let first = run(&[
        "protect",
        "--input",
        input.to_str().unwrap(),
        "--output",
        output_a.to_str().unwrap(),
        "--config",
        config.to_str().unwrap(),
        "--report",
        report_a.to_str().unwrap(),
    ]);
    assert!(first.status.success(), "{first:?}");
    let report: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&report_a).unwrap()).unwrap();
    assert_eq!(report["schema"], "takya-report/v1");
    assert!(report["strings_encrypted"].as_u64().unwrap() >= 1);
    assert!(
        report["notes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n.as_str() == Some("variant: release"))
    );

    let second = run(&[
        "protect",
        "--input",
        input.to_str().unwrap(),
        "--output",
        output_b.to_str().unwrap(),
        "--config",
        config.to_str().unwrap(),
        "--seed",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "--report",
        report_b.to_str().unwrap(),
    ]);
    assert!(second.status.success(), "{second:?}");
    assert_ne!(fs::read(&output_a).unwrap(), fs::read(&output_b).unwrap());
}

#[test]
fn inspect_and_protect_aab_rewrites_module_dex_and_keeps_other_entries() {
    let dex = build_stage1_dex().unwrap();
    let marker = b"bundle-config-bytes-must-stay";
    let manifest = b"manifest-bytes-must-stay";
    let input = temp_path("in.aab");
    let output = temp_path("out.aab");
    let report = temp_path("aab-report.json");
    write_zip(
        &input,
        &[
            ("BundleConfig.pb", marker, CompressionMethod::Stored),
            (
                "base/manifest/AndroidManifest.xml",
                manifest,
                CompressionMethod::Deflated,
            ),
            ("base/dex/classes.dex", &dex, CompressionMethod::Deflated),
            ("base/dex/classes2.dex", &dex, CompressionMethod::Deflated),
            ("feature/dex/classes.dex", &dex, CompressionMethod::Deflated),
            (
                "base/res/layout/activity_main.xml",
                b"layout",
                CompressionMethod::Deflated,
            ),
        ],
    );

    let inspect = run(&["inspect", input.to_str().unwrap()]);
    assert!(inspect.status.success(), "{inspect:?}");
    let stdout = String::from_utf8_lossy(&inspect.stdout);
    assert!(stdout.contains("aab:"));
    assert!(stdout.contains("dex_files: 3"));
    assert!(stdout.contains("base/dex/classes.dex"));
    assert!(stdout.contains("feature/dex/classes.dex"));

    let protect = run(&[
        "protect",
        "--input",
        input.to_str().unwrap(),
        "--output",
        output.to_str().unwrap(),
        "--include-package",
        "takya.fixtures",
        "--seed",
        "74616b79612d616162",
        "--report",
        report.to_str().unwrap(),
    ]);
    assert!(protect.status.success(), "{protect:?}");
    assert_eq!(zip_entry(&output, "BundleConfig.pb"), marker);
    assert_eq!(
        zip_entry(&output, "base/manifest/AndroidManifest.xml"),
        manifest
    );
    assert_eq!(
        zip_entry(&output, "base/res/layout/activity_main.xml"),
        b"layout"
    );
    let protected = zip_entry(&output, "base/dex/classes.dex");
    assert_ne!(protected, dex);
    let verify_dex = temp_path("aab-classes.dex");
    fs::write(&verify_dex, &protected).unwrap();
    let verify = run(&["verify", verify_dex.to_str().unwrap()]);
    assert!(verify.status.success(), "{verify:?}");
    let report_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&report).unwrap()).unwrap();
    assert!(report_json["strings_encrypted"].as_u64().unwrap() >= 1);
    assert_eq!(report_json["dex_before"].as_array().unwrap().len(), 3);
}

#[test]
fn inspect_and_protect_apk_still_rewrites_root_dex() {
    let dex = build_stage1_dex().unwrap();
    let input = temp_path("in.apk");
    let output = temp_path("out.apk");
    write_zip(
        &input,
        &[
            ("classes.dex", &dex, CompressionMethod::Deflated),
            (
                "AndroidManifest.xml",
                b"apk-manifest",
                CompressionMethod::Stored,
            ),
        ],
    );
    let inspect = run(&["inspect", input.to_str().unwrap()]);
    assert!(inspect.status.success(), "{inspect:?}");
    assert!(String::from_utf8_lossy(&inspect.stdout).contains("apk:"));

    let protect = run(&[
        "protect",
        "--input",
        input.to_str().unwrap(),
        "--output",
        output.to_str().unwrap(),
        "--include-package",
        "takya.fixtures",
        "--seed",
        "74616b79612d61706b",
    ]);
    assert!(protect.status.success(), "{protect:?}");
    assert_eq!(zip_entry(&output, "AndroidManifest.xml"), b"apk-manifest");
    assert_ne!(zip_entry(&output, "classes.dex"), dex);
}

#[test]
fn protect_obfuscates_apk_and_aab_resources_and_honors_dry_run() {
    let apk = temp_path("res-in.apk");
    let apk_out = temp_path("res-out.apk");
    let apk_dry = temp_path("res-dry.apk");
    let report = temp_path("res-apk-report.json");
    fs::write(&apk, build_fixture_apk(false).unwrap()).unwrap();

    let config = temp_path("res-config.json");
    fs::write(
        &config,
        r#"{
          "schema": "takya-config/v1",
          "stringEncryption": { "enabled": false },
          "resourceObfuscation": {
            "enabled": true,
            "whitelist": ["mipmap/ic_launcher*", "string/app_name"],
            "dryRun": true
          }
        }"#,
    )
    .unwrap();
    let dry = run(&[
        "protect",
        "--input",
        apk.to_str().unwrap(),
        "--output",
        apk_dry.to_str().unwrap(),
        "--config",
        config.to_str().unwrap(),
        "--report",
        report.to_str().unwrap(),
    ]);
    assert!(dry.status.success(), "{dry:?}");
    assert_eq!(fs::read(&apk).unwrap(), fs::read(&apk_dry).unwrap());
    let dry_report: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&report).unwrap()).unwrap();
    assert_eq!(dry_report["resources"]["dry_run"], true);
    assert!(
        dry_report["resources"]["entries_obfuscated"]
            .as_u64()
            .unwrap()
            >= 1
    );

    fs::write(
        &config,
        r#"{
          "schema": "takya-config/v1",
          "stringEncryption": { "enabled": false },
          "resourceObfuscation": {
            "enabled": true,
            "whitelist": ["mipmap/ic_launcher*", "string/app_name"],
            "dryRun": false
          }
        }"#,
    )
    .unwrap();
    let protect = run(&[
        "protect",
        "--input",
        apk.to_str().unwrap(),
        "--output",
        apk_out.to_str().unwrap(),
        "--config",
        config.to_str().unwrap(),
        "--seed",
        "74616b79612d726573",
        "--report",
        report.to_str().unwrap(),
    ]);
    assert!(protect.status.success(), "{protect:?}");
    let apk_bytes = fs::read(&apk_out).unwrap();
    let zip = zip::ZipArchive::new(std::io::Cursor::new(apk_bytes)).unwrap();
    let names: Vec<_> = zip.file_names().map(|n| n.unwrap().into_owned()).collect();
    assert!(names.iter().any(|n| n == "res/mipmap/ic_launcher.png"));
    assert!(!names.iter().any(|n| n == "res/drawable/secret_badge.xml"));

    let aab = temp_path("res-in.aab");
    let aab_out = temp_path("res-out.aab");
    fs::write(&aab, build_fixture_aab(false).unwrap()).unwrap();
    let protect_aab = run(&[
        "protect",
        "--input",
        aab.to_str().unwrap(),
        "--output",
        aab_out.to_str().unwrap(),
        "--config",
        config.to_str().unwrap(),
        "--seed",
        "74616b79612d726573",
    ]);
    assert!(protect_aab.status.success(), "{protect_aab:?}");
    let aab_zip = zip::ZipArchive::new(std::fs::File::open(&aab_out).unwrap()).unwrap();
    let aab_names: Vec<_> = aab_zip
        .file_names()
        .map(|n| n.unwrap().into_owned())
        .collect();
    assert!(
        aab_names
            .iter()
            .any(|n| n == "base/res/mipmap/ic_launcher.png")
    );
    assert!(
        !aab_names
            .iter()
            .any(|n| n == "base/res/drawable/secret_badge.xml")
    );
}

#[test]
fn keep_rules_command_emits_runtime_keeps() {
    let output = run(&["keep-rules"]);
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("io.nubit.takya.runtime.TakyaStrings"));
    assert!(stdout.contains("TakyaStringVault"));
    assert!(stdout.contains("TakyaKeep"));
    assert!(stdout.contains("TakyaNativeBridge"));
    assert!(stdout.contains("TakyaIntegrityPin"));
    assert!(stdout.contains("TakyaKeyAttestation"));
    assert!(stdout.contains("TakyaAssets"));
    assert!(stdout.contains("TakyaCalls"));
    assert!(stdout.contains("TakyaEncryptClass"));
    assert!(stdout.contains("TakyaClassVault"));
    assert!(stdout.contains("TakyaObfuscateArithmetic"));
    assert!(stdout.contains("native <methods>"));
}

#[test]
fn protect_encrypts_selected_assets() {
    let dir = std::env::temp_dir().join(format!("takya-assets-{}", std::process::id()));
    let _ = fs::create_dir_all(&dir);
    let input = dir.join("in.apk");
    let output = dir.join("out.apk");
    let dex = app_dex();
    write_zip(
        &input,
        &[
            ("classes.dex", &dex, CompressionMethod::Deflated),
            (
                "assets/secret/config.json",
                br#"{"token":"plain-secret"}"#,
                CompressionMethod::Deflated,
            ),
            ("assets/public.txt", b"visible", CompressionMethod::Deflated),
        ],
    );
    let status = run(&[
        "protect",
        "--input",
        input.to_str().unwrap(),
        "--output",
        output.to_str().unwrap(),
        "--seed",
        "74616b79612d6173736574",
        "--asset-encryption",
        "true",
        "--asset-glob",
        "secret/**",
    ]);
    assert!(status.status.success(), "{status:?}");
    let encrypted = zip_entry(&output, "assets/secret/config.json");
    assert!(encrypted.starts_with(b"TKA1"), "{encrypted:?}");
    assert!(!encrypted.windows(12).any(|w| w == b"plain-secret"));
    let public = zip_entry(&output, "assets/public.txt");
    assert_eq!(public, b"visible");
}

#[test]
fn protect_encrypts_selected_classes_into_asset() {
    let dir = std::env::temp_dir().join(format!("takya-classes-{}", std::process::id()));
    let _ = fs::create_dir_all(&dir);
    let input = dir.join("in.apk");
    let output = dir.join("out.apk");
    write_zip(
        &input,
        &[("classes.dex", &app_dex(), CompressionMethod::Deflated)],
    );
    let status = run(&[
        "protect",
        "--input",
        input.to_str().unwrap(),
        "--output",
        output.to_str().unwrap(),
        "--seed",
        "74616b79612d636c617373",
        "--class-encryption",
        "true",
        "--encrypt-class",
        "takya.fixtures.Helper",
    ]);
    assert!(status.status.success(), "{status:?}");
    let payload = zip_entry(&output, "assets/takya-classes.tkc");
    assert!(payload.starts_with(b"TKC1"), "{payload:?}");
    let dex = zip_entry(&output, "classes.dex");
    let parsed = parse_container(&dex).unwrap();
    assert!(
        parsed[0]
            .class_by_descriptor("Lio/nubit/takya/runtime/TakyaClassVault;")
            .is_some()
    );
}

#[test]
fn signature_binding_is_accepted_for_protect() {
    let dir = std::env::temp_dir().join(format!("takya-bind-{}", std::process::id()));
    let _ = fs::create_dir_all(&dir);
    let input = dir.join("in.dex");
    let output = dir.join("out.dex");
    fs::write(&input, app_dex()).unwrap();
    let status = run(&[
        "protect",
        "--input",
        input.to_str().unwrap(),
        "--output",
        output.to_str().unwrap(),
        "--include-package",
        "takya.fixtures",
        "--seed",
        "74616b79612d6e6174697665",
        "--bind-to-signature",
        "--bind-cert-sha256",
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    ]);
    assert!(status.status.success(), "{status:?}");
}

fn app_dex() -> Vec<u8> {
    let mut ir = build_stage1_ir();
    install_pin(&mut ir, &PinConfig::default()).unwrap();
    write_dex(&ir).unwrap()
}

fn pinned_config(apk: &Path) -> PinConfig {
    parse_container(&zip_entry(apk, "classes.dex"))
        .unwrap()
        .iter()
        .find_map(read_pin)
        .expect("TakyaIntegrityPin.CONFIG")
}

#[test]
fn protect_embeds_integrity_manifest_and_detects_tamper() {
    let dex = app_dex();
    let input = temp_path("integrity-in.apk");
    let output = temp_path("integrity-out.apk");
    let report = temp_path("integrity-report.json");
    write_zip(
        &input,
        &[
            ("classes.dex", &dex, CompressionMethod::Deflated),
            (
                "AndroidManifest.xml",
                b"apk-manifest",
                CompressionMethod::Stored,
            ),
        ],
    );
    let cert = "7faf26e1f2cd013827574da951bd77ebc800727caa64999b8b9f978e04535f91";
    let protect = run(&[
        "protect",
        "--input",
        input.to_str().unwrap(),
        "--output",
        output.to_str().unwrap(),
        "--integrity",
        "--expected-cert-sha256",
        cert,
        "--integrity-policy",
        "fail_fast",
        "--report",
        report.to_str().unwrap(),
    ]);
    assert!(protect.status.success(), "{protect:?}");
    let manifest = zip_entry(&output, "assets/takya-integrity.json");
    let text = String::from_utf8(manifest).unwrap();
    assert!(text.contains("takya-integrity/v1"));
    assert!(text.contains(cert));
    let report_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&report).unwrap()).unwrap();
    assert_eq!(report_json["integrity"]["enabled"], true);
    assert_eq!(report_json["integrity"]["dex_count"], 1);
    assert_eq!(report_json["stage"], "5-runtime-integrity");

    let pin = pinned_config(&output);
    assert_eq!(pin.policy, 2);
    assert!(pin.check_signature && pin.check_dex);
    assert!(!pin.check_root && !pin.check_hooking && !pin.check_emulator);
    assert_eq!(pin.cert_sha256, Some(decode_sha256_hex(cert).unwrap()));

    let verify = run(&["verify-integrity", output.to_str().unwrap()]);
    assert!(verify.status.success(), "{verify:?}");

    let tampered = temp_path("integrity-tampered.apk");
    let original = zip_entry(&output, "classes.dex");
    let mut flipped = original.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 0xff;
    write_zip(
        &tampered,
        &[
            ("classes.dex", &flipped, CompressionMethod::Deflated),
            (
                "AndroidManifest.xml",
                b"apk-manifest",
                CompressionMethod::Stored,
            ),
            (
                "assets/takya-integrity.json",
                &zip_entry(&output, "assets/takya-integrity.json"),
                CompressionMethod::Deflated,
            ),
        ],
    );
    let bad = run(&["verify-integrity", tampered.to_str().unwrap()]);
    assert!(!bad.status.success(), "{bad:?}");
    let stderr = String::from_utf8_lossy(&bad.stderr);
    let stdout = String::from_utf8_lossy(&bad.stdout);
    assert!(
        stderr.contains("tamper") || stdout.contains("tamper") || stdout.contains("DEX"),
        "stdout={stdout} stderr={stderr}"
    );
}

#[test]
fn probes_carry_the_pin_of_the_build_and_another_pin_is_refused() {
    let mut ir = build_stage1_ir();
    install_pin(&mut ir, &PinConfig::default()).unwrap();
    add_static_int_stubs(
        &mut ir,
        takya_passes::INTEGRITY_CLASS,
        &["probe", takya_passes::EXPECTED_PROBE],
    );
    let dex = write_dex(&ir).unwrap();
    let input = temp_path("pinned-probes-in.apk");
    write_zip(
        &input,
        &[
            ("classes.dex", &dex, CompressionMethod::Deflated),
            (
                "AndroidManifest.xml",
                b"apk-manifest",
                CompressionMethod::Stored,
            ),
        ],
    );
    let cert = "7faf26e1f2cd013827574da951bd77ebc800727caa64999b8b9f978e04535f91";
    let other_cert: String = decode_sha256_hex(cert)
        .unwrap()
        .iter()
        .map(|byte| format!("{:02x}", !byte))
        .collect();
    let mut refused = 0;
    // The fixture has few methods: several builds, so that some probe carries what it expects.
    for build in 0..16u8 {
        let output = temp_path(&format!("pinned-probes-out-{build}.apk"));
        let report = temp_path(&format!("pinned-probes-report-{build}.json"));
        let seed = format!("70726f6265{build:02x}");
        let protect = run(&[
            "protect",
            "--input",
            input.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
            "--integrity",
            "--expected-cert-sha256",
            cert,
            "--integrity-policy",
            "fail_fast",
            "--distributed-integrity",
            "true",
            "--distributed-integrity-density",
            "100",
            "--seed",
            &seed,
            "--report",
            report.to_str().unwrap(),
        ]);
        assert!(protect.status.success(), "{protect:?}");
        let report_json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&report).unwrap()).unwrap();
        let pinned = report_json["integrity_probes_pinned"].as_u64().unwrap();
        assert!(pinned <= report_json["integrity_probes_injected"].as_u64().unwrap());
        assert!(
            !report_json["warnings"]
                .to_string()
                .contains("probeExpected"),
            "{}",
            report_json["warnings"]
        );

        // The pin the probes were written for is the one installed.
        let head = pinned_config(&output).encode();
        for container in parse_container(&zip_entry(&output, "classes.dex")).unwrap() {
            assert_eq!(
                takya_passes::probes_contradicting(&container, head[..38].try_into().unwrap())
                    .unwrap(),
                0
            );
        }
        let verify = run(&["verify-integrity", output.to_str().unwrap()]);
        assert!(verify.status.success(), "{verify:?}");

        // Pinning the protected APK again with a softer policy, the signature check off and a
        // certificate that differs in every byte: whatever a probe expects, it is not there.
        let again = run(&[
            "protect",
            "--input",
            output.to_str().unwrap(),
            "--output",
            temp_path(&format!("pinned-probes-again-{build}.apk"))
                .to_str()
                .unwrap(),
            "--integrity",
            "--check-signature",
            "false",
            "--expected-cert-sha256",
            &other_cert,
            "--integrity-policy",
            "report_only",
        ]);
        if pinned == 0 {
            assert!(again.status.success(), "{again:?}");
            continue;
        }
        assert!(!again.status.success(), "{again:?}");
        let stderr = String::from_utf8_lossy(&again.stderr);
        assert!(
            stderr.contains("integrity probes in classes.dex expect"),
            "{stderr}"
        );
        refused += 1;
    }
    assert!(
        refused > 0,
        "no build had a probe that carries what it expects"
    );
}

#[test]
fn protect_fails_without_the_pin_class() {
    let dex = build_stage1_dex().unwrap();
    let input = temp_path("integrity-nopin-in.apk");
    let output = temp_path("integrity-nopin-out.apk");
    write_zip(
        &input,
        &[
            ("classes.dex", &dex, CompressionMethod::Deflated),
            (
                "AndroidManifest.xml",
                b"apk-manifest",
                CompressionMethod::Stored,
            ),
        ],
    );
    let protect = run(&[
        "protect",
        "--input",
        input.to_str().unwrap(),
        "--output",
        output.to_str().unwrap(),
        "--integrity",
        "--expected-cert-sha256",
        "7faf26e1f2cd013827574da951bd77ebc800727caa64999b8b9f978e04535f91",
    ]);
    assert!(!protect.status.success(), "{protect:?}");
    let stderr = String::from_utf8_lossy(&protect.stderr);
    let stdout = String::from_utf8_lossy(&protect.stdout);
    assert!(
        stderr.contains("TakyaIntegrityPin") || stdout.contains("TakyaIntegrityPin"),
        "stdout={stdout} stderr={stderr}"
    );
}

#[test]
fn verify_integrity_detects_forged_or_missing_manifest_and_wrong_cert() {
    let dex = app_dex();
    let input = temp_path("integrity-forge-in.apk");
    let output = temp_path("integrity-forge-out.apk");
    write_zip(
        &input,
        &[
            ("classes.dex", &dex, CompressionMethod::Deflated),
            (
                "AndroidManifest.xml",
                b"apk-manifest",
                CompressionMethod::Stored,
            ),
        ],
    );
    let cert = "7faf26e1f2cd013827574da951bd77ebc800727caa64999b8b9f978e04535f91";
    let protect = run(&[
        "protect",
        "--input",
        input.to_str().unwrap(),
        "--output",
        output.to_str().unwrap(),
        "--integrity",
        "--expected-cert-sha256",
        cert,
        "--integrity-policy",
        "fail_fast",
        "--seed",
        "74616b79612d70696e2d73656564",
    ]);
    assert!(protect.status.success(), "{protect:?}");
    assert_eq!(pinned_config(&output).policy, 2);

    let manifest = String::from_utf8(zip_entry(&output, "assets/takya-integrity.json")).unwrap();
    let forged = manifest
        .replace(cert, &"b".repeat(64))
        .replace("fail_fast", "report_only");
    let forged_apk = temp_path("integrity-forged.apk");
    write_zip(
        &forged_apk,
        &[
            (
                "classes.dex",
                &zip_entry(&output, "classes.dex"),
                CompressionMethod::Deflated,
            ),
            (
                "AndroidManifest.xml",
                b"apk-manifest",
                CompressionMethod::Stored,
            ),
            (
                "assets/takya-integrity.json",
                forged.as_bytes(),
                CompressionMethod::Deflated,
            ),
        ],
    );
    let forged_verify = run(&["verify-integrity", forged_apk.to_str().unwrap()]);
    assert!(!forged_verify.status.success(), "{forged_verify:?}");
    let forged_out = format!(
        "{}{}",
        String::from_utf8_lossy(&forged_verify.stdout),
        String::from_utf8_lossy(&forged_verify.stderr)
    );
    assert!(forged_out.contains("pinned"), "{forged_out}");

    let missing = temp_path("integrity-missing-manifest.apk");
    write_zip(
        &missing,
        &[
            (
                "classes.dex",
                &zip_entry(&output, "classes.dex"),
                CompressionMethod::Deflated,
            ),
            (
                "AndroidManifest.xml",
                b"apk-manifest",
                CompressionMethod::Stored,
            ),
        ],
    );
    let missing_verify = run(&["verify-integrity", missing.to_str().unwrap()]);
    assert!(!missing_verify.status.success(), "{missing_verify:?}");

    let wrong_cert = run(&[
        "verify-integrity",
        output.to_str().unwrap(),
        "--expected-cert-sha256",
        &"b".repeat(64),
    ]);
    assert!(!wrong_cert.status.success(), "{wrong_cert:?}");
    let wrong_out = format!(
        "{}{}",
        String::from_utf8_lossy(&wrong_cert.stdout),
        String::from_utf8_lossy(&wrong_cert.stderr)
    );
    assert!(
        wrong_out.contains("certificate pinned") || wrong_out.contains("does not match"),
        "{wrong_out}"
    );
}

#[test]
fn integrity_pin_survives_native_vault_and_unseeded_protect() {
    let dex = app_dex();
    let input = temp_path("integrity-native-in.apk");
    let output = temp_path("integrity-native-out.apk");
    let config = temp_path("integrity-native-config.json");
    write_zip(
        &input,
        &[
            ("classes.dex", &dex, CompressionMethod::Deflated),
            (
                "AndroidManifest.xml",
                b"apk-manifest",
                CompressionMethod::Stored,
            ),
        ],
    );
    fs::write(
        &config,
        r#"{
          "schema": "takya-config/v1",
          "stringEncryption": {
            "enabled": true,
            "includePackages": ["takya.fixtures"],
            "minLength": 1,
            "vaultMode": "native"
          },
          "resourceObfuscation": { "enabled": false, "whitelist": [] },
          "integrity": {
            "enabled": true,
            "policy": "callback",
            "expectedCertSha256": "7faf26e1f2cd013827574da951bd77ebc800727caa64999b8b9f978e04535f91",
            "checkSignature": true,
            "checkDex": true,
            "checkDebug": true,
            "enableJni": true
          }
        }"#,
    )
    .unwrap();
    let protect = run(&[
        "protect",
        "--input",
        input.to_str().unwrap(),
        "--output",
        output.to_str().unwrap(),
        "--config",
        config.to_str().unwrap(),
    ]);
    assert!(protect.status.success(), "{protect:?}");
    let pin = pinned_config(&output);
    assert_eq!(pin.policy, 1);
    assert!(pin.enable_jni);
    assert!(!pin.check_root && !pin.check_hooking && !pin.check_emulator);
    let verify = run(&["verify-integrity", output.to_str().unwrap()]);
    assert!(verify.status.success(), "{verify:?}");
}

#[test]
fn protect_pins_opt_in_environment_checks() {
    let dex = app_dex();
    let input = temp_path("integrity-env-in.apk");
    let output = temp_path("integrity-env-out.apk");
    write_zip(
        &input,
        &[
            ("classes.dex", &dex, CompressionMethod::Deflated),
            (
                "AndroidManifest.xml",
                b"apk-manifest",
                CompressionMethod::Stored,
            ),
        ],
    );
    let protect = run(&[
        "protect",
        "--input",
        input.to_str().unwrap(),
        "--output",
        output.to_str().unwrap(),
        "--integrity",
        "--expected-cert-sha256",
        "7faf26e1f2cd013827574da951bd77ebc800727caa64999b8b9f978e04535f91",
        "--check-root",
        "true",
        "--check-hooking",
        "true",
        "--check-emulator",
        "true",
    ]);
    assert!(protect.status.success(), "{protect:?}");
    let pin = pinned_config(&output);
    assert!(pin.check_root && pin.check_hooking && pin.check_emulator);
    let manifest = String::from_utf8(zip_entry(&output, "assets/takya-integrity.json")).unwrap();
    assert!(manifest.contains("\"checkRoot\":true"));
    let verify = run(&["verify-integrity", output.to_str().unwrap()]);
    assert!(verify.status.success(), "{verify:?}");
}

#[test]
fn protect_pins_opt_in_on_screen_checks() {
    let dex = app_dex();
    let input = temp_path("integrity-screen-in.apk");
    let output = temp_path("integrity-screen-out.apk");
    write_zip(
        &input,
        &[
            ("classes.dex", &dex, CompressionMethod::Deflated),
            (
                "AndroidManifest.xml",
                b"apk-manifest",
                CompressionMethod::Stored,
            ),
        ],
    );
    let protect = run(&[
        "protect",
        "--input",
        input.to_str().unwrap(),
        "--output",
        output.to_str().unwrap(),
        "--integrity",
        "--expected-cert-sha256",
        "7faf26e1f2cd013827574da951bd77ebc800727caa64999b8b9f978e04535f91",
        "--check-overlay",
        "true",
        "--check-accessibility",
        "true",
        "--check-screen-capture",
        "true",
        "--check-app-clone",
        "true",
        "--check-developer-options",
        "true",
        "--check-vpn",
        "true",
        "--accessibility-allowlist",
        "com.example.reader",
    ]);
    assert!(protect.status.success(), "{protect:?}");
    let pin = pinned_config(&output);
    assert!(
        pin.check_overlay
            && pin.check_accessibility
            && pin.check_screen_capture
            && pin.check_app_clone
            && pin.check_developer_options
            && pin.check_vpn
    );
    assert_eq!(pin.accessibility_allowlist, vec!["com.example.reader"]);
    let manifest = String::from_utf8(zip_entry(&output, "assets/takya-integrity.json")).unwrap();
    assert!(manifest.contains("\"checkOverlay\":true"));
    assert!(manifest.contains("\"checkVpn\":true"));
    let verify = run(&["verify-integrity", output.to_str().unwrap()]);
    assert!(verify.status.success(), "{verify:?}");
}

#[test]
fn protect_pins_opt_in_root_hiding_and_malware_checks() {
    let dex = app_dex();
    let input = temp_path("integrity-hiding-in.apk");
    let output = temp_path("integrity-hiding-out.apk");
    write_zip(
        &input,
        &[
            ("classes.dex", &dex, CompressionMethod::Deflated),
            (
                "AndroidManifest.xml",
                b"apk-manifest",
                CompressionMethod::Stored,
            ),
        ],
    );
    let protect = run(&[
        "protect",
        "--input",
        input.to_str().unwrap(),
        "--output",
        output.to_str().unwrap(),
        "--integrity",
        "--expected-cert-sha256",
        "7faf26e1f2cd013827574da951bd77ebc800727caa64999b8b9f978e04535f91",
        "--check-root-hiding",
        "true",
        "--check-malware",
        "true",
        "--malware-allowlist",
        "com.example.bank",
    ]);
    assert!(protect.status.success(), "{protect:?}");
    let pin = pinned_config(&output);
    assert!(pin.check_root_hiding && pin.check_malware);
    assert_eq!(pin.malware_allowlist, vec!["com.example.bank"]);
    let manifest = String::from_utf8(zip_entry(&output, "assets/takya-integrity.json")).unwrap();
    assert!(manifest.contains("\"checkRootHiding\":true"));
    assert!(manifest.contains("\"checkMalware\":true"));
    let list = zip_entry(&output, "assets/takya-malware-list.json");
    assert!(
        String::from_utf8(list)
            .unwrap()
            .contains("takya-malware-list/v1")
    );
    let verify = run(&["verify-integrity", output.to_str().unwrap()]);
    assert!(verify.status.success(), "{verify:?}");
}

#[test]
fn protect_pins_opt_in_telemetry_endpoint() {
    let dex = app_dex();
    let input = temp_path("integrity-telemetry-in.apk");
    let output = temp_path("integrity-telemetry-out.apk");
    write_zip(
        &input,
        &[
            ("classes.dex", &dex, CompressionMethod::Deflated),
            (
                "AndroidManifest.xml",
                b"apk-manifest",
                CompressionMethod::Stored,
            ),
        ],
    );
    let protect = run(&[
        "protect",
        "--input",
        input.to_str().unwrap(),
        "--output",
        output.to_str().unwrap(),
        "--integrity",
        "--expected-cert-sha256",
        "7faf26e1f2cd013827574da951bd77ebc800727caa64999b8b9f978e04535f91",
        "--telemetry",
        "true",
        "--telemetry-endpoint",
        "https://collector.example/v1/events",
        "--telemetry-sampling",
        "50",
    ]);
    assert!(protect.status.success(), "{protect:?}");
    let pin = pinned_config(&output);
    assert!(pin.telemetry.enabled);
    assert_eq!(
        pin.telemetry.endpoint,
        "https://collector.example/v1/events"
    );
    assert_eq!(pin.telemetry.sampling_percent, 50);
    let manifest = String::from_utf8(zip_entry(&output, "assets/takya-integrity.json")).unwrap();
    assert!(manifest.contains("\"telemetry\""));
    assert!(manifest.contains("https://collector.example/v1/events"));
    let verify = run(&["verify-integrity", output.to_str().unwrap()]);
    assert!(verify.status.success(), "{verify:?}");

    let rejected = run(&[
        "protect",
        "--input",
        input.to_str().unwrap(),
        "--output",
        output.to_str().unwrap(),
        "--integrity",
        "--expected-cert-sha256",
        "7faf26e1f2cd013827574da951bd77ebc800727caa64999b8b9f978e04535f91",
        "--telemetry-endpoint",
        "http://collector.example/v1/events",
    ]);
    assert!(!rejected.status.success(), "{rejected:?}");
}

#[test]
fn cli_verify_attestation_accepts_valid_chain_and_rejects_bad_challenge() {
    let generated = takya_attestation::fixtures::generate_chain(
        &takya_attestation::fixtures::FixtureSpec::default(),
    );
    let dir = temp_path("attest");
    fs::create_dir_all(&dir).unwrap();
    let chain_path = dir.join("chain.pem");
    let root_path = dir.join("root.pem");
    let mut pem = String::new();
    for der in &generated.chain_der {
        pem.push_str(&takya_attestation::encode_pem_certificate(der));
    }
    fs::write(&chain_path, pem).unwrap();
    fs::write(
        &root_path,
        takya_attestation::encode_pem_certificate(&generated.root_der),
    )
    .unwrap();

    let ok = run(&[
        "verify-attestation",
        "--chain",
        chain_path.to_str().unwrap(),
        "--challenge",
        std::str::from_utf8(&generated.challenge).unwrap(),
        "--expected-package",
        &generated.package_name,
        "--expected-cert-sha256",
        &generated.cert_sha256_hex,
        "--trust-anchor",
        root_path.to_str().unwrap(),
        "--at-timestamp",
        "1800000000",
    ]);
    assert!(ok.status.success(), "{ok:?}");
    let stdout = String::from_utf8_lossy(&ok.stdout);
    assert!(stdout.contains("valid: true"), "{stdout}");
    assert!(stdout.contains("OK"), "{stdout}");

    let bad = run(&[
        "verify-attestation",
        "--chain",
        chain_path.to_str().unwrap(),
        "--challenge",
        "wrong-challenge",
        "--expected-package",
        &generated.package_name,
        "--trust-anchor",
        root_path.to_str().unwrap(),
        "--at-timestamp",
        "1800000000",
    ]);
    assert!(!bad.status.success(), "{bad:?}");

    let anchored = [
        "--trust-anchor",
        root_path.to_str().unwrap(),
        "--at-timestamp",
        "1800000000",
    ];
    let challenge = std::str::from_utf8(&generated.challenge).unwrap();

    // Without a challenge there is nothing to tie the chain to a session.
    let mut args = vec![
        "verify-attestation",
        "--chain",
        chain_path.to_str().unwrap(),
    ];
    args.extend(["--expected-package", &generated.package_name]);
    args.extend(anchored);
    let no_challenge = run(&args);
    assert!(!no_challenge.status.success(), "{no_challenge:?}");

    let mut args = vec![
        "verify-attestation",
        "--chain",
        chain_path.to_str().unwrap(),
    ];
    args.extend([
        "--challenge",
        "",
        "--expected-package",
        &generated.package_name,
    ]);
    args.extend(anchored);
    let empty_challenge = run(&args);
    assert!(!empty_challenge.status.success(), "{empty_challenge:?}");

    // Without an expected package or certificate any app on a genuine device would pass.
    let mut args = vec![
        "verify-attestation",
        "--chain",
        chain_path.to_str().unwrap(),
    ];
    args.extend(["--challenge", challenge]);
    args.extend(anchored);
    let unbound = run(&args);
    assert!(!unbound.status.success(), "{unbound:?}");
    assert!(
        String::from_utf8_lossy(&unbound.stderr).contains("not bound to an app"),
        "{unbound:?}"
    );

    args.push("--allow-any-app");
    let any_app = run(&args);
    assert!(any_app.status.success(), "{any_app:?}");

    let report_only = run(&[
        "verify-attestation",
        "--chain",
        chain_path.to_str().unwrap(),
        "--challenge",
        "wrong-challenge",
        "--trust-anchor",
        root_path.to_str().unwrap(),
        "--at-timestamp",
        "1800000000",
        "--report-only",
        "--json",
    ]);
    assert!(report_only.status.success(), "{report_only:?}");
    let json: serde_json::Value = serde_json::from_slice(&report_only.stdout).expect("json report");
    assert_eq!(json["valid"], false);
    assert_eq!(json["mode"], "report_only");
}
