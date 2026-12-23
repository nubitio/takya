use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use takya_dex::build_stage1_dex;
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
fn keep_rules_command_emits_runtime_keeps() {
    let output = run(&["keep-rules"]);
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("io.nubit.takya.runtime.TakyaStrings"));
    assert!(stdout.contains("TakyaStringVault"));
    assert!(stdout.contains("TakyaKeep"));
}
