use std::fs;
use std::path::PathBuf;
use std::process::Command;

use takya_dex::build_stage1_dex;

fn takya_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_takya"))
}

fn temp_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("takya-cli-{}-{name}", std::process::id()))
}

#[test]
fn cli_help_lists_stage1_commands() {
    let output = Command::new(takya_bin()).arg("--help").output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("inspect"));
    assert!(stdout.contains("verify"));
    assert!(stdout.contains("roundtrip"));
    assert!(stdout.contains("protect"));
}

#[test]
fn cli_inspect_verify_roundtrip_fixture() {
    let dex = build_stage1_dex().unwrap();
    let input = temp_path("in.dex");
    let output_dex = temp_path("out.dex");
    fs::write(&input, dex).unwrap();

    let inspect = Command::new(takya_bin())
        .args(["inspect", input.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(inspect.status.success(), "{:?}", inspect);
    let stdout = String::from_utf8_lossy(&inspect.stdout);
    assert!(stdout.contains("dex_version:"));
    assert!(stdout.contains("native_methods:"));
    assert!(stdout.contains("kotlin_metadata: true"));
    assert!(stdout.contains("const_string_candidates:"));

    let verify = Command::new(takya_bin())
        .args(["verify", input.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(verify.status.success(), "{:?}", verify);
    assert!(String::from_utf8_lossy(&verify.stdout).contains("OK"));

    let roundtrip = Command::new(takya_bin())
        .args([
            "roundtrip",
            input.to_str().unwrap(),
            "-o",
            output_dex.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(roundtrip.status.success(), "{:?}", roundtrip);
    assert!(output_dex.exists());
}
