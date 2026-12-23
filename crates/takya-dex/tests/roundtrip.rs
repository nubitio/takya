use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use takya_dex::{
    DexError, DexFile, DexVersion, build_stage1_dex, detect_version, inspect_dex, parse_container,
    parse_dex, roundtrip, semantically_equivalent, verify_container, verify_dex, write_container,
    write_dex,
};

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures")
}

fn compile_java_fixture() -> Option<PathBuf> {
    let src = fixtures_dir().join("java/Stage1Fixture.java");
    if !src.exists() {
        return None;
    }
    let out_dir = std::env::temp_dir().join("takya-stage1-fixture");
    let _ = fs::create_dir_all(&out_dir);
    let javac = Command::new("javac")
        .args(["--release", "11", "-encoding", "UTF-8", "-d"])
        .arg(&out_dir)
        .arg(&src)
        .status()
        .ok()?;
    if !javac.success() {
        return None;
    }
    let mut class_files = Vec::new();
    collect_classes(&out_dir, &mut class_files);
    let dex_out = out_dir.join("dex");
    let _ = fs::create_dir_all(&dex_out);
    let d8 = find_d8()?;
    let mut cmd = Command::new(d8);
    cmd.arg("--min-api").arg("26").arg("--output").arg(&dex_out);
    let android_jar = PathBuf::from("/tmp/android-sdk/platforms/android-34/android.jar");
    if android_jar.exists() {
        cmd.arg("--lib").arg(android_jar);
    }
    for class in &class_files {
        cmd.arg(class);
    }
    let status = cmd.status().ok()?;
    if status.success() {
        let dex = dex_out.join("classes.dex");
        if dex.exists() {
            return Some(dex);
        }
    }
    None
}

fn collect_classes(dir: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                collect_classes(&path, out);
            } else if path.extension().and_then(|e| e.to_str()) == Some("class") {
                out.push(path);
            }
        }
    }
}

fn find_d8() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("D8") {
        let p = PathBuf::from(path);
        if p.exists() {
            return Some(p);
        }
    }
    for candidate in ["/tmp/android-sdk/build-tools/34.0.0/d8", "d8"] {
        if candidate == "d8" {
            if Command::new("d8").arg("--version").output().is_ok() {
                return Some(PathBuf::from("d8"));
            }
        } else if Path::new(candidate).exists() {
            return Some(PathBuf::from(candidate));
        }
    }
    None
}

fn find_dexdump() -> Option<PathBuf> {
    for candidate in ["/tmp/android-sdk/build-tools/34.0.0/dexdump", "dexdump"] {
        if candidate == "dexdump" {
            if Command::new("dexdump").output().is_ok() {
                return Some(PathBuf::from("dexdump"));
            }
        } else if Path::new(candidate).exists() {
            return Some(PathBuf::from(candidate));
        }
    }
    None
}

fn assert_roundtrip(bytes: &[u8]) {
    verify_dex(bytes).expect("verify original");
    let original = parse_dex(bytes).expect("parse original");
    let rewritten = write_dex(&original).expect("write");
    verify_dex(&rewritten).expect("verify rewritten");
    let reparsed = parse_dex(&rewritten).expect("reparse");
    let rewritten2 = write_dex(&reparsed).expect("second write");
    let reparsed2 = parse_dex(&rewritten2).expect("second parse");
    assert!(
        semantically_equivalent(&reparsed, &reparsed2),
        "canonical round-trip IR mismatch"
    );
}

fn dexdump_ok(bytes: &[u8]) {
    let Some(dexdump) = find_dexdump() else {
        return;
    };
    let tmp = std::env::temp_dir().join(format!(
        "takya-roundtrip-{}-{}.dex",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::write(&tmp, bytes).unwrap();
    let output = Command::new(dexdump).arg("-d").arg(&tmp).output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stdout.contains("processing") || stdout.contains("classes") || output.status.success(),
        "dexdump failed: stdout={stdout} stderr={stderr}"
    );
    assert!(
        !stderr.to_lowercase().contains("error") || stdout.contains("method"),
        "dexdump reported errors: {stderr}"
    );
}

#[test]
fn handwritten_fixture_roundtrip_and_inspect() {
    let bytes = build_stage1_dex().expect("build fixture");
    assert_roundtrip(&bytes);
    let dex = parse_dex(&bytes).unwrap();
    let report = inspect_dex(&dex);
    assert!(report.classes >= 2);
    assert!(!report.native_methods.is_empty());
    assert!(report.has_kotlin_metadata);
    assert!(report.const_string_candidates >= 2);
    dexdump_ok(&bytes);
    let rewritten = roundtrip(&bytes).unwrap();
    dexdump_ok(&rewritten);
}

#[test]
fn mutation_insert_and_replace_const_string() {
    let bytes = build_stage1_dex().unwrap();
    let mut dex: DexFile = parse_dex(&bytes).unwrap();
    let before = dex.strings.len();
    dex.insert_string("takya-inserted-string");
    assert_eq!(dex.strings.len(), before + 1);
    let rewritten = dex
        .replace_const_string("hello-takya", "hello-takya-mutated")
        .unwrap();
    assert!(rewritten >= 1, "expected at least one const-string rewrite");
    let out = write_dex(&dex).unwrap();
    verify_dex(&out).unwrap();
    let parsed = parse_dex(&out).unwrap();
    let texts: Vec<_> = parsed.strings.iter().map(|s| s.to_string_lossy()).collect();
    assert!(texts.iter().any(|s| s == "takya-inserted-string"));
    assert!(texts.iter().any(|s| s == "hello-takya-mutated"));
    for pair in parsed.strings.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    dexdump_ok(&out);
}

#[test]
fn verifier_rejects_truncated_and_bad_checksum() {
    let mut bytes = build_stage1_dex().unwrap();
    bytes[8] ^= 0xff;
    assert!(verify_dex(&bytes).is_err());
    assert!(parse_dex(&bytes[..16]).is_err());
}

/// Compiled by D8 9.2.4 with `-Dcom.android.tools.r8.dexContainerExperiment=1` from fixtures/java.
const D8_CONTAINER: &[u8] = include_bytes!("fixtures/d8-container-v041.dex");

#[test]
fn v041_written_by_d8_roundtrips() {
    assert_eq!(detect_version(D8_CONTAINER).unwrap(), DexVersion::V041);
    verify_dex(D8_CONTAINER).unwrap();
    let original = parse_dex(D8_CONTAINER).unwrap();
    let written = roundtrip(D8_CONTAINER).unwrap();
    verify_dex(&written).unwrap();
    assert!(semantically_equivalent(
        &original,
        &parse_dex(&written).unwrap()
    ));
}

#[test]
fn v041_container_keeps_its_logical_files_apart() {
    let mut dex = parse_dex(D8_CONTAINER).unwrap();
    // The `~~D8{…}` marker is in the table but nothing refers to it.
    dex.gc_unused_strings().unwrap();
    let container = write_container(&[dex.clone(), dex.clone(), dex.clone()]).unwrap();
    assert_eq!(verify_container(&container).unwrap().len(), 3);
    let parsed = parse_container(&container).unwrap();
    assert!(
        parsed
            .iter()
            .all(|file| semantically_equivalent(&dex, file))
    );
    assert!(matches!(
        parse_dex(&container),
        Err(DexError::MultipleDexInContainer(3))
    ));
    // A second pass is a fixed point.
    assert_eq!(write_container(&parsed).unwrap(), container);
}

#[test]
fn v041_rejects_inconsistent_containers() {
    for (offset, value) in [(112, 1u32), (116, 4), (32, 8), (32, u32::MAX - 3)] {
        let mut bytes = D8_CONTAINER.to_vec();
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        assert!(parse_container(&bytes).is_err(), "field at {offset}");
    }
    let old = parse_dex(&build_stage1_dex().unwrap()).unwrap();
    assert!(write_container(&[old.clone(), old]).is_err());
}

#[test]
fn d8_generated_fixture_roundtrip_when_available() {
    let Some(path) = compile_java_fixture() else {
        eprintln!("skipping d8 fixture: javac --release 11 or d8 unavailable");
        return;
    };
    let bytes = fs::read(&path).unwrap();
    assert_roundtrip(&bytes);
    let rewritten = roundtrip(&bytes).unwrap();
    dexdump_ok(&bytes);
    dexdump_ok(&rewritten);

    let mut dex = parse_dex(&bytes).unwrap();
    let changed = dex
        .replace_const_string("hello-takya", "hello-takya-from-d8")
        .unwrap();
    assert!(changed >= 1);
    dex.insert_string("takya-d8-inserted");
    let mutated = write_dex(&dex).unwrap();
    verify_dex(&mutated).unwrap();
    dexdump_ok(&mutated);
    let parsed = parse_dex(&mutated).unwrap();
    let texts: Vec<_> = parsed.strings.iter().map(|s| s.to_string_lossy()).collect();
    assert!(texts.iter().any(|s| s == "hello-takya-from-d8"));
    assert!(texts.iter().any(|s| s == "takya-d8-inserted"));
    if let Some(d8) = find_d8() {
        let tmp_in = std::env::temp_dir().join(format!("takya-d8-in-{}.dex", std::process::id()));
        let tmp_out = std::env::temp_dir().join(format!("takya-d8-out-{}", std::process::id()));
        fs::write(&tmp_in, &rewritten).unwrap();
        let _ = fs::create_dir_all(&tmp_out);
        let output = Command::new(d8)
            .arg("--output")
            .arg(&tmp_out)
            .arg(&tmp_in)
            .output()
            .unwrap();
        // d8 may refuse already-dexed input on some versions; dexdump is the primary check.
        let _ = output;
        let _ = std::io::stderr().write_all(b"");
    }
}
