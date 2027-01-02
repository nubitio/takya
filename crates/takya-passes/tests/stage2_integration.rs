mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use takya_dex::{parse_dex, verify_dex};
use takya_mapping::TakyaReport;
use takya_passes::{
    PassConfig, PayloadEntry, VaultPayload, class_payload_key, decode_payload,
    decrypt_class_payload, derive_key, encode_payload, encrypt_string, protect_dex,
};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn find_tool(name: &str) -> Option<PathBuf> {
    let sdk = PathBuf::from("/tmp/android-sdk/build-tools/34.0.0").join(name);
    if sdk.exists() {
        return Some(sdk);
    }
    if Command::new(name).arg("--version").output().is_ok() || Command::new(name).output().is_ok() {
        return Some(PathBuf::from(name));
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

/// The fixture is compiled once. The tests of this file are threads of one process and each
/// one deleted and refilled the same directory, so now and then d8 read classes that another
/// test was writing and failed with an internal error.
fn compile_stage2_dex() -> Option<PathBuf> {
    static DEX: OnceLock<Option<PathBuf>> = OnceLock::new();
    DEX.get_or_init(build_stage2_dex).clone()
}

fn build_stage2_dex() -> Option<PathBuf> {
    let d8 = find_tool("d8")?;
    let root = repo_root();
    let out_dir = std::env::temp_dir().join(format!("takya-stage2-{}", std::process::id()));
    let _ = fs::remove_dir_all(&out_dir);
    fs::create_dir_all(&out_dir).ok()?;
    let sources = [
        root.join("runtime/takya-runtime-android/src/main/java/io/nubit/takya/runtime/TakyaKeep.java"),
        root.join(
            "runtime/takya-runtime-android/src/main/java/io/nubit/takya/runtime/TakyaStringVault.java",
        ),
        root.join(
            "runtime/takya-runtime-android/src/main/java/io/nubit/takya/runtime/TakyaStrings.java",
        ),
        root.join(
            "runtime/takya-runtime-android/src/main/java/io/nubit/takya/runtime/TakyaNativeBridge.java",
        ),
        root.join(
            "runtime/takya-runtime-android/src/main/java/io/nubit/takya/runtime/TakyaSignature.java",
        ),
        root.join("fixtures/java/Stage2Fixture.java"),
    ];
    let mut javac = Command::new("javac");
    javac.args(["--release", "11", "-parameters", "-encoding", "UTF-8", "-d"]);
    javac.arg(&out_dir);
    for src in &sources {
        javac.arg(src);
    }
    if !javac.status().ok()?.success() {
        panic!("javac failed for stage 2 fixture");
    }
    let mut classes = Vec::new();
    collect_classes(&out_dir, &mut classes);
    let dex_out = out_dir.join("dex");
    fs::create_dir_all(&dex_out).ok()?;
    let mut cmd = Command::new(d8);
    cmd.arg("--min-api").arg("21").arg("--output").arg(&dex_out);
    for class in &classes {
        cmd.arg(class);
    }
    if !cmd.status().ok()?.success() {
        panic!("d8 failed for stage 2 fixture");
    }
    let dex = dex_out.join("classes.dex");
    dex.exists().then_some(dex)
}

fn dexdump_ok(path: &Path) {
    let Some(dexdump) = find_tool("dexdump") else {
        return;
    };
    for flag in ["-c", "-d"] {
        let output = Command::new(&dexdump).arg(flag).arg(path).output().unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "dexdump {flag} failed: {stderr}");
        assert!(
            !stderr.to_lowercase().contains("error"),
            "dexdump {flag} reported errors: {stderr}"
        );
    }
}

fn const_strings(bytes: &[u8]) -> Vec<String> {
    let dex = parse_dex(bytes).unwrap();
    let mut out = Vec::new();
    for class in &dex.classes {
        let Some(data) = &class.class_data else {
            continue;
        };
        for method in data
            .direct_methods
            .iter()
            .chain(data.virtual_methods.iter())
        {
            let Some(code) = &method.code else {
                continue;
            };
            for insn in takya_dex::walk_instructions(&code.insns).unwrap() {
                if insn.opcode == 0x1a || insn.opcode == 0x1b {
                    if let Some(idx) = insn.index {
                        out.push(dex.string_lossy(idx).unwrap_or_default());
                    }
                }
            }
        }
    }
    out
}

#[test]
fn javac_d8_protect_hides_sensitive_strings() {
    let Some(dex_path) = compile_stage2_dex() else {
        eprintln!("skipping stage2 integration: javac or d8 unavailable");
        return;
    };
    let original = fs::read(&dex_path).unwrap();
    verify_dex(&original).unwrap();
    let before = const_strings(&original);
    assert!(before.iter().any(|s| s.contains("secret-token")));

    let mut report = TakyaReport::new();
    let config = PassConfig {
        include_packages: vec!["takya.fixtures".into()],
        seed: Some(b"integration-seed".to_vec()),
        min_length: 1,
        ..PassConfig::default()
    };
    let protected = protect_dex(&original, "classes.dex", None, &config, &mut report).unwrap();
    verify_dex(&protected).unwrap();

    let out =
        std::env::temp_dir().join(format!("takya-stage2-protected-{}.dex", std::process::id()));
    fs::write(&out, &protected).unwrap();
    dexdump_ok(&out);

    let after = const_strings(&protected);
    for secret in [
        "https://api.takya.example/v1/secret-token",
        "canción española 🔐",
        "branch-true-secret",
        "branch-false-secret",
        "handler-secret",
        "boom-stage2",
        // A method of an enum class is ordinary code; only its static initialiser is left alone.
        "enum-method-secret-takya:",
    ] {
        assert!(
            !after.iter().any(|s| s == secret),
            "sensitive const-string still present: {secret}"
        );
        assert!(
            !protected
                .windows(secret.len())
                .any(|w| w == secret.as_bytes()),
            "sensitive bytes still present in DEX: {secret}"
        );
    }
    assert!(
        after.iter().any(|s| s == "kept-by-annotation-takya"),
        "@TakyaKeep class literal must remain: {after:?}"
    );
    assert!(
        after.iter().any(|s| s == "kept-method-literal"),
        "@TakyaKeep method literal must remain: {after:?}"
    );
    assert!(
        after.iter().any(|s| s == "takya.fixtures.Stage2Fixture"),
        "Class.forName argument must remain: {after:?}"
    );
    assert!(
        after.iter().any(|s| s == "RED") && after.iter().any(|s| s == "GREEN"),
        "enum name literals must remain: {after:?}"
    );
    assert!(
        after.iter().any(|s| s == "plan-basic-secret-key"),
        "enum constructor arguments stay readable by default: {after:?}"
    );
    assert_eq!(report.excluded_by_reason.get("enum"), Some(&6));
    assert!(report.strings_encrypted >= 1);
    assert!(report.warnings.iter().any(|w| w.category == "reflection"));
}

#[test]
fn enum_initializers_option_encrypts_names_and_constructor_arguments() {
    let Some(dex_path) = compile_stage2_dex() else {
        eprintln!("skipping stage2 integration: javac or d8 unavailable");
        return;
    };
    let original = fs::read(&dex_path).unwrap();
    let mut report = TakyaReport::new();
    let config = PassConfig {
        include_packages: vec!["takya.fixtures".into()],
        seed: Some(b"integration-seed".to_vec()),
        min_length: 1,
        enum_initializers: true,
        ..PassConfig::default()
    };
    let protected = protect_dex(&original, "classes.dex", None, &config, &mut report).unwrap();
    verify_dex(&protected).unwrap();
    let out =
        std::env::temp_dir().join(format!("takya-stage2-enum-init-{}.dex", std::process::id()));
    fs::write(&out, &protected).unwrap();
    dexdump_ok(&out);

    let after = const_strings(&protected);
    for literal in [
        "RED",
        "GREEN",
        "BASIC",
        "plan-basic-secret-key",
        "plan-team-secret-key",
    ] {
        assert!(
            !after.iter().any(|s| s == literal),
            "enum initialiser literal still loaded in clear text: {literal}"
        );
    }
    // A constructor argument is referenced only from the initialiser, so it leaves the DEX.
    // Constant names stay in the string table as field names; only the literal is gone.
    for secret in ["plan-basic-secret-key", "plan-team-secret-key"] {
        assert!(
            !protected
                .windows(secret.len())
                .any(|w| w == secret.as_bytes()),
            "enum constructor argument still present in DEX: {secret}"
        );
    }
    assert_eq!(report.excluded_by_reason.get("enum"), None);
}

#[test]
fn cross_language_decrypt_matches_java_runtime() {
    let key = derive_key(Some(b"cross-lang")).unwrap();
    let plains = [
        "secreto",
        "canción española",
        "clave-🔐-takya",
        "https://api.takya.example/v1/secret-token",
    ];
    let salts: Vec<u32> = (0..plains.len() as u32).map(|i| 1000 + i).collect();
    let entries: Vec<_> = plains
        .iter()
        .enumerate()
        .map(|(i, text)| PayloadEntry {
            shard: 0,
            local: i as u32,
            ciphertext: encrypt_string(&key, 0, i as u32, salts[i], text),
        })
        .collect();
    let payload = encode_payload(&VaultPayload {
        mix: 0xA5A5_5A5A,
        shard_count: 1,
        entries,
    });
    let decoded = decode_payload(&payload).unwrap();
    assert_eq!(decoded.entries.len(), plains.len());

    let dir = std::env::temp_dir().join(format!("takya-xlang-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let root = repo_root();
    let sources = [
        root.join("runtime/takya-runtime-android/src/main/java/io/nubit/takya/runtime/TakyaKeep.java"),
        root.join(
            "runtime/takya-runtime-android/src/main/java/io/nubit/takya/runtime/TakyaStringVault.java",
        ),
        root.join(
            "runtime/takya-runtime-android/src/main/java/io/nubit/takya/runtime/TakyaStrings.java",
        ),
        root.join(
            "runtime/takya-runtime-android/src/main/java/io/nubit/takya/runtime/TakyaNativeBridge.java",
        ),
        root.join(
            "runtime/takya-runtime-android/src/main/java/io/nubit/takya/runtime/TakyaSignature.java",
        ),
        root.join("runtime/takya-runtime-android/src/test/java/io/nubit/takya/runtime/TakyaStringsCheck.java"),
    ];
    let mut javac = Command::new("javac");
    javac.args(["--release", "11", "-parameters", "-encoding", "UTF-8", "-d"]);
    javac.arg(&dir);
    for src in &sources {
        javac.arg(src);
    }
    let status = javac.status().expect("javac");
    assert!(status.success(), "javac failed for runtime sources");

    let key_path = dir.join("key.bin");
    let payload_path = dir.join("payload.bin");
    let expected_path = dir.join("expected.txt");
    let salts_path = dir.join("salts.bin");
    fs::write(&key_path, key).unwrap();
    fs::write(&payload_path, payload).unwrap();
    fs::write(&expected_path, plains.join("\n") + "\n").unwrap();
    let mut salt_bytes = Vec::new();
    for salt in &salts {
        salt_bytes.extend_from_slice(&salt.to_le_bytes());
    }
    fs::write(&salts_path, salt_bytes).unwrap();

    let output = Command::new("java")
        .arg("-cp")
        .arg(&dir)
        .arg("io.nubit.takya.runtime.TakyaStringsCheck")
        .arg(&key_path)
        .arg(&payload_path)
        .arg(&expected_path)
        .arg(&salts_path)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "Java decrypt failed: stdout={stdout} stderr={stderr}"
    );
    assert!(stdout.contains("OK decrypted"));
}

// ADR-011: with signature binding on (dex mode), the raw key must no longer sit
// in the protected DEX — it is wrapped in the BIND table and recovered at
// runtime from the signing certificate. Without binding the key is stored as
// usual. Both artifacts must still verify.
#[test]
fn signature_binding_removes_the_raw_key_from_the_dex() {
    let Some(dex_path) = compile_stage2_dex() else {
        eprintln!("skipping stage2 integration: javac or d8 unavailable");
        return;
    };
    let original = fs::read(&dex_path).unwrap();
    let seed = b"integration-seed".to_vec();
    let master = derive_key(Some(&seed)).unwrap();

    let base = PassConfig {
        include_packages: vec!["takya.fixtures".into()],
        seed: Some(seed.clone()),
        min_length: 1,
        ..PassConfig::default()
    };

    // Unbound: the raw key is stored in the vault.
    let mut report = TakyaReport::new();
    let unbound = protect_dex(&original, "classes.dex", None, &base, &mut report).unwrap();
    verify_dex(&unbound).unwrap();
    assert!(
        unbound.windows(32).any(|w| w == master),
        "unbound vault should store the raw key"
    );

    // Bound: the key is wrapped, so the raw bytes must be absent.
    let mut report = TakyaReport::new();
    let bound_config = PassConfig {
        signature_binding: true,
        bind_certs: vec![[0x11u8; 32], [0x22u8; 32]],
        ..base.clone()
    };
    let bound = protect_dex(&original, "classes.dex", None, &bound_config, &mut report).unwrap();
    verify_dex(&bound).unwrap();
    assert!(
        !bound.windows(32).any(|w| w == master),
        "bound vault must not store the raw key"
    );
}

/// Compiled code, with enums, static initializers, try/catch and debug info: each class of the
/// payload names what it named in the app, and the payload has none of the runtime's strings.
#[test]
fn encrypted_classes_keep_what_they_name_and_leave_the_rest_behind() {
    let Some(dex_path) = compile_stage2_dex() else {
        eprintln!("skipping stage2 integration: javac or d8 unavailable");
        return;
    };
    let bytes = fs::read(&dex_path).unwrap();
    let original = parse_dex(&bytes).unwrap();
    let mut report = TakyaReport::new();
    let config = PassConfig {
        seed: Some(b"stage2-classes".to_vec()),
        string_encryption_enabled: false,
        class_encryption_enabled: true,
        class_encryption_packages: vec!["takya.fixtures".into()],
        ..PassConfig::default()
    };
    let protected = protect_dex(&bytes, "classes.dex", None, &config, &mut report).unwrap();
    verify_dex(&protected).unwrap();
    assert!(
        report.classes_encrypted >= 4,
        "{}",
        report.classes_encrypted
    );

    let master = derive_key(Some(b"stage2-classes")).unwrap();
    let plain = decrypt_class_payload(
        &class_payload_key(&master),
        &report.class_encryption_payload,
    )
    .unwrap();
    verify_dex(&plain).unwrap();
    let payload = parse_dex(&plain).unwrap();
    assert_eq!(payload.classes.len() as u64, report.classes_encrypted);
    for class in &payload.classes {
        let descriptor = payload.type_descriptor(class.class_idx).unwrap();
        assert_eq!(
            common::named_code(&payload, &descriptor),
            common::named_code(&original, &descriptor),
            "{descriptor}"
        );
    }
    let has = |dex: &takya_dex::DexFile, text: &str| {
        dex.strings.iter().any(|s| s.to_string_lossy() == text)
    };
    // A literal of TakyaStrings, which is in the same DEX and is not encrypted.
    assert!(has(&original, "takya-string-v2"));
    assert!(!has(&payload, "takya-string-v2"));
    assert!(
        plain.len() * 2 < bytes.len(),
        "payload {} bytes, app {} bytes",
        plain.len(),
        bytes.len()
    );
}

/// The fixture calls reflection. While its package is protected that is worth a warning; once
/// the package is out of scope its literals stay in clear text anyway and the report is silent.
#[test]
fn a_class_the_pass_leaves_alone_is_not_warned_about() {
    let Some(dex_path) = compile_stage2_dex() else {
        eprintln!("skipping stage2 integration: javac or d8 unavailable");
        return;
    };
    let bytes = fs::read(&dex_path).unwrap();
    let warnings = |include: &str| {
        let mut report = TakyaReport::new();
        let config = PassConfig {
            seed: Some(b"stage2-scope".to_vec()),
            include_packages: vec![include.into()],
            ..PassConfig::default()
        };
        protect_dex(&bytes, "classes.dex", None, &config, &mut report).unwrap();
        report
    };
    let inside = warnings("takya.fixtures");
    assert!(inside.warnings.iter().any(|w| w.category == "reflection"));
    let mut seen = inside.warnings.clone();
    seen.dedup();
    assert_eq!(
        seen.len(),
        inside.warnings.len(),
        "no warning twice in a row"
    );

    let outside = warnings("com.example.other");
    assert_eq!(outside.strings_encrypted, 0);
    assert!(outside.warnings.is_empty(), "{:?}", outside.warnings);
    assert_eq!(outside.strings_analyzed, inside.strings_analyzed);
}
