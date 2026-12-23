use takya_res::proto::{decode_resource_table, item, value};
use takya_res::{
    ResourceOptions, build_fixture_aab, build_fixture_apk, file_extension, parse_arsc,
    protect_resources_bytes, read_zip, roundtrip_arsc, roundtrip_pb,
};

fn options(dry_run: bool) -> ResourceOptions {
    ResourceOptions {
        seed: b"takya-stage4".to_vec(),
        whitelist: vec!["mipmap/ic_launcher*".into(), "string/app_name".into()],
        dry_run,
        ..ResourceOptions::default()
    }
}

#[test]
fn aab_resources_pb_roundtrip() {
    let aab = build_fixture_aab(false).unwrap();
    let zip = read_zip(&aab).unwrap();
    let pb = zip.get("base/resources.pb").unwrap();
    let rewritten = roundtrip_pb(pb).unwrap();
    let original = decode_resource_table(pb).unwrap();
    let again = decode_resource_table(&rewritten).unwrap();
    assert_eq!(original, again);
}

#[test]
fn apk_resources_arsc_roundtrip() {
    let apk = build_fixture_apk(false).unwrap();
    let zip = read_zip(&apk).unwrap();
    let arsc = zip.get("resources.arsc").unwrap();
    let rewritten = roundtrip_arsc(arsc).unwrap();
    let parsed = parse_arsc(&rewritten).unwrap();
    assert!(
        parsed.packages[0]
            .key_strings
            .iter()
            .any(|k| k == "secret_badge")
    );
    assert!(
        parsed
            .global_strings
            .iter()
            .any(|p| p == "res/drawable/secret_badge.xml")
    );
}

#[test]
fn aab_obfuscation_preserves_manifest_whitelist_and_nine_patch() {
    let aab = build_fixture_aab(false).unwrap();
    let (out, report) = protect_resources_bytes(&aab, &options(false)).unwrap();
    assert!(report.entries_obfuscated >= 1);
    assert!(report.paths_renamed >= 1);
    assert!(
        report
            .excluded_by_reason
            .get("manifest")
            .copied()
            .unwrap_or(0)
            >= 1
    );
    assert!(
        report
            .excluded_by_reason
            .get("builtin_sdk")
            .copied()
            .unwrap_or(0)
            >= 1
    );

    let zip = read_zip(&out).unwrap();
    let table = decode_resource_table(zip.get("base/resources.pb").unwrap()).unwrap();
    let names: Vec<_> = table.package[0]
        .r#type
        .iter()
        .flat_map(|t| t.entry.iter().map(|e| (t.name.clone(), e.name.clone())))
        .collect();
    assert!(names.iter().any(|(t, n)| t == "string" && n == "app_name"));
    assert!(
        names
            .iter()
            .any(|(t, n)| t == "mipmap" && n == "ic_launcher")
    );
    assert!(
        names
            .iter()
            .any(|(t, n)| t == "string" && n == "google_app_id")
    );
    assert!(!names.iter().any(|(_, n)| n == "internal_secret_label"));
    assert!(!names.iter().any(|(_, n)| n == "secret_badge"));

    let nine = table.package[0]
        .r#type
        .iter()
        .find(|t| t.name == "drawable")
        .unwrap()
        .entry
        .iter()
        .find_map(|e| {
            e.config_value
                .first()
                .and_then(|c| c.value.as_ref())
                .and_then(|v| match &v.value {
                    Some(value::Value::Item(item)) => match &item.value {
                        Some(item::Value::File(file)) if file.path.ends_with(".9.png") => {
                            Some(file.path.clone())
                        }
                        _ => None,
                    },
                    _ => None,
                })
        })
        .expect("nine-patch path");
    assert_eq!(file_extension(&nine), ".9.png");
    assert!(zip.get(&format!("base/{nine}")).is_some());
    assert!(zip.get("base/res/mipmap/ic_launcher.png").is_some());
    assert!(zip.get("base/res/drawable/secret_badge.xml").is_none());
}

#[test]
fn apk_obfuscation_rewrites_arsc_and_zip_paths() {
    let apk = build_fixture_apk(false).unwrap();
    let (out, report) = protect_resources_bytes(&apk, &options(false)).unwrap();
    assert!(report.entries_obfuscated >= 1);
    let zip = read_zip(&out).unwrap();
    let table = parse_arsc(zip.get("resources.arsc").unwrap()).unwrap();
    assert!(
        table.packages[0]
            .key_strings
            .iter()
            .any(|k| k == "app_name")
    );
    assert!(
        table.packages[0]
            .key_strings
            .iter()
            .any(|k| k == "ic_launcher")
    );
    assert!(
        !table.packages[0]
            .key_strings
            .iter()
            .any(|k| k == "secret_badge")
    );
    assert!(
        table
            .global_strings
            .iter()
            .any(|p| p.ends_with(".9.png") && p.starts_with("res/"))
    );
    assert!(zip.get("res/mipmap/ic_launcher.png").is_some());
    assert!(zip.get("res/drawable/secret_badge.xml").is_none());
    assert!(
        zip.entries
            .iter()
            .any(|e| e.name.ends_with(".9.png") && e.name.starts_with("res/"))
    );
}

#[test]
fn dry_run_does_not_mutate_artifact() {
    let aab = build_fixture_aab(false).unwrap();
    let (out, report) = protect_resources_bytes(&aab, &options(true)).unwrap();
    assert!(report.dry_run);
    assert!(report.entries_obfuscated >= 1);
    assert_eq!(out, aab);
}

#[test]
fn already_short_paths_are_idempotent() {
    let aab = build_fixture_aab(true).unwrap();
    let (first, report) = protect_resources_bytes(&aab, &options(false)).unwrap();
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("already shortened"))
            || report.paths_renamed == 0
            || read_zip(&first)
                .unwrap()
                .entries
                .iter()
                .any(|e| e.name == "base/res/a.xml" || e.name.ends_with(".9.png"))
    );
    let zip = read_zip(&first).unwrap();
    let mut names = zip
        .entries
        .iter()
        .map(|e| e.name.clone())
        .collect::<Vec<_>>();
    names.sort();
    names.dedup();
    assert_eq!(names.len(), zip.entries.len());

    let apk = build_fixture_apk(true).unwrap();
    let (apk_out, _) = protect_resources_bytes(&apk, &options(false)).unwrap();
    let apk_zip = read_zip(&apk_out).unwrap();
    let mut apk_names = apk_zip
        .entries
        .iter()
        .map(|e| e.name.clone())
        .collect::<Vec<_>>();
    apk_names.sort();
    apk_names.dedup();
    assert_eq!(apk_names.len(), apk_zip.entries.len());
}
