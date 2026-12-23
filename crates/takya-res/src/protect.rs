//! High-level APK / AAB resource protection.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::aab::{apply_table_plan, collect_proto_manifest_keeps, encode_table, inventory_pb};
use crate::arsc::{inventory, overlayable_ids, parse_arsc, rewrite_arsc};
use crate::axml::collect_axml_keeps;
use crate::error::{ResError, Result};
use crate::plan::{
    ManifestKeeps, ObfuscationPlan, ResourceOptions, build_plan, exclusions_by_reason,
};
use crate::ziprw::{read_zip, rename_entries, write_zip};

/// Summary written into `takya-report.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResourceReport {
    pub format: String,
    pub dry_run: bool,
    pub analyzed: u64,
    pub entries_obfuscated: u64,
    pub paths_renamed: u64,
    pub excluded: u64,
    pub excluded_by_reason: BTreeMap<String, u64>,
    pub warnings: Vec<String>,
}

/// Protect resources inside an APK or AAB file.
pub fn protect_resources_file(
    input: &Path,
    output: &Path,
    options: &ResourceOptions,
) -> Result<ResourceReport> {
    let bytes = fs::read(input)?;
    let (out, report) = protect_resources_bytes(&bytes, options)?;
    if !options.dry_run {
        if let Some(parent) = output.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(output, out)?;
    } else if input != output {
        if let Some(parent) = output.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(output, bytes)?;
    }
    Ok(report)
}

/// Protect resources from an in-memory APK or AAB.
pub fn protect_resources_bytes(
    bytes: &[u8],
    options: &ResourceOptions,
) -> Result<(Vec<u8>, ResourceReport)> {
    let zip = read_zip(bytes)?;
    if zip.get("resources.arsc").is_some() {
        protect_apk(bytes, options)
    } else if zip.get("base/resources.pb").is_some()
        || zip
            .entries
            .iter()
            .any(|e| e.name.ends_with("/resources.pb") || e.name == "resources.pb")
    {
        protect_aab(bytes, options)
    } else {
        Err(ResError::msg(
            "archive has neither resources.arsc nor resources.pb",
        ))
    }
}

fn protect_apk(bytes: &[u8], options: &ResourceOptions) -> Result<(Vec<u8>, ResourceReport)> {
    let mut zip = read_zip(bytes)?;
    let arsc_bytes = zip
        .get("resources.arsc")
        .ok_or_else(|| ResError::msg("APK missing resources.arsc"))?
        .to_vec();
    let mut table = parse_arsc(&arsc_bytes)?;
    let entries = inventory(&table)?;
    let mut manifest = ManifestKeeps::default();
    if let Some(axml) = zip.get("AndroidManifest.xml") {
        match collect_axml_keeps(axml) {
            Ok(keeps) => manifest = keeps,
            Err(err) => {
                // Keep going with an empty manifest set but record the warning later.
                let mut plan_warn = format!("AndroidManifest.xml parse failed: {err}");
                let _ = &mut plan_warn;
            }
        }
        if let Ok(keeps) = collect_axml_keeps(axml) {
            manifest = keeps;
        }
    }
    resolve_manifest_ids(&entries, &mut manifest);
    for id in overlayable_ids(&table) {
        manifest.keep_id(id);
    }
    let plan = build_plan(&entries, &manifest, options);
    let mut report = report_from_plan("apk", options.dry_run, &plan);
    if zip.get("AndroidManifest.xml").is_some()
        && collect_axml_keeps(zip.get("AndroidManifest.xml").unwrap()).is_err()
    {
        report.warnings.push(
            "could not parse binary AndroidManifest.xml; manifest keeps may be incomplete".into(),
        );
    }
    if options.dry_run {
        return Ok((bytes.to_vec(), report));
    }
    let new_arsc = rewrite_arsc(&mut table, &plan.name_map, &plan.path_map)?;
    if let Some(slot) = zip.get_mut("resources.arsc") {
        *slot = new_arsc;
    }
    let zip_renames = apk_zip_renames(&plan.path_map);
    rename_entries(&mut zip, &zip_renames)?;
    Ok((write_zip(&zip)?, report))
}

fn protect_aab(bytes: &[u8], options: &ResourceOptions) -> Result<(Vec<u8>, ResourceReport)> {
    let mut zip = read_zip(bytes)?;
    let modules: Vec<String> = zip
        .entries
        .iter()
        .filter_map(|e| {
            e.name
                .strip_suffix("resources.pb")
                .map(|prefix| prefix.to_string())
        })
        .collect();
    if modules.is_empty() {
        return Err(ResError::msg("AAB missing resources.pb"));
    }

    let mut all_entries = Vec::new();
    let mut tables = Vec::new();
    for prefix in &modules {
        let name = format!("{prefix}resources.pb");
        let data = zip
            .get(&name)
            .ok_or_else(|| ResError::msg(format!("missing {name}")))?
            .to_vec();
        let (table, entries) = inventory_pb(&data)?;
        all_entries.extend(entries);
        tables.push((name, table));
    }

    let mut manifest = ManifestKeeps::default();
    if let Some(xml) = zip.get("base/manifest/AndroidManifest.xml") {
        match collect_proto_manifest_keeps(xml) {
            Ok(keeps) => manifest = keeps,
            Err(err) => {
                let _ = err;
            }
        }
    }
    resolve_manifest_ids(&all_entries, &mut manifest);
    let plan = build_plan(&all_entries, &manifest, options);
    let mut report = report_from_plan("aab", options.dry_run, &plan);
    if zip.get("base/manifest/AndroidManifest.xml").is_some()
        && collect_proto_manifest_keeps(zip.get("base/manifest/AndroidManifest.xml").unwrap())
            .is_err()
    {
        report.warnings.push(
            "could not parse proto AndroidManifest.xml; manifest keeps may be incomplete".into(),
        );
    }
    if options.dry_run {
        return Ok((bytes.to_vec(), report));
    }

    for (name, mut table) in tables {
        apply_table_plan(&mut table, &plan.name_map, &plan.path_map);
        let encoded = encode_table(&table)?;
        if let Some(slot) = zip.get_mut(&name) {
            *slot = encoded;
        }
    }
    let zip_renames = aab_zip_renames(&zip, &plan.path_map);
    rename_entries(&mut zip, &zip_renames)?;
    Ok((write_zip(&zip)?, report))
}

fn resolve_manifest_ids(entries: &[crate::plan::ResourceEntry], manifest: &mut ManifestKeeps) {
    for entry in entries {
        if manifest.ids.contains(&entry.resource_id) {
            manifest.keep_name(entry.type_name.clone(), entry.name.clone());
        }
    }
}

fn apk_zip_renames(path_map: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    path_map
        .iter()
        .map(|(from, to)| (from.clone(), to.clone()))
        .collect()
}

fn aab_zip_renames(
    zip: &crate::ziprw::ZipContents,
    path_map: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut rename = BTreeMap::new();
    for entry in &zip.entries {
        for (from, to) in path_map {
            if entry.name.ends_with(from) {
                let prefix = &entry.name[..entry.name.len() - from.len()];
                if prefix.is_empty() || prefix.ends_with('/') {
                    rename.insert(entry.name.clone(), format!("{prefix}{to}"));
                }
            }
        }
    }
    rename
}

fn report_from_plan(format: &str, dry_run: bool, plan: &ObfuscationPlan) -> ResourceReport {
    ResourceReport {
        format: format.into(),
        dry_run,
        analyzed: plan.analyzed,
        entries_obfuscated: plan.renames.len() as u64,
        paths_renamed: plan.path_map.len() as u64,
        excluded: plan.exclusions.len() as u64,
        excluded_by_reason: exclusions_by_reason(plan),
        warnings: plan.warnings.clone(),
    }
}

/// Inspect resource names and paths without rewriting.
pub fn inspect_resources_bytes(bytes: &[u8]) -> Result<Vec<crate::plan::ResourceEntry>> {
    let zip = read_zip(bytes)?;
    if let Some(arsc) = zip.get("resources.arsc") {
        let table = parse_arsc(arsc)?;
        inventory(&table)
    } else if let Some(pb) = zip.get("base/resources.pb") {
        let (_, entries) = inventory_pb(pb)?;
        Ok(entries)
    } else {
        Err(ResError::msg("no resource table found"))
    }
}
