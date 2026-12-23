//! Resource inventory, keep decisions and deterministic rename plan.

use std::collections::{BTreeMap, BTreeSet};

use crate::names::{is_already_short_path, obfuscated_entry_name, obfuscated_file_path};
use crate::whitelist::{
    REASON_MANIFEST, REASON_NAMED_IN_CODE, REASON_PUBLIC, REASON_SHORT_PATH, REASON_USER,
    builtin_reason, user_matches,
};

/// One resource entry discovered in an APK or AAB.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceEntry {
    pub package: String,
    pub type_name: String,
    pub name: String,
    pub resource_id: u32,
    pub public: bool,
    pub paths: Vec<String>,
}

/// Why an entry was kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exclusion {
    pub resource: String,
    pub reason: String,
}

/// Planned rename of one entry and its files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedRename {
    pub package: String,
    pub type_name: String,
    pub original_name: String,
    pub new_name: String,
    pub path_map: BTreeMap<String, String>,
}

/// Full obfuscation plan.
#[derive(Debug, Clone, Default)]
pub struct ObfuscationPlan {
    pub analyzed: u64,
    pub renames: Vec<PlannedRename>,
    pub exclusions: Vec<Exclusion>,
    pub warnings: Vec<String>,
    pub path_map: BTreeMap<String, String>,
    pub name_map: BTreeMap<(String, String, String), String>,
}

/// Options controlling resource obfuscation.
#[derive(Debug, Clone)]
pub struct ResourceOptions {
    pub seed: Vec<u8>,
    pub whitelist: Vec<String>,
    /// String literals of the app's code. A resource whose name is one of them may be looked up
    /// with `Resources.getIdentifier` (Firebase and Play services do), so it keeps its name.
    pub code_literals: BTreeSet<String>,
    pub dry_run: bool,
}

impl Default for ResourceOptions {
    fn default() -> Self {
        Self {
            seed: b"takya-res".to_vec(),
            whitelist: Vec::new(),
            code_literals: BTreeSet::new(),
            dry_run: false,
        }
    }
}

/// Manifest-derived keep set.
#[derive(Debug, Clone, Default)]
pub struct ManifestKeeps {
    pub typed_names: BTreeSet<(String, String)>,
    pub ids: BTreeSet<u32>,
}

impl ManifestKeeps {
    pub fn keep_name(&mut self, type_name: impl Into<String>, name: impl Into<String>) {
        self.typed_names.insert((type_name.into(), name.into()));
    }

    pub fn keep_id(&mut self, id: u32) {
        if id != 0 {
            self.ids.insert(id);
        }
    }
}

/// Build a deterministic plan from the inventory and keep rules.
pub fn build_plan(
    entries: &[ResourceEntry],
    manifest: &ManifestKeeps,
    options: &ResourceOptions,
) -> ObfuscationPlan {
    let mut plan = ObfuscationPlan {
        analyzed: entries.len() as u64,
        ..ObfuscationPlan::default()
    };
    let mut used_names: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    let mut used_paths: Vec<String> = entries
        .iter()
        .flat_map(|e| e.paths.iter().cloned())
        .collect();

    for entry in entries {
        let key = format!("{}/{}", entry.type_name, entry.name);
        if let Some(reason) = keep_reason(entry, manifest, options) {
            plan.exclusions.push(Exclusion {
                resource: key,
                reason: reason.into(),
            });
            continue;
        }

        let names = used_names
            .entry((entry.package.clone(), entry.type_name.clone()))
            .or_default();
        let new_name = obfuscated_entry_name(&options.seed, &entry.type_name, &entry.name, names);
        let mut path_map = BTreeMap::new();
        for path in &entry.paths {
            if is_already_short_path(path) {
                plan.warnings.push(format!(
                    "{key}: path {path} already shortened; keeping original path"
                ));
                continue;
            }
            let new_path = obfuscated_file_path(&options.seed, path, &mut used_paths);
            path_map.insert(path.clone(), new_path.clone());
            plan.path_map.insert(path.clone(), new_path);
        }
        plan.name_map.insert(
            (
                entry.package.clone(),
                entry.type_name.clone(),
                entry.name.clone(),
            ),
            new_name.clone(),
        );
        plan.renames.push(PlannedRename {
            package: entry.package.clone(),
            type_name: entry.type_name.clone(),
            original_name: entry.name.clone(),
            new_name,
            path_map,
        });
    }
    plan
}

fn keep_reason(
    entry: &ResourceEntry,
    manifest: &ManifestKeeps,
    options: &ResourceOptions,
) -> Option<&'static str> {
    if manifest.ids.contains(&entry.resource_id)
        || manifest
            .typed_names
            .contains(&(entry.type_name.clone(), entry.name.clone()))
    {
        return Some(REASON_MANIFEST);
    }
    if let Some(reason) = builtin_reason(&entry.type_name, &entry.name) {
        return Some(reason);
    }
    let path = entry.paths.first().map(String::as_str);
    if user_matches(&options.whitelist, &entry.type_name, &entry.name, path) {
        return Some(REASON_USER);
    }
    if is_named_in_code(entry, &options.code_literals) {
        return Some(REASON_NAMED_IN_CODE);
    }
    if entry.public && (entry.type_name == "style" || entry.type_name == "attr") {
        return Some(REASON_PUBLIC);
    }
    let _ = REASON_SHORT_PATH;
    None
}

/// `getIdentifier` accepts `name`, `type/name` and `package:type/name`.
fn is_named_in_code(entry: &ResourceEntry, literals: &BTreeSet<String>) -> bool {
    let typed = format!("{}/{}", entry.type_name, entry.name);
    literals.contains(&entry.name)
        || literals.contains(&typed)
        || literals.contains(&format!("{}:{typed}", entry.package))
}

/// Count exclusions grouped by reason.
pub fn exclusions_by_reason(plan: &ObfuscationPlan) -> BTreeMap<String, u64> {
    let mut map = BTreeMap::new();
    for exclusion in &plan.exclusions {
        *map.entry(exclusion.reason.clone()).or_insert(0) += 1;
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resources_named_in_code_keep_their_name() {
        let entry = |name: &str| ResourceEntry {
            package: "com.example".into(),
            type_name: "string".into(),
            name: name.into(),
            resource_id: 0,
            public: false,
            paths: vec![],
        };
        let options = ResourceOptions {
            code_literals: ["plain", "string/typed", "com.example:string/full"]
                .map(String::from)
                .into(),
            ..ResourceOptions::default()
        };
        let plan = build_plan(
            &["plain", "typed", "full", "unused"].map(entry),
            &ManifestKeeps::default(),
            &options,
        );
        assert_eq!(plan.exclusions.len(), 3);
        assert_eq!(plan.renames.len(), 1);
        assert_eq!(plan.renames[0].original_name, "unused");
    }
}
