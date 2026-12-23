//! AAB `resources.pb` inspection and rewrite.

use crate::error::Result;
use crate::plan::{ManifestKeeps, ResourceEntry};
use crate::proto::{
    Item, ResourceTable, XmlNode, decode_resource_table, decode_xml_node, encode_resource_table,
    item, value, xml_node,
};
use crate::whitelist::parse_resource_ref;

/// Decode `resources.pb` and list entries plus file paths.
pub fn inventory_pb(bytes: &[u8]) -> Result<(ResourceTable, Vec<ResourceEntry>)> {
    let table = decode_resource_table(bytes)?;
    let entries = inventory_from_table(&table);
    Ok((table, entries))
}

/// Build an inventory from a decoded table.
pub fn inventory_from_table(table: &ResourceTable) -> Vec<ResourceEntry> {
    let mut entries = Vec::new();
    for package in &table.package {
        let package_id = package.package_id.map(|p| p.id).unwrap_or(0x7f);
        for ty in &package.r#type {
            let type_id = ty.type_id.map(|t| t.id).unwrap_or(0);
            for entry in &ty.entry {
                let entry_id = entry.entry_id.map(|e| e.id).unwrap_or(0);
                let resource_id = (package_id << 24) | (type_id << 16) | entry_id;
                let public = entry
                    .visibility
                    .as_ref()
                    .is_some_and(|v| v.level == crate::proto::visibility::Level::Public as i32);
                let mut paths = Vec::new();
                for config in entry
                    .config_value
                    .iter()
                    .chain(entry.flag_disabled_config_value.iter())
                {
                    collect_file_paths(config.value.as_ref(), &mut paths);
                }
                entries.push(ResourceEntry {
                    package: package.package_name.clone(),
                    type_name: ty.name.clone(),
                    name: entry.name.clone(),
                    resource_id,
                    public: public || entry.overlayable_item.is_some(),
                    paths,
                });
            }
        }
    }
    entries
}

fn collect_file_paths(value: Option<&crate::proto::Value>, paths: &mut Vec<String>) {
    let Some(value) = value else {
        return;
    };
    match &value.value {
        Some(value::Value::Item(item)) => collect_item_path(item, paths),
        Some(value::Value::CompoundValue(compound)) => {
            if let Some(crate::proto::compound_value::Value::Array(array)) = &compound.value {
                for element in &array.element {
                    if let Some(item) = &element.item {
                        collect_item_path(item, paths);
                    }
                }
            }
        }
        None => {}
    }
}

fn collect_item_path(item: &Item, paths: &mut Vec<String>) {
    if let Some(item::Value::File(file)) = &item.value
        && !file.path.is_empty()
        && !paths.iter().any(|p| p == &file.path)
    {
        paths.push(file.path.clone());
    }
}

/// Collect keeps from a proto `AndroidManifest.xml`.
pub fn collect_proto_manifest_keeps(bytes: &[u8]) -> Result<ManifestKeeps> {
    let node = decode_xml_node(bytes)?;
    let mut keeps = ManifestKeeps::default();
    walk_xml(&node, &mut keeps);
    Ok(keeps)
}

fn walk_xml(node: &XmlNode, keeps: &mut ManifestKeeps) {
    let Some(xml_node::Node::Element(element)) = &node.node else {
        return;
    };
    for attr in &element.attribute {
        if let Some((ty, name)) = parse_resource_ref(&attr.value) {
            keeps.keep_name(ty, name);
        }
        if let Some(item) = &attr.compiled_item
            && let Some(item::Value::Ref(reference)) = &item.value
        {
            keeps.keep_id(reference.id);
            if let Some((ty, name)) = parse_resource_ref(&reference.name) {
                keeps.keep_name(ty, name);
            } else if let Some((_, rest)) = reference.name.split_once('/') {
                let ty = reference
                    .name
                    .trim_start_matches('@')
                    .split('/')
                    .next()
                    .unwrap_or("")
                    .rsplit(':')
                    .next()
                    .unwrap_or("");
                if !ty.is_empty() {
                    keeps.keep_name(ty, rest);
                }
            }
        }
    }
    for child in &element.child {
        walk_xml(child, keeps);
    }
}

/// Apply the rename plan to a decoded table.
pub fn apply_table_plan(
    table: &mut ResourceTable,
    name_map: &std::collections::BTreeMap<(String, String, String), String>,
    path_map: &std::collections::BTreeMap<String, String>,
) {
    for package in &mut table.package {
        for ty in &mut package.r#type {
            for entry in &mut ty.entry {
                if let Some(new_name) = name_map.get(&(
                    package.package_name.clone(),
                    ty.name.clone(),
                    entry.name.clone(),
                )) {
                    entry.name = new_name.clone();
                }
                for config in entry
                    .config_value
                    .iter_mut()
                    .chain(entry.flag_disabled_config_value.iter_mut())
                {
                    rewrite_value_paths(config.value.as_mut(), path_map);
                }
            }
        }
    }
}

fn rewrite_value_paths(
    value: Option<&mut crate::proto::Value>,
    path_map: &std::collections::BTreeMap<String, String>,
) {
    let Some(value) = value else {
        return;
    };
    match &mut value.value {
        Some(value::Value::Item(item)) => rewrite_item_path(item, path_map),
        Some(value::Value::CompoundValue(compound)) => {
            if let Some(crate::proto::compound_value::Value::Array(array)) = &mut compound.value {
                for element in &mut array.element {
                    if let Some(item) = &mut element.item {
                        rewrite_item_path(item, path_map);
                    }
                }
            }
        }
        None => {}
    }
}

fn rewrite_item_path(item: &mut Item, path_map: &std::collections::BTreeMap<String, String>) {
    if let Some(item::Value::File(file)) = &mut item.value
        && let Some(new_path) = path_map.get(&file.path)
    {
        file.path = new_path.clone();
    }
}

/// Encode a rewritten table.
pub fn encode_table(table: &ResourceTable) -> Result<Vec<u8>> {
    encode_resource_table(table)
}

/// Round-trip `resources.pb` without changes.
pub fn roundtrip_pb(bytes: &[u8]) -> Result<Vec<u8>> {
    let table = decode_resource_table(bytes)?;
    encode_resource_table(&table)
}
