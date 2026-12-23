use std::collections::BTreeSet;

use crate::encoded::EncodedValue;
use crate::error::Result;
use crate::ir::{ACC_NATIVE, DexFile};
use crate::opcodes::{is_const_string, walk_instructions};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectReport {
    pub version: String,
    pub file_size: u32,
    pub strings: usize,
    pub types: usize,
    pub protos: usize,
    pub fields: usize,
    pub methods: usize,
    pub classes: usize,
    pub native_methods: Vec<String>,
    pub has_kotlin_metadata: bool,
    pub const_string_candidates: usize,
    pub compose_or_enum_markers: Vec<String>,
}

pub fn inspect_dex(dex: &DexFile) -> InspectReport {
    let mut native_methods = Vec::new();
    let mut has_kotlin_metadata = false;
    let mut const_string_candidates = 0usize;
    let mut compose_or_enum_markers = Vec::new();

    for (i, s) in dex.strings.iter().enumerate() {
        let text = s.to_string_lossy();
        if text == "Lkotlin/Metadata;" || text.contains("kotlin/Metadata") {
            has_kotlin_metadata = true;
        }
        if text.contains("Landroidx/compose")
            || text.contains("Composer")
            || text == "values"
            || text == "valueOf"
        {
            compose_or_enum_markers.push(format!("string[{i}]={text}"));
        }
    }

    for class in &dex.classes {
        if let Some(dir) = &class.annotations {
            for item in &dir.class_annotations {
                if dex
                    .type_descriptor(item.annotation.type_idx)
                    .is_some_and(|d| d == "Lkotlin/Metadata;")
                {
                    has_kotlin_metadata = true;
                }
            }
        }
        let Some(data) = &class.class_data else {
            continue;
        };
        for method in data
            .direct_methods
            .iter()
            .chain(data.virtual_methods.iter())
        {
            if method.access_flags & ACC_NATIVE != 0 {
                if let Some(id) = dex.methods.get(method.method_idx as usize) {
                    let class_name = dex
                        .type_descriptor(u32::from(id.class_idx))
                        .unwrap_or_else(|| "?".into());
                    let name = dex.string_lossy(id.name_idx).unwrap_or_else(|| "?".into());
                    native_methods.push(format!("{class_name}->{name}"));
                }
            }
            if let Some(code) = &method.code {
                if let Ok(insns) = walk_instructions(&code.insns) {
                    const_string_candidates += insns
                        .iter()
                        .filter(|insn| is_const_string(insn.opcode))
                        .count();
                }
            }
        }
    }

    InspectReport {
        version: dex.version.as_str().to_string(),
        file_size: dex.header.file_size,
        strings: dex.strings.len(),
        types: dex.types.len(),
        protos: dex.protos.len(),
        fields: dex.fields.len(),
        methods: dex.methods.len(),
        classes: dex.classes.len(),
        native_methods,
        has_kotlin_metadata,
        const_string_candidates,
        compose_or_enum_markers,
    }
}

/// String values the code can actually hold: `const-string` operands and static field values.
///
/// The string pool also contains class, method and field names, so it says nothing about which
/// names are looked up at runtime (`Resources.getIdentifier`, reflection).
pub fn string_literals(dex: &DexFile) -> Result<BTreeSet<String>> {
    let mut indices = BTreeSet::new();
    for class in &dex.classes {
        for value in class.static_values.iter().flatten() {
            collect_encoded_strings(value, &mut indices);
        }
        let Some(data) = &class.class_data else {
            continue;
        };
        for method in data.direct_methods.iter().chain(&data.virtual_methods) {
            let Some(code) = &method.code else { continue };
            for insn in walk_instructions(&code.insns)? {
                if is_const_string(insn.opcode) {
                    indices.extend(insn.index);
                }
            }
        }
    }
    Ok(indices
        .into_iter()
        .filter_map(|idx| dex.string_lossy(idx))
        .collect())
}

fn collect_encoded_strings(value: &EncodedValue, indices: &mut BTreeSet<u32>) {
    match value {
        EncodedValue::String(idx) => {
            indices.insert(*idx);
        }
        EncodedValue::Array(values) => {
            for value in values {
                collect_encoded_strings(value, indices);
            }
        }
        _ => {}
    }
}
