use std::collections::HashSet;

use crate::encoded::{
    EncodedValue, remap_annotations_directory, remap_debug_info, remap_encoded_value,
};
use crate::error::{DexError, Result};
use crate::ir::{DexFile, FieldId, MethodId, ProtoId};
use crate::mutf8::DexString;
use crate::opcodes::{
    IndexKind, is_const_string, opcode_info, remap_instruction_indices, walk_instructions,
};
use crate::reader::NO_INDEX;

impl DexFile {
    /// Intern a string, returning its current (pre-canonicalization) index.
    pub fn intern_string(&mut self, text: &str) -> u32 {
        let candidate = DexString::from_utf8(text);
        if let Some(idx) = self
            .strings
            .iter()
            .position(|s| s.mutf8 == candidate.mutf8 && s.utf16_size == candidate.utf16_size)
        {
            return idx as u32;
        }
        self.strings.push(candidate);
        (self.strings.len() - 1) as u32
    }

    /// Insert a new string into the pool. The writer reorders `string_ids` and remaps references.
    pub fn insert_string(&mut self, text: &str) -> u32 {
        self.intern_string(text)
    }

    /// Intern a type descriptor, returning its `type_ids` index.
    pub fn intern_type(&mut self, descriptor: &str) -> u32 {
        let string_idx = self.intern_string(descriptor);
        if let Some(idx) = self.types.iter().position(|&s| s == string_idx) {
            return idx as u32;
        }
        self.types.push(string_idx);
        (self.types.len() - 1) as u32
    }

    /// Intern a prototype. `shorty` is derived from the return and parameter descriptors.
    pub fn intern_proto(&mut self, return_desc: &str, params: &[&str]) -> u16 {
        let return_type_idx = self.intern_type(return_desc);
        let parameters: Vec<u16> = params.iter().map(|p| self.intern_type(p) as u16).collect();
        if let Some(idx) = self
            .protos
            .iter()
            .position(|p| p.return_type_idx == return_type_idx && p.parameters == parameters)
        {
            return idx as u16;
        }
        let mut shorty = String::new();
        shorty.push(shorty_char(return_desc));
        for p in params {
            shorty.push(shorty_char(p));
        }
        let shorty_idx = self.intern_string(&shorty);
        self.protos.push(ProtoId {
            shorty_idx,
            return_type_idx,
            parameters,
        });
        (self.protos.len() - 1) as u16
    }

    /// Intern a field identifier.
    pub fn intern_field(&mut self, class_desc: &str, name: &str, type_desc: &str) -> u32 {
        let class_idx = self.intern_type(class_desc) as u16;
        let type_idx = self.intern_type(type_desc) as u16;
        let name_idx = self.intern_string(name);
        if let Some(idx) = self.fields.iter().position(|f| {
            f.class_idx == class_idx && f.type_idx == type_idx && f.name_idx == name_idx
        }) {
            return idx as u32;
        }
        self.fields.push(FieldId {
            class_idx,
            type_idx,
            name_idx,
        });
        (self.fields.len() - 1) as u32
    }

    /// Intern a method identifier.
    pub fn intern_method(
        &mut self,
        class_desc: &str,
        name: &str,
        return_desc: &str,
        params: &[&str],
    ) -> u32 {
        let class_idx = self.intern_type(class_desc) as u16;
        let proto_idx = self.intern_proto(return_desc, params);
        let name_idx = self.intern_string(name);
        if let Some(idx) = self.methods.iter().position(|m| {
            m.class_idx == class_idx && m.proto_idx == proto_idx && m.name_idx == name_idx
        }) {
            return idx as u32;
        }
        self.methods.push(MethodId {
            class_idx,
            proto_idx,
            name_idx,
        });
        (self.methods.len() - 1) as u32
    }

    /// Replace every `const-string` / `const-string/jumbo` whose literal equals `from`.
    /// Returns the number of rewritten instructions.
    pub fn replace_const_string(&mut self, from: &str, to: &str) -> Result<usize> {
        let from_s = DexString::from_utf8(from);
        let Some(old_idx) = self.strings.iter().position(|s| s.mutf8 == from_s.mutf8) else {
            return Ok(0);
        };
        let new_idx = self.intern_string(to);
        if new_idx > 0xffff {
            return Err(DexError::Mutation(
                "const-string replacement requires jumbo promotion beyond stage-1 limits".into(),
            ));
        }
        let mut rewritten = 0usize;
        for class in &mut self.classes {
            let Some(data) = &mut class.class_data else {
                continue;
            };
            for method in data
                .direct_methods
                .iter_mut()
                .chain(data.virtual_methods.iter_mut())
            {
                let Some(code) = &mut method.code else {
                    continue;
                };
                let decoded = walk_instructions(&code.insns)?;
                for insn in decoded {
                    if !is_const_string(insn.opcode) {
                        continue;
                    }
                    if insn.index == Some(old_idx as u32) {
                        let pc = insn.pc as usize;
                        if insn.opcode == 0x1a {
                            code.insns[pc + 1] = new_idx as u16;
                        } else {
                            code.insns[pc + 1] = (new_idx & 0xffff) as u16;
                            code.insns[pc + 2] = (new_idx >> 16) as u16;
                        }
                        rewritten += 1;
                    }
                }
            }
        }
        Ok(rewritten)
    }

    /// Drop `string_ids` entries that are no longer referenced and remap remaining indices.
    pub fn gc_unused_strings(&mut self) -> Result<usize> {
        let used = collect_used_strings(self)?;
        let before = self.strings.len();
        let mut map = vec![u32::MAX; before];
        let mut kept = Vec::new();
        for (old, string) in self.strings.iter().enumerate() {
            if used.contains(&(old as u32)) {
                map[old] = kept.len() as u32;
                kept.push(string.clone());
            }
        }
        if kept.len() == before {
            return Ok(0);
        }
        remap_all_string_refs(self, &map)?;
        self.strings = kept;
        Ok(before - self.strings.len())
    }

    /// Whether `method_ids` already has a method with this class and name.
    pub fn has_method(&self, class: &str, name: &str) -> bool {
        self.methods.iter().any(|m| {
            self.type_descriptor(u32::from(m.class_idx)).as_deref() == Some(class)
                && self.string_lossy(m.name_idx).as_deref() == Some(name)
        })
    }

    /// Find a class definition by descriptor, if present.
    pub fn class_by_descriptor(&self, descriptor: &str) -> Option<usize> {
        self.classes.iter().position(|c| {
            self.type_descriptor(c.class_idx)
                .is_some_and(|d| d == descriptor)
        })
    }
}

fn shorty_char(desc: &str) -> char {
    match desc.as_bytes().first().copied() {
        Some(b'V') => 'V',
        Some(b'Z') => 'Z',
        Some(b'B') => 'B',
        Some(b'S') => 'S',
        Some(b'C') => 'C',
        Some(b'I') => 'I',
        Some(b'J') => 'J',
        Some(b'F') => 'F',
        Some(b'D') => 'D',
        _ => 'L',
    }
}

fn collect_used_strings(dex: &DexFile) -> Result<HashSet<u32>> {
    let mut used = HashSet::new();
    for &s in &dex.types {
        used.insert(s);
    }
    for proto in &dex.protos {
        used.insert(proto.shorty_idx);
    }
    for field in &dex.fields {
        used.insert(field.name_idx);
    }
    for method in &dex.methods {
        used.insert(method.name_idx);
    }
    for class in &dex.classes {
        if class.source_file_idx != NO_INDEX {
            used.insert(class.source_file_idx);
        }
        if let Some(dir) = &class.annotations {
            collect_annotation_dir_strings(dir, &mut used);
        }
        if let Some(values) = &class.static_values {
            for v in values {
                collect_encoded_strings(v, &mut used);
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
            let Some(code) = &method.code else {
                continue;
            };
            let decoded = walk_instructions(&code.insns)?;
            for insn in decoded {
                if opcode_info(insn.opcode).index == IndexKind::String {
                    if let Some(idx) = insn.index {
                        used.insert(idx);
                    }
                }
            }
            if let Some(debug) = &code.debug_info {
                for name in debug.parameter_names.iter().flatten() {
                    used.insert(*name);
                }
                for op in &debug.ops {
                    match op {
                        crate::encoded::DebugOp::StartLocal { name_idx, .. }
                        | crate::encoded::DebugOp::StartLocalExtended { name_idx, .. } => {
                            if let Some(idx) = name_idx {
                                used.insert(*idx);
                            }
                            if let crate::encoded::DebugOp::StartLocalExtended {
                                sig_idx: Some(idx),
                                ..
                            } = op
                            {
                                used.insert(*idx);
                            }
                        }
                        crate::encoded::DebugOp::SetFile(Some(idx)) => {
                            used.insert(*idx);
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    for site in &dex.call_sites {
        for v in &site.values {
            collect_encoded_strings(v, &mut used);
        }
    }
    Ok(used)
}

fn collect_annotation_dir_strings(
    dir: &crate::encoded::AnnotationsDirectory,
    used: &mut HashSet<u32>,
) {
    let mut visit_items = |items: &[crate::encoded::AnnotationItem]| {
        for item in items {
            for (name, value) in &item.annotation.elements {
                used.insert(*name);
                collect_encoded_strings(value, used);
            }
        }
    };
    visit_items(&dir.class_annotations);
    for field in &dir.fields {
        visit_items(&field.annotations);
    }
    for method in &dir.methods {
        visit_items(&method.annotations);
    }
    for param in &dir.parameters {
        for set in &param.parameter_annotations {
            visit_items(set);
        }
    }
}

fn collect_encoded_strings(value: &EncodedValue, used: &mut HashSet<u32>) {
    match value {
        EncodedValue::String(idx) | EncodedValue::Enum(idx) => {
            used.insert(*idx);
        }
        EncodedValue::Array(values) => {
            for v in values {
                collect_encoded_strings(v, used);
            }
        }
        EncodedValue::Annotation(ann) => {
            for (name, v) in &ann.elements {
                used.insert(*name);
                collect_encoded_strings(v, used);
            }
        }
        _ => {}
    }
}

fn remap_all_string_refs(dex: &mut DexFile, map: &[u32]) -> Result<()> {
    let identity_types: Vec<u32> = (0..dex.types.len() as u32).collect();
    let identity_fields: Vec<u32> = (0..dex.fields.len() as u32).collect();
    let identity_methods: Vec<u32> = (0..dex.methods.len() as u32).collect();
    let identity_protos: Vec<u32> = (0..dex.protos.len() as u32).collect();
    let identity_sites: Vec<u32> = (0..dex.call_sites.len() as u32).collect();
    let identity_handles: Vec<u32> = (0..dex.method_handles.len() as u32).collect();

    for ty in &mut dex.types {
        *ty = map_string(map, *ty)?;
    }
    for proto in &mut dex.protos {
        proto.shorty_idx = map_string(map, proto.shorty_idx)?;
    }
    for field in &mut dex.fields {
        field.name_idx = map_string(map, field.name_idx)?;
    }
    for method in &mut dex.methods {
        method.name_idx = map_string(map, method.name_idx)?;
    }
    for class in &mut dex.classes {
        if class.source_file_idx != NO_INDEX {
            class.source_file_idx = map_string(map, class.source_file_idx)?;
        }
        if let Some(dir) = &mut class.annotations {
            remap_annotations_directory(
                dir,
                map,
                &identity_types,
                &identity_fields,
                &identity_methods,
                &identity_protos,
                &identity_handles,
            )?;
        }
        if let Some(values) = &mut class.static_values {
            for v in values {
                remap_encoded_value(
                    v,
                    map,
                    &identity_types,
                    &identity_fields,
                    &identity_methods,
                    &identity_protos,
                    &identity_handles,
                )?;
            }
        }
        if let Some(data) = &mut class.class_data {
            for method in data
                .direct_methods
                .iter_mut()
                .chain(data.virtual_methods.iter_mut())
            {
                let Some(code) = &mut method.code else {
                    continue;
                };
                remap_instruction_indices(
                    &mut code.insns,
                    &crate::opcodes::IndexMaps {
                        strings: map,
                        types: &identity_types,
                        fields: &identity_fields,
                        methods: &identity_methods,
                        protos: &identity_protos,
                        call_sites: &identity_sites,
                        method_handles: &identity_handles,
                    },
                )?;
                if let Some(debug) = &mut code.debug_info {
                    remap_debug_info(debug, map, &identity_types)?;
                }
            }
        }
    }
    for site in &mut dex.call_sites {
        for v in &mut site.values {
            remap_encoded_value(
                v,
                map,
                &identity_types,
                &identity_fields,
                &identity_methods,
                &identity_protos,
                &identity_handles,
            )?;
        }
    }
    Ok(())
}

fn map_string(map: &[u32], old: u32) -> Result<u32> {
    map.get(old as usize)
        .copied()
        .ok_or(DexError::IndexOutOfBounds {
            table: "string_ids",
            index: old,
            size: map.len() as u32,
        })
}

/// Semantic equivalence used after round-trip: tables, classes and instruction streams.
pub fn semantically_equivalent(a: &DexFile, b: &DexFile) -> bool {
    if a.strings.len() != b.strings.len()
        || a.types.len() != b.types.len()
        || a.protos.len() != b.protos.len()
        || a.fields.len() != b.fields.len()
        || a.methods.len() != b.methods.len()
        || a.classes.len() != b.classes.len()
    {
        return false;
    }
    let a_strings: Vec<_> = a.strings.iter().map(|s| s.mutf8.clone()).collect();
    let b_strings: Vec<_> = b.strings.iter().map(|s| s.mutf8.clone()).collect();
    if a_strings != b_strings {
        return false;
    }
    for (ca, cb) in a.classes.iter().zip(b.classes.iter()) {
        if a.type_descriptor(ca.class_idx) != b.type_descriptor(cb.class_idx) {
            return false;
        }
        match (&ca.class_data, &cb.class_data) {
            (None, None) => {}
            (Some(da), Some(db)) => {
                if da.direct_methods.len() != db.direct_methods.len()
                    || da.virtual_methods.len() != db.virtual_methods.len()
                {
                    return false;
                }
                for (ma, mb) in da
                    .direct_methods
                    .iter()
                    .chain(da.virtual_methods.iter())
                    .zip(db.direct_methods.iter().chain(db.virtual_methods.iter()))
                {
                    match (&ma.code, &mb.code) {
                        (None, None) => {}
                        (Some(ca), Some(cb)) => {
                            if ca.insns != cb.insns
                                || ca.registers_size != cb.registers_size
                                || ca.tries.len() != cb.tries.len()
                            {
                                return false;
                            }
                        }
                        _ => return false,
                    }
                }
            }
            _ => return false,
        }
    }
    true
}
