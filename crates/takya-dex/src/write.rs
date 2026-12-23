use std::collections::{HashMap, HashSet};

use crate::checksum::apply_header_hashes;
use crate::encoded::{
    AnnotationItem, EncodedArray, remap_annotations_directory, remap_debug_info,
    remap_encoded_value, write_debug_info, write_encoded_annotation, write_encoded_array,
};
use crate::error::{DexError, Result};
use crate::ir::{ClassData, CodeItem, DexFile, EncodedField, EncodedMethod};
use crate::leb128::{uleb128_len, write_sleb128, write_uleb128};
use crate::mutf8::write_string_data_item;
use crate::opcodes::remap_instruction_indices;
use crate::reader::{
    DexVersion, ENDIAN_CONSTANT, HEADER_SIZE_V035, HEADER_SIZE_V041, MapItemType, NO_INDEX,
};

/// Rewrite a DEX file from IR with canonical table ordering and fresh hashes.
pub fn write_dex(input: &DexFile) -> Result<Vec<u8>> {
    write_container(std::slice::from_ref(input))
}

/// Write the logical DEX files of a container. Only version 041 allows more than one.
///
/// Every file is written self-contained: the format allows sharing data between them, and D8 does
/// so with strings, but it does not require it. Strings a file does not use are dropped so the
/// table that was shared is not copied whole into each one.
pub fn write_container(files: &[DexFile]) -> Result<Vec<u8>> {
    if files.is_empty() {
        return Err(DexError::InvalidContainer("no DEX files to write".into()));
    }
    if files.len() > 1 && files.iter().any(|dex| dex.version != DexVersion::V041) {
        return Err(DexError::InvalidContainer(
            "only version 041 can hold several DEX files".into(),
        ));
    }
    let mut out = Vec::new();
    let mut starts = Vec::new();
    for input in files {
        let mut dex = input.clone();
        if files.len() > 1 {
            dex.gc_unused_strings()?;
        }
        canonicalize(&mut dex)?;
        starts.push(out.len());
        out.extend(emit(&dex, out.len() as u32)?);
    }
    let end = out.len();
    if u32::try_from(end).is_err() {
        return Err(DexError::InvalidContainer("larger than 4 GiB".into()));
    }
    let ends = starts.iter().copied().skip(1).chain([end]);
    for ((start, stop), dex) in starts.iter().copied().zip(ends).zip(files) {
        if dex.version == DexVersion::V041 {
            patch_u32(&mut out, start + 112, end as u32);
        }
        apply_header_hashes(&mut out[start..stop]);
    }
    Ok(out)
}

fn canonicalize(dex: &mut DexFile) -> Result<()> {
    let string_map = sort_strings(dex);
    remap_string_refs(dex, &string_map)?;

    let type_map = sort_types(dex);
    remap_type_refs(dex, &type_map)?;

    let proto_map = sort_protos(dex);
    remap_proto_refs(dex, &proto_map)?;

    let field_map = sort_fields(dex);
    let method_map = sort_methods(dex);
    let handle_map = identity_map(dex.method_handles.len());
    let call_site_map = identity_map(dex.call_sites.len());

    remap_bodies(
        dex,
        &string_map,
        &type_map,
        &field_map,
        &method_map,
        &proto_map,
        &call_site_map,
        &handle_map,
    )?;
    sort_class_defs(dex)?;
    Ok(())
}

fn identity_map(len: usize) -> Vec<u32> {
    (0..len as u32).collect()
}

fn invert_order(order: &[usize]) -> Vec<u32> {
    let mut map = vec![0u32; order.len()];
    for (new, &old) in order.iter().enumerate() {
        map[old] = new as u32;
    }
    map
}

fn sort_strings(dex: &mut DexFile) -> Vec<u32> {
    let mut order: Vec<usize> = (0..dex.strings.len()).collect();
    order.sort_by(|&a, &b| dex.strings[a].cmp(&dex.strings[b]));
    let map = invert_order(&order);
    dex.strings = order.iter().map(|&i| dex.strings[i].clone()).collect();
    map
}

fn sort_types(dex: &mut DexFile) -> Vec<u32> {
    let mut order: Vec<usize> = (0..dex.types.len()).collect();
    order.sort_by_key(|&i| dex.types[i]);
    let map = invert_order(&order);
    dex.types = order.iter().map(|&i| dex.types[i]).collect();
    map
}

fn sort_protos(dex: &mut DexFile) -> Vec<u32> {
    let mut order: Vec<usize> = (0..dex.protos.len()).collect();
    order.sort_by(|&a, &b| {
        let pa = &dex.protos[a];
        let pb = &dex.protos[b];
        pa.return_type_idx
            .cmp(&pb.return_type_idx)
            .then(pa.parameters.cmp(&pb.parameters))
    });
    let map = invert_order(&order);
    dex.protos = order.iter().map(|&i| dex.protos[i].clone()).collect();
    map
}

fn sort_fields(dex: &mut DexFile) -> Vec<u32> {
    let mut order: Vec<usize> = (0..dex.fields.len()).collect();
    order.sort_by(|&a, &b| {
        let fa = &dex.fields[a];
        let fb = &dex.fields[b];
        fa.class_idx
            .cmp(&fb.class_idx)
            .then(fa.name_idx.cmp(&fb.name_idx))
            .then(fa.type_idx.cmp(&fb.type_idx))
    });
    let map = invert_order(&order);
    dex.fields = order.iter().map(|&i| dex.fields[i].clone()).collect();
    map
}

fn sort_methods(dex: &mut DexFile) -> Vec<u32> {
    let mut order: Vec<usize> = (0..dex.methods.len()).collect();
    order.sort_by(|&a, &b| {
        let ma = &dex.methods[a];
        let mb = &dex.methods[b];
        ma.class_idx
            .cmp(&mb.class_idx)
            .then(ma.name_idx.cmp(&mb.name_idx))
            .then(ma.proto_idx.cmp(&mb.proto_idx))
    });
    let map = invert_order(&order);
    dex.methods = order.iter().map(|&i| dex.methods[i].clone()).collect();
    map
}

fn map_u32(table: &[u32], old: u32, name: &'static str) -> Result<u32> {
    if old == NO_INDEX {
        return Ok(NO_INDEX);
    }
    table
        .get(old as usize)
        .copied()
        .ok_or(DexError::IndexOutOfBounds {
            table: name,
            index: old,
            size: table.len() as u32,
        })
}

fn remap_string_refs(dex: &mut DexFile, map: &[u32]) -> Result<()> {
    for ty in &mut dex.types {
        *ty = map_u32(map, *ty, "string_ids")?;
    }
    for proto in &mut dex.protos {
        proto.shorty_idx = map_u32(map, proto.shorty_idx, "string_ids")?;
    }
    for field in &mut dex.fields {
        field.name_idx = map_u32(map, field.name_idx, "string_ids")?;
    }
    for method in &mut dex.methods {
        method.name_idx = map_u32(map, method.name_idx, "string_ids")?;
    }
    for class in &mut dex.classes {
        class.source_file_idx = map_u32(map, class.source_file_idx, "string_ids")?;
    }
    Ok(())
}

fn remap_type_refs(dex: &mut DexFile, map: &[u32]) -> Result<()> {
    for proto in &mut dex.protos {
        proto.return_type_idx = map_u32(map, proto.return_type_idx, "type_ids")?;
        for p in &mut proto.parameters {
            *p = map_u32(map, u32::from(*p), "type_ids")? as u16;
        }
    }
    for field in &mut dex.fields {
        field.class_idx = map_u32(map, u32::from(field.class_idx), "type_ids")? as u16;
        field.type_idx = map_u32(map, u32::from(field.type_idx), "type_ids")? as u16;
    }
    for method in &mut dex.methods {
        method.class_idx = map_u32(map, u32::from(method.class_idx), "type_ids")? as u16;
    }
    for class in &mut dex.classes {
        class.class_idx = map_u32(map, class.class_idx, "type_ids")?;
        class.superclass_idx = map_u32(map, class.superclass_idx, "type_ids")?;
        for iface in &mut class.interfaces {
            *iface = map_u32(map, u32::from(*iface), "type_ids")? as u16;
        }
    }
    Ok(())
}

fn remap_proto_refs(dex: &mut DexFile, map: &[u32]) -> Result<()> {
    for method in &mut dex.methods {
        method.proto_idx = map_u32(map, u32::from(method.proto_idx), "proto_ids")? as u16;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn remap_bodies(
    dex: &mut DexFile,
    strings: &[u32],
    types: &[u32],
    fields: &[u32],
    methods: &[u32],
    protos: &[u32],
    call_sites: &[u32],
    handles: &[u32],
) -> Result<()> {
    for class in &mut dex.classes {
        if let Some(dir) = &mut class.annotations {
            remap_annotations_directory(dir, strings, types, fields, methods, protos, handles)?;
        }
        if let Some(values) = &mut class.static_values {
            for v in values {
                remap_encoded_value(v, strings, types, fields, methods, protos, handles)?;
            }
        }
        if let Some(data) = &mut class.class_data {
            remap_class_data(
                data, strings, types, fields, methods, protos, call_sites, handles,
            )?;
        }
    }
    for site in &mut dex.call_sites {
        for v in &mut site.values {
            remap_encoded_value(v, strings, types, fields, methods, protos, handles)?;
        }
    }
    for handle in &mut dex.method_handles {
        match handle.handle_type {
            0x00..=0x03 => {
                handle.field_or_method_id =
                    map_u32(fields, u32::from(handle.field_or_method_id), "field_ids")? as u16;
            }
            _ => {
                handle.field_or_method_id =
                    map_u32(methods, u32::from(handle.field_or_method_id), "method_ids")? as u16;
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn remap_class_data(
    data: &mut ClassData,
    strings: &[u32],
    types: &[u32],
    fields: &[u32],
    methods: &[u32],
    protos: &[u32],
    call_sites: &[u32],
    handles: &[u32],
) -> Result<()> {
    for field in data
        .static_fields
        .iter_mut()
        .chain(data.instance_fields.iter_mut())
    {
        field.field_idx = map_u32(fields, field.field_idx, "field_ids")?;
    }
    data.static_fields.sort_by_key(|f| f.field_idx);
    data.instance_fields.sort_by_key(|f| f.field_idx);
    for method in data
        .direct_methods
        .iter_mut()
        .chain(data.virtual_methods.iter_mut())
    {
        method.method_idx = map_u32(methods, method.method_idx, "method_ids")?;
        if let Some(code) = &mut method.code {
            remap_instruction_indices(
                &mut code.insns,
                &crate::opcodes::IndexMaps {
                    strings,
                    types,
                    fields,
                    methods,
                    protos,
                    call_sites,
                    method_handles: handles,
                },
            )?;
            if let Some(debug) = &mut code.debug_info {
                remap_debug_info(debug, strings, types)?;
            }
            for handler in &mut code.handlers {
                for (ty, _) in &mut handler.typed {
                    *ty = map_u32(types, *ty, "type_ids")?;
                }
            }
        }
    }
    data.direct_methods.sort_by_key(|m| m.method_idx);
    data.virtual_methods.sort_by_key(|m| m.method_idx);
    Ok(())
}

fn sort_class_defs(dex: &mut DexFile) -> Result<()> {
    let n = dex.classes.len();
    let mut remaining: Vec<usize> = (0..n).collect();
    let mut placed = vec![false; dex.types.len()];
    let mut ordered = Vec::with_capacity(n);
    let defined: HashSet<u32> = dex.classes.iter().map(|c| c.class_idx).collect();
    while !remaining.is_empty() {
        let mut progressed = false;
        remaining.retain(|&i| {
            let class = &dex.classes[i];
            let defined = |idx: u32| defined.contains(&idx);
            let super_ok = class.superclass_idx == NO_INDEX
                || !defined(class.superclass_idx)
                || placed
                    .get(class.superclass_idx as usize)
                    .copied()
                    .unwrap_or(false);
            let ifaces_ok = class.interfaces.iter().all(|iface| {
                let idx = u32::from(*iface);
                !defined(idx) || placed.get(idx as usize).copied().unwrap_or(false)
            });
            if super_ok && ifaces_ok {
                ordered.push(i);
                if (class.class_idx as usize) < placed.len() {
                    placed[class.class_idx as usize] = true;
                }
                progressed = true;
                false
            } else {
                true
            }
        });
        if !progressed {
            remaining.sort_by_key(|&i| dex.classes[i].class_idx);
            ordered.append(&mut remaining);
        }
    }
    dex.classes = ordered
        .into_iter()
        .map(|i| dex.classes[i].clone())
        .collect();
    Ok(())
}

struct Layout {
    buf: Vec<u8>,
    /// Position of this logical DEX in the container; offsets are relative to the container.
    base: u32,
}

impl Layout {
    fn new(base: u32, header_size: u32) -> Self {
        Self {
            buf: vec![0u8; header_size as usize],
            base,
        }
    }

    fn align4(&mut self) {
        while self.buf.len() % 4 != 0 {
            self.buf.push(0);
        }
    }

    fn offset(&self) -> u32 {
        self.base + self.buf.len() as u32
    }

    fn write_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
}

struct PendingCode {
    class_i: usize,
    direct: bool,
    method_i: usize,
    debug_off: u32,
    code: CodeItem,
}

struct AnnCounts {
    items: u32,
    sets: u32,
    refs: u32,
    dirs: u32,
    first_item: Option<u32>,
    first_set: Option<u32>,
    first_ref: Option<u32>,
}

/// Lay out one logical DEX that starts at `base`. `write_container` fills the container size and
/// the hashes.
fn emit(dex: &DexFile, base: u32) -> Result<Vec<u8>> {
    let is_container = dex.version == DexVersion::V041;
    let header_size = if is_container {
        HEADER_SIZE_V041
    } else {
        HEADER_SIZE_V035
    };
    let mut layout = Layout::new(base, header_size);

    let string_ids_off = table_off(&mut layout, dex.strings.len());
    let string_id_slots = layout.buf.len();
    layout
        .buf
        .resize(layout.buf.len() + dex.strings.len() * 4, 0);

    let type_ids_off = table_off(&mut layout, dex.types.len());
    for ty in &dex.types {
        layout.write_u32(*ty);
    }

    let proto_ids_off = table_off(&mut layout, dex.protos.len());
    let proto_slots = layout.buf.len();
    layout
        .buf
        .resize(layout.buf.len() + dex.protos.len() * 12, 0);

    let field_ids_off = table_off(&mut layout, dex.fields.len());
    for field in &dex.fields {
        layout.write_u16(field.class_idx);
        layout.write_u16(field.type_idx);
        layout.write_u32(field.name_idx);
    }

    let method_ids_off = table_off(&mut layout, dex.methods.len());
    for method in &dex.methods {
        layout.write_u16(method.class_idx);
        layout.write_u16(method.proto_idx);
        layout.write_u32(method.name_idx);
    }

    let class_defs_off = table_off(&mut layout, dex.classes.len());
    let class_slots = layout.buf.len();
    layout
        .buf
        .resize(layout.buf.len() + dex.classes.len() * 32, 0);

    let call_site_ids_off = table_off(&mut layout, dex.call_sites.len());
    let call_site_slots = layout.buf.len();
    layout
        .buf
        .resize(layout.buf.len() + dex.call_sites.len() * 4, 0);

    let method_handles_off = table_off(&mut layout, dex.method_handles.len());
    for handle in &dex.method_handles {
        layout.write_u16(handle.handle_type);
        layout.write_u16(0);
        layout.write_u16(handle.field_or_method_id);
        layout.write_u16(0);
    }

    layout.align4();
    let data_off = layout.offset();

    let mut string_offs = Vec::with_capacity(dex.strings.len());
    for s in &dex.strings {
        string_offs.push(layout.offset());
        write_string_data_item(&mut layout.buf, s);
    }

    let mut proto_param_offs = vec![0u32; dex.protos.len()];
    for (i, proto) in dex.protos.iter().enumerate() {
        if proto.parameters.is_empty() {
            continue;
        }
        layout.align4();
        proto_param_offs[i] = layout.offset();
        write_type_list(&mut layout, &proto.parameters);
    }
    let mut iface_offs = vec![0u32; dex.classes.len()];
    for (i, class) in dex.classes.iter().enumerate() {
        if class.interfaces.is_empty() {
            continue;
        }
        layout.align4();
        iface_offs[i] = layout.offset();
        write_type_list(&mut layout, &class.interfaces);
    }

    let mut ann = AnnCounts {
        items: 0,
        sets: 0,
        refs: 0,
        dirs: 0,
        first_item: None,
        first_set: None,
        first_ref: None,
    };
    let annotation_dir_offs = write_all_annotations(&mut layout, &dex.classes, &mut ann);

    let mut static_value_offs = vec![0u32; dex.classes.len()];
    let mut encoded_array_count = 0u32;
    let mut first_encoded_array = None;
    for (i, class) in dex.classes.iter().enumerate() {
        if let Some(values) = &class.static_values {
            encoded_array_count += 1;
            static_value_offs[i] = layout.offset();
            first_encoded_array = min_opt(first_encoded_array, static_value_offs[i]);
            write_encoded_array(
                &mut layout.buf,
                &EncodedArray {
                    values: values.clone(),
                },
            );
        }
    }
    let mut call_site_array_offs = Vec::new();
    for site in &dex.call_sites {
        encoded_array_count += 1;
        let off = layout.offset();
        first_encoded_array = min_opt(first_encoded_array, off);
        call_site_array_offs.push(off);
        write_encoded_array(&mut layout.buf, site);
    }

    let mut debug_offs = HashMap::new();
    let mut pending = Vec::new();
    for (class_i, class) in dex.classes.iter().enumerate() {
        let Some(data) = &class.class_data else {
            continue;
        };
        collect_pending(
            &mut layout,
            class_i,
            true,
            &data.direct_methods,
            &mut pending,
            &mut debug_offs,
        );
        collect_pending(
            &mut layout,
            class_i,
            false,
            &data.virtual_methods,
            &mut pending,
            &mut debug_offs,
        );
    }

    let mut written_code_off = Vec::new();
    for item in &pending {
        layout.align4();
        written_code_off.push(layout.offset());
        write_code_item(&mut layout, &item.code, item.debug_off);
    }

    let mut class_data_offs = vec![0u32; dex.classes.len()];
    let mut class_data_count = 0u32;
    let mut first_class_data = None;
    for (class_i, class) in dex.classes.iter().enumerate() {
        if let Some(data) = &class.class_data {
            class_data_count += 1;
            class_data_offs[class_i] = layout.offset();
            first_class_data = min_opt(first_class_data, class_data_offs[class_i]);
            write_class_data(&mut layout.buf, data, class_i, &pending, &written_code_off);
        }
    }

    let hiddenapi_off = if let Some(raw) = &dex.hiddenapi {
        layout.align4();
        let off = layout.offset();
        layout.buf.extend_from_slice(raw);
        Some(off)
    } else {
        None
    };

    let link_off = if dex.link_data.is_empty() {
        0
    } else {
        layout.align4();
        let off = layout.offset();
        layout.buf.extend_from_slice(&dex.link_data);
        off
    };

    layout.align4();
    let map_off = layout.offset();

    for (i, off) in string_offs.iter().enumerate() {
        patch_u32(&mut layout.buf, string_id_slots + i * 4, *off);
    }
    for (i, proto) in dex.protos.iter().enumerate() {
        let slot = proto_slots + i * 12;
        patch_u32(&mut layout.buf, slot, proto.shorty_idx);
        patch_u32(&mut layout.buf, slot + 4, proto.return_type_idx);
        patch_u32(&mut layout.buf, slot + 8, proto_param_offs[i]);
    }
    for (i, site_off) in call_site_array_offs.iter().enumerate() {
        patch_u32(&mut layout.buf, call_site_slots + i * 4, *site_off);
    }
    for (i, class) in dex.classes.iter().enumerate() {
        let slot = class_slots + i * 32;
        let fields = [
            class.class_idx,
            class.access_flags,
            class.superclass_idx,
            iface_offs[i],
            class.source_file_idx,
            annotation_dir_offs[i],
            class_data_offs[i],
            static_value_offs[i],
        ];
        for (j, value) in fields.iter().enumerate() {
            patch_u32(&mut layout.buf, slot + j * 4, *value);
        }
    }

    let mut map_items: Vec<(u16, u32, u32)> = Vec::new();
    push_map(&mut map_items, MapItemType::HeaderItem, 1, base);
    push_nonzero(
        &mut map_items,
        MapItemType::StringIdItem,
        dex.strings.len() as u32,
        string_ids_off,
    );
    push_nonzero(
        &mut map_items,
        MapItemType::TypeIdItem,
        dex.types.len() as u32,
        type_ids_off,
    );
    push_nonzero(
        &mut map_items,
        MapItemType::ProtoIdItem,
        dex.protos.len() as u32,
        proto_ids_off,
    );
    push_nonzero(
        &mut map_items,
        MapItemType::FieldIdItem,
        dex.fields.len() as u32,
        field_ids_off,
    );
    push_nonzero(
        &mut map_items,
        MapItemType::MethodIdItem,
        dex.methods.len() as u32,
        method_ids_off,
    );
    push_nonzero(
        &mut map_items,
        MapItemType::ClassDefItem,
        dex.classes.len() as u32,
        class_defs_off,
    );
    push_nonzero(
        &mut map_items,
        MapItemType::CallSiteIdItem,
        dex.call_sites.len() as u32,
        call_site_ids_off,
    );
    push_nonzero(
        &mut map_items,
        MapItemType::MethodHandleItem,
        dex.method_handles.len() as u32,
        method_handles_off,
    );
    let type_list_count = proto_param_offs.iter().filter(|o| **o != 0).count()
        + iface_offs.iter().filter(|o| **o != 0).count();
    if type_list_count > 0 {
        let first = proto_param_offs
            .iter()
            .chain(iface_offs.iter())
            .copied()
            .filter(|o| *o != 0)
            .min()
            .unwrap();
        push_map(
            &mut map_items,
            MapItemType::TypeList,
            type_list_count as u32,
            first,
        );
    }
    if let Some(off) = ann.first_ref {
        push_map(
            &mut map_items,
            MapItemType::AnnotationSetRefList,
            ann.refs,
            off,
        );
    }
    if let Some(off) = ann.first_set {
        push_map(
            &mut map_items,
            MapItemType::AnnotationSetItem,
            ann.sets,
            off,
        );
    }
    if let Some(off) = debug_offs.values().copied().min() {
        push_map(
            &mut map_items,
            MapItemType::DebugInfoItem,
            debug_offs.len() as u32,
            off,
        );
    }
    if let Some(off) = written_code_off.iter().copied().min() {
        push_map(
            &mut map_items,
            MapItemType::CodeItem,
            written_code_off.len() as u32,
            off,
        );
    }
    if let Some(off) = first_class_data {
        push_map(
            &mut map_items,
            MapItemType::ClassDataItem,
            class_data_count,
            off,
        );
    }
    if let Some(off) = string_offs.iter().copied().min() {
        push_map(
            &mut map_items,
            MapItemType::StringDataItem,
            dex.strings.len() as u32,
            off,
        );
    }
    if let Some(off) = ann.first_item {
        push_map(&mut map_items, MapItemType::AnnotationItem, ann.items, off);
    }
    if let Some(off) = first_encoded_array {
        push_map(
            &mut map_items,
            MapItemType::EncodedArrayItem,
            encoded_array_count,
            off,
        );
    }
    if ann.dirs > 0 {
        let first = annotation_dir_offs
            .iter()
            .copied()
            .filter(|o| *o != 0)
            .min()
            .unwrap();
        push_map(
            &mut map_items,
            MapItemType::AnnotationsDirectoryItem,
            ann.dirs,
            first,
        );
    }
    if let Some(off) = hiddenapi_off {
        push_map(&mut map_items, MapItemType::HiddenApiClassDataItem, 1, off);
    }
    push_map(&mut map_items, MapItemType::MapList, 1, map_off);
    map_items.sort_by_key(|item| item.2);

    layout.write_u32(map_items.len() as u32);
    for (ty, size, off) in &map_items {
        layout.write_u16(*ty);
        layout.write_u16(0);
        layout.write_u32(*size);
        layout.write_u32(*off);
    }

    let file_size = layout.buf.len() as u32;
    // Unused since version 041.
    let (data_size, data_off) = if is_container {
        patch_u32(&mut layout.buf, 116, base);
        (0, 0)
    } else {
        (file_size - data_off, data_off)
    };
    layout.buf[0..8].copy_from_slice(&dex.version.magic_bytes());
    patch_u32(&mut layout.buf, 32, file_size);
    patch_u32(&mut layout.buf, 36, header_size);
    patch_u32(&mut layout.buf, 40, ENDIAN_CONSTANT);
    patch_u32(&mut layout.buf, 44, dex.link_data.len() as u32);
    patch_u32(&mut layout.buf, 48, link_off);
    patch_u32(&mut layout.buf, 52, map_off);
    patch_u32(&mut layout.buf, 56, dex.strings.len() as u32);
    patch_u32(&mut layout.buf, 60, string_ids_off);
    patch_u32(&mut layout.buf, 64, dex.types.len() as u32);
    patch_u32(&mut layout.buf, 68, type_ids_off);
    patch_u32(&mut layout.buf, 72, dex.protos.len() as u32);
    patch_u32(&mut layout.buf, 76, proto_ids_off);
    patch_u32(&mut layout.buf, 80, dex.fields.len() as u32);
    patch_u32(&mut layout.buf, 84, field_ids_off);
    patch_u32(&mut layout.buf, 88, dex.methods.len() as u32);
    patch_u32(&mut layout.buf, 92, method_ids_off);
    patch_u32(&mut layout.buf, 96, dex.classes.len() as u32);
    patch_u32(&mut layout.buf, 100, class_defs_off);
    patch_u32(&mut layout.buf, 104, data_size);
    patch_u32(&mut layout.buf, 108, data_off);

    Ok(layout.buf)
}

fn table_off(layout: &mut Layout, len: usize) -> u32 {
    if len == 0 {
        0
    } else {
        layout.align4();
        layout.offset()
    }
}

fn patch_u32(buf: &mut [u8], at: usize, value: u32) {
    buf[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn min_opt(current: Option<u32>, value: u32) -> Option<u32> {
    Some(current.map_or(value, |v| v.min(value)))
}

fn push_map(items: &mut Vec<(u16, u32, u32)>, ty: MapItemType, size: u32, offset: u32) {
    items.push((ty as u16, size, offset));
}

fn push_nonzero(items: &mut Vec<(u16, u32, u32)>, ty: MapItemType, size: u32, offset: u32) {
    if size > 0 {
        push_map(items, ty, size, offset);
    }
}

fn write_type_list(layout: &mut Layout, list: &[u16]) {
    layout.write_u32(list.len() as u32);
    for ty in list {
        layout.write_u16(*ty);
    }
    if list.len() % 2 == 1 {
        layout.write_u16(0);
    }
}

fn ordered_annotation_items(items: &[AnnotationItem]) -> Vec<AnnotationItem> {
    let mut ordered = items.to_vec();
    ordered.sort_by_key(|item| item.annotation.type_idx);
    for item in &mut ordered {
        item.annotation
            .elements
            .sort_by_key(|(name_idx, _)| *name_idx);
    }
    ordered
}

fn write_annotation_item(layout: &mut Layout, item: &AnnotationItem, ann: &mut AnnCounts) -> u32 {
    let off = layout.offset();
    ann.first_item = min_opt(ann.first_item, off);
    ann.items += 1;
    layout.buf.push(item.visibility);
    write_encoded_annotation(&mut layout.buf, &item.annotation);
    off
}

/// Write annotation items, sets, ref lists and directories as contiguous map sections.
fn write_all_annotations(
    layout: &mut Layout,
    classes: &[crate::ir::ClassDef],
    ann: &mut AnnCounts,
) -> Vec<u32> {
    let mut item_offsets: Vec<Vec<u32>> = Vec::new();
    // Pass 1: contiguous annotation_item section.
    for class in classes {
        let Some(dir) = &class.annotations else {
            continue;
        };
        if !dir.class_annotations.is_empty() {
            let mut offs = Vec::new();
            for item in ordered_annotation_items(&dir.class_annotations) {
                offs.push(write_annotation_item(layout, &item, ann));
            }
            item_offsets.push(offs);
        }
        for field in &dir.fields {
            if field.annotations.is_empty() {
                continue;
            }
            let mut offs = Vec::new();
            for item in ordered_annotation_items(&field.annotations) {
                offs.push(write_annotation_item(layout, &item, ann));
            }
            item_offsets.push(offs);
        }
        for method in &dir.methods {
            if method.annotations.is_empty() {
                continue;
            }
            let mut offs = Vec::new();
            for item in ordered_annotation_items(&method.annotations) {
                offs.push(write_annotation_item(layout, &item, ann));
            }
            item_offsets.push(offs);
        }
        for param in &dir.parameters {
            for set in &param.parameter_annotations {
                if set.is_empty() {
                    continue;
                }
                let mut offs = Vec::new();
                for item in ordered_annotation_items(set) {
                    offs.push(write_annotation_item(layout, &item, ann));
                }
                item_offsets.push(offs);
            }
        }
    }

    let mut cursor = 0usize;
    let mut set_offsets_by_class: Vec<Option<ClassAnnSets>> =
        (0..classes.len()).map(|_| None).collect();
    // Pass 2: contiguous annotation_set_item section.
    for (class_i, class) in classes.iter().enumerate() {
        let Some(dir) = &class.annotations else {
            continue;
        };
        let class_off = write_annotation_set_from_offs(
            layout,
            dir.class_annotations.len(),
            take_offs(&mut item_offsets, &mut cursor, dir.class_annotations.len()),
            ann,
        );
        let mut field_offs = Vec::new();
        for field in &dir.fields {
            field_offs.push(write_annotation_set_from_offs(
                layout,
                field.annotations.len(),
                take_offs(&mut item_offsets, &mut cursor, field.annotations.len()),
                ann,
            ));
        }
        let mut method_offs = Vec::new();
        for method in &dir.methods {
            method_offs.push(write_annotation_set_from_offs(
                layout,
                method.annotations.len(),
                take_offs(&mut item_offsets, &mut cursor, method.annotations.len()),
                ann,
            ));
        }
        let mut param_set_offs = Vec::new();
        for param in &dir.parameters {
            let mut set_offs = Vec::new();
            for set in &param.parameter_annotations {
                set_offs.push(write_annotation_set_from_offs(
                    layout,
                    set.len(),
                    take_offs(&mut item_offsets, &mut cursor, set.len()),
                    ann,
                ));
            }
            param_set_offs.push(set_offs);
        }
        set_offsets_by_class[class_i] = Some(ClassAnnSets {
            class_off,
            field_offs,
            method_offs,
            param_set_offs,
        });
    }

    // Pass 3: contiguous annotation_set_ref_list section.
    let mut param_ref_offs: Vec<Vec<u32>> = vec![Vec::new(); classes.len()];
    for (class_i, class) in classes.iter().enumerate() {
        let Some(dir) = &class.annotations else {
            continue;
        };
        let Some(sets) = &set_offsets_by_class[class_i] else {
            continue;
        };
        for (p, _) in dir.parameters.iter().enumerate() {
            layout.align4();
            let off = layout.offset();
            ann.first_ref = min_opt(ann.first_ref, off);
            ann.refs += 1;
            let set_offs = &sets.param_set_offs[p];
            layout.write_u32(set_offs.len() as u32);
            for s in set_offs {
                layout.write_u32(*s);
            }
            param_ref_offs[class_i].push(off);
        }
    }

    // Pass 4: contiguous annotations_directory_item section.
    let mut dir_offs = vec![0u32; classes.len()];
    for (class_i, class) in classes.iter().enumerate() {
        let Some(dir) = &class.annotations else {
            continue;
        };
        let Some(sets) = &set_offsets_by_class[class_i] else {
            continue;
        };
        layout.align4();
        let dir_off = layout.offset();
        ann.dirs += 1;
        layout.write_u32(sets.class_off);
        layout.write_u32(dir.fields.len() as u32);
        layout.write_u32(dir.methods.len() as u32);
        layout.write_u32(dir.parameters.len() as u32);
        for (i, field) in dir.fields.iter().enumerate() {
            layout.write_u32(field.field_idx);
            layout.write_u32(sets.field_offs[i]);
        }
        for (i, method) in dir.methods.iter().enumerate() {
            layout.write_u32(method.method_idx);
            layout.write_u32(sets.method_offs[i]);
        }
        for (i, param) in dir.parameters.iter().enumerate() {
            layout.write_u32(param.method_idx);
            layout.write_u32(param_ref_offs[class_i][i]);
        }
        dir_offs[class_i] = dir_off;
    }
    dir_offs
}

struct ClassAnnSets {
    class_off: u32,
    field_offs: Vec<u32>,
    method_offs: Vec<u32>,
    param_set_offs: Vec<Vec<u32>>,
}

fn take_offs(store: &mut [Vec<u32>], cursor: &mut usize, expected: usize) -> Vec<u32> {
    if expected == 0 {
        return Vec::new();
    }
    let offs = store[*cursor].clone();
    *cursor += 1;
    offs
}

fn write_annotation_set_from_offs(
    layout: &mut Layout,
    item_count: usize,
    item_offs: Vec<u32>,
    ann: &mut AnnCounts,
) -> u32 {
    if item_count == 0 {
        return 0;
    }
    layout.align4();
    let off = layout.offset();
    ann.first_set = min_opt(ann.first_set, off);
    ann.sets += 1;
    layout.write_u32(item_count as u32);
    for item_off in item_offs {
        layout.write_u32(item_off);
    }
    off
}

#[allow(clippy::too_many_arguments)]
fn collect_pending(
    layout: &mut Layout,
    class_i: usize,
    direct: bool,
    methods: &[EncodedMethod],
    pending: &mut Vec<PendingCode>,
    debug_offs: &mut HashMap<Vec<u8>, u32>,
) {
    for (method_i, method) in methods.iter().enumerate() {
        let Some(code) = &method.code else {
            continue;
        };
        let debug_off = if let Some(debug) = &code.debug_info {
            // R8 makes thousands of methods share one debug_info_item; keep them shared.
            let mut encoded = Vec::new();
            write_debug_info(&mut encoded, debug);
            let next = layout.offset();
            *debug_offs.entry(encoded).or_insert_with_key(|encoded| {
                layout.buf.extend_from_slice(encoded);
                next
            })
        } else {
            0
        };
        pending.push(PendingCode {
            class_i,
            direct,
            method_i,
            debug_off,
            code: code.clone(),
        });
    }
}

fn handler_encoded_size(handler: &crate::ir::CatchHandler) -> usize {
    let size = if handler.catch_all.is_some() {
        -(handler.typed.len() as i32)
    } else {
        handler.typed.len() as i32
    };
    let mut n = sleb128_len(size);
    for (ty, addr) in &handler.typed {
        n += uleb128_len(*ty) + uleb128_len(*addr);
    }
    if let Some(addr) = handler.catch_all {
        n += uleb128_len(addr);
    }
    n
}

fn sleb128_len(mut value: i32) -> usize {
    let mut len = 0;
    loop {
        let byte = (value as u8) & 0x7f;
        value >>= 7;
        len += 1;
        let done = (value == 0 && byte & 0x40 == 0) || (value == -1 && byte & 0x40 != 0);
        if done {
            return len;
        }
    }
}

fn write_code_item(layout: &mut Layout, code: &CodeItem, debug_off: u32) {
    layout.write_u16(code.registers_size);
    layout.write_u16(code.ins_size);
    layout.write_u16(code.outs_size);
    layout.write_u16(code.tries.len() as u16);
    layout.write_u32(debug_off);
    layout.write_u32(code.insns.len() as u32);
    for unit in &code.insns {
        layout.write_u16(*unit);
    }
    if !code.tries.is_empty() && code.insns.len() % 2 == 1 {
        layout.write_u16(0);
    }
    if code.tries.is_empty() {
        return;
    }

    let list_header = uleb128_len(code.handlers.len() as u32);
    let mut handler_offs = Vec::with_capacity(code.handlers.len());
    let mut cursor = list_header;
    for handler in &code.handlers {
        handler_offs.push(cursor as u16);
        cursor += handler_encoded_size(handler);
    }

    for try_item in &code.tries {
        layout.write_u32(try_item.start_addr);
        layout.write_u16(try_item.insn_count);
        let new_off = handler_offs
            .get(try_item.handler_idx as usize)
            .copied()
            .unwrap_or(0);
        layout.write_u16(new_off);
    }
    write_uleb128(&mut layout.buf, code.handlers.len() as u32);
    for handler in &code.handlers {
        let size = if handler.catch_all.is_some() {
            -(handler.typed.len() as i32)
        } else {
            handler.typed.len() as i32
        };
        write_sleb128(&mut layout.buf, size);
        for (ty, addr) in &handler.typed {
            write_uleb128(&mut layout.buf, *ty);
            write_uleb128(&mut layout.buf, *addr);
        }
        if let Some(addr) = handler.catch_all {
            write_uleb128(&mut layout.buf, addr);
        }
    }
}

fn write_class_data(
    out: &mut Vec<u8>,
    data: &ClassData,
    class_i: usize,
    pending: &[PendingCode],
    written_code_off: &[u32],
) {
    write_uleb128(out, data.static_fields.len() as u32);
    write_uleb128(out, data.instance_fields.len() as u32);
    write_uleb128(out, data.direct_methods.len() as u32);
    write_uleb128(out, data.virtual_methods.len() as u32);
    write_encoded_fields(out, &data.static_fields);
    write_encoded_fields(out, &data.instance_fields);
    write_encoded_methods(
        out,
        &data.direct_methods,
        class_i,
        true,
        pending,
        written_code_off,
    );
    write_encoded_methods(
        out,
        &data.virtual_methods,
        class_i,
        false,
        pending,
        written_code_off,
    );
}

fn write_encoded_fields(out: &mut Vec<u8>, fields: &[EncodedField]) {
    let mut prev = 0u32;
    for (i, field) in fields.iter().enumerate() {
        let diff = if i == 0 {
            field.field_idx
        } else {
            field.field_idx.saturating_sub(prev)
        };
        write_uleb128(out, diff);
        write_uleb128(out, field.access_flags);
        prev = field.field_idx;
    }
}

fn write_encoded_methods(
    out: &mut Vec<u8>,
    methods: &[EncodedMethod],
    class_i: usize,
    direct: bool,
    pending: &[PendingCode],
    written_code_off: &[u32],
) {
    let mut prev = 0u32;
    for (i, method) in methods.iter().enumerate() {
        let diff = if i == 0 {
            method.method_idx
        } else {
            method.method_idx.saturating_sub(prev)
        };
        write_uleb128(out, diff);
        write_uleb128(out, method.access_flags);
        let code_off = if method.code.is_some() {
            pending
                .iter()
                .zip(written_code_off.iter())
                .find(|(p, _)| p.class_i == class_i && p.direct == direct && p.method_i == i)
                .map(|(_, off)| *off)
                .unwrap_or(0)
        } else {
            0
        };
        write_uleb128(out, code_off);
        prev = method.method_idx;
    }
}
