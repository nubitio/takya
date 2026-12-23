use crate::encoded::{
    EncodedArray, read_annotations_directory, read_debug_info, read_encoded_array,
};
use crate::error::{DexError, Result};
use crate::ir::{
    CatchHandler, ClassData, ClassDef, CodeItem, DexFile, EncodedField, EncodedMethod, FieldId,
    MethodHandle, MethodId, ProtoId, TryItem,
};
use crate::leb128::{read_sleb128, read_uleb128};
use crate::mutf8::read_string_data_item;
use crate::reader::{
    DexVersion, Header, MapItemType, NO_INDEX, Reader, find_map_item, parse_map_list,
};

/// Parse a file with a single DEX: any file up to version 040, or a version 041 container that
/// holds one logical DEX.
pub fn parse_dex(data: &[u8]) -> Result<DexFile> {
    let mut files = parse_container(data)?;
    if files.len() != 1 {
        return Err(DexError::MultipleDexInContainer(files.len()));
    }
    Ok(files.remove(0))
}

/// Parse every logical DEX of a file, in order. Files up to version 040 always hold one.
///
/// Sections shared inside a version 041 container (the string table, in what D8 writes) appear in
/// each of the returned files.
pub fn parse_container(data: &[u8]) -> Result<Vec<DexFile>> {
    let reader = Reader::new(data);
    logical_files(&reader)?
        .into_iter()
        .map(|(version, header)| parse_logical(&reader, data, version, header))
        .collect()
}

/// Headers of the logical DEX files, after checking that they cover the whole buffer.
pub(crate) fn logical_files(reader: &Reader<'_>) -> Result<Vec<(DexVersion, Header)>> {
    let (version, header) = Header::parse(reader)?;
    if version != DexVersion::V041 {
        if header.file_size as usize != reader.len() {
            return Err(DexError::FileSizeMismatch {
                header: header.file_size,
                actual: reader.len() as u32,
            });
        }
        return Ok(vec![(version, header)]);
    }
    let mut files = Vec::new();
    let mut base = 0usize;
    while base < reader.len() {
        let (version, header) = Header::parse_at(reader, base)?;
        let fail = |reason: String| {
            Err(DexError::InvalidContainer(format!(
                "logical DEX at {base:#x}: {reason}"
            )))
        };
        if version != DexVersion::V041 {
            return fail(format!("version {} inside a container", version.as_str()));
        }
        if header.container_size != Some(reader.len() as u32) {
            return fail(format!(
                "container_size {:?} but the file has {} bytes",
                header.container_size,
                reader.len()
            ));
        }
        if header.header_offset != Some(base as u32) {
            return fail(format!("header_offset is {:?}", header.header_offset));
        }
        let size = header.file_size as usize;
        if size < header.header_size as usize || size > reader.len() - base || size % 4 != 0 {
            return fail(format!("file_size {size} is out of range"));
        }
        files.push((version, header));
        base += size;
    }
    Ok(files)
}

fn parse_logical(
    reader: &Reader<'_>,
    data: &[u8],
    version: DexVersion,
    header: Header,
) -> Result<DexFile> {
    let strings = parse_strings(reader, &header)?;
    let types = parse_types(reader, &header, strings.len() as u32)?;
    let protos = parse_protos(reader, &header, strings.len() as u32, types.len() as u32)?;
    let fields = parse_fields(reader, &header, types.len() as u32, strings.len() as u32)?;
    let methods = parse_methods(
        reader,
        &header,
        types.len() as u32,
        protos.len() as u32,
        strings.len() as u32,
    )?;

    let map = if header.map_off == 0 {
        Vec::new()
    } else {
        parse_map_list(reader, header.map_off)?
    };

    let mut call_sites = Vec::new();
    let mut method_handles = Vec::new();
    let mut hiddenapi = None;
    if let Some(item) = find_map_item(&map, MapItemType::CallSiteIdItem) {
        call_sites = parse_call_sites(reader, data, item.offset, item.size)?;
    }
    if let Some(item) = find_map_item(&map, MapItemType::MethodHandleItem) {
        method_handles = parse_method_handles(reader, item.offset, item.size)?;
    }
    if let Some(item) = find_map_item(&map, MapItemType::HiddenApiClassDataItem) {
        hiddenapi = Some(parse_hiddenapi(reader, item.offset)?);
    }

    let classes = parse_classes(reader, data, &header)?;

    let link_data = if header.link_size == 0 || header.link_off == 0 {
        Vec::new()
    } else {
        reader
            .slice(header.link_off as usize, header.link_size as usize)?
            .to_vec()
    };

    Ok(DexFile {
        version,
        header,
        strings,
        types,
        protos,
        fields,
        methods,
        classes,
        call_sites,
        method_handles,
        map,
        link_data,
        hiddenapi,
    })
}

/// Detect DEX version from magic without a full parse.
pub fn detect_version(data: &[u8]) -> Result<DexVersion> {
    let reader = Reader::new(data);
    let (version, _) = Header::parse(&reader)?;
    Ok(version)
}

fn parse_strings(reader: &Reader<'_>, header: &Header) -> Result<Vec<crate::mutf8::DexString>> {
    if header.string_ids_size == 0 {
        return Ok(Vec::new());
    }
    reader.require_align4(header.string_ids_off)?;
    let mut strings = Vec::with_capacity(header.string_ids_size as usize);
    for i in 0..header.string_ids_size {
        let off = header.string_ids_off as usize + (i as usize) * 4;
        let string_off = reader.u32(off)?;
        let (s, _) = read_string_data_item(reader.data(), string_off as usize)?;
        strings.push(s);
    }
    Ok(strings)
}

fn parse_types(reader: &Reader<'_>, header: &Header, string_count: u32) -> Result<Vec<u32>> {
    if header.type_ids_size == 0 {
        return Ok(Vec::new());
    }
    reader.require_align4(header.type_ids_off)?;
    let mut types = Vec::with_capacity(header.type_ids_size as usize);
    for i in 0..header.type_ids_size {
        let off = header.type_ids_off as usize + (i as usize) * 4;
        let descriptor_idx = reader.u32(off)?;
        if descriptor_idx >= string_count {
            return Err(DexError::IndexOutOfBounds {
                table: "string_ids",
                index: descriptor_idx,
                size: string_count,
            });
        }
        types.push(descriptor_idx);
    }
    Ok(types)
}

fn parse_type_list(reader: &Reader<'_>, off: u32, type_count: u32) -> Result<Vec<u16>> {
    if off == 0 {
        return Ok(Vec::new());
    }
    reader.require_align4(off)?;
    let base = reader.check_offset(off)?;
    let size = reader.u32(base)?;
    let mut list = Vec::with_capacity(size as usize);
    for i in 0..size {
        let ty = reader.u16(base + 4 + (i as usize) * 2)?;
        if u32::from(ty) >= type_count {
            return Err(DexError::IndexOutOfBounds {
                table: "type_ids",
                index: u32::from(ty),
                size: type_count,
            });
        }
        list.push(ty);
    }
    Ok(list)
}

fn parse_protos(
    reader: &Reader<'_>,
    header: &Header,
    string_count: u32,
    type_count: u32,
) -> Result<Vec<ProtoId>> {
    if header.proto_ids_size == 0 {
        return Ok(Vec::new());
    }
    reader.require_align4(header.proto_ids_off)?;
    let mut protos = Vec::with_capacity(header.proto_ids_size as usize);
    for i in 0..header.proto_ids_size {
        let off = header.proto_ids_off as usize + (i as usize) * 12;
        let shorty_idx = reader.u32(off)?;
        let return_type_idx = reader.u32(off + 4)?;
        let parameters_off = reader.u32(off + 8)?;
        if shorty_idx >= string_count {
            return Err(DexError::IndexOutOfBounds {
                table: "string_ids",
                index: shorty_idx,
                size: string_count,
            });
        }
        if return_type_idx >= type_count {
            return Err(DexError::IndexOutOfBounds {
                table: "type_ids",
                index: return_type_idx,
                size: type_count,
            });
        }
        let parameters = parse_type_list(reader, parameters_off, type_count)?;
        protos.push(ProtoId {
            shorty_idx,
            return_type_idx,
            parameters,
        });
    }
    Ok(protos)
}

fn parse_fields(
    reader: &Reader<'_>,
    header: &Header,
    type_count: u32,
    string_count: u32,
) -> Result<Vec<FieldId>> {
    if header.field_ids_size == 0 {
        return Ok(Vec::new());
    }
    reader.require_align4(header.field_ids_off)?;
    let mut fields = Vec::with_capacity(header.field_ids_size as usize);
    for i in 0..header.field_ids_size {
        let off = header.field_ids_off as usize + (i as usize) * 8;
        let class_idx = reader.u16(off)?;
        let type_idx = reader.u16(off + 2)?;
        let name_idx = reader.u32(off + 4)?;
        if u32::from(class_idx) >= type_count || u32::from(type_idx) >= type_count {
            return Err(DexError::IndexOutOfBounds {
                table: "type_ids",
                index: u32::from(class_idx.max(type_idx)),
                size: type_count,
            });
        }
        if name_idx >= string_count {
            return Err(DexError::IndexOutOfBounds {
                table: "string_ids",
                index: name_idx,
                size: string_count,
            });
        }
        fields.push(FieldId {
            class_idx,
            type_idx,
            name_idx,
        });
    }
    Ok(fields)
}

fn parse_methods(
    reader: &Reader<'_>,
    header: &Header,
    type_count: u32,
    proto_count: u32,
    string_count: u32,
) -> Result<Vec<MethodId>> {
    if header.method_ids_size == 0 {
        return Ok(Vec::new());
    }
    reader.require_align4(header.method_ids_off)?;
    let mut methods = Vec::with_capacity(header.method_ids_size as usize);
    for i in 0..header.method_ids_size {
        let off = header.method_ids_off as usize + (i as usize) * 8;
        let class_idx = reader.u16(off)?;
        let proto_idx = reader.u16(off + 2)?;
        let name_idx = reader.u32(off + 4)?;
        if u32::from(class_idx) >= type_count {
            return Err(DexError::IndexOutOfBounds {
                table: "type_ids",
                index: u32::from(class_idx),
                size: type_count,
            });
        }
        if u32::from(proto_idx) >= proto_count {
            return Err(DexError::IndexOutOfBounds {
                table: "proto_ids",
                index: u32::from(proto_idx),
                size: proto_count,
            });
        }
        if name_idx >= string_count {
            return Err(DexError::IndexOutOfBounds {
                table: "string_ids",
                index: name_idx,
                size: string_count,
            });
        }
        methods.push(MethodId {
            class_idx,
            proto_idx,
            name_idx,
        });
    }
    Ok(methods)
}

fn parse_call_sites(
    reader: &Reader<'_>,
    data: &[u8],
    off: u32,
    size: u32,
) -> Result<Vec<EncodedArray>> {
    reader.require_align4(off)?;
    let mut sites = Vec::with_capacity(size as usize);
    for i in 0..size {
        let call_site_off = reader.u32(off as usize + (i as usize) * 4)?;
        let (array, _) = read_encoded_array(data, call_site_off as usize)?;
        sites.push(array);
    }
    Ok(sites)
}

fn parse_method_handles(reader: &Reader<'_>, off: u32, size: u32) -> Result<Vec<MethodHandle>> {
    reader.require_align4(off)?;
    let mut handles = Vec::with_capacity(size as usize);
    for i in 0..size {
        let base = off as usize + (i as usize) * 8;
        handles.push(MethodHandle {
            handle_type: reader.u16(base)?,
            field_or_method_id: reader.u16(base + 4)?,
        });
    }
    Ok(handles)
}

fn parse_hiddenapi(reader: &Reader<'_>, off: u32) -> Result<Vec<u8>> {
    reader.require_align4(off)?;
    let base = reader.check_offset(off)?;
    let size = reader.u32(base)?;
    // Preserve the whole item: size field + payload. The payload length is not
    // independently stored; consume until the next aligned region by using `size`
    // as class count and reading offsets. We keep a conservative raw slice from
    // the item start through the last non-zero offset target if possible.
    // Simpler: store from `off` to end of file remainder is unsafe. Instead parse
    // class offsets and keep bytes covering the structure.
    let mut end = base + 4 + (size as usize) * 4;
    for i in 0..size {
        let class_off = reader.u32(base + 4 + (i as usize) * 4)?;
        if class_off != 0 {
            let mut cursor = class_off as usize;
            loop {
                let (flags, n) = read_uleb128(reader.data(), cursor)?;
                cursor += n;
                if flags == 0 {
                    break;
                }
            }
            end = end.max(cursor);
        }
    }
    Ok(reader.slice(base, end - base)?.to_vec())
}

fn parse_classes(reader: &Reader<'_>, data: &[u8], header: &Header) -> Result<Vec<ClassDef>> {
    if header.class_defs_size == 0 {
        return Ok(Vec::new());
    }
    reader.require_align4(header.class_defs_off)?;
    let mut classes = Vec::with_capacity(header.class_defs_size as usize);
    for i in 0..header.class_defs_size {
        let off = header.class_defs_off as usize + (i as usize) * 32;
        let class_idx = reader.u32(off)?;
        let access_flags = reader.u32(off + 4)?;
        let superclass_idx = reader.u32(off + 8)?;
        let interfaces_off = reader.u32(off + 12)?;
        let source_file_idx = reader.u32(off + 16)?;
        let annotations_off = reader.u32(off + 20)?;
        let class_data_off = reader.u32(off + 24)?;
        let static_values_off = reader.u32(off + 28)?;
        let interfaces = parse_type_list(reader, interfaces_off, header.type_ids_size)?;
        let annotations = if annotations_off == 0 {
            None
        } else {
            Some(read_annotations_directory(reader, data, annotations_off)?)
        };
        let class_data = if class_data_off == 0 {
            None
        } else {
            Some(parse_class_data(reader, data, class_data_off)?)
        };
        let static_values = if static_values_off == 0 {
            None
        } else {
            Some(
                read_encoded_array(data, static_values_off as usize)?
                    .0
                    .values,
            )
        };
        classes.push(ClassDef {
            class_idx,
            access_flags,
            superclass_idx,
            interfaces,
            source_file_idx,
            annotations,
            class_data,
            static_values,
        });
    }
    Ok(classes)
}

fn parse_class_data(reader: &Reader<'_>, data: &[u8], off: u32) -> Result<ClassData> {
    let mut cursor = off as usize;
    let (static_fields_size, n) = read_uleb128(data, cursor)?;
    cursor += n;
    let (instance_fields_size, n) = read_uleb128(data, cursor)?;
    cursor += n;
    let (direct_methods_size, n) = read_uleb128(data, cursor)?;
    cursor += n;
    let (virtual_methods_size, n) = read_uleb128(data, cursor)?;
    cursor += n;

    let static_fields = parse_encoded_fields(data, &mut cursor, static_fields_size)?;
    let instance_fields = parse_encoded_fields(data, &mut cursor, instance_fields_size)?;
    let direct_methods = parse_encoded_methods(reader, data, &mut cursor, direct_methods_size)?;
    let virtual_methods = parse_encoded_methods(reader, data, &mut cursor, virtual_methods_size)?;
    Ok(ClassData {
        static_fields,
        instance_fields,
        direct_methods,
        virtual_methods,
    })
}

fn parse_encoded_fields(data: &[u8], cursor: &mut usize, count: u32) -> Result<Vec<EncodedField>> {
    let mut fields = Vec::with_capacity(count as usize);
    let mut idx = 0u32;
    for _ in 0..count {
        let (diff, n) = read_uleb128(data, *cursor)?;
        *cursor += n;
        let (access_flags, n) = read_uleb128(data, *cursor)?;
        *cursor += n;
        idx = idx
            .checked_add(diff)
            .ok_or_else(|| DexError::ClassData("field_idx overflow".into()))?;
        fields.push(EncodedField {
            field_idx: idx,
            access_flags,
        });
    }
    Ok(fields)
}

fn parse_encoded_methods(
    reader: &Reader<'_>,
    data: &[u8],
    cursor: &mut usize,
    count: u32,
) -> Result<Vec<EncodedMethod>> {
    let mut methods = Vec::with_capacity(count as usize);
    let mut idx = 0u32;
    for _ in 0..count {
        let (diff, n) = read_uleb128(data, *cursor)?;
        *cursor += n;
        let (access_flags, n) = read_uleb128(data, *cursor)?;
        *cursor += n;
        let (code_off, n) = read_uleb128(data, *cursor)?;
        *cursor += n;
        idx = idx
            .checked_add(diff)
            .ok_or_else(|| DexError::ClassData("method_idx overflow".into()))?;
        let code = if code_off == 0 {
            None
        } else {
            Some(parse_code_item(reader, data, code_off)?)
        };
        methods.push(EncodedMethod {
            method_idx: idx,
            access_flags,
            code,
        });
    }
    Ok(methods)
}

fn parse_code_item(reader: &Reader<'_>, data: &[u8], off: u32) -> Result<CodeItem> {
    reader.require_align4(off)?;
    let base = reader.check_offset(off)?;
    let registers_size = reader.u16(base)?;
    let ins_size = reader.u16(base + 2)?;
    let outs_size = reader.u16(base + 4)?;
    let tries_size = reader.u16(base + 6)?;
    let debug_info_off = reader.u32(base + 8)?;
    let insns_size = reader.u32(base + 12)?;
    let mut cursor = base + 16;
    let mut insns = Vec::with_capacity(insns_size as usize);
    for _ in 0..insns_size {
        insns.push(reader.u16(cursor)?);
        cursor += 2;
    }
    if tries_size != 0 && insns_size % 2 == 1 {
        cursor += 2; // padding
    }
    let mut tries = Vec::new();
    let mut handlers = Vec::new();
    if tries_size != 0 {
        let mut raw_tries = Vec::new();
        for _ in 0..tries_size {
            raw_tries.push((
                reader.u32(cursor)?,
                reader.u16(cursor + 4)?,
                reader.u16(cursor + 6)?,
            ));
            cursor += 8;
        }
        let handler_list_start = cursor;
        let (handler_count, n) = read_uleb128(data, cursor)?;
        cursor += n;
        let mut handler_starts = Vec::new();
        for _ in 0..handler_count {
            handler_starts.push((cursor - handler_list_start) as u16);
            let (size, n) = read_sleb128(data, cursor)?;
            cursor += n;
            let typed_count = size.unsigned_abs();
            let mut typed = Vec::new();
            for _ in 0..typed_count {
                let (type_idx, n) = read_uleb128(data, cursor)?;
                cursor += n;
                let (addr, n) = read_uleb128(data, cursor)?;
                cursor += n;
                typed.push((type_idx, addr));
            }
            let catch_all = if size <= 0 {
                let (addr, n) = read_uleb128(data, cursor)?;
                cursor += n;
                Some(addr)
            } else {
                None
            };
            handlers.push(CatchHandler { typed, catch_all });
        }
        for (start_addr, insn_count, handler_off) in raw_tries {
            let handler_idx = handler_starts
                .iter()
                .position(|&off| off == handler_off)
                .ok_or_else(|| {
                    DexError::Message(format!("unknown catch handler_off {handler_off}"))
                })? as u16;
            tries.push(TryItem {
                start_addr,
                insn_count,
                handler_idx,
            });
        }
    }
    let debug_info = if debug_info_off == 0 || debug_info_off == NO_INDEX {
        None
    } else {
        Some(read_debug_info(data, debug_info_off as usize)?)
    };
    Ok(CodeItem {
        registers_size,
        ins_size,
        outs_size,
        debug_info,
        insns,
        tries,
        handlers,
    })
}
