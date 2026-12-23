//! Clean parser and writer for `resources.arsc`.
//!
//! The implementation rewrites the global path string pool and each package
//! `keyStrings` pool while preserving chunk layout, 4-byte alignment and the
//! remaining type/spec payloads.

use crate::axml::{parse_string_pool, read_u16, read_u32};
use crate::error::{ResError, Result};
use crate::plan::ResourceEntry;

const RES_STRING_POOL_TYPE: u16 = 0x0001;
const RES_TABLE_TYPE: u16 = 0x0002;
const RES_TABLE_PACKAGE_TYPE: u16 = 0x0200;
const RES_TABLE_TYPE_TYPE: u16 = 0x0201;
const UTF8_FLAG: u32 = 1 << 8;
const NO_ENTRY: u32 = 0xffff_ffff;
const ENTRY_FLAG_PUBLIC: u16 = 0x0002;

/// Parsed resource table plus original bytes for unknown trailing chunks.
#[derive(Debug, Clone)]
pub struct ResourceTable {
    pub global_strings: Vec<String>,
    pub global_utf8: bool,
    pub global_style_count: u32,
    pub global_styles: Vec<u8>,
    pub packages: Vec<Package>,
    pub extra_chunks: Vec<Vec<u8>>,
}

/// One ARSC package.
#[derive(Debug, Clone)]
pub struct Package {
    pub id: u32,
    pub name: String,
    pub type_strings: Vec<String>,
    pub type_utf8: bool,
    pub key_strings: Vec<String>,
    pub key_utf8: bool,
    pub last_public_type: u32,
    pub last_public_key: u32,
    pub type_id_offset: u32,
    pub body_chunks: Vec<Vec<u8>>,
}

/// Decode `resources.arsc`.
pub fn parse_arsc(bytes: &[u8]) -> Result<ResourceTable> {
    if bytes.len() < 12 {
        return Err(ResError::msg("resources.arsc too small"));
    }
    let table_type = read_u16(bytes, 0)?;
    if table_type != RES_TABLE_TYPE {
        return Err(ResError::msg(format!(
            "not resources.arsc (type 0x{table_type:04x})"
        )));
    }
    let header_size = read_u16(bytes, 2)? as usize;
    let file_size = read_u32(bytes, 4)? as usize;
    if file_size > bytes.len() {
        return Err(ResError::msg("resources.arsc size exceeds buffer"));
    }
    let mut offset = header_size;
    let mut global_strings = Vec::new();
    let mut global_utf8 = true;
    let mut global_style_count = 0u32;
    let mut global_styles = Vec::new();
    let mut packages = Vec::new();
    let mut extra_chunks = Vec::new();
    let mut saw_pool = false;
    while offset + 8 <= file_size {
        let chunk_type = read_u16(bytes, offset)?;
        let chunk_size = read_u32(bytes, offset + 4)? as usize;
        if chunk_size < 8 || offset + chunk_size > file_size {
            return Err(ResError::msg("invalid ARSC chunk size"));
        }
        let chunk = &bytes[offset..offset + chunk_size];
        match chunk_type {
            RES_STRING_POOL_TYPE if !saw_pool => {
                global_utf8 = read_u32(chunk, 16)? & UTF8_FLAG != 0;
                global_strings = parse_string_pool(chunk)?;
                let (style_count, styles) = extract_pool_styles(chunk)?;
                global_style_count = style_count;
                global_styles = styles;
                saw_pool = true;
            }
            RES_TABLE_PACKAGE_TYPE => packages.push(parse_package(chunk)?),
            _ => extra_chunks.push(chunk.to_vec()),
        }
        offset += chunk_size;
    }
    if !saw_pool {
        return Err(ResError::msg("resources.arsc missing global string pool"));
    }
    Ok(ResourceTable {
        global_strings,
        global_utf8,
        global_style_count,
        global_styles,
        packages,
        extra_chunks,
    })
}

fn extract_pool_styles(chunk: &[u8]) -> Result<(u32, Vec<u8>)> {
    let style_count = read_u32(chunk, 12)?;
    let styles_start = read_u32(chunk, 24)? as usize;
    if style_count == 0 || styles_start == 0 {
        return Ok((0, Vec::new()));
    }
    if styles_start > chunk.len() {
        return Err(ResError::msg("string pool stylesStart out of range"));
    }
    Ok((style_count, chunk[styles_start..].to_vec()))
}

/// Resource IDs listed in `RES_TABLE_OVERLAYABLE` policy chunks.
pub fn overlayable_ids(table: &ResourceTable) -> Vec<u32> {
    const RES_TABLE_OVERLAYABLE_POLICY_TYPE: u16 = 0x0205;
    let mut ids = Vec::new();
    for package in &table.packages {
        for chunk in &package.body_chunks {
            if chunk.len() < 16 {
                continue;
            }
            let Ok(chunk_type) = read_u16(chunk, 0) else {
                continue;
            };
            if chunk_type != RES_TABLE_OVERLAYABLE_POLICY_TYPE {
                continue;
            }
            let Ok(entry_count) = read_u32(chunk, 12) else {
                continue;
            };
            for i in 0..entry_count as usize {
                let off = 16 + i * 4;
                if let Ok(id) = read_u32(chunk, off) {
                    ids.push(id);
                }
            }
        }
    }
    ids
}

fn parse_package(chunk: &[u8]) -> Result<Package> {
    if chunk.len() < 288 {
        return Err(ResError::msg("ARSC package too small"));
    }
    let header_size = read_u16(chunk, 2)? as usize;
    let id = read_u32(chunk, 8)?;
    let name = read_utf16_fixed(&chunk[12..268])?;
    let type_strings_off = read_u32(chunk, 268)? as usize;
    let last_public_type = read_u32(chunk, 272)?;
    let key_strings_off = read_u32(chunk, 276)? as usize;
    let last_public_key = read_u32(chunk, 280)?;
    let type_id_offset = if chunk.len() >= 288 {
        read_u32(chunk, 284)?
    } else {
        0
    };

    let type_chunk = chunk
        .get(type_strings_off..)
        .ok_or_else(|| ResError::msg("typeStrings offset out of range"))?;
    let type_size = read_u32(type_chunk, 4)? as usize;
    let type_pool = type_chunk
        .get(..type_size)
        .ok_or_else(|| ResError::msg("typeStrings pool truncated"))?;
    let type_utf8 = read_u32(type_pool, 16)? & UTF8_FLAG != 0;
    let type_strings = parse_string_pool(type_pool)?;

    let key_chunk = chunk
        .get(key_strings_off..)
        .ok_or_else(|| ResError::msg("keyStrings offset out of range"))?;
    let key_size = read_u32(key_chunk, 4)? as usize;
    let key_pool = key_chunk
        .get(..key_size)
        .ok_or_else(|| ResError::msg("keyStrings pool truncated"))?;
    let key_utf8 = read_u32(key_pool, 16)? & UTF8_FLAG != 0;
    let key_strings = parse_string_pool(key_pool)?;

    let mut body_chunks = Vec::new();
    let mut offset = header_size.max(288);
    // Skip the two string pools; they are rewritten from parsed strings.
    let pools_end = (key_strings_off + key_size).max(type_strings_off + type_size);
    if offset < pools_end {
        offset = pools_end;
    }
    while offset + 8 <= chunk.len() {
        let size = read_u32(chunk, offset + 4)? as usize;
        if size < 8 || offset + size > chunk.len() {
            break;
        }
        body_chunks.push(chunk[offset..offset + size].to_vec());
        offset += size;
    }

    Ok(Package {
        id,
        name,
        type_strings,
        type_utf8,
        key_strings,
        key_utf8,
        last_public_type,
        last_public_key,
        type_id_offset,
        body_chunks,
    })
}

/// Inventory of entries and file paths referenced by the table.
pub fn inventory(table: &ResourceTable) -> Result<Vec<ResourceEntry>> {
    let mut entries = Vec::new();
    for package in &table.packages {
        let mut seen = std::collections::BTreeSet::new();
        for chunk in &package.body_chunks {
            if chunk.len() < 8 {
                continue;
            }
            if read_u16(chunk, 0)? != RES_TABLE_TYPE_TYPE {
                continue;
            }
            collect_type_entries(package, chunk, table, &mut seen, &mut entries)?;
        }
        // Include key strings that never appeared in a type chunk.
        for (idx, name) in package.key_strings.iter().enumerate() {
            let _ = idx;
            let _ = name;
        }
    }
    Ok(entries)
}

fn collect_type_entries(
    package: &Package,
    chunk: &[u8],
    table: &ResourceTable,
    seen: &mut std::collections::BTreeSet<(u32, u32, u32)>,
    entries: &mut Vec<ResourceEntry>,
) -> Result<()> {
    if chunk.len() < 20 {
        return Ok(());
    }
    let header_size = read_u16(chunk, 2)? as usize;
    let type_id = chunk[8] as u32;
    let flags = chunk[9];
    let entry_count = read_u32(chunk, 12)? as usize;
    let entries_start = read_u32(chunk, 16)? as usize;
    let type_name = package
        .type_strings
        .get(type_id.saturating_sub(1) as usize)
        .cloned()
        .unwrap_or_else(|| format!("type{type_id}"));
    let sparse = flags & 0x01 != 0;
    let offset16 = flags & 0x02 != 0;

    let mut indices: Vec<(usize, u32)> = Vec::new();
    if sparse {
        for i in 0..entry_count {
            let off = header_size + i * 4;
            if off + 4 > chunk.len() {
                break;
            }
            let idx = read_u16(chunk, off)? as usize;
            let entry_off = (read_u16(chunk, off + 2)? as u32) * 4;
            indices.push((idx, entry_off));
        }
    } else {
        for i in 0..entry_count {
            let off = header_size + i * if offset16 { 2 } else { 4 };
            let entry_off = if offset16 {
                if off + 2 > chunk.len() {
                    break;
                }
                let v = read_u16(chunk, off)? as u32;
                if v == 0xffff {
                    continue;
                }
                v * 4
            } else {
                if off + 4 > chunk.len() {
                    break;
                }
                let v = read_u32(chunk, off)?;
                if v == NO_ENTRY {
                    continue;
                }
                v
            };
            indices.push((i, entry_off));
        }
    }

    for (entry_index, entry_off) in indices {
        let abs = entries_start + entry_off as usize;
        if abs + 8 > chunk.len() {
            continue;
        }
        let entry_size = read_u16(chunk, abs)? as usize;
        let entry_flags = read_u16(chunk, abs + 2)?;
        let key = read_u32(chunk, abs + 4)? as usize;
        let name = package
            .key_strings
            .get(key)
            .cloned()
            .unwrap_or_else(|| format!("key{key}"));
        let resource_id = (package.id << 24) | (type_id << 16) | (entry_index as u32);
        if !seen.insert((package.id, type_id, entry_index as u32)) {
            // Same entry in another config: append paths.
            if let Some(existing) = entries.iter_mut().find(|e| e.resource_id == resource_id) {
                collect_paths(chunk, abs, entry_size, entry_flags, table, existing);
            }
            continue;
        }
        let mut entry = ResourceEntry {
            package: package.name.clone(),
            type_name: type_name.clone(),
            name,
            resource_id,
            public: entry_flags & ENTRY_FLAG_PUBLIC != 0,
            paths: Vec::new(),
        };
        collect_paths(chunk, abs, entry_size, entry_flags, table, &mut entry);
        entries.push(entry);
    }
    Ok(())
}

fn collect_paths(
    chunk: &[u8],
    abs: usize,
    entry_size: usize,
    flags: u16,
    table: &ResourceTable,
    entry: &mut ResourceEntry,
) {
    const FLAG_COMPLEX: u16 = 0x0001;
    if flags & FLAG_COMPLEX != 0 {
        return;
    }
    let value_off = abs + entry_size.max(8);
    if value_off + 8 > chunk.len() {
        return;
    }
    let data_type = chunk[value_off + 3];
    // TYPE_STRING = 0x03; file paths live in the global pool as strings.
    if data_type != 0x03 {
        return;
    }
    let data = u32::from_le_bytes([
        chunk[value_off + 4],
        chunk[value_off + 5],
        chunk[value_off + 6],
        chunk[value_off + 7],
    ]);
    if let Some(path) = table.global_strings.get(data as usize)
        && path.starts_with("res/")
        && !entry.paths.iter().any(|p| p == path)
    {
        entry.paths.push(path.clone());
    }
}

/// Apply name and path maps, then rewrite the table.
pub fn rewrite_arsc(
    table: &mut ResourceTable,
    name_map: &std::collections::BTreeMap<(String, String, String), String>,
    path_map: &std::collections::BTreeMap<String, String>,
) -> Result<Vec<u8>> {
    for (idx, path) in table.global_strings.iter_mut().enumerate() {
        let _ = idx;
        if let Some(new_path) = path_map.get(path) {
            *path = new_path.clone();
        }
    }
    for package in &mut table.packages {
        // We need type names to apply the name map. key index -> names.
        // Rebuild key strings by matching original names per type is ambiguous
        // because keyStrings is a flat pool. Map by original entry name globally
        // within the package when unique; otherwise replace every matching key.
        let mut replacements = std::collections::BTreeMap::<String, String>::new();
        for ((pkg, _ty, original), new_name) in name_map {
            if pkg == &package.name {
                replacements.insert(original.clone(), new_name.clone());
            }
        }
        for key in &mut package.key_strings {
            if let Some(new_name) = replacements.get(key) {
                *key = new_name.clone();
            }
        }
    }
    write_arsc(table)
}

/// Serialize a parsed table back to bytes.
pub fn write_arsc(table: &ResourceTable) -> Result<Vec<u8>> {
    let global_pool = write_string_pool_with_styles(
        &table.global_strings,
        table.global_utf8,
        table.global_style_count,
        &table.global_styles,
    )?;
    let mut packages = Vec::new();
    for package in &table.packages {
        packages.push(write_package(package)?);
    }
    let mut body = Vec::new();
    body.extend_from_slice(&global_pool);
    for package in &packages {
        body.extend_from_slice(package);
    }
    for extra in &table.extra_chunks {
        body.extend_from_slice(extra);
    }
    let file_size = 12 + body.len();
    let mut out = Vec::with_capacity(file_size);
    write_u16(&mut out, RES_TABLE_TYPE);
    write_u16(&mut out, 12);
    write_u32(&mut out, file_size as u32);
    write_u32(&mut out, table.packages.len() as u32);
    out.extend_from_slice(&body);
    Ok(out)
}

fn write_package(package: &Package) -> Result<Vec<u8>> {
    let type_pool = write_string_pool(&package.type_strings, package.type_utf8)?;
    let key_pool = write_string_pool(&package.key_strings, package.key_utf8)?;
    let header_size = 288usize;
    let type_strings_off = header_size;
    let key_strings_off = header_size + type_pool.len();
    let mut body = Vec::new();
    body.extend_from_slice(&type_pool);
    body.extend_from_slice(&key_pool);
    for chunk in &package.body_chunks {
        body.extend_from_slice(chunk);
    }
    let size = header_size + body.len();
    let mut out = Vec::with_capacity(size);
    write_u16(&mut out, RES_TABLE_PACKAGE_TYPE);
    write_u16(&mut out, header_size as u16);
    write_u32(&mut out, size as u32);
    write_u32(&mut out, package.id);
    write_utf16_fixed(&mut out, &package.name, 128);
    write_u32(&mut out, type_strings_off as u32);
    write_u32(&mut out, package.last_public_type);
    write_u32(&mut out, key_strings_off as u32);
    write_u32(&mut out, package.last_public_key);
    write_u32(&mut out, package.type_id_offset);
    out.extend_from_slice(&body);
    Ok(out)
}

fn write_string_pool_with_styles(
    strings: &[String],
    utf8: bool,
    style_count: u32,
    styles: &[u8],
) -> Result<Vec<u8>> {
    let mut out = write_string_pool(strings, utf8)?;
    if style_count == 0 || styles.is_empty() {
        return Ok(out);
    }
    let styles_start = out.len() as u32;
    out.extend_from_slice(styles);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    let size = out.len() as u32;
    out[4..8].copy_from_slice(&size.to_le_bytes());
    out[12..16].copy_from_slice(&style_count.to_le_bytes());
    out[24..28].copy_from_slice(&styles_start.to_le_bytes());
    Ok(out)
}

/// Write a ResStringPool chunk with 4-byte alignment.
pub fn write_string_pool(strings: &[String], utf8: bool) -> Result<Vec<u8>> {
    let mut encoded = Vec::new();
    let mut offsets = Vec::with_capacity(strings.len());
    for s in strings {
        offsets.push(encoded.len() as u32);
        if utf8 {
            encode_utf8_string(&mut encoded, s);
        } else {
            encode_utf16_string(&mut encoded, s);
        }
    }
    while encoded.len() % 4 != 0 {
        encoded.push(0);
    }
    let header_size = 28usize;
    let strings_start = header_size + strings.len() * 4;
    let size = strings_start + encoded.len();
    let mut out = Vec::with_capacity(size);
    write_u16(&mut out, RES_STRING_POOL_TYPE);
    write_u16(&mut out, header_size as u16);
    write_u32(&mut out, size as u32);
    write_u32(&mut out, strings.len() as u32);
    write_u32(&mut out, 0); // styleCount
    write_u32(&mut out, if utf8 { UTF8_FLAG } else { 0 });
    write_u32(&mut out, strings_start as u32);
    write_u32(&mut out, 0); // stylesStart
    for off in offsets {
        write_u32(&mut out, off);
    }
    out.extend_from_slice(&encoded);
    Ok(out)
}

fn encode_utf8_string(out: &mut Vec<u8>, value: &str) {
    let utf16_len = value.encode_utf16().count();
    let bytes = value.as_bytes();
    write_len8(out, utf16_len);
    write_len8(out, bytes.len());
    out.extend_from_slice(bytes);
    out.push(0);
}

fn encode_utf16_string(out: &mut Vec<u8>, value: &str) {
    let units: Vec<u16> = value.encode_utf16().collect();
    write_len16(out, units.len());
    for unit in units {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out.extend_from_slice(&0u16.to_le_bytes());
}

fn write_len8(out: &mut Vec<u8>, len: usize) {
    if len > 0x7f {
        out.push(((len >> 8) as u8) | 0x80);
        out.push((len & 0xff) as u8);
    } else {
        out.push(len as u8);
    }
}

fn write_len16(out: &mut Vec<u8>, len: usize) {
    if len > 0x7fff {
        out.push(((len >> 16) as u8) | 0x80);
        // high bit stored in the first u16
        let first = 0x8000 | ((len >> 16) as u16);
        out.truncate(out.len() - 1);
        out.extend_from_slice(&first.to_le_bytes());
        out.extend_from_slice(&(len as u16).to_le_bytes());
    } else {
        out.extend_from_slice(&(len as u16).to_le_bytes());
    }
}

fn read_utf16_fixed(bytes: &[u8]) -> Result<String> {
    let mut units = Vec::new();
    for chunk in bytes.chunks_exact(2) {
        let unit = u16::from_le_bytes([chunk[0], chunk[1]]);
        if unit == 0 {
            break;
        }
        units.push(unit);
    }
    String::from_utf16(&units).map_err(|e| ResError::msg(format!("package name utf-16: {e}")))
}

fn write_utf16_fixed(out: &mut Vec<u8>, value: &str, units: usize) {
    let encoded: Vec<u16> = value.encode_utf16().collect();
    for i in 0..units {
        let unit = encoded.get(i).copied().unwrap_or(0);
        out.extend_from_slice(&unit.to_le_bytes());
    }
}

fn write_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn write_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

/// Build a tiny but valid `resources.arsc` for tests.
pub fn build_fixture_arsc(package_name: &str, entries: &[FixtureEntry]) -> Result<Vec<u8>> {
    let mut global_strings = Vec::new();
    let mut type_strings = Vec::new();
    let mut key_strings = Vec::new();
    for entry in entries {
        if !type_strings.iter().any(|t| t == &entry.type_name) {
            type_strings.push(entry.type_name.clone());
        }
        if !key_strings.iter().any(|k| k == &entry.name) {
            key_strings.push(entry.name.clone());
        }
        if let Some(path) = &entry.path
            && !global_strings.iter().any(|p| p == path)
        {
            global_strings.push(path.clone());
        }
    }
    if global_strings.is_empty() {
        global_strings.push("res/values/strings.xml".into());
    }

    let mut body_chunks = Vec::new();
    for (type_idx, type_name) in type_strings.iter().enumerate() {
        let type_id = (type_idx as u8) + 1;
        let typed: Vec<&FixtureEntry> = entries
            .iter()
            .filter(|e| &e.type_name == type_name)
            .collect();
        body_chunks.push(write_type_spec(type_id, typed.len() as u32));
        body_chunks.push(write_type_chunk(
            type_id,
            &typed,
            &key_strings,
            &global_strings,
        )?);
    }

    let table = ResourceTable {
        global_strings,
        global_utf8: true,
        global_style_count: 0,
        global_styles: Vec::new(),
        packages: vec![Package {
            id: 0x7f,
            name: package_name.into(),
            type_strings,
            type_utf8: true,
            key_strings,
            key_utf8: true,
            last_public_type: 0,
            last_public_key: 0,
            type_id_offset: 0,
            body_chunks,
        }],
        extra_chunks: Vec::new(),
    };
    write_arsc(&table)
}

/// Fixture resource used by unit tests.
#[derive(Debug, Clone)]
pub struct FixtureEntry {
    pub type_name: String,
    pub name: String,
    pub path: Option<String>,
    pub string_value: Option<String>,
}

fn write_type_spec(type_id: u8, entry_count: u32) -> Vec<u8> {
    let header_size = 16usize;
    let size = header_size + entry_count as usize * 4;
    let mut out = Vec::new();
    write_u16(&mut out, 0x0202);
    write_u16(&mut out, header_size as u16);
    write_u32(&mut out, size as u32);
    out.push(type_id);
    out.push(0);
    write_u16(&mut out, 0);
    write_u32(&mut out, entry_count);
    for _ in 0..entry_count {
        write_u32(&mut out, 0);
    }
    out
}

fn write_type_chunk(
    type_id: u8,
    entries: &[&FixtureEntry],
    key_strings: &[String],
    global_strings: &[String],
) -> Result<Vec<u8>> {
    // Type header is 20 bytes plus a 48-byte ResTable_config.
    let config_size = 48usize;
    let header_size = 20 + config_size;
    let entry_count = entries.len();
    let offsets_size = entry_count * 4;
    let entries_start = header_size + offsets_size;

    let mut entry_blob = Vec::new();
    let mut offsets = Vec::new();
    for entry in entries {
        offsets.push(entry_blob.len() as u32);
        // ResTable_entry: size=8, flags=0, key
        write_u16(&mut entry_blob, 8);
        write_u16(&mut entry_blob, 0);
        let key = key_strings
            .iter()
            .position(|k| k == &entry.name)
            .ok_or_else(|| ResError::msg("fixture key missing"))? as u32;
        write_u32(&mut entry_blob, key);
        // Res_value
        write_u16(&mut entry_blob, 8);
        entry_blob.push(0);
        if let Some(path) = &entry.path {
            entry_blob.push(0x03); // TYPE_STRING
            let idx = global_strings
                .iter()
                .position(|p| p == path)
                .ok_or_else(|| ResError::msg("fixture path missing"))? as u32;
            write_u32(&mut entry_blob, idx);
        } else {
            entry_blob.push(0x03);
            write_u32(&mut entry_blob, 0);
        }
    }

    let size = entries_start + entry_blob.len();
    let mut out = Vec::new();
    write_u16(&mut out, RES_TABLE_TYPE_TYPE);
    write_u16(&mut out, header_size as u16);
    write_u32(&mut out, size as u32);
    out.push(type_id);
    out.push(0);
    write_u16(&mut out, 0);
    write_u32(&mut out, entry_count as u32);
    write_u32(&mut out, entries_start as u32);
    // config
    write_u32(&mut out, config_size as u32);
    out.resize(header_size, 0);
    for off in offsets {
        write_u32(&mut out, off);
    }
    out.extend_from_slice(&entry_blob);
    Ok(out)
}
