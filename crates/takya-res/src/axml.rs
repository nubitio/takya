//! Minimal binary Android XML (AXML) reader for `AndroidManifest.xml`.

use crate::error::{ResError, Result};
use crate::plan::ManifestKeeps;
use crate::whitelist::parse_resource_ref;

const RES_XML_TYPE: u16 = 0x0003;
const RES_STRING_POOL_TYPE: u16 = 0x0001;
const RES_XML_RESOURCE_MAP_TYPE: u16 = 0x0180;
const RES_XML_START_ELEMENT_TYPE: u16 = 0x0102;
const TYPE_REFERENCE: u8 = 0x01;
const TYPE_ATTRIBUTE: u8 = 0x02;
const TYPE_STRING: u8 = 0x03;

/// Collect resource keeps from a binary manifest.
pub fn collect_axml_keeps(bytes: &[u8]) -> Result<ManifestKeeps> {
    let mut keeps = ManifestKeeps::default();
    if bytes.len() < 8 {
        return Err(ResError::msg("AXML too small"));
    }
    let xml_type = read_u16(bytes, 0)?;
    if xml_type != RES_XML_TYPE {
        return Err(ResError::msg(format!(
            "not binary XML (type 0x{xml_type:04x})"
        )));
    }
    let file_size = read_u32(bytes, 4)? as usize;
    if file_size > bytes.len() {
        return Err(ResError::msg("AXML size exceeds buffer"));
    }

    let mut offset = 8usize;
    let mut strings: Vec<String> = Vec::new();
    while offset + 8 <= file_size {
        let chunk_type = read_u16(bytes, offset)?;
        let header_size = read_u16(bytes, offset + 2)? as usize;
        let chunk_size = read_u32(bytes, offset + 4)? as usize;
        if chunk_size < 8 || offset + chunk_size > file_size {
            return Err(ResError::msg("invalid AXML chunk size"));
        }
        match chunk_type {
            RES_STRING_POOL_TYPE => {
                strings = parse_string_pool(&bytes[offset..offset + chunk_size])?;
            }
            RES_XML_RESOURCE_MAP_TYPE => {}
            RES_XML_START_ELEMENT_TYPE => {
                parse_start_element(
                    &bytes[offset..offset + chunk_size],
                    header_size,
                    &strings,
                    &mut keeps,
                )?;
            }
            _ => {}
        }
        offset += chunk_size;
    }
    Ok(keeps)
}

fn parse_start_element(
    chunk: &[u8],
    header_size: usize,
    strings: &[String],
    keeps: &mut ManifestKeeps,
) -> Result<()> {
    if chunk.len() < header_size + 20 {
        return Ok(());
    }
    // ResXMLTree_attrExt starts at header_size (typically 16).
    let ext = header_size;
    if ext + 20 > chunk.len() {
        return Ok(());
    }
    let attr_start = read_u16(chunk, ext + 8)? as usize;
    let attr_size = read_u16(chunk, ext + 10)? as usize;
    let attr_count = read_u16(chunk, ext + 12)? as usize;
    let attr_size = if attr_size == 0 { 20 } else { attr_size };
    let base = ext + attr_start;
    for i in 0..attr_count {
        let off = base + i * attr_size;
        if off + 20 > chunk.len() {
            break;
        }
        let raw_value = read_u32(chunk, off + 8)? as i32;
        let value_type = chunk[off + 15];
        let data = read_u32(chunk, off + 16)?;
        match value_type {
            TYPE_REFERENCE | TYPE_ATTRIBUTE => keeps.keep_id(data),
            TYPE_STRING => {
                if let Some(text) = string_at(strings, raw_value)
                    && let Some((ty, name)) = parse_resource_ref(text)
                {
                    keeps.keep_name(ty, name);
                }
                if let Some(text) = string_at(strings, data as i32)
                    && let Some((ty, name)) = parse_resource_ref(text)
                {
                    keeps.keep_name(ty, name);
                }
            }
            _ => {
                if let Some(text) = string_at(strings, raw_value)
                    && let Some((ty, name)) = parse_resource_ref(text)
                {
                    keeps.keep_name(ty, name);
                }
            }
        }
    }
    Ok(())
}

fn string_at(strings: &[String], index: i32) -> Option<&str> {
    if index < 0 {
        return None;
    }
    strings.get(index as usize).map(String::as_str)
}

/// Parse a ResStringPool chunk into UTF-8 strings.
pub fn parse_string_pool(chunk: &[u8]) -> Result<Vec<String>> {
    if chunk.len() < 28 {
        return Err(ResError::msg("string pool too small"));
    }
    let string_count = read_u32(chunk, 8)? as usize;
    let flags = read_u32(chunk, 16)?;
    let strings_start = read_u32(chunk, 20)? as usize;
    let utf8 = flags & (1 << 8) != 0;
    let mut strings = Vec::with_capacity(string_count);
    for i in 0..string_count {
        let off_pos = 28 + i * 4;
        let str_off = read_u32(chunk, off_pos)? as usize;
        let start = strings_start + str_off;
        if start >= chunk.len() {
            return Err(ResError::msg("string pool offset out of range"));
        }
        let value = if utf8 {
            read_utf8_string(chunk, start)?
        } else {
            read_utf16_string(chunk, start)?
        };
        strings.push(value);
    }
    Ok(strings)
}

fn read_utf8_string(data: &[u8], mut offset: usize) -> Result<String> {
    let (_, o1) = read_len8(data, offset)?;
    offset = o1;
    let (byte_len, o2) = read_len8(data, offset)?;
    offset = o2;
    if offset + byte_len > data.len() {
        return Err(ResError::msg("utf-8 string truncated"));
    }
    let slice = &data[offset..offset + byte_len];
    Ok(String::from_utf8_lossy(slice).into_owned())
}

fn read_utf16_string(data: &[u8], offset: usize) -> Result<String> {
    let (len, mut pos) = read_len16(data, offset)?;
    let mut units = Vec::with_capacity(len);
    for _ in 0..len {
        if pos + 2 > data.len() {
            return Err(ResError::msg("utf-16 string truncated"));
        }
        units.push(u16::from_le_bytes([data[pos], data[pos + 1]]));
        pos += 2;
    }
    String::from_utf16(&units).map_err(|e| ResError::msg(format!("invalid utf-16: {e}")))
}

fn read_len8(data: &[u8], offset: usize) -> Result<(usize, usize)> {
    if offset >= data.len() {
        return Err(ResError::msg("utf-8 length truncated"));
    }
    let first = data[offset];
    if first & 0x80 != 0 {
        if offset + 1 >= data.len() {
            return Err(ResError::msg("utf-8 length truncated"));
        }
        let len = (((first & 0x7f) as usize) << 8) | data[offset + 1] as usize;
        Ok((len, offset + 2))
    } else {
        Ok((first as usize, offset + 1))
    }
}

fn read_len16(data: &[u8], offset: usize) -> Result<(usize, usize)> {
    if offset + 2 > data.len() {
        return Err(ResError::msg("utf-16 length truncated"));
    }
    let first = u16::from_le_bytes([data[offset], data[offset + 1]]);
    if first & 0x8000 != 0 {
        if offset + 4 > data.len() {
            return Err(ResError::msg("utf-16 length truncated"));
        }
        let second = u16::from_le_bytes([data[offset + 2], data[offset + 3]]);
        let len = (((first & 0x7fff) as usize) << 16) | second as usize;
        Ok((len, offset + 4))
    } else {
        Ok((first as usize, offset + 2))
    }
}

pub(crate) fn read_u16(data: &[u8], offset: usize) -> Result<u16> {
    if offset + 2 > data.len() {
        return Err(ResError::msg("truncated u16"));
    }
    Ok(u16::from_le_bytes([data[offset], data[offset + 1]]))
}

pub(crate) fn read_u32(data: &[u8], offset: usize) -> Result<u32> {
    if offset + 4 > data.len() {
        return Err(ResError::msg("truncated u32"));
    }
    Ok(u32::from_le_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ]))
}
