use crate::checksum::{adler32, sha1};
use crate::error::{DexError, Result};
use crate::opcodes::walk_instructions;
use crate::parse::{logical_files, parse_container};
use crate::reader::{DexVersion, NO_INDEX, Reader};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    pub version: DexVersion,
    pub file_size: u32,
    pub string_ids: u32,
    pub type_ids: u32,
    pub proto_ids: u32,
    pub field_ids: u32,
    pub method_ids: u32,
    pub class_defs: u32,
}

/// Verify structural invariants of a file with a single DEX.
pub fn verify_dex(data: &[u8]) -> Result<VerifyReport> {
    let mut reports = verify_container(data)?;
    if reports.len() != 1 {
        return Err(DexError::MultipleDexInContainer(reports.len()));
    }
    Ok(reports.remove(0))
}

/// Verify every logical DEX of a file. Files up to version 040 always hold one.
pub fn verify_container(data: &[u8]) -> Result<Vec<VerifyReport>> {
    let reader = Reader::new(data);
    for (_, header) in logical_files(&reader)? {
        let base = header.header_offset.unwrap_or(0) as usize;
        let own = &data[base..base + header.file_size as usize];
        let computed_checksum = adler32(&own[12..]);
        if computed_checksum != header.checksum {
            return Err(DexError::ChecksumMismatch {
                header: header.checksum,
                computed: computed_checksum,
            });
        }
        if sha1(&own[32..]) != header.signature {
            return Err(DexError::SignatureMismatch);
        }
        if header.map_off == 0 || header.map_off as usize >= data.len() {
            return Err(DexError::InvalidMap(
                "map_off missing or out of range".into(),
            ));
        }
    }
    parse_container(data)?.iter().map(verify_parsed).collect()
}

fn verify_parsed(dex: &crate::ir::DexFile) -> Result<VerifyReport> {
    let header = &dex.header;
    check_string_order(&dex.strings)?;
    check_type_order(dex)?;
    check_proto_order(dex)?;
    check_field_order(dex)?;
    check_method_order(dex)?;
    check_index_bounds(dex)?;
    check_code_items(dex)?;

    Ok(VerifyReport {
        version: dex.version,
        file_size: header.file_size,
        string_ids: header.string_ids_size,
        type_ids: header.type_ids_size,
        proto_ids: header.proto_ids_size,
        field_ids: header.field_ids_size,
        method_ids: header.method_ids_size,
        class_defs: header.class_defs_size,
    })
}

fn check_string_order(strings: &[crate::mutf8::DexString]) -> Result<()> {
    for pair in strings.windows(2) {
        if pair[0].cmp(&pair[1]) != std::cmp::Ordering::Less {
            return Err(DexError::UnorderedTable {
                table: "string_ids",
            });
        }
    }
    Ok(())
}

fn check_type_order(dex: &crate::ir::DexFile) -> Result<()> {
    for pair in dex.types.windows(2) {
        if pair[0] >= pair[1] {
            return Err(DexError::UnorderedTable { table: "type_ids" });
        }
    }
    Ok(())
}

fn check_proto_order(dex: &crate::ir::DexFile) -> Result<()> {
    for pair in dex.protos.windows(2) {
        let a = (&pair[0].return_type_idx, &pair[0].parameters);
        let b = (&pair[1].return_type_idx, &pair[1].parameters);
        if a >= b {
            return Err(DexError::UnorderedTable { table: "proto_ids" });
        }
    }
    Ok(())
}

fn check_field_order(dex: &crate::ir::DexFile) -> Result<()> {
    for pair in dex.fields.windows(2) {
        let a = (pair[0].class_idx, pair[0].name_idx, pair[0].type_idx);
        let b = (pair[1].class_idx, pair[1].name_idx, pair[1].type_idx);
        if a >= b {
            return Err(DexError::UnorderedTable { table: "field_ids" });
        }
    }
    Ok(())
}

fn check_method_order(dex: &crate::ir::DexFile) -> Result<()> {
    for pair in dex.methods.windows(2) {
        let a = (pair[0].class_idx, pair[0].name_idx, pair[0].proto_idx);
        let b = (pair[1].class_idx, pair[1].name_idx, pair[1].proto_idx);
        if a >= b {
            return Err(DexError::UnorderedTable {
                table: "method_ids",
            });
        }
    }
    Ok(())
}

fn check_index_bounds(dex: &crate::ir::DexFile) -> Result<()> {
    let strings = dex.strings.len() as u32;
    let types = dex.types.len() as u32;
    let protos = dex.protos.len() as u32;
    let fields = dex.fields.len() as u32;
    let methods = dex.methods.len() as u32;
    for &idx in &dex.types {
        bound("string_ids", idx, strings)?;
    }
    for proto in &dex.protos {
        bound("string_ids", proto.shorty_idx, strings)?;
        bound("type_ids", proto.return_type_idx, types)?;
        for p in &proto.parameters {
            bound("type_ids", u32::from(*p), types)?;
        }
    }
    for field in &dex.fields {
        bound("type_ids", u32::from(field.class_idx), types)?;
        bound("type_ids", u32::from(field.type_idx), types)?;
        bound("string_ids", field.name_idx, strings)?;
    }
    for method in &dex.methods {
        bound("type_ids", u32::from(method.class_idx), types)?;
        bound("proto_ids", u32::from(method.proto_idx), protos)?;
        bound("string_ids", method.name_idx, strings)?;
    }
    for class in &dex.classes {
        bound("type_ids", class.class_idx, types)?;
        if class.superclass_idx != NO_INDEX {
            bound("type_ids", class.superclass_idx, types)?;
        }
        if class.source_file_idx != NO_INDEX {
            bound("string_ids", class.source_file_idx, strings)?;
        }
        if let Some(data) = &class.class_data {
            for field in data.static_fields.iter().chain(data.instance_fields.iter()) {
                bound("field_ids", field.field_idx, fields)?;
            }
            for method in data
                .direct_methods
                .iter()
                .chain(data.virtual_methods.iter())
            {
                bound("method_ids", method.method_idx, methods)?;
            }
        }
    }
    Ok(())
}

fn bound(table: &'static str, index: u32, size: u32) -> Result<()> {
    if index >= size {
        Err(DexError::IndexOutOfBounds { table, index, size })
    } else {
        Ok(())
    }
}

fn check_code_items(dex: &crate::ir::DexFile) -> Result<()> {
    for class in &dex.classes {
        let Some(data) = &class.class_data else {
            continue;
        };
        for method in data
            .direct_methods
            .iter()
            .chain(data.virtual_methods.iter())
        {
            if let Some(code) = &method.code {
                walk_instructions(&code.insns)?;
            }
        }
    }
    Ok(())
}
