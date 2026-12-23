use crate::error::{DexError, Result};
use crate::leb128::{
    read_sleb128, read_uleb128, read_uleb128p1, write_sleb128, write_uleb128, write_uleb128p1,
};
use crate::reader::{Reader, vec_for};

#[derive(Debug, Clone, PartialEq)]
pub enum EncodedValue {
    Byte(i8),
    Short(i16),
    Char(u16),
    Int(i32),
    Long(i64),
    Float(u32),
    Double(u64),
    MethodType(u32),
    MethodHandle(u32),
    String(u32),
    Type(u32),
    Field(u32),
    Method(u32),
    Enum(u32),
    Array(Vec<EncodedValue>),
    Annotation(EncodedAnnotation),
    Null,
    Boolean(bool),
}

impl Eq for EncodedValue {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedAnnotation {
    pub type_idx: u32,
    pub elements: Vec<(u32, EncodedValue)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedArray {
    pub values: Vec<EncodedValue>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnnotationItem {
    pub visibility: u8,
    pub annotation: EncodedAnnotation,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldAnnotation {
    pub field_idx: u32,
    pub annotations: Vec<AnnotationItem>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodAnnotation {
    pub method_idx: u32,
    pub annotations: Vec<AnnotationItem>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParameterAnnotation {
    pub method_idx: u32,
    pub parameter_annotations: Vec<Vec<AnnotationItem>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnnotationsDirectory {
    pub class_annotations: Vec<AnnotationItem>,
    pub fields: Vec<FieldAnnotation>,
    pub methods: Vec<MethodAnnotation>,
    pub parameters: Vec<ParameterAnnotation>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DebugInfo {
    pub line_start: u32,
    pub parameter_names: Vec<Option<u32>>,
    pub ops: Vec<DebugOp>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DebugOp {
    EndSequence,
    AdvancePc(u32),
    AdvanceLine(i32),
    StartLocal {
        register: u32,
        name_idx: Option<u32>,
        type_idx: Option<u32>,
    },
    StartLocalExtended {
        register: u32,
        name_idx: Option<u32>,
        type_idx: Option<u32>,
        sig_idx: Option<u32>,
    },
    EndLocal(u32),
    RestartLocal(u32),
    SetPrologueEnd,
    SetEpilogueBegin,
    SetFile(Option<u32>),
    Special {
        opcode: u8,
    },
}

fn read_unsigned_sized(data: &[u8], offset: usize, nbytes: usize) -> Result<u64> {
    if offset + nbytes > data.len() {
        return Err(DexError::Truncated {
            offset,
            needed: nbytes,
            available: data.len().saturating_sub(offset),
        });
    }
    let mut value = 0u64;
    for i in 0..nbytes {
        value |= u64::from(data[offset + i]) << (8 * i);
    }
    Ok(value)
}

fn sign_extend(value: u64, nbytes: usize) -> i64 {
    let bits = nbytes * 8;
    let shift = 64 - bits;
    ((value << shift) as i64) >> shift
}

/// Arrays and annotations nest. Compilers emit a handful of levels; the limit keeps a crafted file
/// from exhausting the stack here and in every later walk over the value.
const MAX_VALUE_DEPTH: usize = 64;

fn read_value_at(data: &[u8], offset: usize, depth: usize) -> Result<(EncodedValue, usize)> {
    if depth > MAX_VALUE_DEPTH {
        return Err(DexError::EncodedValue(format!(
            "values nested more than {MAX_VALUE_DEPTH} levels at {offset:#x}"
        )));
    }
    if offset >= data.len() {
        return Err(DexError::Truncated {
            offset,
            needed: 1,
            available: 0,
        });
    }
    let header = data[offset];
    let value_type = header & 0x1f;
    let value_arg = (header >> 5) as usize;
    let mut cursor = offset + 1;
    let sized = |cursor: &mut usize, max_arg: usize| -> Result<u64> {
        if value_arg > max_arg {
            return Err(DexError::EncodedValue(format!(
                "value_arg {value_arg} too large for type {value_type:#x}"
            )));
        }
        let nbytes = value_arg + 1;
        let v = read_unsigned_sized(data, *cursor, nbytes)?;
        *cursor += nbytes;
        Ok(v)
    };
    let value = match value_type {
        0x00 => EncodedValue::Byte(sign_extend(sized(&mut cursor, 0)?, 1) as i8),
        0x02 => EncodedValue::Short(sign_extend(sized(&mut cursor, 1)?, value_arg + 1) as i16),
        0x03 => EncodedValue::Char(sized(&mut cursor, 1)? as u16),
        0x04 => EncodedValue::Int(sign_extend(sized(&mut cursor, 3)?, value_arg + 1) as i32),
        0x06 => EncodedValue::Long(sign_extend(sized(&mut cursor, 7)?, value_arg + 1)),
        0x10 => {
            let nbytes = value_arg + 1;
            if nbytes > 4 {
                return Err(DexError::EncodedValue("float value_arg too large".into()));
            }
            let raw = read_unsigned_sized(data, cursor, nbytes)?;
            cursor += nbytes;
            EncodedValue::Float((raw << (8 * (4 - nbytes))) as u32)
        }
        0x11 => {
            let nbytes = value_arg + 1;
            if nbytes > 8 {
                return Err(DexError::EncodedValue("double value_arg too large".into()));
            }
            let raw = read_unsigned_sized(data, cursor, nbytes)?;
            cursor += nbytes;
            EncodedValue::Double(raw << (8 * (8 - nbytes)))
        }
        0x15 => EncodedValue::MethodType(sized(&mut cursor, 3)? as u32),
        0x16 => EncodedValue::MethodHandle(sized(&mut cursor, 3)? as u32),
        0x17 => EncodedValue::String(sized(&mut cursor, 3)? as u32),
        0x18 => EncodedValue::Type(sized(&mut cursor, 3)? as u32),
        0x19 => EncodedValue::Field(sized(&mut cursor, 3)? as u32),
        0x1a => EncodedValue::Method(sized(&mut cursor, 3)? as u32),
        0x1b => EncodedValue::Enum(sized(&mut cursor, 3)? as u32),
        0x1c => {
            let (array, next) = read_array_at(data, cursor, depth + 1)?;
            cursor = next;
            EncodedValue::Array(array.values)
        }
        0x1d => {
            let (ann, next) = read_annotation_at(data, cursor, depth + 1)?;
            cursor = next;
            EncodedValue::Annotation(ann)
        }
        0x1e => EncodedValue::Null,
        0x1f => EncodedValue::Boolean(value_arg != 0),
        other => {
            return Err(DexError::EncodedValue(format!(
                "unknown encoded_value type {other:#x}"
            )));
        }
    };
    Ok((value, cursor))
}

pub fn read_encoded_array(data: &[u8], offset: usize) -> Result<(EncodedArray, usize)> {
    read_array_at(data, offset, 0)
}

pub fn read_encoded_annotation(data: &[u8], offset: usize) -> Result<(EncodedAnnotation, usize)> {
    read_annotation_at(data, offset, 0)
}

fn read_array_at(data: &[u8], offset: usize, depth: usize) -> Result<(EncodedArray, usize)> {
    let (size, n) = read_uleb128(data, offset)?;
    let mut cursor = offset + n;
    let mut values = vec_for(size);
    for _ in 0..size {
        let (value, next) = read_value_at(data, cursor, depth)?;
        values.push(value);
        cursor = next;
    }
    Ok((EncodedArray { values }, cursor))
}

fn read_annotation_at(
    data: &[u8],
    offset: usize,
    depth: usize,
) -> Result<(EncodedAnnotation, usize)> {
    let (type_idx, n) = read_uleb128(data, offset)?;
    let mut cursor = offset + n;
    let (size, n) = read_uleb128(data, cursor)?;
    cursor += n;
    let mut elements = vec_for(size);
    for _ in 0..size {
        let (name_idx, n) = read_uleb128(data, cursor)?;
        cursor += n;
        let (value, next) = read_value_at(data, cursor, depth)?;
        elements.push((name_idx, value));
        cursor = next;
    }
    Ok((EncodedAnnotation { type_idx, elements }, cursor))
}

fn write_sized(out: &mut Vec<u8>, value_type: u8, raw: u64, nbytes: usize) {
    let arg = (nbytes - 1) as u8;
    out.push((arg << 5) | value_type);
    for i in 0..nbytes {
        out.push(((raw >> (8 * i)) & 0xff) as u8);
    }
}

fn min_signed_bytes(value: i64, max: usize) -> usize {
    for n in 1..=max {
        let bits = n * 8;
        let min = -(1i64 << (bits - 1));
        let maxv = (1i64 << (bits - 1)) - 1;
        if value >= min && value <= maxv {
            return n;
        }
    }
    max
}

fn min_unsigned_bytes(value: u64, max: usize) -> usize {
    for n in 1..=max {
        if n == 8 || value < (1u64 << (8 * n)) {
            return n;
        }
    }
    max
}

pub fn write_encoded_value(out: &mut Vec<u8>, value: &EncodedValue) {
    match value {
        EncodedValue::Byte(v) => write_sized(out, 0x00, *v as u8 as u64, 1),
        EncodedValue::Short(v) => {
            let n = min_signed_bytes(i64::from(*v), 2);
            write_sized(out, 0x02, (*v as u16 as u64) & ((1 << (8 * n)) - 1), n);
        }
        EncodedValue::Char(v) => {
            let n = min_unsigned_bytes(u64::from(*v), 2);
            write_sized(out, 0x03, u64::from(*v), n);
        }
        EncodedValue::Int(v) => {
            let n = min_signed_bytes(i64::from(*v), 4);
            write_sized(out, 0x04, (*v as u32 as u64) & mask(n), n);
        }
        EncodedValue::Long(v) => {
            let n = min_signed_bytes(*v, 8);
            write_sized(out, 0x06, (*v as u64) & mask64(n), n);
        }
        EncodedValue::Float(bits) => write_sized(out, 0x10, u64::from(*bits), 4),
        EncodedValue::Double(bits) => write_sized(out, 0x11, *bits, 8),
        EncodedValue::MethodType(v) => {
            let n = min_unsigned_bytes(u64::from(*v), 4);
            write_sized(out, 0x15, u64::from(*v), n);
        }
        EncodedValue::MethodHandle(v) => {
            let n = min_unsigned_bytes(u64::from(*v), 4);
            write_sized(out, 0x16, u64::from(*v), n);
        }
        EncodedValue::String(v) => {
            let n = min_unsigned_bytes(u64::from(*v), 4);
            write_sized(out, 0x17, u64::from(*v), n);
        }
        EncodedValue::Type(v) => {
            let n = min_unsigned_bytes(u64::from(*v), 4);
            write_sized(out, 0x18, u64::from(*v), n);
        }
        EncodedValue::Field(v) => {
            let n = min_unsigned_bytes(u64::from(*v), 4);
            write_sized(out, 0x19, u64::from(*v), n);
        }
        EncodedValue::Method(v) => {
            let n = min_unsigned_bytes(u64::from(*v), 4);
            write_sized(out, 0x1a, u64::from(*v), n);
        }
        EncodedValue::Enum(v) => {
            let n = min_unsigned_bytes(u64::from(*v), 4);
            write_sized(out, 0x1b, u64::from(*v), n);
        }
        EncodedValue::Array(values) => {
            out.push(0x1c);
            write_encoded_array(
                out,
                &EncodedArray {
                    values: values.clone(),
                },
            );
        }
        EncodedValue::Annotation(ann) => {
            out.push(0x1d);
            write_encoded_annotation(out, ann);
        }
        EncodedValue::Null => out.push(0x1e),
        EncodedValue::Boolean(v) => out.push((u8::from(*v) << 5) | 0x1f),
    }
}

fn mask(n: usize) -> u64 {
    if n >= 8 {
        u64::MAX
    } else {
        (1u64 << (8 * n)) - 1
    }
}

fn mask64(n: usize) -> u64 {
    mask(n)
}

pub fn write_encoded_array(out: &mut Vec<u8>, array: &EncodedArray) {
    write_uleb128(out, array.values.len() as u32);
    for value in &array.values {
        write_encoded_value(out, value);
    }
}

pub fn write_encoded_annotation(out: &mut Vec<u8>, ann: &EncodedAnnotation) {
    write_uleb128(out, ann.type_idx);
    write_uleb128(out, ann.elements.len() as u32);
    for (name, value) in &ann.elements {
        write_uleb128(out, *name);
        write_encoded_value(out, value);
    }
}

pub fn remap_encoded_value(
    value: &mut EncodedValue,
    strings: &[u32],
    types: &[u32],
    fields: &[u32],
    methods: &[u32],
    protos: &[u32],
    method_handles: &[u32],
) -> Result<()> {
    match value {
        EncodedValue::String(idx) | EncodedValue::Enum(idx) => {
            *idx = map_idx(strings, *idx, "string_ids")?;
        }
        EncodedValue::Type(idx) => *idx = map_idx(types, *idx, "type_ids")?,
        EncodedValue::Field(idx) => *idx = map_idx(fields, *idx, "field_ids")?,
        EncodedValue::Method(idx) => *idx = map_idx(methods, *idx, "method_ids")?,
        EncodedValue::MethodType(idx) => *idx = map_idx(protos, *idx, "proto_ids")?,
        EncodedValue::MethodHandle(idx) => {
            *idx = map_idx(method_handles, *idx, "method_handles")?;
        }
        EncodedValue::Array(values) => {
            for v in values {
                remap_encoded_value(v, strings, types, fields, methods, protos, method_handles)?;
            }
        }
        EncodedValue::Annotation(ann) => {
            remap_annotation(ann, strings, types, fields, methods, protos, method_handles)?;
        }
        _ => {}
    }
    Ok(())
}

pub fn remap_annotation(
    ann: &mut EncodedAnnotation,
    strings: &[u32],
    types: &[u32],
    fields: &[u32],
    methods: &[u32],
    protos: &[u32],
    method_handles: &[u32],
) -> Result<()> {
    ann.type_idx = map_idx(types, ann.type_idx, "type_ids")?;
    for (name, value) in &mut ann.elements {
        *name = map_idx(strings, *name, "string_ids")?;
        remap_encoded_value(
            value,
            strings,
            types,
            fields,
            methods,
            protos,
            method_handles,
        )?;
    }
    Ok(())
}

fn map_idx(table: &[u32], old: u32, name: &'static str) -> Result<u32> {
    table
        .get(old as usize)
        .copied()
        .ok_or(DexError::IndexOutOfBounds {
            table: name,
            index: old,
            size: table.len() as u32,
        })
}

fn read_annotation_item(data: &[u8], offset: usize) -> Result<AnnotationItem> {
    if offset >= data.len() {
        return Err(DexError::Truncated {
            offset,
            needed: 1,
            available: 0,
        });
    }
    let visibility = data[offset];
    let (annotation, _) = read_encoded_annotation(data, offset + 1)?;
    Ok(AnnotationItem {
        visibility,
        annotation,
    })
}

fn read_annotation_set(reader: &Reader<'_>, data: &[u8], off: u32) -> Result<Vec<AnnotationItem>> {
    if off == 0 {
        return Ok(Vec::new());
    }
    reader.require_align4(off)?;
    let base = reader.check_offset(off)?;
    let size = reader.u32(base)?;
    let mut items = vec_for(size);
    for i in 0..size {
        let item_off = reader.u32(base + 4 + (i as usize) * 4)?;
        if item_off == 0 {
            continue;
        }
        items.push(read_annotation_item(data, reader.check_offset(item_off)?)?);
    }
    Ok(items)
}

pub fn read_annotations_directory(
    reader: &Reader<'_>,
    data: &[u8],
    off: u32,
) -> Result<AnnotationsDirectory> {
    reader.require_align4(off)?;
    let base = reader.check_offset(off)?;
    let class_annotations_off = reader.u32(base)?;
    let fields_size = reader.u32(base + 4)?;
    let methods_size = reader.u32(base + 8)?;
    let params_size = reader.u32(base + 12)?;
    let mut cursor = base + 16;
    let class_annotations = read_annotation_set(reader, data, class_annotations_off)?;
    let mut fields = Vec::new();
    for _ in 0..fields_size {
        let field_idx = reader.u32(cursor)?;
        let annotations_off = reader.u32(cursor + 4)?;
        cursor += 8;
        fields.push(FieldAnnotation {
            field_idx,
            annotations: read_annotation_set(reader, data, annotations_off)?,
        });
    }
    let mut methods = Vec::new();
    for _ in 0..methods_size {
        let method_idx = reader.u32(cursor)?;
        let annotations_off = reader.u32(cursor + 4)?;
        cursor += 8;
        methods.push(MethodAnnotation {
            method_idx,
            annotations: read_annotation_set(reader, data, annotations_off)?,
        });
    }
    let mut parameters = Vec::new();
    for _ in 0..params_size {
        let method_idx = reader.u32(cursor)?;
        let annotations_off = reader.u32(cursor + 4)?;
        cursor += 8;
        let mut parameter_annotations = Vec::new();
        if annotations_off != 0 {
            reader.require_align4(annotations_off)?;
            let list_base = reader.check_offset(annotations_off)?;
            let size = reader.u32(list_base)?;
            for i in 0..size {
                let set_off = reader.u32(list_base + 4 + (i as usize) * 4)?;
                parameter_annotations.push(read_annotation_set(reader, data, set_off)?);
            }
        }
        parameters.push(ParameterAnnotation {
            method_idx,
            parameter_annotations,
        });
    }
    Ok(AnnotationsDirectory {
        class_annotations,
        fields,
        methods,
        parameters,
    })
}

fn opt_index(value: i32) -> Option<u32> {
    if value < 0 { None } else { Some(value as u32) }
}

pub fn read_debug_info(data: &[u8], offset: usize) -> Result<DebugInfo> {
    let (line_start, n) = read_uleb128(data, offset)?;
    let mut cursor = offset + n;
    let (parameters_size, n) = read_uleb128(data, cursor)?;
    cursor += n;
    let mut parameter_names = vec_for(parameters_size);
    for _ in 0..parameters_size {
        let (name, n) = read_uleb128p1(data, cursor)?;
        cursor += n;
        parameter_names.push(opt_index(name));
    }
    let mut ops = Vec::new();
    loop {
        if cursor >= data.len() {
            return Err(DexError::DebugInfo("truncated debug_info".into()));
        }
        let opcode = data[cursor];
        cursor += 1;
        match opcode {
            0x00 => {
                ops.push(DebugOp::EndSequence);
                break;
            }
            0x01 => {
                let (v, n) = read_uleb128(data, cursor)?;
                cursor += n;
                ops.push(DebugOp::AdvancePc(v));
            }
            0x02 => {
                let (v, n) = read_sleb128(data, cursor)?;
                cursor += n;
                ops.push(DebugOp::AdvanceLine(v));
            }
            0x03 => {
                let (register, n) = read_uleb128(data, cursor)?;
                cursor += n;
                let (name, n) = read_uleb128p1(data, cursor)?;
                cursor += n;
                let (ty, n) = read_uleb128p1(data, cursor)?;
                cursor += n;
                ops.push(DebugOp::StartLocal {
                    register,
                    name_idx: opt_index(name),
                    type_idx: opt_index(ty),
                });
            }
            0x04 => {
                let (register, n) = read_uleb128(data, cursor)?;
                cursor += n;
                let (name, n) = read_uleb128p1(data, cursor)?;
                cursor += n;
                let (ty, n) = read_uleb128p1(data, cursor)?;
                cursor += n;
                let (sig, n) = read_uleb128p1(data, cursor)?;
                cursor += n;
                ops.push(DebugOp::StartLocalExtended {
                    register,
                    name_idx: opt_index(name),
                    type_idx: opt_index(ty),
                    sig_idx: opt_index(sig),
                });
            }
            0x05 => {
                let (register, n) = read_uleb128(data, cursor)?;
                cursor += n;
                ops.push(DebugOp::EndLocal(register));
            }
            0x06 => {
                let (register, n) = read_uleb128(data, cursor)?;
                cursor += n;
                ops.push(DebugOp::RestartLocal(register));
            }
            0x07 => ops.push(DebugOp::SetPrologueEnd),
            0x08 => ops.push(DebugOp::SetEpilogueBegin),
            0x09 => {
                let (name, n) = read_uleb128p1(data, cursor)?;
                cursor += n;
                ops.push(DebugOp::SetFile(opt_index(name)));
            }
            special => ops.push(DebugOp::Special { opcode: special }),
        }
    }
    Ok(DebugInfo {
        line_start,
        parameter_names,
        ops,
    })
}

pub fn write_debug_info(out: &mut Vec<u8>, info: &DebugInfo) {
    write_uleb128(out, info.line_start);
    write_uleb128(out, info.parameter_names.len() as u32);
    for name in &info.parameter_names {
        write_uleb128p1(out, name.map(|v| v as i32).unwrap_or(-1));
    }
    for op in &info.ops {
        match op {
            DebugOp::EndSequence => out.push(0x00),
            DebugOp::AdvancePc(v) => {
                out.push(0x01);
                write_uleb128(out, *v);
            }
            DebugOp::AdvanceLine(v) => {
                out.push(0x02);
                write_sleb128(out, *v);
            }
            DebugOp::StartLocal {
                register,
                name_idx,
                type_idx,
            } => {
                out.push(0x03);
                write_uleb128(out, *register);
                write_uleb128p1(out, name_idx.map(|v| v as i32).unwrap_or(-1));
                write_uleb128p1(out, type_idx.map(|v| v as i32).unwrap_or(-1));
            }
            DebugOp::StartLocalExtended {
                register,
                name_idx,
                type_idx,
                sig_idx,
            } => {
                out.push(0x04);
                write_uleb128(out, *register);
                write_uleb128p1(out, name_idx.map(|v| v as i32).unwrap_or(-1));
                write_uleb128p1(out, type_idx.map(|v| v as i32).unwrap_or(-1));
                write_uleb128p1(out, sig_idx.map(|v| v as i32).unwrap_or(-1));
            }
            DebugOp::EndLocal(r) => {
                out.push(0x05);
                write_uleb128(out, *r);
            }
            DebugOp::RestartLocal(r) => {
                out.push(0x06);
                write_uleb128(out, *r);
            }
            DebugOp::SetPrologueEnd => out.push(0x07),
            DebugOp::SetEpilogueBegin => out.push(0x08),
            DebugOp::SetFile(name) => {
                out.push(0x09);
                write_uleb128p1(out, name.map(|v| v as i32).unwrap_or(-1));
            }
            DebugOp::Special { opcode } => out.push(*opcode),
        }
    }
    // Readers find the next item by walking to the end marker, so a missing one breaks the file.
    if info.ops.last() != Some(&DebugOp::EndSequence) {
        out.push(0x00);
    }
}

pub fn remap_debug_info(info: &mut DebugInfo, strings: &[u32], types: &[u32]) -> Result<()> {
    for idx in info.parameter_names.iter_mut().flatten() {
        *idx = map_idx(strings, *idx, "string_ids")?;
    }
    for op in &mut info.ops {
        match op {
            DebugOp::StartLocal {
                name_idx, type_idx, ..
            } => {
                if let Some(idx) = name_idx {
                    *idx = map_idx(strings, *idx, "string_ids")?;
                }
                if let Some(idx) = type_idx {
                    *idx = map_idx(types, *idx, "type_ids")?;
                }
            }
            DebugOp::StartLocalExtended {
                name_idx,
                type_idx,
                sig_idx,
                ..
            } => {
                if let Some(idx) = name_idx {
                    *idx = map_idx(strings, *idx, "string_ids")?;
                }
                if let Some(idx) = type_idx {
                    *idx = map_idx(types, *idx, "type_ids")?;
                }
                if let Some(idx) = sig_idx {
                    *idx = map_idx(strings, *idx, "string_ids")?;
                }
            }
            DebugOp::SetFile(Some(idx)) => {
                *idx = map_idx(strings, *idx, "string_ids")?;
            }
            _ => {}
        }
    }
    Ok(())
}

pub fn remap_annotations_directory(
    dir: &mut AnnotationsDirectory,
    strings: &[u32],
    types: &[u32],
    fields: &[u32],
    methods: &[u32],
    protos: &[u32],
    method_handles: &[u32],
) -> Result<()> {
    for item in &mut dir.class_annotations {
        remap_annotation(
            &mut item.annotation,
            strings,
            types,
            fields,
            methods,
            protos,
            method_handles,
        )?;
    }
    for field in &mut dir.fields {
        field.field_idx = map_idx(fields, field.field_idx, "field_ids")?;
        for item in &mut field.annotations {
            remap_annotation(
                &mut item.annotation,
                strings,
                types,
                fields,
                methods,
                protos,
                method_handles,
            )?;
        }
    }
    for method in &mut dir.methods {
        method.method_idx = map_idx(methods, method.method_idx, "method_ids")?;
        for item in &mut method.annotations {
            remap_annotation(
                &mut item.annotation,
                strings,
                types,
                fields,
                methods,
                protos,
                method_handles,
            )?;
        }
    }
    for param in &mut dir.parameters {
        param.method_idx = map_idx(methods, param.method_idx, "method_ids")?;
        for set in &mut param.parameter_annotations {
            for item in set {
                remap_annotation(
                    &mut item.annotation,
                    strings,
                    types,
                    fields,
                    methods,
                    protos,
                    method_handles,
                )?;
            }
        }
    }
    // DEX requires these lists to stay sorted by id after canonicalization.
    dir.fields.sort_by_key(|field| field.field_idx);
    dir.methods.sort_by_key(|method| method.method_idx);
    dir.parameters.sort_by_key(|param| param.method_idx);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deeply_nested_values_are_an_error() {
        // encoded_array of size 1 whose only value is another one, a million times.
        let nested: Vec<u8> = [0x01, 0x1c].repeat(1_000_000);
        assert!(matches!(
            read_encoded_array(&nested, 0),
            Err(DexError::EncodedValue(_))
        ));
    }
}
