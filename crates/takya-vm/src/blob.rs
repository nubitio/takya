//! On-disk VM vault and per-method blobs.

use crate::crypto::{chacha20_xor, method_nonce};
use crate::error::{Result, VmError};
use crate::isa::Prim;
use crate::rand_isa::IsaKeys;

pub const VAULT_MAGIC: &[u8; 4] = b"TKVA";
pub const METHOD_MAGIC: &[u8; 4] = b"TKVM";

/// Field resolved from the protected DEX (post-R8 names).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldRef {
    pub class: String,
    pub name: String,
    pub ty: String,
}

/// Method resolved from the protected DEX.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodRef {
    pub class: String,
    pub name: String,
    /// JNI descriptor, e.g. `(ILjava/lang/String;)V`.
    pub sig: String,
    pub ret: Prim,
    pub args: Vec<Prim>,
}

/// One typed catch. `handler` is a VM bytecode offset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatchTarget {
    pub ty: String,
    pub handler: u32,
}

/// Try range in VM bytecode offsets. `end` is exclusive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TryRange {
    pub start: u32,
    pub end: u32,
    pub catches: Vec<CatchTarget>,
    pub catch_all: Option<u32>,
}

/// One translated method ready to embed.
#[derive(Debug, Clone)]
pub struct MethodBlob {
    pub id: u32,
    pub registers: u16,
    pub ins: u16,
    /// First register that holds an incoming argument. Equals
    /// `original_registers - ins`; a scratch slot may sit above that frame.
    pub param_base: u16,
    pub ret: Prim,
    pub args: Vec<Prim>,
    pub code: Vec<u8>,
    pub strings: Vec<Vec<u16>>,
    pub types: Vec<String>,
    pub fields: Vec<FieldRef>,
    pub methods: Vec<MethodRef>,
    pub tries: Vec<TryRange>,
}

impl MethodBlob {
    /// Phase-1 blob with an empty constant pool.
    pub fn primitive(
        id: u32,
        registers: u16,
        ins: u16,
        param_base: u16,
        ret: Prim,
        args: Vec<Prim>,
        code: Vec<u8>,
    ) -> Self {
        Self {
            id,
            registers,
            ins,
            param_base,
            ret,
            args,
            code,
            strings: Vec::new(),
            types: Vec::new(),
            fields: Vec::new(),
            methods: Vec::new(),
            tries: Vec::new(),
        }
    }

    /// Whether the method needs the object host to run: it takes or returns an object, or
    /// its body names a string, a type, a field or a method, or catches an exception. A
    /// method of primitives only may still call another method, and that call is the host's.
    pub fn needs_host(&self) -> bool {
        self.ret == Prim::Object
            || self.args.contains(&Prim::Object)
            || !self.strings.is_empty()
            || !self.types.is_empty()
            || !self.fields.is_empty()
            || !self.methods.is_empty()
            || !self.tries.is_empty()
    }
}

/// App-wide vault: ISA table plus concatenated method blobs.
#[derive(Debug, Clone)]
pub struct VmVault {
    pub isa: IsaKeys,
    pub encrypted: bool,
    pub methods: Vec<MethodBlob>,
}

impl VmVault {
    pub fn encode(&self, key: &[u8; 32]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&(self.methods.len() as u32).to_le_bytes());
        for method in &self.methods {
            let plain = encode_method(method);
            let payload = if self.encrypted {
                chacha20_xor(key, &method_nonce(key, method.id), &plain)
            } else {
                plain
            };
            body.extend_from_slice(&method.id.to_le_bytes());
            body.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            body.extend_from_slice(&payload);
        }
        let mut out = Vec::new();
        out.extend_from_slice(VAULT_MAGIC);
        out.push(2);
        out.push(u8::from(self.encrypted));
        out.extend_from_slice(&self.isa.to_bytes());
        out.extend_from_slice(&body);
        out
    }

    pub fn decode(bytes: &[u8], key: &[u8; 32]) -> Result<Self> {
        if bytes.len() < 6 + 522 || &bytes[..4] != VAULT_MAGIC || (bytes[4] != 1 && bytes[4] != 2) {
            return Err(VmError::Message("invalid VM vault header".into()));
        }
        let version = bytes[4];
        let encrypted = bytes[5] != 0;
        let isa = IsaKeys::from_bytes(&bytes[6..6 + 522])
            .ok_or_else(|| VmError::Message("invalid VM ISA table".into()))?;
        let mut cursor = 6 + 522;
        let count = read_u32(bytes, &mut cursor)? as usize;
        let mut methods = Vec::with_capacity(count);
        for _ in 0..count {
            let id = read_u32(bytes, &mut cursor)?;
            let len = read_u32(bytes, &mut cursor)? as usize;
            if cursor + len > bytes.len() {
                return Err(VmError::Truncated(cursor));
            }
            let payload = &bytes[cursor..cursor + len];
            cursor += len;
            let plain = if encrypted {
                chacha20_xor(key, &method_nonce(key, id), payload)
            } else {
                payload.to_vec()
            };
            let mut method = decode_method(&plain, version)?;
            if method.id != id {
                return Err(VmError::Decrypt);
            }
            method.id = id;
            methods.push(method);
        }
        Ok(Self {
            isa,
            encrypted,
            methods,
        })
    }

    pub fn method(&self, id: u32) -> Result<&MethodBlob> {
        self.methods
            .iter()
            .find(|m| m.id == id)
            .ok_or(VmError::MissingMethod(id))
    }
}

fn encode_method(method: &MethodBlob) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(METHOD_MAGIC);
    out.extend_from_slice(&method.id.to_le_bytes());
    out.extend_from_slice(&method.registers.to_le_bytes());
    out.extend_from_slice(&method.ins.to_le_bytes());
    out.extend_from_slice(&method.param_base.to_le_bytes());
    out.push(method.ret as u8);
    out.push(method.args.len() as u8);
    for arg in &method.args {
        out.push(*arg as u8);
    }
    out.extend_from_slice(&(method.code.len() as u32).to_le_bytes());
    out.extend_from_slice(&method.code);
    write_u16(&mut out, method.strings.len() as u16);
    for units in &method.strings {
        write_u16(&mut out, units.len() as u16);
        for unit in units {
            out.extend_from_slice(&unit.to_le_bytes());
        }
    }
    write_strings(&mut out, &method.types);
    write_u16(&mut out, method.fields.len() as u16);
    for field in &method.fields {
        write_str(&mut out, &field.class);
        write_str(&mut out, &field.name);
        write_str(&mut out, &field.ty);
    }
    write_u16(&mut out, method.methods.len() as u16);
    for method_ref in &method.methods {
        write_str(&mut out, &method_ref.class);
        write_str(&mut out, &method_ref.name);
        write_str(&mut out, &method_ref.sig);
        out.push(method_ref.ret as u8);
        out.push(method_ref.args.len() as u8);
        for arg in &method_ref.args {
            out.push(*arg as u8);
        }
    }
    write_u16(&mut out, method.tries.len() as u16);
    for try_range in &method.tries {
        out.extend_from_slice(&try_range.start.to_le_bytes());
        out.extend_from_slice(&try_range.end.to_le_bytes());
        write_u16(&mut out, try_range.catches.len() as u16);
        for catch in &try_range.catches {
            write_str(&mut out, &catch.ty);
            out.extend_from_slice(&catch.handler.to_le_bytes());
        }
        match try_range.catch_all {
            Some(handler) => {
                out.push(1);
                out.extend_from_slice(&handler.to_le_bytes());
            }
            None => out.push(0),
        }
    }
    out
}

fn decode_method(bytes: &[u8], version: u8) -> Result<MethodBlob> {
    if bytes.len() < 18 || &bytes[..4] != METHOD_MAGIC {
        return Err(VmError::Decrypt);
    }
    let id = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
    let registers = u16::from_le_bytes(bytes[8..10].try_into().unwrap());
    let ins = u16::from_le_bytes(bytes[10..12].try_into().unwrap());
    let param_base = u16::from_le_bytes(bytes[12..14].try_into().unwrap());
    let ret = prim_from_u8(bytes[14])?;
    let argc = bytes[15] as usize;
    if bytes.len() < 16 + argc + 4 {
        return Err(VmError::Truncated(16));
    }
    let mut args = Vec::with_capacity(argc);
    for i in 0..argc {
        args.push(prim_from_u8(bytes[16 + i])?);
    }
    let mut cursor = 16 + argc;
    let code_len = read_u32(bytes, &mut cursor)? as usize;
    if cursor + code_len > bytes.len() {
        return Err(VmError::Truncated(cursor));
    }
    let code = bytes[cursor..cursor + code_len].to_vec();
    cursor += code_len;
    let mut blob = MethodBlob::primitive(id, registers, ins, param_base, ret, args, code);
    if version < 2 || cursor >= bytes.len() {
        return Ok(blob);
    }
    let string_count = read_u16(bytes, &mut cursor)? as usize;
    for _ in 0..string_count {
        let len = read_u16(bytes, &mut cursor)? as usize;
        let mut units = Vec::with_capacity(len);
        for _ in 0..len {
            if cursor + 2 > bytes.len() {
                return Err(VmError::Truncated(cursor));
            }
            units.push(u16::from_le_bytes(
                bytes[cursor..cursor + 2].try_into().unwrap(),
            ));
            cursor += 2;
        }
        blob.strings.push(units);
    }
    blob.types = read_strings(bytes, &mut cursor)?;
    let field_count = read_u16(bytes, &mut cursor)? as usize;
    for _ in 0..field_count {
        blob.fields.push(FieldRef {
            class: read_str(bytes, &mut cursor)?,
            name: read_str(bytes, &mut cursor)?,
            ty: read_str(bytes, &mut cursor)?,
        });
    }
    let method_count = read_u16(bytes, &mut cursor)? as usize;
    for _ in 0..method_count {
        let class = read_str(bytes, &mut cursor)?;
        let name = read_str(bytes, &mut cursor)?;
        let sig = read_str(bytes, &mut cursor)?;
        if cursor + 2 > bytes.len() {
            return Err(VmError::Truncated(cursor));
        }
        let ret = prim_from_u8(bytes[cursor])?;
        let argc = bytes[cursor + 1] as usize;
        cursor += 2;
        let mut args = Vec::with_capacity(argc);
        for _ in 0..argc {
            if cursor >= bytes.len() {
                return Err(VmError::Truncated(cursor));
            }
            args.push(prim_from_u8(bytes[cursor])?);
            cursor += 1;
        }
        blob.methods.push(MethodRef {
            class,
            name,
            sig,
            ret,
            args,
        });
    }
    let try_count = read_u16(bytes, &mut cursor)? as usize;
    for _ in 0..try_count {
        let start = read_u32(bytes, &mut cursor)?;
        let end = read_u32(bytes, &mut cursor)?;
        let catch_count = read_u16(bytes, &mut cursor)? as usize;
        let mut catches = Vec::with_capacity(catch_count);
        for _ in 0..catch_count {
            let ty = read_str(bytes, &mut cursor)?;
            let handler = read_u32(bytes, &mut cursor)?;
            catches.push(CatchTarget { ty, handler });
        }
        if cursor >= bytes.len() {
            return Err(VmError::Truncated(cursor));
        }
        let has_all = bytes[cursor] != 0;
        cursor += 1;
        let catch_all = if has_all {
            Some(read_u32(bytes, &mut cursor)?)
        } else {
            None
        };
        blob.tries.push(TryRange {
            start,
            end,
            catches,
            catch_all,
        });
    }
    Ok(blob)
}

fn prim_from_u8(value: u8) -> Result<Prim> {
    Ok(match value {
        0 => Prim::Void,
        1 => Prim::Boolean,
        2 => Prim::Byte,
        3 => Prim::Short,
        4 => Prim::Char,
        5 => Prim::Int,
        6 => Prim::Long,
        7 => Prim::Float,
        8 => Prim::Double,
        9 => Prim::Object,
        _ => return Err(VmError::Message(format!("unknown primitive kind {value}"))),
    })
}

fn write_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn write_str(out: &mut Vec<u8>, value: &str) {
    write_u16(out, value.len() as u16);
    out.extend_from_slice(value.as_bytes());
}

fn write_strings(out: &mut Vec<u8>, values: &[String]) {
    write_u16(out, values.len() as u16);
    for value in values {
        write_str(out, value);
    }
}

fn read_u16(bytes: &[u8], cursor: &mut usize) -> Result<u16> {
    if *cursor + 2 > bytes.len() {
        return Err(VmError::Truncated(*cursor));
    }
    let value = u16::from_le_bytes(bytes[*cursor..*cursor + 2].try_into().unwrap());
    *cursor += 2;
    Ok(value)
}

fn read_str(bytes: &[u8], cursor: &mut usize) -> Result<String> {
    let len = read_u16(bytes, cursor)? as usize;
    if *cursor + len > bytes.len() {
        return Err(VmError::Truncated(*cursor));
    }
    let text = std::str::from_utf8(&bytes[*cursor..*cursor + len])
        .map_err(|_| VmError::Message("invalid utf-8 in VM pool".into()))?
        .to_string();
    *cursor += len;
    Ok(text)
}

fn read_strings(bytes: &[u8], cursor: &mut usize) -> Result<Vec<String>> {
    let count = read_u16(bytes, cursor)? as usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(read_str(bytes, cursor)?);
    }
    Ok(out)
}

fn read_u32(bytes: &[u8], cursor: &mut usize) -> Result<u32> {
    if *cursor + 4 > bytes.len() {
        return Err(VmError::Truncated(*cursor));
    }
    let value = u32::from_le_bytes(bytes[*cursor..*cursor + 4].try_into().unwrap());
    *cursor += 4;
    Ok(value)
}
