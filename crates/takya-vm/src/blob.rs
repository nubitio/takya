//! On-disk VM vault and per-method blobs.

use crate::crypto::{chacha20_xor, method_nonce};
use crate::error::{Result, VmError};
use crate::isa::Prim;
use crate::rand_isa::IsaKeys;

pub const VAULT_MAGIC: &[u8; 4] = b"TKVA";
pub const METHOD_MAGIC: &[u8; 4] = b"TKVM";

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
        out.push(1);
        out.push(u8::from(self.encrypted));
        out.extend_from_slice(&self.isa.to_bytes());
        out.extend_from_slice(&body);
        out
    }

    pub fn decode(bytes: &[u8], key: &[u8; 32]) -> Result<Self> {
        if bytes.len() < 6 + 522 || &bytes[..4] != VAULT_MAGIC || bytes[4] != 1 {
            return Err(VmError::Message("invalid VM vault header".into()));
        }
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
            let mut method = decode_method(&plain)?;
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
    out
}

fn decode_method(bytes: &[u8]) -> Result<MethodBlob> {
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
    Ok(MethodBlob {
        id,
        registers,
        ins,
        param_base,
        ret,
        args,
        code: bytes[cursor..cursor + code_len].to_vec(),
    })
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
        _ => return Err(VmError::Message(format!("unknown primitive kind {value}"))),
    })
}

fn read_u32(bytes: &[u8], cursor: &mut usize) -> Result<u32> {
    if *cursor + 4 > bytes.len() {
        return Err(VmError::Truncated(*cursor));
    }
    let value = u32::from_le_bytes(bytes[*cursor..*cursor + 4].try_into().unwrap());
    *cursor += 4;
    Ok(value)
}
