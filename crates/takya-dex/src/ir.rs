use crate::encoded::{AnnotationsDirectory, DebugInfo, EncodedArray, EncodedValue};
use crate::mutf8::DexString;
use crate::reader::{DexVersion, Header, MapItem};

pub const ACC_NATIVE: u32 = 0x0100;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtoId {
    pub shorty_idx: u32,
    pub return_type_idx: u32,
    pub parameters: Vec<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldId {
    pub class_idx: u16,
    pub type_idx: u16,
    pub name_idx: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodId {
    pub class_idx: u16,
    pub proto_idx: u16,
    pub name_idx: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodHandle {
    pub handle_type: u16,
    pub field_or_method_id: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedField {
    pub field_idx: u32,
    pub access_flags: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedMethod {
    pub method_idx: u32,
    pub access_flags: u32,
    pub code: Option<CodeItem>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassData {
    pub static_fields: Vec<EncodedField>,
    pub instance_fields: Vec<EncodedField>,
    pub direct_methods: Vec<EncodedMethod>,
    pub virtual_methods: Vec<EncodedMethod>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TryItem {
    pub start_addr: u32,
    pub insn_count: u16,
    /// Index into `CodeItem::handlers`.
    pub handler_idx: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatchHandler {
    pub typed: Vec<(u32, u32)>,
    pub catch_all: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeItem {
    pub registers_size: u16,
    pub ins_size: u16,
    pub outs_size: u16,
    pub debug_info: Option<DebugInfo>,
    pub insns: Vec<u16>,
    pub tries: Vec<TryItem>,
    pub handlers: Vec<CatchHandler>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassDef {
    pub class_idx: u32,
    pub access_flags: u32,
    pub superclass_idx: u32,
    pub interfaces: Vec<u16>,
    pub source_file_idx: u32,
    pub annotations: Option<AnnotationsDirectory>,
    pub class_data: Option<ClassData>,
    pub static_values: Option<Vec<EncodedValue>>,
}

/// In-memory DEX module used for analysis, mutation and rewriting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DexFile {
    pub version: DexVersion,
    pub header: Header,
    pub strings: Vec<DexString>,
    pub types: Vec<u32>,
    pub protos: Vec<ProtoId>,
    pub fields: Vec<FieldId>,
    pub methods: Vec<MethodId>,
    pub classes: Vec<ClassDef>,
    pub call_sites: Vec<EncodedArray>,
    pub method_handles: Vec<MethodHandle>,
    pub map: Vec<MapItem>,
    pub link_data: Vec<u8>,
    pub hiddenapi: Option<Vec<u8>>,
}

impl DexFile {
    pub fn type_descriptor(&self, type_idx: u32) -> Option<String> {
        let string_idx = *self.types.get(type_idx as usize)?;
        Some(self.strings.get(string_idx as usize)?.to_string_lossy())
    }

    pub fn string_lossy(&self, idx: u32) -> Option<String> {
        Some(self.strings.get(idx as usize)?.to_string_lossy())
    }
}
