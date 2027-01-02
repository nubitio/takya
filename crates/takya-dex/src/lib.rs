//! Takya DEX engine: parse, inspect, rewrite, verify and mutate Dalvik Executable files.
//!
//! Supported versions: DEX 035–041. A version 041 file is a container that can hold several logical
//! DEX files: see [`parse_container`] and [`write_container`].

#![forbid(unsafe_code)]

mod analyze;
mod checksum;
pub mod encoded;
mod error;
mod fixture;
mod ir;
mod leb128;
mod mutate;
mod mutf8;
mod opcodes;
mod parse;
mod reader;
mod regs;
mod rewrite;
mod verify;
mod write;

pub use analyze::{InspectReport, inspect_dex, string_literals};
pub use checksum::{adler32, apply_header_hashes, sha1};
pub use encoded::{
    AnnotationItem, AnnotationsDirectory, DebugInfo, DebugOp, EncodedAnnotation, EncodedValue,
    remap_annotations_directory, remap_debug_info, remap_encoded_value,
};
pub use error::{DexError, Result};
pub use fixture::{add_static_int_stubs, build_stage1_dex, build_stage1_ir};
pub use ir::{
    ACC_NATIVE, CatchHandler, ClassData, ClassDef, CodeItem, DexFile, EncodedField, EncodedMethod,
    FieldId, MethodId, ProtoId, TryItem,
};
pub use leb128::{read_sleb128, read_uleb128, write_sleb128, write_uleb128};
pub use mutate::semantically_equivalent;
pub use mutf8::{DexString, decode_mutf8_to_utf16, encode_mutf8_from_str};
pub use opcodes::{
    DecodedInsn, IndexKind, IndexMaps, InsnFormat, opcode_info, payload_width,
    remap_instruction_indices, walk_instructions,
};
pub use parse::{detect_version, parse_container, parse_dex};
pub use reader::{DexVersion, Header, NO_INDEX};
pub use regs::{DefUse, insn_def_use};
pub use rewrite::{
    add_scratch_register, add_scratch_registers, const_string_dest, encode_const,
    encode_invoke_static, encode_invoke_static_2, encode_move_result_object, pc_line_table,
    replace_instructions, replace_instructions_with_prologue,
};
pub use verify::{VerifyReport, verify_container, verify_dex};
pub use write::{write_container, write_dex};

/// Parse, rewrite and parse again. Returns the rewritten bytes.
pub fn roundtrip(data: &[u8]) -> Result<Vec<u8>> {
    write_container(&parse_container(data)?)
}
