//! Takya DEX engine: parse, inspect, rewrite, verify and mutate Dalvik Executable files.
//!
//! Supported versions: DEX 035–040. Version 041 is detected explicitly and rejected
//! until container support lands.

#![forbid(unsafe_code)]

mod analyze;
mod checksum;
mod encoded;
mod error;
mod fixture;
mod ir;
mod leb128;
mod mutate;
mod mutf8;
mod opcodes;
mod parse;
mod reader;
mod verify;
mod write;

pub use analyze::{InspectReport, inspect_dex};
pub use checksum::{adler32, apply_header_hashes, sha1};
pub use error::{DexError, Result};
pub use fixture::{build_stage1_dex, build_stage1_ir};
pub use ir::{ClassDef, CodeItem, DexFile};
pub use leb128::{read_sleb128, read_uleb128, write_sleb128, write_uleb128};
pub use mutate::semantically_equivalent;
pub use mutf8::{DexString, decode_mutf8_to_utf16, encode_mutf8_from_str};
pub use opcodes::{DecodedInsn, opcode_info, walk_instructions};
pub use parse::{detect_version, parse_dex};
pub use reader::{DexVersion, Header};
pub use verify::{VerifyReport, verify_dex};
pub use write::write_dex;

/// Parse, rewrite and parse again. Returns the rewritten bytes.
pub fn roundtrip(data: &[u8]) -> Result<Vec<u8>> {
    let dex = parse_dex(data)?;
    write_dex(&dex)
}
