use thiserror::Error;

/// Errors produced while reading, writing, verifying or mutating DEX files.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DexError {
    #[error("truncated DEX at offset {offset}: need {needed} bytes, have {available}")]
    Truncated {
        offset: usize,
        needed: usize,
        available: usize,
    },
    #[error("invalid DEX magic: {0:?}")]
    InvalidMagic([u8; 8]),
    #[error("unsupported DEX version {version}: {reason}")]
    UnsupportedVersion { version: String, reason: String },
    #[error("DEX container holds {0} logical DEX files; parse it as a container")]
    MultipleDexInContainer(usize),
    #[error("invalid DEX container: {0}")]
    InvalidContainer(String),
    #[error("unsupported endian tag {0:#010x}")]
    UnsupportedEndian(u32),
    #[error("invalid header size {actual} (expected {expected})")]
    InvalidHeaderSize { actual: u32, expected: u32 },
    #[error("offset {offset} out of bounds (file size {file_size})")]
    OffsetOutOfBounds { offset: u32, file_size: u32 },
    #[error("index {index} out of bounds for {table} (size {size})")]
    IndexOutOfBounds {
        table: &'static str,
        index: u32,
        size: u32,
    },
    #[error("invalid ULEB128 at offset {0}")]
    InvalidUleb128(usize),
    #[error("invalid SLEB128 at offset {0}")]
    InvalidSleb128(usize),
    #[error("invalid MUTF-8 at offset {offset}: {reason}")]
    InvalidMutf8 { offset: usize, reason: String },
    #[error("checksum mismatch: header {header:#010x}, computed {computed:#010x}")]
    ChecksumMismatch { header: u32, computed: u32 },
    #[error("SHA-1 signature mismatch")]
    SignatureMismatch,
    #[error("file_size mismatch: header {header}, actual {actual}")]
    FileSizeMismatch { header: u32, actual: u32 },
    #[error("table {table} is not strictly ordered")]
    UnorderedTable { table: &'static str },
    #[error("map_list is missing or inconsistent: {0}")]
    InvalidMap(String),
    #[error("invalid instruction stream at code unit {pc}: {reason}")]
    InvalidInstruction { pc: u32, reason: String },
    #[error("alignment error at offset {offset}: expected {align}-byte alignment")]
    Alignment { offset: u32, align: u32 },
    #[error("class_data encoding error: {0}")]
    ClassData(String),
    #[error("annotation/encoded_value error: {0}")]
    EncodedValue(String),
    #[error("debug_info error: {0}")]
    DebugInfo(String),
    #[error("mutation error: {0}")]
    Mutation(String),
    #[error("{0}")]
    Message(String),
}

pub type Result<T> = std::result::Result<T, DexError>;
