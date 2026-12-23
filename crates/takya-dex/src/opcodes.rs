use crate::error::{DexError, Result};

/// Dalvik instruction format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsnFormat {
    F10x,
    F12x,
    F11n,
    F11x,
    F10t,
    F20t,
    F20bc,
    F22x,
    F21t,
    F21s,
    F21h,
    F21c,
    F23x,
    F22b,
    F22t,
    F22s,
    F22c,
    F30t,
    F32x,
    F31i,
    F31t,
    F31c,
    F35c,
    F3rc,
    F45cc,
    F4rcc,
    F51l,
    Unused,
}

impl InsnFormat {
    pub fn code_units(self) -> usize {
        match self {
            Self::F10x | Self::F12x | Self::F11n | Self::F11x | Self::F10t => 1,
            Self::F20t
            | Self::F20bc
            | Self::F22x
            | Self::F21t
            | Self::F21s
            | Self::F21h
            | Self::F21c
            | Self::F23x
            | Self::F22b
            | Self::F22t
            | Self::F22s
            | Self::F22c => 2,
            Self::F30t
            | Self::F32x
            | Self::F31i
            | Self::F31t
            | Self::F31c
            | Self::F35c
            | Self::F3rc => 3,
            Self::F45cc | Self::F4rcc => 4,
            Self::F51l => 5,
            Self::Unused => 1,
        }
    }
}

/// Kind of index referenced by an instruction, used when remapping tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexKind {
    None,
    String,
    Type,
    Field,
    Method,
    Proto,
    CallSite,
    MethodHandle,
}

#[derive(Debug, Clone, Copy)]
pub struct OpcodeInfo {
    pub opcode: u8,
    pub name: &'static str,
    pub format: InsnFormat,
    pub index: IndexKind,
}

const fn op(opcode: u8, name: &'static str, format: InsnFormat, index: IndexKind) -> OpcodeInfo {
    OpcodeInfo {
        opcode,
        name,
        format,
        index,
    }
}

/// Standard Dalvik opcodes 0x00–0xff. Unused slots are marked `Unused`.
pub static OPCODES: [OpcodeInfo; 256] = {
    let mut t = [op(0, "unused", InsnFormat::Unused, IndexKind::None); 256];
    t[0x00] = op(0x00, "nop", InsnFormat::F10x, IndexKind::None);
    t[0x01] = op(0x01, "move", InsnFormat::F12x, IndexKind::None);
    t[0x02] = op(0x02, "move/from16", InsnFormat::F22x, IndexKind::None);
    t[0x03] = op(0x03, "move/16", InsnFormat::F32x, IndexKind::None);
    t[0x04] = op(0x04, "move-wide", InsnFormat::F12x, IndexKind::None);
    t[0x05] = op(0x05, "move-wide/from16", InsnFormat::F22x, IndexKind::None);
    t[0x06] = op(0x06, "move-wide/16", InsnFormat::F32x, IndexKind::None);
    t[0x07] = op(0x07, "move-object", InsnFormat::F12x, IndexKind::None);
    t[0x08] = op(
        0x08,
        "move-object/from16",
        InsnFormat::F22x,
        IndexKind::None,
    );
    t[0x09] = op(0x09, "move-object/16", InsnFormat::F32x, IndexKind::None);
    t[0x0a] = op(0x0a, "move-result", InsnFormat::F11x, IndexKind::None);
    t[0x0b] = op(0x0b, "move-result-wide", InsnFormat::F11x, IndexKind::None);
    t[0x0c] = op(
        0x0c,
        "move-result-object",
        InsnFormat::F11x,
        IndexKind::None,
    );
    t[0x0d] = op(0x0d, "move-exception", InsnFormat::F11x, IndexKind::None);
    t[0x0e] = op(0x0e, "return-void", InsnFormat::F10x, IndexKind::None);
    t[0x0f] = op(0x0f, "return", InsnFormat::F11x, IndexKind::None);
    t[0x10] = op(0x10, "return-wide", InsnFormat::F11x, IndexKind::None);
    t[0x11] = op(0x11, "return-object", InsnFormat::F11x, IndexKind::None);
    t[0x12] = op(0x12, "const/4", InsnFormat::F11n, IndexKind::None);
    t[0x13] = op(0x13, "const/16", InsnFormat::F21s, IndexKind::None);
    t[0x14] = op(0x14, "const", InsnFormat::F31i, IndexKind::None);
    t[0x15] = op(0x15, "const/high16", InsnFormat::F21h, IndexKind::None);
    t[0x16] = op(0x16, "const-wide/16", InsnFormat::F21s, IndexKind::None);
    t[0x17] = op(0x17, "const-wide/32", InsnFormat::F31i, IndexKind::None);
    t[0x18] = op(0x18, "const-wide", InsnFormat::F51l, IndexKind::None);
    t[0x19] = op(0x19, "const-wide/high16", InsnFormat::F21h, IndexKind::None);
    t[0x1a] = op(0x1a, "const-string", InsnFormat::F21c, IndexKind::String);
    t[0x1b] = op(
        0x1b,
        "const-string/jumbo",
        InsnFormat::F31c,
        IndexKind::String,
    );
    t[0x1c] = op(0x1c, "const-class", InsnFormat::F21c, IndexKind::Type);
    t[0x1d] = op(0x1d, "monitor-enter", InsnFormat::F11x, IndexKind::None);
    t[0x1e] = op(0x1e, "monitor-exit", InsnFormat::F11x, IndexKind::None);
    t[0x1f] = op(0x1f, "check-cast", InsnFormat::F21c, IndexKind::Type);
    t[0x20] = op(0x20, "instance-of", InsnFormat::F22c, IndexKind::Type);
    t[0x21] = op(0x21, "array-length", InsnFormat::F12x, IndexKind::None);
    t[0x22] = op(0x22, "new-instance", InsnFormat::F21c, IndexKind::Type);
    t[0x23] = op(0x23, "new-array", InsnFormat::F22c, IndexKind::Type);
    t[0x24] = op(0x24, "filled-new-array", InsnFormat::F35c, IndexKind::Type);
    t[0x25] = op(
        0x25,
        "filled-new-array/range",
        InsnFormat::F3rc,
        IndexKind::Type,
    );
    t[0x26] = op(0x26, "fill-array-data", InsnFormat::F31t, IndexKind::None);
    t[0x27] = op(0x27, "throw", InsnFormat::F11x, IndexKind::None);
    t[0x28] = op(0x28, "goto", InsnFormat::F10t, IndexKind::None);
    t[0x29] = op(0x29, "goto/16", InsnFormat::F20t, IndexKind::None);
    t[0x2a] = op(0x2a, "goto/32", InsnFormat::F30t, IndexKind::None);
    t[0x2b] = op(0x2b, "packed-switch", InsnFormat::F31t, IndexKind::None);
    t[0x2c] = op(0x2c, "sparse-switch", InsnFormat::F31t, IndexKind::None);
    t[0x2d] = op(0x2d, "cmpl-float", InsnFormat::F23x, IndexKind::None);
    t[0x2e] = op(0x2e, "cmpg-float", InsnFormat::F23x, IndexKind::None);
    t[0x2f] = op(0x2f, "cmpl-double", InsnFormat::F23x, IndexKind::None);
    t[0x30] = op(0x30, "cmpg-double", InsnFormat::F23x, IndexKind::None);
    t[0x31] = op(0x31, "cmp-long", InsnFormat::F23x, IndexKind::None);
    t[0x32] = op(0x32, "if-eq", InsnFormat::F22t, IndexKind::None);
    t[0x33] = op(0x33, "if-ne", InsnFormat::F22t, IndexKind::None);
    t[0x34] = op(0x34, "if-lt", InsnFormat::F22t, IndexKind::None);
    t[0x35] = op(0x35, "if-ge", InsnFormat::F22t, IndexKind::None);
    t[0x36] = op(0x36, "if-gt", InsnFormat::F22t, IndexKind::None);
    t[0x37] = op(0x37, "if-le", InsnFormat::F22t, IndexKind::None);
    t[0x38] = op(0x38, "if-eqz", InsnFormat::F21t, IndexKind::None);
    t[0x39] = op(0x39, "if-nez", InsnFormat::F21t, IndexKind::None);
    t[0x3a] = op(0x3a, "if-ltz", InsnFormat::F21t, IndexKind::None);
    t[0x3b] = op(0x3b, "if-gez", InsnFormat::F21t, IndexKind::None);
    t[0x3c] = op(0x3c, "if-gtz", InsnFormat::F21t, IndexKind::None);
    t[0x3d] = op(0x3d, "if-lez", InsnFormat::F21t, IndexKind::None);
    t[0x44] = op(0x44, "aget", InsnFormat::F23x, IndexKind::None);
    t[0x45] = op(0x45, "aget-wide", InsnFormat::F23x, IndexKind::None);
    t[0x46] = op(0x46, "aget-object", InsnFormat::F23x, IndexKind::None);
    t[0x47] = op(0x47, "aget-boolean", InsnFormat::F23x, IndexKind::None);
    t[0x48] = op(0x48, "aget-byte", InsnFormat::F23x, IndexKind::None);
    t[0x49] = op(0x49, "aget-char", InsnFormat::F23x, IndexKind::None);
    t[0x4a] = op(0x4a, "aget-short", InsnFormat::F23x, IndexKind::None);
    t[0x4b] = op(0x4b, "aput", InsnFormat::F23x, IndexKind::None);
    t[0x4c] = op(0x4c, "aput-wide", InsnFormat::F23x, IndexKind::None);
    t[0x4d] = op(0x4d, "aput-object", InsnFormat::F23x, IndexKind::None);
    t[0x4e] = op(0x4e, "aput-boolean", InsnFormat::F23x, IndexKind::None);
    t[0x4f] = op(0x4f, "aput-byte", InsnFormat::F23x, IndexKind::None);
    t[0x50] = op(0x50, "aput-char", InsnFormat::F23x, IndexKind::None);
    t[0x51] = op(0x51, "aput-short", InsnFormat::F23x, IndexKind::None);
    t[0x52] = op(0x52, "iget", InsnFormat::F22c, IndexKind::Field);
    t[0x53] = op(0x53, "iget-wide", InsnFormat::F22c, IndexKind::Field);
    t[0x54] = op(0x54, "iget-object", InsnFormat::F22c, IndexKind::Field);
    t[0x55] = op(0x55, "iget-boolean", InsnFormat::F22c, IndexKind::Field);
    t[0x56] = op(0x56, "iget-byte", InsnFormat::F22c, IndexKind::Field);
    t[0x57] = op(0x57, "iget-char", InsnFormat::F22c, IndexKind::Field);
    t[0x58] = op(0x58, "iget-short", InsnFormat::F22c, IndexKind::Field);
    t[0x59] = op(0x59, "iput", InsnFormat::F22c, IndexKind::Field);
    t[0x5a] = op(0x5a, "iput-wide", InsnFormat::F22c, IndexKind::Field);
    t[0x5b] = op(0x5b, "iput-object", InsnFormat::F22c, IndexKind::Field);
    t[0x5c] = op(0x5c, "iput-boolean", InsnFormat::F22c, IndexKind::Field);
    t[0x5d] = op(0x5d, "iput-byte", InsnFormat::F22c, IndexKind::Field);
    t[0x5e] = op(0x5e, "iput-char", InsnFormat::F22c, IndexKind::Field);
    t[0x5f] = op(0x5f, "iput-short", InsnFormat::F22c, IndexKind::Field);
    t[0x60] = op(0x60, "sget", InsnFormat::F21c, IndexKind::Field);
    t[0x61] = op(0x61, "sget-wide", InsnFormat::F21c, IndexKind::Field);
    t[0x62] = op(0x62, "sget-object", InsnFormat::F21c, IndexKind::Field);
    t[0x63] = op(0x63, "sget-boolean", InsnFormat::F21c, IndexKind::Field);
    t[0x64] = op(0x64, "sget-byte", InsnFormat::F21c, IndexKind::Field);
    t[0x65] = op(0x65, "sget-char", InsnFormat::F21c, IndexKind::Field);
    t[0x66] = op(0x66, "sget-short", InsnFormat::F21c, IndexKind::Field);
    t[0x67] = op(0x67, "sput", InsnFormat::F21c, IndexKind::Field);
    t[0x68] = op(0x68, "sput-wide", InsnFormat::F21c, IndexKind::Field);
    t[0x69] = op(0x69, "sput-object", InsnFormat::F21c, IndexKind::Field);
    t[0x6a] = op(0x6a, "sput-boolean", InsnFormat::F21c, IndexKind::Field);
    t[0x6b] = op(0x6b, "sput-byte", InsnFormat::F21c, IndexKind::Field);
    t[0x6c] = op(0x6c, "sput-char", InsnFormat::F21c, IndexKind::Field);
    t[0x6d] = op(0x6d, "sput-short", InsnFormat::F21c, IndexKind::Field);
    t[0x6e] = op(0x6e, "invoke-virtual", InsnFormat::F35c, IndexKind::Method);
    t[0x6f] = op(0x6f, "invoke-super", InsnFormat::F35c, IndexKind::Method);
    t[0x70] = op(0x70, "invoke-direct", InsnFormat::F35c, IndexKind::Method);
    t[0x71] = op(0x71, "invoke-static", InsnFormat::F35c, IndexKind::Method);
    t[0x72] = op(
        0x72,
        "invoke-interface",
        InsnFormat::F35c,
        IndexKind::Method,
    );
    t[0x74] = op(
        0x74,
        "invoke-virtual/range",
        InsnFormat::F3rc,
        IndexKind::Method,
    );
    t[0x75] = op(
        0x75,
        "invoke-super/range",
        InsnFormat::F3rc,
        IndexKind::Method,
    );
    t[0x76] = op(
        0x76,
        "invoke-direct/range",
        InsnFormat::F3rc,
        IndexKind::Method,
    );
    t[0x77] = op(
        0x77,
        "invoke-static/range",
        InsnFormat::F3rc,
        IndexKind::Method,
    );
    t[0x78] = op(
        0x78,
        "invoke-interface/range",
        InsnFormat::F3rc,
        IndexKind::Method,
    );
    t[0x7b] = op(0x7b, "neg-int", InsnFormat::F12x, IndexKind::None);
    t[0x7c] = op(0x7c, "not-int", InsnFormat::F12x, IndexKind::None);
    t[0x7d] = op(0x7d, "neg-long", InsnFormat::F12x, IndexKind::None);
    t[0x7e] = op(0x7e, "not-long", InsnFormat::F12x, IndexKind::None);
    t[0x7f] = op(0x7f, "neg-float", InsnFormat::F12x, IndexKind::None);
    t[0x80] = op(0x80, "neg-double", InsnFormat::F12x, IndexKind::None);
    t[0x81] = op(0x81, "int-to-long", InsnFormat::F12x, IndexKind::None);
    t[0x82] = op(0x82, "int-to-float", InsnFormat::F12x, IndexKind::None);
    t[0x83] = op(0x83, "int-to-double", InsnFormat::F12x, IndexKind::None);
    t[0x84] = op(0x84, "long-to-int", InsnFormat::F12x, IndexKind::None);
    t[0x85] = op(0x85, "long-to-float", InsnFormat::F12x, IndexKind::None);
    t[0x86] = op(0x86, "long-to-double", InsnFormat::F12x, IndexKind::None);
    t[0x87] = op(0x87, "float-to-int", InsnFormat::F12x, IndexKind::None);
    t[0x88] = op(0x88, "float-to-long", InsnFormat::F12x, IndexKind::None);
    t[0x89] = op(0x89, "float-to-double", InsnFormat::F12x, IndexKind::None);
    t[0x8a] = op(0x8a, "double-to-int", InsnFormat::F12x, IndexKind::None);
    t[0x8b] = op(0x8b, "double-to-long", InsnFormat::F12x, IndexKind::None);
    t[0x8c] = op(0x8c, "double-to-float", InsnFormat::F12x, IndexKind::None);
    t[0x8d] = op(0x8d, "int-to-byte", InsnFormat::F12x, IndexKind::None);
    t[0x8e] = op(0x8e, "int-to-char", InsnFormat::F12x, IndexKind::None);
    t[0x8f] = op(0x8f, "int-to-short", InsnFormat::F12x, IndexKind::None);
    t[0x90] = op(0x90, "add-int", InsnFormat::F23x, IndexKind::None);
    t[0x91] = op(0x91, "sub-int", InsnFormat::F23x, IndexKind::None);
    t[0x92] = op(0x92, "mul-int", InsnFormat::F23x, IndexKind::None);
    t[0x93] = op(0x93, "div-int", InsnFormat::F23x, IndexKind::None);
    t[0x94] = op(0x94, "rem-int", InsnFormat::F23x, IndexKind::None);
    t[0x95] = op(0x95, "and-int", InsnFormat::F23x, IndexKind::None);
    t[0x96] = op(0x96, "or-int", InsnFormat::F23x, IndexKind::None);
    t[0x97] = op(0x97, "xor-int", InsnFormat::F23x, IndexKind::None);
    t[0x98] = op(0x98, "shl-int", InsnFormat::F23x, IndexKind::None);
    t[0x99] = op(0x99, "shr-int", InsnFormat::F23x, IndexKind::None);
    t[0x9a] = op(0x9a, "ushr-int", InsnFormat::F23x, IndexKind::None);
    t[0x9b] = op(0x9b, "add-long", InsnFormat::F23x, IndexKind::None);
    t[0x9c] = op(0x9c, "sub-long", InsnFormat::F23x, IndexKind::None);
    t[0x9d] = op(0x9d, "mul-long", InsnFormat::F23x, IndexKind::None);
    t[0x9e] = op(0x9e, "div-long", InsnFormat::F23x, IndexKind::None);
    t[0x9f] = op(0x9f, "rem-long", InsnFormat::F23x, IndexKind::None);
    t[0xa0] = op(0xa0, "and-long", InsnFormat::F23x, IndexKind::None);
    t[0xa1] = op(0xa1, "or-long", InsnFormat::F23x, IndexKind::None);
    t[0xa2] = op(0xa2, "xor-long", InsnFormat::F23x, IndexKind::None);
    t[0xa3] = op(0xa3, "shl-long", InsnFormat::F23x, IndexKind::None);
    t[0xa4] = op(0xa4, "shr-long", InsnFormat::F23x, IndexKind::None);
    t[0xa5] = op(0xa5, "ushr-long", InsnFormat::F23x, IndexKind::None);
    t[0xa6] = op(0xa6, "add-float", InsnFormat::F23x, IndexKind::None);
    t[0xa7] = op(0xa7, "sub-float", InsnFormat::F23x, IndexKind::None);
    t[0xa8] = op(0xa8, "mul-float", InsnFormat::F23x, IndexKind::None);
    t[0xa9] = op(0xa9, "div-float", InsnFormat::F23x, IndexKind::None);
    t[0xaa] = op(0xaa, "rem-float", InsnFormat::F23x, IndexKind::None);
    t[0xab] = op(0xab, "add-double", InsnFormat::F23x, IndexKind::None);
    t[0xac] = op(0xac, "sub-double", InsnFormat::F23x, IndexKind::None);
    t[0xad] = op(0xad, "mul-double", InsnFormat::F23x, IndexKind::None);
    t[0xae] = op(0xae, "div-double", InsnFormat::F23x, IndexKind::None);
    t[0xaf] = op(0xaf, "rem-double", InsnFormat::F23x, IndexKind::None);
    t[0xb0] = op(0xb0, "add-int/2addr", InsnFormat::F12x, IndexKind::None);
    t[0xb1] = op(0xb1, "sub-int/2addr", InsnFormat::F12x, IndexKind::None);
    t[0xb2] = op(0xb2, "mul-int/2addr", InsnFormat::F12x, IndexKind::None);
    t[0xb3] = op(0xb3, "div-int/2addr", InsnFormat::F12x, IndexKind::None);
    t[0xb4] = op(0xb4, "rem-int/2addr", InsnFormat::F12x, IndexKind::None);
    t[0xb5] = op(0xb5, "and-int/2addr", InsnFormat::F12x, IndexKind::None);
    t[0xb6] = op(0xb6, "or-int/2addr", InsnFormat::F12x, IndexKind::None);
    t[0xb7] = op(0xb7, "xor-int/2addr", InsnFormat::F12x, IndexKind::None);
    t[0xb8] = op(0xb8, "shl-int/2addr", InsnFormat::F12x, IndexKind::None);
    t[0xb9] = op(0xb9, "shr-int/2addr", InsnFormat::F12x, IndexKind::None);
    t[0xba] = op(0xba, "ushr-int/2addr", InsnFormat::F12x, IndexKind::None);
    t[0xbb] = op(0xbb, "add-long/2addr", InsnFormat::F12x, IndexKind::None);
    t[0xbc] = op(0xbc, "sub-long/2addr", InsnFormat::F12x, IndexKind::None);
    t[0xbd] = op(0xbd, "mul-long/2addr", InsnFormat::F12x, IndexKind::None);
    t[0xbe] = op(0xbe, "div-long/2addr", InsnFormat::F12x, IndexKind::None);
    t[0xbf] = op(0xbf, "rem-long/2addr", InsnFormat::F12x, IndexKind::None);
    t[0xc0] = op(0xc0, "and-long/2addr", InsnFormat::F12x, IndexKind::None);
    t[0xc1] = op(0xc1, "or-long/2addr", InsnFormat::F12x, IndexKind::None);
    t[0xc2] = op(0xc2, "xor-long/2addr", InsnFormat::F12x, IndexKind::None);
    t[0xc3] = op(0xc3, "shl-long/2addr", InsnFormat::F12x, IndexKind::None);
    t[0xc4] = op(0xc4, "shr-long/2addr", InsnFormat::F12x, IndexKind::None);
    t[0xc5] = op(0xc5, "ushr-long/2addr", InsnFormat::F12x, IndexKind::None);
    t[0xc6] = op(0xc6, "add-float/2addr", InsnFormat::F12x, IndexKind::None);
    t[0xc7] = op(0xc7, "sub-float/2addr", InsnFormat::F12x, IndexKind::None);
    t[0xc8] = op(0xc8, "mul-float/2addr", InsnFormat::F12x, IndexKind::None);
    t[0xc9] = op(0xc9, "div-float/2addr", InsnFormat::F12x, IndexKind::None);
    t[0xca] = op(0xca, "rem-float/2addr", InsnFormat::F12x, IndexKind::None);
    t[0xcb] = op(0xcb, "add-double/2addr", InsnFormat::F12x, IndexKind::None);
    t[0xcc] = op(0xcc, "sub-double/2addr", InsnFormat::F12x, IndexKind::None);
    t[0xcd] = op(0xcd, "mul-double/2addr", InsnFormat::F12x, IndexKind::None);
    t[0xce] = op(0xce, "div-double/2addr", InsnFormat::F12x, IndexKind::None);
    t[0xcf] = op(0xcf, "rem-double/2addr", InsnFormat::F12x, IndexKind::None);
    t[0xd0] = op(0xd0, "add-int/lit16", InsnFormat::F22s, IndexKind::None);
    t[0xd1] = op(0xd1, "rsub-int", InsnFormat::F22s, IndexKind::None);
    t[0xd2] = op(0xd2, "mul-int/lit16", InsnFormat::F22s, IndexKind::None);
    t[0xd3] = op(0xd3, "div-int/lit16", InsnFormat::F22s, IndexKind::None);
    t[0xd4] = op(0xd4, "rem-int/lit16", InsnFormat::F22s, IndexKind::None);
    t[0xd5] = op(0xd5, "and-int/lit16", InsnFormat::F22s, IndexKind::None);
    t[0xd6] = op(0xd6, "or-int/lit16", InsnFormat::F22s, IndexKind::None);
    t[0xd7] = op(0xd7, "xor-int/lit16", InsnFormat::F22s, IndexKind::None);
    t[0xd8] = op(0xd8, "add-int/lit8", InsnFormat::F22b, IndexKind::None);
    t[0xd9] = op(0xd9, "rsub-int/lit8", InsnFormat::F22b, IndexKind::None);
    t[0xda] = op(0xda, "mul-int/lit8", InsnFormat::F22b, IndexKind::None);
    t[0xdb] = op(0xdb, "div-int/lit8", InsnFormat::F22b, IndexKind::None);
    t[0xdc] = op(0xdc, "rem-int/lit8", InsnFormat::F22b, IndexKind::None);
    t[0xdd] = op(0xdd, "and-int/lit8", InsnFormat::F22b, IndexKind::None);
    t[0xde] = op(0xde, "or-int/lit8", InsnFormat::F22b, IndexKind::None);
    t[0xdf] = op(0xdf, "xor-int/lit8", InsnFormat::F22b, IndexKind::None);
    t[0xe0] = op(0xe0, "shl-int/lit8", InsnFormat::F22b, IndexKind::None);
    t[0xe1] = op(0xe1, "shr-int/lit8", InsnFormat::F22b, IndexKind::None);
    t[0xe2] = op(0xe2, "ushr-int/lit8", InsnFormat::F22b, IndexKind::None);
    t[0xfa] = op(
        0xfa,
        "invoke-polymorphic",
        InsnFormat::F45cc,
        IndexKind::Method,
    );
    t[0xfb] = op(
        0xfb,
        "invoke-polymorphic/range",
        InsnFormat::F4rcc,
        IndexKind::Method,
    );
    t[0xfc] = op(0xfc, "invoke-custom", InsnFormat::F35c, IndexKind::CallSite);
    t[0xfd] = op(
        0xfd,
        "invoke-custom/range",
        InsnFormat::F3rc,
        IndexKind::CallSite,
    );
    t[0xfe] = op(
        0xfe,
        "const-method-handle",
        InsnFormat::F21c,
        IndexKind::MethodHandle,
    );
    t[0xff] = op(
        0xff,
        "const-method-type",
        InsnFormat::F21c,
        IndexKind::Proto,
    );
    t
};

pub fn opcode_info(opcode: u8) -> OpcodeInfo {
    OPCODES[opcode as usize]
}

pub const PACKED_SWITCH_IDENT: u16 = 0x0100;
pub const SPARSE_SWITCH_IDENT: u16 = 0x0200;
pub const FILL_ARRAY_DATA_IDENT: u16 = 0x0300;

/// Width in 16-bit code units of a payload starting at `pc`, if `insns[pc]` is a payload ident.
pub fn payload_width(insns: &[u16], pc: usize) -> Result<Option<usize>> {
    if pc >= insns.len() {
        return Ok(None);
    }
    match insns[pc] {
        PACKED_SWITCH_IDENT => {
            if pc + 1 >= insns.len() {
                return Err(DexError::InvalidInstruction {
                    pc: pc as u32,
                    reason: "truncated packed-switch payload".into(),
                });
            }
            let size = insns[pc + 1] as usize;
            Ok(Some(4 + size * 2))
        }
        SPARSE_SWITCH_IDENT => {
            if pc + 1 >= insns.len() {
                return Err(DexError::InvalidInstruction {
                    pc: pc as u32,
                    reason: "truncated sparse-switch payload".into(),
                });
            }
            let size = insns[pc + 1] as usize;
            Ok(Some(2 + size * 4))
        }
        FILL_ARRAY_DATA_IDENT => {
            if pc + 3 >= insns.len() {
                return Err(DexError::InvalidInstruction {
                    pc: pc as u32,
                    reason: "truncated fill-array-data payload".into(),
                });
            }
            let element_width = insns[pc + 1] as usize;
            let size = (insns[pc + 2] as usize) | ((insns[pc + 3] as usize) << 16);
            let data_bytes = element_width.saturating_mul(size);
            let data_units = data_bytes.div_ceil(2);
            Ok(Some(4 + data_units))
        }
        _ => Ok(None),
    }
}

fn read_i32_units(insns: &[u16], pc: usize) -> i32 {
    let lo = insns[pc] as u32;
    let hi = insns[pc + 1] as u32;
    (lo | (hi << 16)) as i32
}

/// Walk every instruction in a `code_item`, skipping switch/fill-array payloads.
pub fn walk_instructions(insns: &[u16]) -> Result<Vec<DecodedInsn>> {
    let mut payload_at = vec![false; insns.len()];
    let mut pc = 0usize;
    // First pass: decode instructions and record payload targets.
    let mut decoded = Vec::new();
    while pc < insns.len() {
        if payload_at[pc] {
            let width = payload_width(insns, pc)?.ok_or_else(|| DexError::InvalidInstruction {
                pc: pc as u32,
                reason: "expected payload ident".into(),
            })?;
            if pc + width > insns.len() {
                return Err(DexError::InvalidInstruction {
                    pc: pc as u32,
                    reason: "payload overruns insns".into(),
                });
            }
            pc += width;
            continue;
        }
        // A payload may appear before we have marked it if a previous instruction
        // pointed forward; detect ident when the unit is not a valid opcode start
        // after we already scanned. We mark payloads as we see 31t instructions.
        if insns[pc] == PACKED_SWITCH_IDENT
            || insns[pc] == SPARSE_SWITCH_IDENT
            || insns[pc] == FILL_ARRAY_DATA_IDENT
        {
            let width = payload_width(insns, pc)?.unwrap();
            if pc + width > insns.len() {
                return Err(DexError::InvalidInstruction {
                    pc: pc as u32,
                    reason: "payload overruns insns".into(),
                });
            }
            payload_at[pc] = true;
            pc += width;
            continue;
        }

        let opcode = (insns[pc] & 0xff) as u8;
        let info = opcode_info(opcode);
        if info.format == InsnFormat::Unused && opcode != 0x00 {
            // nop payload idents already handled. Other unused opcodes are rejected
            // except when the high byte is a nop payload marker handled above.
            if opcode != 0x00 {
                return Err(DexError::InvalidInstruction {
                    pc: pc as u32,
                    reason: format!("unused or unknown opcode {opcode:#04x}"),
                });
            }
        }
        let width = info.format.code_units();
        if pc + width > insns.len() {
            return Err(DexError::InvalidInstruction {
                pc: pc as u32,
                reason: format!("truncated {}", info.name),
            });
        }
        if info.format == InsnFormat::F31t {
            let rel = read_i32_units(insns, pc + 1);
            let target = pc as i32 + rel;
            if target < 0 || (target as usize) >= insns.len() {
                return Err(DexError::InvalidInstruction {
                    pc: pc as u32,
                    reason: "payload target out of range".into(),
                });
            }
            payload_at[target as usize] = true;
        }
        decoded.push(DecodedInsn {
            pc: pc as u32,
            opcode,
            width: width as u8,
            index: instruction_index(insns, pc, info),
            proto_index: instruction_proto_index(insns, pc, info),
        });
        pc += width;
    }
    Ok(decoded)
}

fn instruction_index(insns: &[u16], pc: usize, info: OpcodeInfo) -> Option<u32> {
    match info.format {
        InsnFormat::F21c | InsnFormat::F22c => Some(u32::from(insns[pc + 1])),
        InsnFormat::F31c => {
            let lo = u32::from(insns[pc + 1]);
            let hi = u32::from(insns[pc + 2]);
            Some(lo | (hi << 16))
        }
        InsnFormat::F35c | InsnFormat::F3rc => Some(u32::from(insns[pc + 1])),
        InsnFormat::F45cc | InsnFormat::F4rcc => Some(u32::from(insns[pc + 1])),
        _ => None,
    }
}

fn instruction_proto_index(insns: &[u16], pc: usize, info: OpcodeInfo) -> Option<u32> {
    match info.format {
        InsnFormat::F45cc | InsnFormat::F4rcc => Some(u32::from(insns[pc + 3])),
        _ => None,
    }
}

/// Index remapping tables applied to instruction operands.
pub struct IndexMaps<'a> {
    pub strings: &'a [u32],
    pub types: &'a [u32],
    pub fields: &'a [u32],
    pub methods: &'a [u32],
    pub protos: &'a [u32],
    pub call_sites: &'a [u32],
    pub method_handles: &'a [u32],
}

/// Rewrite index operands in `insns` using remapping tables.
pub fn remap_instruction_indices(insns: &mut [u16], maps: &IndexMaps<'_>) -> Result<()> {
    let strings = maps.strings;
    let types = maps.types;
    let fields = maps.fields;
    let methods = maps.methods;
    let protos = maps.protos;
    let call_sites = maps.call_sites;
    let method_handles = maps.method_handles;
    let decoded = walk_instructions(insns)?;
    for insn in decoded {
        let info = opcode_info(insn.opcode);
        let pc = insn.pc as usize;
        match info.index {
            IndexKind::None => {}
            IndexKind::String => {
                let old = insn.index.unwrap();
                let new = *strings
                    .get(old as usize)
                    .ok_or(DexError::IndexOutOfBounds {
                        table: "string_ids",
                        index: old,
                        size: strings.len() as u32,
                    })?;
                write_index(insns, pc, info.format, new)?;
            }
            IndexKind::Type => {
                let old = insn.index.unwrap();
                let new = *types.get(old as usize).ok_or(DexError::IndexOutOfBounds {
                    table: "type_ids",
                    index: old,
                    size: types.len() as u32,
                })?;
                write_index(insns, pc, info.format, new)?;
            }
            IndexKind::Field => {
                let old = insn.index.unwrap();
                let new = *fields.get(old as usize).ok_or(DexError::IndexOutOfBounds {
                    table: "field_ids",
                    index: old,
                    size: fields.len() as u32,
                })?;
                write_index(insns, pc, info.format, new)?;
            }
            IndexKind::Method => {
                let old = insn.index.unwrap();
                let new = *methods
                    .get(old as usize)
                    .ok_or(DexError::IndexOutOfBounds {
                        table: "method_ids",
                        index: old,
                        size: methods.len() as u32,
                    })?;
                write_index(insns, pc, info.format, new)?;
                if let Some(old_proto) = insn.proto_index {
                    let new_proto =
                        *protos
                            .get(old_proto as usize)
                            .ok_or(DexError::IndexOutOfBounds {
                                table: "proto_ids",
                                index: old_proto,
                                size: protos.len() as u32,
                            })?;
                    insns[pc + 3] = new_proto as u16;
                }
            }
            IndexKind::Proto => {
                let old = insn.index.unwrap();
                let new = *protos.get(old as usize).ok_or(DexError::IndexOutOfBounds {
                    table: "proto_ids",
                    index: old,
                    size: protos.len() as u32,
                })?;
                write_index(insns, pc, info.format, new)?;
            }
            IndexKind::CallSite => {
                let old = insn.index.unwrap();
                let new = *call_sites
                    .get(old as usize)
                    .ok_or(DexError::IndexOutOfBounds {
                        table: "call_site_ids",
                        index: old,
                        size: call_sites.len() as u32,
                    })?;
                write_index(insns, pc, info.format, new)?;
            }
            IndexKind::MethodHandle => {
                let old = insn.index.unwrap();
                let new = *method_handles
                    .get(old as usize)
                    .ok_or(DexError::IndexOutOfBounds {
                        table: "method_handles",
                        index: old,
                        size: method_handles.len() as u32,
                    })?;
                write_index(insns, pc, info.format, new)?;
            }
        }
    }
    Ok(())
}

fn write_index(insns: &mut [u16], pc: usize, format: InsnFormat, new: u32) -> Result<()> {
    match format {
        InsnFormat::F31c => {
            insns[pc + 1] = (new & 0xffff) as u16;
            insns[pc + 2] = (new >> 16) as u16;
            Ok(())
        }
        InsnFormat::F21c
        | InsnFormat::F22c
        | InsnFormat::F35c
        | InsnFormat::F3rc
        | InsnFormat::F45cc
        | InsnFormat::F4rcc => {
            if new > 0xffff {
                return Err(DexError::Mutation(format!(
                    "index {new} does not fit in 16-bit operand"
                )));
            }
            insns[pc + 1] = new as u16;
            Ok(())
        }
        _ => Ok(()),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedInsn {
    pub pc: u32,
    pub opcode: u8,
    pub width: u8,
    pub index: Option<u32>,
    pub proto_index: Option<u32>,
}

pub fn is_const_string(opcode: u8) -> bool {
    opcode == 0x1a || opcode == 0x1b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn const_string_and_return_walk() {
        // const-string v0, string@1 ; return-void
        let insns = [0x001a, 0x0001, 0x000e];
        let decoded = walk_instructions(&insns).unwrap();
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0].opcode, 0x1a);
        assert_eq!(decoded[0].index, Some(1));
        assert_eq!(decoded[1].opcode, 0x0e);
    }

    #[test]
    fn packed_switch_payload_does_not_desync() {
        // packed-switch v0, +3 ; return-void ; padding ; payload
        // pc0: 2b 00, pc1-2: offset 3
        let mut insns = vec![0x002b, 0x0003, 0x0000, 0x000e];
        // payload at pc 3? wait return-void is 1 unit at pc 3. Let's layout:
        // pc0 packed-switch (3 units) -> pc 0..2
        // pc3 return-void
        // pc4 packed-switch payload: ident, size=1, first_key=0,0, target=0,0
        insns = vec![
            0x002b,
            0x0004,
            0x0000, // packed-switch +4 -> payload at 4
            0x000e, // return-void
            PACKED_SWITCH_IDENT,
            1,
            0,
            0, // first_key
            0,
            0, // target
        ];
        let decoded = walk_instructions(&insns).unwrap();
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0].opcode, 0x2b);
        assert_eq!(decoded[1].opcode, 0x0e);
    }

    #[test]
    fn jumbo_const_string() {
        let insns = [0x001b, 0x0002, 0x0000, 0x000e];
        let decoded = walk_instructions(&insns).unwrap();
        assert_eq!(decoded[0].opcode, 0x1b);
        assert_eq!(decoded[0].index, Some(2));
        assert_eq!(decoded[0].width, 3);
    }
}
