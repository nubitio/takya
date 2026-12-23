//! Per-instruction register def/use decoding.
//!
//! Returns, for a single Dalvik instruction, the registers it **writes**
//! (`defs`) and the registers it **reads** (`uses`). It is used by the
//! control-flow-flattening liveness gate, which must decide whether any
//! register value crosses a basic-block boundary.
//!
//! Soundness over coverage: the classification only reports a `def` for
//! opcodes whose destination register is *unconditionally* written (moves,
//! consts, `new-instance`, field/array/static loads, comparisons, unary and
//! binary arithmetic, `move-result`/`move-exception`). Everything else — every
//! store, branch, `return`, `monitor-*`, `throw`, `check-cast`, `invoke-*`,
//! `switch` and any opcode not recognised here — contributes only `uses`.
//!
//! A caller that uses `defs` as a "kill" and `uses` as a "read" is therefore
//! never misled into treating an unsafe method as safe:
//!
//! * under-reporting a `def` (a missed kill) can only make a register look
//!   live across a block, i.e. stricter;
//! * over-reporting a `use` (an extra read) can only make a register look
//!   live-in, i.e. stricter.
//!
//! Wide (long/double) operands occupy a register pair `(v, v+1)`; both halves
//! are reported. Narrow halves of a shift's count operand are kept narrow.

use crate::error::{DexError, Result};
use crate::opcodes::{InsnFormat, opcode_info};

/// Registers written and read by one instruction.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DefUse {
    /// Registers the instruction writes.
    pub defs: Vec<u16>,
    /// Registers the instruction reads.
    pub uses: Vec<u16>,
}

impl DefUse {
    fn def(&mut self, r: u16) {
        self.defs.push(r);
    }
    fn def_wide(&mut self, r: u16) {
        self.defs.push(r);
        self.defs.push(r + 1);
    }
    fn use_(&mut self, r: u16) {
        self.uses.push(r);
    }
    fn use_wide(&mut self, r: u16) {
        self.uses.push(r);
        self.uses.push(r + 1);
    }
}

/// Decode the registers written and read by the instruction at `pc`.
///
/// `pc` must point at an instruction (not a payload). Returns an error only
/// when the instruction is truncated. Payload idents and unknown opcodes yield
/// an empty / uses-only result rather than an error.
pub fn insn_def_use(insns: &[u16], pc: usize) -> Result<DefUse> {
    if pc >= insns.len() {
        return Err(DexError::InvalidInstruction {
            pc: pc as u32,
            reason: "def/use decode past end".into(),
        });
    }
    let u0 = insns[pc];
    let opcode = (u0 & 0xff) as u8;
    let info = opcode_info(opcode);
    let width = info.format.code_units();
    if pc + width > insns.len() {
        return Err(DexError::InvalidInstruction {
            pc: pc as u32,
            reason: format!("truncated {}", info.name),
        });
    }

    let a4 = (u0 >> 8) & 0x0f;
    let b4 = (u0 >> 12) & 0x0f;
    let aa = (u0 >> 8) & 0xff;
    let u1 = || insns[pc + 1];
    let bb = || insns[pc + 1] & 0xff;
    let cc = || (insns[pc + 1] >> 8) & 0xff;

    let mut du = DefUse::default();
    match opcode {
        // nop + payload idents (never reached as an instruction start normally)
        0x00 => {}

        // move family: def A, use B (narrow)
        0x01 | 0x07 => {
            du.def(a4);
            du.use_(b4);
        }
        0x02 | 0x08 => {
            du.def(aa);
            du.use_(u1());
        }
        0x03 | 0x09 => {
            du.def(u1());
            du.use_(insns[pc + 2]);
        }
        // move-wide family
        0x04 => {
            du.def_wide(a4);
            du.use_wide(b4);
        }
        0x05 => {
            du.def_wide(aa);
            du.use_wide(u1());
        }
        0x06 => {
            du.def_wide(u1());
            du.use_wide(insns[pc + 2]);
        }

        // move-result / move-result-object / move-exception: def AA
        0x0a | 0x0c | 0x0d => du.def(aa),
        // move-result-wide: def AA wide
        0x0b => du.def_wide(aa),

        0x0e => {}                  // return-void
        0x0f | 0x11 => du.use_(aa), // return / return-object
        0x10 => du.use_wide(aa),    // return-wide

        // const/4 (narrow dest, 4-bit register)
        0x12 => du.def(a4),
        // const/16, const, const/high16, const-string(/jumbo), const-class,
        // const-method-handle, const-method-type: all define vAA (narrow).
        0x13 | 0x14 | 0x15 | 0x1a | 0x1b | 0x1c | 0xfe | 0xff => du.def(aa),
        // const-wide family (wide dest)
        0x16..=0x19 => du.def_wide(aa),

        0x1d | 0x1e => du.use_(aa), // monitor-enter / monitor-exit
        0x1f => du.use_(aa),        // check-cast (reads; refines in place)

        0x20 => {
            // instance-of: def A, use B
            du.def(a4);
            du.use_(b4);
        }
        0x21 => {
            // array-length: def A, use B
            du.def(a4);
            du.use_(b4);
        }
        0x22 => du.def(aa), // new-instance
        0x23 => {
            // new-array: def A, use B
            du.def(a4);
            du.use_(b4);
        }
        // filled-new-array / filled-new-array/range: uses only (result via move-result)
        0x24 => invoke_args_35c(&mut du, u0, insns[pc + 2]),
        0x25 => invoke_args_3rc(&mut du, aa, insns[pc + 2]),

        0x26 => du.use_(aa), // fill-array-data (reads array ref)
        0x27 => du.use_(aa), // throw

        0x28..=0x2a => {}           // goto family
        0x2b | 0x2c => du.use_(aa), // packed-switch / sparse-switch

        // cmp family: def AA, use BB, CC (float narrow, long/double wide)
        0x2d | 0x2e => {
            du.def(aa);
            du.use_(bb());
            du.use_(cc());
        }
        0x2f..=0x31 => {
            du.def(aa);
            du.use_wide(bb());
            du.use_wide(cc());
        }

        // if-test (22t): use A, use B
        0x32..=0x37 => {
            du.use_(a4);
            du.use_(b4);
        }
        // if-testz (21t): use AA
        0x38..=0x3d => du.use_(aa),

        // aget family (23x): def AA, use BB (array), CC (index)
        0x44 | 0x46..=0x4a => {
            du.def(aa);
            du.use_(bb());
            du.use_(cc());
        }
        0x45 => {
            // aget-wide
            du.def_wide(aa);
            du.use_(bb());
            du.use_(cc());
        }
        // aput family (23x): use AA (value), BB (array), CC (index)
        0x4b | 0x4d..=0x51 => {
            du.use_(aa);
            du.use_(bb());
            du.use_(cc());
        }
        0x4c => {
            // aput-wide
            du.use_wide(aa);
            du.use_(bb());
            du.use_(cc());
        }

        // iget family (22c): def A, use B (object)
        0x52 | 0x54..=0x58 => {
            du.def(a4);
            du.use_(b4);
        }
        0x53 => {
            // iget-wide
            du.def_wide(a4);
            du.use_(b4);
        }
        // iput family (22c): use A (value), use B (object)
        0x59 | 0x5b..=0x5f => {
            du.use_(a4);
            du.use_(b4);
        }
        0x5a => {
            // iput-wide
            du.use_wide(a4);
            du.use_(b4);
        }

        // sget family (21c): def AA
        0x60 | 0x62..=0x66 => du.def(aa),
        0x61 => du.def_wide(aa), // sget-wide
        // sput family (21c): use AA
        0x67 | 0x69..=0x6d => du.use_(aa),
        0x68 => du.use_wide(aa), // sput-wide

        // invoke-* (35c): uses only; result via move-result
        0x6e..=0x72 | 0xfc => invoke_args_35c(&mut du, u0, insns[pc + 2]),
        // invoke-*/range (3rc): uses only
        0x74..=0x78 | 0xfd => invoke_args_3rc(&mut du, aa, insns[pc + 2]),
        // invoke-polymorphic (45cc) / range (4rcc)
        0xfa => invoke_args_35c(&mut du, u0, insns[pc + 2]),
        0xfb => invoke_args_3rc(&mut du, aa, insns[pc + 2]),

        // unary ops (12x): def A, use B, with per-opcode wideness
        0x7b..=0x8f => unary(&mut du, opcode, a4, b4),

        // binop (23x): def AA, use BB, CC, with per-opcode wideness
        0x90..=0xaf => binop_23x(&mut du, opcode, aa, bb(), cc()),

        // binop/2addr (12x): def A, use A, use B, with per-opcode wideness
        0xb0..=0xcf => binop_2addr(&mut du, opcode, a4, b4),

        // binop/lit16 (22s): def A, use B (narrow)
        0xd0..=0xd7 => {
            du.def(a4);
            du.use_(b4);
        }
        // binop/lit8 (22b): def AA, use BB (narrow)
        0xd8..=0xe2 => {
            du.def(aa);
            du.use_(bb());
        }

        // Everything else: register operands are uses only, derived from the
        // instruction format, so the liveness gate stays strict (sound).
        _ => uses_from_format(&mut du, &info.format, a4, b4, aa),
    }

    Ok(du)
}

/// binop/2addr `0xb0..=0xcf` (format 12x): `vA = vA op vB`.
fn binop_2addr(du: &mut DefUse, opcode: u8, a4: u16, b4: u16) {
    match opcode {
        // int/2addr (narrow): def A, use A, use B
        0xb0..=0xba => {
            du.def(a4);
            du.use_(a4);
            du.use_(b4);
        }
        // long/2addr (wide value), add..xor (0xbb..=0xc2)
        0xbb..=0xc2 => {
            du.def_wide(a4);
            du.use_wide(a4);
            du.use_wide(b4);
        }
        // shl/shr/ushr-long/2addr (0xc3..=0xc5): wide value, narrow count
        0xc3..=0xc5 => {
            du.def_wide(a4);
            du.use_wide(a4);
            du.use_(b4);
        }
        // float/2addr (narrow): add..rem (0xc6..=0xca)
        0xc6..=0xca => {
            du.def(a4);
            du.use_(a4);
            du.use_(b4);
        }
        // double/2addr (wide): add..rem (0xcb..=0xcf)
        0xcb..=0xcf => {
            du.def_wide(a4);
            du.use_wide(a4);
            du.use_wide(b4);
        }
        _ => {
            du.def(a4);
            du.use_(a4);
            du.use_(b4);
        }
    }
}

/// For an unrecognised opcode, mark its register operands as uses (never defs).
fn uses_from_format(du: &mut DefUse, format: &InsnFormat, a4: u16, b4: u16, aa: u16) {
    match format {
        InsnFormat::F12x | InsnFormat::F22t | InsnFormat::F22s | InsnFormat::F22c => {
            du.use_(a4);
            du.use_(b4);
        }
        InsnFormat::F11x
        | InsnFormat::F11n
        | InsnFormat::F21t
        | InsnFormat::F21s
        | InsnFormat::F21h
        | InsnFormat::F21c
        | InsnFormat::F31i
        | InsnFormat::F31t
        | InsnFormat::F31c => du.use_(aa),
        // Larger / register-list formats are conservatively left empty here;
        // the recognised arms above cover every such opcode that reads regs.
        _ => {}
    }
}

/// unary ops `0x7b..=0x8f` (format 12x), each with its own source/dest wideness.
fn unary(du: &mut DefUse, opcode: u8, a4: u16, b4: u16) {
    // (dest_wide, src_wide)
    let (dw, sw) = match opcode {
        0x7b | 0x7c | 0x7f | 0x82 | 0x87 | 0x8d | 0x8e | 0x8f => (false, false), // int/float ops
        0x7d | 0x7e | 0x80 => (true, true), // neg/not-long, neg-double
        0x81 | 0x83 => (true, false),       // int-to-long, int-to-double
        0x84 | 0x85 => (false, true),       // long-to-int, long-to-float
        0x86 => (true, true),               // long-to-double
        0x88 | 0x89 => (true, false),       // float-to-long, float-to-double
        0x8a | 0x8c => (false, true),       // double-to-int, double-to-float
        0x8b => (true, true),               // double-to-long
        _ => (false, false),
    };
    if dw {
        du.def_wide(a4);
    } else {
        du.def(a4);
    }
    if sw {
        du.use_wide(b4);
    } else {
        du.use_(b4);
    }
}

/// binop `0x90..=0xb1` (format 23x): `vAA = vBB op vCC`.
fn binop_23x(du: &mut DefUse, opcode: u8, aa: u16, bb: u16, cc: u16) {
    match opcode {
        // int (narrow)
        0x90..=0x9a => {
            du.def(aa);
            du.use_(bb);
            du.use_(cc);
        }
        // long: shifts take a narrow count
        0x9b..=0xa2 => {
            du.def_wide(aa);
            du.use_wide(bb);
            du.use_wide(cc);
        }
        0xa3..=0xa5 => {
            du.def_wide(aa);
            du.use_wide(bb);
            du.use_(cc);
        }
        // float (narrow): add..rem (0xa6..=0xaa)
        0xa6..=0xaa => {
            du.def(aa);
            du.use_(bb);
            du.use_(cc);
        }
        // double (wide): add..rem (0xab..=0xaf)
        0xab..=0xaf => {
            du.def_wide(aa);
            du.use_wide(bb);
            du.use_wide(cc);
        }
        _ => {
            du.def(aa);
            du.use_(bb);
            du.use_(cc);
        }
    }
}

/// invoke-kind arg registers for format 35c/45cc/fc/fa (reads only).
fn invoke_args_35c(du: &mut DefUse, u0: u16, fedc: u16) {
    let count = ((u0 >> 12) & 0x0f) as usize;
    let g = (u0 >> 8) & 0x0f;
    let c = fedc & 0x0f;
    let d = (fedc >> 4) & 0x0f;
    let e = (fedc >> 8) & 0x0f;
    let f = (fedc >> 12) & 0x0f;
    let regs = [c, d, e, f, g];
    for &r in regs.iter().take(count.min(5)) {
        du.use_(r);
    }
}

/// invoke-kind arg registers for format 3rc/4rcc/fd (reads only).
fn invoke_args_3rc(du: &mut DefUse, count: u16, first: u16) {
    for i in 0..count {
        du.use_(first + i);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn move_defs_and_uses() {
        // move v0, v1  (12x): def v0, use v1
        let du = insn_def_use(&[0x1001], 0).unwrap();
        assert_eq!(du.defs, vec![0]);
        assert_eq!(du.uses, vec![1]);
    }

    #[test]
    fn const4_defs_only() {
        // const/4 v2, #3  -> 0x_3_2_12
        let du = insn_def_use(&[0x3212], 0).unwrap();
        assert_eq!(du.defs, vec![2]);
        assert!(du.uses.is_empty());
    }

    #[test]
    fn return_object_is_a_use() {
        // return-object v0 (11x)
        let du = insn_def_use(&[0x0011], 0).unwrap();
        assert!(du.defs.is_empty());
        assert_eq!(du.uses, vec![0]);
    }

    #[test]
    fn iput_reads_value_and_object() {
        // iput v0, v1, field@5 (22c): both are uses, no def
        let du = insn_def_use(&[0x1059, 0x0005], 0).unwrap();
        assert!(du.defs.is_empty());
        assert_eq!(du.uses, vec![0, 1]);
    }

    #[test]
    fn iget_defs_value_uses_object() {
        // iget v0, v1, field@5 (22c): def v0, use v1
        let du = insn_def_use(&[0x1052, 0x0005], 0).unwrap();
        assert_eq!(du.defs, vec![0]);
        assert_eq!(du.uses, vec![1]);
    }

    #[test]
    fn add_long_is_wide() {
        // add-long v0, v2, v4 (23x): def v0,v1 ; use v2,v3,v4,v5
        let du = insn_def_use(&[0x009b, 0x0402], 0).unwrap();
        assert_eq!(du.defs, vec![0, 1]);
        assert_eq!(du.uses, vec![2, 3, 4, 5]);
    }

    #[test]
    fn shl_long_count_is_narrow() {
        // shl-long v0, v2, v4 (0xa3): def v0,v1 ; use v2,v3 (value) and v4 (count)
        let du = insn_def_use(&[0x00a3, 0x0402], 0).unwrap();
        assert_eq!(du.defs, vec![0, 1]);
        assert_eq!(du.uses, vec![2, 3, 4]);
    }

    #[test]
    fn add_int_2addr_reads_dest() {
        // add-int/2addr v0, v1 (0xb0, 12x): def v0, use v0, use v1
        let du = insn_def_use(&[0x10b0], 0).unwrap();
        assert_eq!(du.defs, vec![0]);
        assert_eq!(du.uses, vec![0, 1]);
    }

    #[test]
    fn invoke_virtual_reads_args() {
        // invoke-virtual {v1, v2}, meth@3 (35c): count=2, uses v1,v2
        // u0 = count<<12 | g<<8 | op = 0x2_0_6e ; fedc with C=1,D=2 -> 0x0021
        let du = insn_def_use(&[0x206e, 0x0003, 0x0021], 0).unwrap();
        assert!(du.defs.is_empty());
        assert_eq!(du.uses, vec![1, 2]);
    }

    #[test]
    fn invoke_range_reads_args() {
        // invoke-virtual/range {v4..v6}, meth@7 (3rc): AA=3, first=4
        let du = insn_def_use(&[0x0374, 0x0007, 0x0004], 0).unwrap();
        assert!(du.defs.is_empty());
        assert_eq!(du.uses, vec![4, 5, 6]);
    }

    #[test]
    fn move_result_defs_only() {
        // move-result-object v0 (11x)
        let du = insn_def_use(&[0x000c], 0).unwrap();
        assert_eq!(du.defs, vec![0]);
        assert!(du.uses.is_empty());
    }

    #[test]
    fn int_to_long_widens_dest() {
        // int-to-long v0, v2 (0x81, 12x): def v0,v1 ; use v2
        let du = insn_def_use(&[0x2081], 0).unwrap();
        assert_eq!(du.defs, vec![0, 1]);
        assert_eq!(du.uses, vec![2]);
    }

    #[test]
    fn truncated_is_error() {
        // move/from16 needs 2 units; give 1
        assert!(insn_def_use(&[0x0002], 0).is_err());
    }
}
