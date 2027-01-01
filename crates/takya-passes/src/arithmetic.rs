//! Opt-in mixed boolean-arithmetic rewriting of integer/long operations.
//!
//! Selected methods (`@TakyaObfuscateArithmetic` or `arithmeticObfuscation.methods`)
//! have wrapping `int`/`long` arithmetic, bitwise ops and constants replaced with
//! equivalent MBA identities and opaque constants. Identities are chosen from the
//! build seed so two protects of the same input diverge (Kerckhoffs polymorphism).
//! Division, remainder, floating-point and conversion opcodes stay untouched.

use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256};
use takya_dex::{
    CodeItem, DecodedInsn, add_scratch_registers, encode_const, insn_def_use,
    replace_instructions_with_prologue, walk_instructions,
};
use takya_mapping::descriptor_to_dotted;

use crate::error::{PassError, Result};
use crate::pass::{Pass, PassContext, PassReport};

pub const ARITHMETIC_DESC: &str = "Lio/nubit/takya/runtime/TakyaObfuscateArithmetic;";

const ACC_STATIC: u32 = 0x0008;
const ACC_CONSTRUCTOR: u32 = 0x1_0000;

/// Intensity of the MBA rewrite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ArithmeticIntensity {
    Low,
    #[default]
    Medium,
    High,
}

impl ArithmeticIntensity {
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "low" => Ok(Self::Low),
            "medium" | "" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            other => Err(PassError::Message(format!(
                "unsupported arithmeticObfuscation.intensity '{other}'; expected low, medium or high"
            ))),
        }
    }

    fn rewrite_logic(self) -> bool {
        !matches!(self, Self::Low)
    }

    fn opaque_predicates(self) -> bool {
        matches!(self, Self::High)
    }
}

/// Rewrite arithmetic in annotated / listed methods.
#[derive(Debug, Default)]
pub struct ArithmeticObfuscationPass;

impl Pass for ArithmeticObfuscationPass {
    fn name(&self) -> &'static str {
        "arithmetic-obfuscation"
    }

    fn run(&self, ctx: &mut PassContext<'_>) -> Result<PassReport> {
        obfuscate_dex(ctx)
    }
}

fn obfuscate_dex(ctx: &mut PassContext<'_>) -> Result<PassReport> {
    let mut rewritten = 0u64;
    let class_count = ctx.dex.classes.len();
    for class_i in 0..class_count {
        let class_desc = ctx
            .dex
            .type_descriptor(ctx.dex.classes[class_i].class_idx)
            .unwrap_or_default();
        if class_desc.starts_with("Lio/nubit/takya/runtime/")
            || class_desc.starts_with("Landroid/")
            || class_desc.starts_with("Landroidx/")
            || class_desc.starts_with("Lkotlin/")
            || class_desc.starts_with("Ljava/")
            || class_desc.starts_with("Ljavax/")
        {
            continue;
        }
        let class_marked = class_has_arith(ctx.dex, class_i);
        let original = resolve_class(ctx, &class_desc);
        let Some(data) = ctx.dex.classes[class_i].class_data.clone() else {
            continue;
        };
        for (direct, methods) in [(true, data.direct_methods), (false, data.virtual_methods)] {
            for (method_i, method) in methods.into_iter().enumerate() {
                if method.code.is_none() {
                    continue;
                }
                let method_name = method_name(ctx.dex, method.method_idx);
                let selected = class_marked
                    || method_has_arith(ctx.dex, class_i, method.method_idx)
                    || method_listed(ctx, &original, &method_name);
                if !selected {
                    continue;
                }
                if crate::virtualize::selected_for_virtualize(
                    ctx.dex,
                    ctx.mapping,
                    ctx.config,
                    class_i,
                    method.method_idx,
                ) {
                    skip(ctx, &original, &method_name, "virtualization wins over MBA");
                    continue;
                }
                if method.access_flags & ACC_CONSTRUCTOR != 0
                    || method_name == "<init>"
                    || method_name == "<clinit>"
                {
                    skip(ctx, &original, &method_name, "constructor preserved");
                    continue;
                }
                if rewrite_method(ctx, class_i, direct, method_i, &original, &method_name)? {
                    rewritten += 1;
                }
            }
        }
    }
    if rewritten > 0 {
        ctx.report.notes.push(format!(
            "{}: arithmetic-obfuscated {rewritten} method(s)",
            ctx.dex_name
        ));
        ctx.report.methods_arithmetic_obfuscated += rewritten;
    }
    Ok(PassReport {
        name: "arithmetic-obfuscation".into(),
        changed: rewritten > 0,
        encrypted: rewritten,
        excluded: 0,
    })
}

fn skip(ctx: &mut PassContext<'_>, class_name: &str, method_name: &str, reason: &str) {
    ctx.report.warn(
        "arithmetic_obfuscation",
        format!("{class_name}.{method_name}: skipped ({reason})"),
        Some(class_name.to_string()),
        Some(method_name.to_string()),
    );
}

fn rewrite_method(
    ctx: &mut PassContext<'_>,
    class_i: usize,
    direct: bool,
    method_i: usize,
    class_name: &str,
    method_name: &str,
) -> Result<bool> {
    let parameters = parameter_shorty(ctx, class_i, direct, method_i)
        .ok_or_else(|| PassError::Message("method prototype is missing".into()))?;
    let intensity = ArithmeticIntensity::parse(&ctx.config.arithmetic_intensity)?;
    let master = *ctx.vault.master();
    let data = ctx.dex.classes[class_i]
        .class_data
        .as_mut()
        .ok_or_else(|| PassError::Message("missing class_data".into()))?;
    let method = if direct {
        &mut data.direct_methods[method_i]
    } else {
        &mut data.virtual_methods[method_i]
    };
    let code = method
        .code
        .as_mut()
        .ok_or_else(|| PassError::Message("missing code".into()))?;
    // The emitted sequences name their scratches v240..v247 until they are relocated, so a
    // method that already has a register in that range cannot be told apart from them.
    if code.registers_size > SCRATCH_MARK {
        skip(ctx, class_name, method_name, "registers_size near 255");
        return Ok(false);
    }
    let decoded = walk_instructions(&code.insns)?;
    let leaders = crate::flatten::block_leaders(code, &decoded);
    let mut replacements = BTreeMap::new();
    for (index, insn) in decoded.iter().enumerate() {
        if matches!(insn.opcode, 0x12..=0x19)
            && !const_is_integer_only(code, &decoded, &leaders, index)?
        {
            continue;
        }
        let units = insn_units(&code.insns, insn.pc, usize::from(insn.width))?;
        if let Some(seq) =
            rewrite_insn(&units, intensity, &master, class_name, method_name, insn.pc)
        {
            replacements.insert(insn.pc, seq);
        }
    }
    if replacements.is_empty() {
        skip(ctx, class_name, method_name, "no eligible arithmetic");
        return Ok(false);
    }
    // Eight scratches: four ints / two wide pairs, addressed with 8-bit encodings.
    let Some((scratch, prologue)) = add_scratch_registers(code, &parameters, 8)? else {
        skip(ctx, class_name, method_name, "no scratch register");
        return Ok(false);
    };
    let mut patched = BTreeMap::new();
    for (pc, seq) in replacements {
        patched.insert(pc, relocate_scratch(&seq, scratch)?);
    }
    replace_instructions_with_prologue(code, &patched, &prologue)?;
    Ok(true)
}

/// Whether the `const` at `decoded[index]` can be computed with integer arithmetic.
///
/// A `const` has no type of its own: the verifier lets the same zero be `null` and the same
/// bits be a `float` or a `double`. The rewrite builds the value with `xor`/`add`/`sub`, which
/// makes the register an `int` (or a `long`), and any other use then fails to verify on ART.
/// So the answer is yes only when that is provably all it is: every read before the register
/// is overwritten is integer arithmetic, and the value can neither leave its basic block nor
/// reach a catch handler. Anything else keeps the original `const`.
fn const_is_integer_only(
    code: &CodeItem,
    decoded: &[DecodedInsn],
    leaders: &BTreeSet<u32>,
    index: usize,
) -> Result<bool> {
    let def = &decoded[index];
    let wide = matches!(def.opcode, 0x16..=0x19);
    let dest = const_dest(&code.insns[def.pc as usize..]);
    if in_try(code, def.pc) {
        return Ok(false);
    }
    for insn in &decoded[index + 1..] {
        if leaders.contains(&insn.pc) || in_try(code, insn.pc) {
            return Ok(false);
        }
        let touched = insn_def_use(&code.insns, insn.pc as usize)?;
        let holds = |regs: &[u16], reg: u16| regs.contains(&reg);
        let read = holds(&touched.uses, dest) || (wide && holds(&touched.uses, dest + 1));
        let reads_as_integer = if wide {
            reads_longs_only(insn.opcode)
        } else {
            reads_ints_only(insn.opcode)
        };
        if read && !reads_as_integer {
            return Ok(false);
        }
        let low = holds(&touched.defs, dest);
        let high = wide && holds(&touched.defs, dest + 1);
        if low && (high || !wide) {
            return Ok(true);
        }
        if low || high {
            // Half of a wide pair was overwritten: leave it to the original code.
            return Ok(false);
        }
        if crate::flatten::is_return_or_throw(insn.opcode) {
            // Outside a `try` the frame dies here, and the instruction did not read the value.
            return Ok(true);
        }
        if crate::flatten::is_terminator(insn.opcode) {
            return Ok(false);
        }
    }
    Ok(false)
}

fn in_try(code: &CodeItem, pc: u32) -> bool {
    code.tries
        .iter()
        .any(|item| pc >= item.start_addr && pc < item.start_addr + u32::from(item.insn_count))
}

/// Opcodes whose every register operand is an `int`.
fn reads_ints_only(opcode: u8) -> bool {
    matches!(
        opcode,
        0x7b | 0x7c             // neg-int, not-int
            | 0x81..=0x83       // int-to-long / float / double
            | 0x8d..=0x8f       // int-to-byte / char / short
            | 0x90..=0x9a       // int binop
            | 0xb0..=0xba       // int binop/2addr
            | 0xd0..=0xe2 // int binop/lit16 and /lit8
    )
}

/// Opcodes whose every register operand is a `long`. The long shifts are left out: their
/// count is an `int`.
fn reads_longs_only(opcode: u8) -> bool {
    matches!(
        opcode,
        0x31                    // cmp-long
            | 0x7d | 0x7e       // neg-long, not-long
            | 0x84..=0x86       // long-to-int / float / double
            | 0x9b..=0xa2       // long binop
            | 0xbb..=0xc2 // long binop/2addr
    )
}

/// Placeholder registers 0xF0..0xF7 are rewritten onto the allocated scratches.
const SCRATCH_MARK: u16 = 0xF0;

fn relocate_scratch(seq: &[u16], scratch: u16) -> Result<Vec<u16>> {
    let mut out = seq.to_vec();
    // Walk as raw units; every register field we emit uses 8-bit vAA in the high
    // byte of the first unit, or 8-bit operands in later units of 23x/22b.
    let mut i = 0usize;
    while i < out.len() {
        let op = (out[i] & 0xff) as u8;
        let width = opcode_width(op);
        relocate_unit(&mut out, i, op, scratch)?;
        i += width;
    }
    Ok(out)
}

fn relocate_unit(out: &mut [u16], i: usize, op: u8, scratch: u16) -> Result<()> {
    let bump = |reg: u16| -> Result<u16> {
        if (SCRATCH_MARK..SCRATCH_MARK + 8).contains(&reg) {
            let mapped = scratch + (reg - SCRATCH_MARK);
            if mapped > 255 {
                return Err(PassError::Message("scratch register overflow".into()));
            }
            Ok(mapped)
        } else {
            Ok(reg)
        }
    };
    match op {
        0x12 | 0x01 | 0x04 => {
            // 11n / 12x: nibble regs — scratches are never emitted in nibble form.
        }
        0x13 | 0x15 | 0x16 | 0x02 | 0x05 | 0x38 | 0x39 | 0x0f | 0x10 => {
            let dest = bump(out[i] >> 8)?;
            out[i] = (out[i] & 0x00ff) | (dest << 8);
            if matches!(op, 0x02 | 0x05) {
                out[i + 1] = bump(out[i + 1])?;
            }
        }
        0x14 | 0x17 | 0x18 => {
            let dest = bump(out[i] >> 8)?;
            out[i] = (out[i] & 0x00ff) | (dest << 8);
        }
        0x90..=0xa5 => {
            let dest = bump(out[i] >> 8)?;
            out[i] = (out[i] & 0x00ff) | (dest << 8);
            let bb = bump(out[i + 1] & 0xff)?;
            let cc = bump(out[i + 1] >> 8)?;
            out[i + 1] = bb | (cc << 8);
        }
        0xd8..=0xe2 => {
            let dest = bump(out[i] >> 8)?;
            out[i] = (out[i] & 0x00ff) | (dest << 8);
            let src = bump(out[i + 1] & 0xff)?;
            let lit = out[i + 1] & 0xff00;
            out[i + 1] = src | lit;
        }
        0x28 | 0x29 => {}
        _ => {}
    }
    Ok(())
}

fn opcode_width(op: u8) -> usize {
    match op {
        0x18 => 5,
        0x14 | 0x17 => 3,
        0x02
        | 0x05
        | 0x13
        | 0x15
        | 0x16
        | 0x19
        | 0x29
        | 0x38
        | 0x39
        | 0x90..=0xa5
        | 0xd8..=0xe2 => 2,
        _ => 1,
    }
}

fn rewrite_insn(
    units: &[u16],
    intensity: ArithmeticIntensity,
    master: &[u8; 32],
    class_name: &str,
    method_name: &str,
    pc: u32,
) -> Option<Vec<u16>> {
    let op = (units[0] & 0xff) as u8;
    let choice = site_byte(master, class_name, method_name, pc);
    let mut seq = match op {
        0x12..=0x15 => rewrite_const32(units, choice)?,
        0x16..=0x19 => rewrite_const64(units, choice)?,
        0x90 | 0xb0 | 0xd0 | 0xd8 => rewrite_binop(units, BinOp::AddInt, intensity, choice)?,
        0x91 | 0xb1 => rewrite_binop(units, BinOp::SubInt, intensity, choice)?,
        0xd1 | 0xd9 => rewrite_binop(units, BinOp::RsubInt, intensity, choice)?,
        0x95 | 0xb5 | 0xd5 | 0xdd if intensity.rewrite_logic() => {
            rewrite_binop(units, BinOp::AndInt, intensity, choice)?
        }
        0x96 | 0xb6 | 0xd6 | 0xde if intensity.rewrite_logic() => {
            rewrite_binop(units, BinOp::OrInt, intensity, choice)?
        }
        0x97 | 0xb7 | 0xd7 | 0xdf => rewrite_binop(units, BinOp::XorInt, intensity, choice)?,
        0x7b => rewrite_unop(units, UnOp::NegInt, intensity, choice)?,
        0x7c => rewrite_unop(units, UnOp::NotInt, intensity, choice)?,
        0x9b | 0xbb => rewrite_binop(units, BinOp::AddLong, intensity, choice)?,
        0x9c | 0xbc => rewrite_binop(units, BinOp::SubLong, intensity, choice)?,
        0xa0 | 0xc0 if intensity.rewrite_logic() => {
            rewrite_binop(units, BinOp::AndLong, intensity, choice)?
        }
        0xa1 | 0xc1 if intensity.rewrite_logic() => {
            rewrite_binop(units, BinOp::OrLong, intensity, choice)?
        }
        0xa2 | 0xc2 => rewrite_binop(units, BinOp::XorLong, intensity, choice)?,
        0x7d => rewrite_unop(units, UnOp::NegLong, intensity, choice)?,
        0x7e => rewrite_unop(units, UnOp::NotLong, intensity, choice)?,
        0xe0..=0xe2 => rewrite_shift_lit(units, choice)?,
        _ => return None,
    };
    if intensity.opaque_predicates() && choice & 1 == 0 {
        seq = wrap_opaque_predicate(seq, choice);
    }
    Some(seq)
}

#[derive(Clone, Copy)]
enum BinOp {
    AddInt,
    SubInt,
    RsubInt,
    AndInt,
    OrInt,
    XorInt,
    AddLong,
    SubLong,
    AndLong,
    OrLong,
    XorLong,
}

impl BinOp {
    fn wide(self) -> bool {
        matches!(
            self,
            Self::AddLong | Self::SubLong | Self::AndLong | Self::OrLong | Self::XorLong
        )
    }
}

#[derive(Clone, Copy)]
enum UnOp {
    NegInt,
    NotInt,
    NegLong,
    NotLong,
}

fn rewrite_const32(units: &[u16], choice: u8) -> Option<Vec<u16>> {
    let dest = const_dest(units);
    let value = const32_value(units)?;
    let key = opaque_key32(choice, value);
    let mut out = Vec::new();
    match choice % 3 {
        0 => {
            // dest = (value ^ key) ^ key
            out.extend(encode_const_mark(SCRATCH_MARK, value ^ key));
            out.extend(encode_const_mark(SCRATCH_MARK + 1, key));
            out.extend(binop23(0x97, dest, SCRATCH_MARK, SCRATCH_MARK + 1));
        }
        1 => {
            // dest = (value + key) - key
            out.extend(encode_const_mark(SCRATCH_MARK, value.wrapping_add(key)));
            out.extend(encode_const_mark(SCRATCH_MARK + 1, key));
            out.extend(binop23(0x91, dest, SCRATCH_MARK, SCRATCH_MARK + 1));
        }
        _ => {
            // dest = (value - key) + key
            out.extend(encode_const_mark(SCRATCH_MARK, value.wrapping_sub(key)));
            out.extend(encode_const_mark(SCRATCH_MARK + 1, key));
            out.extend(binop23(0x90, dest, SCRATCH_MARK, SCRATCH_MARK + 1));
        }
    }
    Some(out)
}

fn rewrite_const64(units: &[u16], choice: u8) -> Option<Vec<u16>> {
    let dest = const_dest(units);
    let value = const64_value(units)?;
    let key = i64::from(opaque_key32(choice, value as i32))
        | (i64::from(opaque_key32(choice.wrapping_add(17), (value >> 32) as i32)) << 32);
    let mut out = Vec::new();
    out.extend(encode_const_wide_mark(SCRATCH_MARK, value ^ key));
    out.extend(encode_const_wide_mark(SCRATCH_MARK + 2, key));
    out.extend(binop23(0xa2, dest, SCRATCH_MARK, SCRATCH_MARK + 2));
    Some(out)
}

fn rewrite_shift_lit(units: &[u16], choice: u8) -> Option<Vec<u16>> {
    let op = (units[0] & 0xff) as u8;
    let dest = units[0] >> 8;
    let src = units[1] & 0xff;
    let lit = (units[1] >> 8) as i8 as i32;
    let hidden = (lit & 31) | (((choice as i32) & 3) << 5);
    let mut out = encode_const_mark(SCRATCH_MARK, hidden);
    // shl/shr/ushr-int vAA, vBB, vCC  — reuse original opcode's 23x form
    let bin = match op {
        0xe0 => 0x98,
        0xe1 => 0x99,
        _ => 0x9a,
    };
    out.extend(binop23(bin, dest, src, SCRATCH_MARK));
    Some(out)
}

fn rewrite_binop(
    units: &[u16],
    op: BinOp,
    intensity: ArithmeticIntensity,
    choice: u8,
) -> Option<Vec<u16>> {
    let (dest, left, right, lit) = decode_binop(units)?;
    let wide = op.wide();
    let t0 = SCRATCH_MARK;
    let t1 = if wide {
        SCRATCH_MARK + 2
    } else {
        SCRATCH_MARK + 1
    };
    let t2 = if wide {
        SCRATCH_MARK + 4
    } else {
        SCRATCH_MARK + 2
    };
    let t3 = if wide {
        SCRATCH_MARK + 6
    } else {
        SCRATCH_MARK + 3
    };
    let mut out = Vec::new();
    if wide {
        out.extend(move_wide(t0, left));
    } else {
        out.extend(move32(t0, left));
    }
    if let Some(imm) = lit {
        if wide {
            out.extend(encode_const_wide_mark(t1, i64::from(imm)));
        } else {
            out.extend(encode_const_mark(t1, imm));
        }
    } else if wide {
        out.extend(move_wide(t1, right));
    } else {
        out.extend(move32(t1, right));
    }
    emit_mba(&mut out, op, dest, t0, t1, t2, t3, intensity, choice);
    Some(out)
}

fn rewrite_unop(
    units: &[u16],
    op: UnOp,
    intensity: ArithmeticIntensity,
    choice: u8,
) -> Option<Vec<u16>> {
    let dest = (units[0] >> 8) & 0x0f;
    let src = units[0] >> 12;
    let wide = matches!(op, UnOp::NegLong | UnOp::NotLong);
    let t0 = SCRATCH_MARK;
    let t1 = if wide {
        SCRATCH_MARK + 2
    } else {
        SCRATCH_MARK + 1
    };
    let mut out = Vec::new();
    if wide {
        out.extend(move_wide(t0, src));
    } else {
        out.extend(move32(t0, src));
    }
    match op {
        UnOp::NegInt => {
            // -x = (x ^ -1) + 1. xor-int is 23x so scratches may sit above v15.
            out.extend(encode_const_mark(t1, -1));
            out.extend(binop23(0x97, t1, t0, t1));
            out.extend(encode_const_mark(SCRATCH_MARK + 2, 1));
            out.extend(binop23(0x90, dest, t1, SCRATCH_MARK + 2));
        }
        UnOp::NotInt => {
            out.extend(encode_const_mark(t1, -1));
            out.extend(binop23(0x97, dest, t0, t1));
        }
        UnOp::NegLong => {
            out.extend(encode_const_wide_mark(t1, -1));
            out.extend(binop23(0xa2, t1, t0, t1));
            out.extend(encode_const_wide_mark(SCRATCH_MARK + 4, 1));
            out.extend(binop23(0x9b, dest, t1, SCRATCH_MARK + 4));
        }
        UnOp::NotLong => {
            out.extend(encode_const_wide_mark(t1, -1));
            out.extend(binop23(0xa2, dest, t0, t1));
        }
    }
    let _ = (intensity, choice);
    Some(out)
}

#[allow(clippy::too_many_arguments)]
fn emit_mba(
    out: &mut Vec<u16>,
    op: BinOp,
    dest: u16,
    x: u16,
    y: u16,
    t2: u16,
    t3: u16,
    intensity: ArithmeticIntensity,
    choice: u8,
) {
    let (xor, and, or, add, sub, shl) = if op.wide() {
        (0xa2, 0xa0, 0xa1, 0x9b, 0x9c, 0xa3)
    } else {
        (0x97, 0x95, 0x96, 0x90, 0x91, 0x98)
    };
    match op {
        BinOp::AddInt | BinOp::AddLong => {
            if choice & 1 == 0 {
                // (x ^ y) + ((x & y) << 1). `x` is a scratch copy that is free once both
                // terms exist, so its low register holds the shift count: the count of a long
                // shift is an int, and there is no shl-long/lit8.
                out.extend(binop23(xor, t2, x, y));
                out.extend(binop23(and, t3, x, y));
                out.extend(encode_const_mark(x, 1));
                out.extend(binop23(shl, t3, t3, x));
                out.extend(binop23(add, dest, t2, t3));
            } else {
                // (x | y) + (x & y)
                out.extend(binop23(or, t2, x, y));
                out.extend(binop23(and, t3, x, y));
                out.extend(binop23(add, dest, t2, t3));
            }
        }
        BinOp::SubInt | BinOp::SubLong | BinOp::RsubInt => {
            let (a, b) = if matches!(op, BinOp::RsubInt) {
                (y, x)
            } else {
                (x, y)
            };
            // a - b = a + (b ^ -1) + 1
            if op.wide() {
                out.extend(encode_const_wide_mark(t2, -1));
                out.extend(binop23(0xa2, t2, b, t2));
            } else {
                out.extend(encode_const_mark(t2, -1));
                out.extend(binop23(0x97, t2, b, t2));
            }
            out.extend(binop23(add, t3, a, t2));
            if op.wide() {
                out.extend(encode_const_wide_mark(t2, 1));
            } else {
                out.extend(encode_const_mark(t2, 1));
            }
            out.extend(binop23(add, dest, t3, t2));
        }
        BinOp::XorInt | BinOp::XorLong => {
            if choice & 1 == 0 {
                // (x | y) & ~(x & y). The all-ones mask goes in `x`, a scratch copy that is
                // free once both terms exist; every other wide scratch is taken.
                out.extend(binop23(or, t2, x, y));
                out.extend(binop23(and, t3, x, y));
                if op.wide() {
                    out.extend(encode_const_wide_mark(x, -1));
                } else {
                    out.extend(encode_const_mark(x, -1));
                }
                out.extend(binop23(xor, t3, t3, x));
                out.extend(binop23(and, dest, t2, t3));
            } else {
                // (x | y) - (x & y)
                out.extend(binop23(or, t2, x, y));
                out.extend(binop23(and, t3, x, y));
                out.extend(binop23(sub, dest, t2, t3));
            }
        }
        BinOp::AndInt | BinOp::AndLong => {
            // (x + y) - (x | y)
            out.extend(binop23(add, t2, x, y));
            out.extend(binop23(or, t3, x, y));
            out.extend(binop23(sub, dest, t2, t3));
        }
        BinOp::OrInt | BinOp::OrLong => {
            // (x & y) + (x ^ y)
            out.extend(binop23(and, t2, x, y));
            out.extend(binop23(xor, t3, x, y));
            out.extend(binop23(add, dest, t2, t3));
        }
    }
    let _ = intensity;
}

fn wrap_opaque_predicate(body: Vec<u16>, choice: u8) -> Vec<u16> {
    // t = k; t = t ^ t  → always 0. if-nez skips a junk const that is never
    // observed; both sides remain type-correct for the ART verifier.
    let mut out = encode_const_mark(SCRATCH_MARK + 7, i32::from(choice) | 1);
    out.extend(binop23(
        0x97,
        SCRATCH_MARK + 7,
        SCRATCH_MARK + 7,
        SCRATCH_MARK + 7,
    ));
    // if-nez vAA, +off  — skip the junk (const/16 + goto)
    // layout:
    //   xor
    //   if-nez +4   -> live
    //   const/16 scratch, 0
    //   goto +n
    // live:
    //   body
    let junk = encode_const_mark(SCRATCH_MARK + 6, 0);
    let if_units = 2usize;
    let goto_units = 2usize;
    let skip = if_units + junk.len() + goto_units;
    out.push(0x39 | ((SCRATCH_MARK + 7) << 8));
    out.push(skip as u16);
    out.extend(junk);
    // goto/16 sits immediately before the body; +2 lands on the first body unit.
    out.push(0x29);
    out.push(2);
    out.extend(body);
    out
}

fn decode_binop(units: &[u16]) -> Option<(u16, u16, u16, Option<i32>)> {
    let op = (units[0] & 0xff) as u8;
    match op {
        0x90 | 0x91 | 0x95 | 0x96 | 0x97 | 0x9b | 0x9c | 0xa0 | 0xa1 | 0xa2 => {
            let dest = units[0] >> 8;
            let left = units[1] & 0xff;
            let right = units[1] >> 8;
            Some((dest, left, right, None))
        }
        0xb0 | 0xb1 | 0xb5 | 0xb6 | 0xb7 | 0xbb | 0xbc | 0xc0 | 0xc1 | 0xc2 => {
            let dest = (units[0] >> 8) & 0x0f;
            let src = units[0] >> 12;
            Some((dest, dest, src, None))
        }
        0xd0 | 0xd1 | 0xd5 | 0xd6 | 0xd7 => {
            let dest = (units[0] >> 8) & 0x0f;
            let src = units[0] >> 12;
            let lit = units[1] as i16 as i32;
            Some((dest, src, 0, Some(lit)))
        }
        0xd8 | 0xd9 | 0xdd | 0xde | 0xdf => {
            let dest = units[0] >> 8;
            let src = units[1] & 0xff;
            let lit = (units[1] >> 8) as i8 as i32;
            Some((dest, src, 0, Some(lit)))
        }
        _ => None,
    }
}

fn const_dest(units: &[u16]) -> u16 {
    let op = (units[0] & 0xff) as u8;
    if op == 0x12 {
        (units[0] >> 8) & 0x0f
    } else {
        units[0] >> 8
    }
}

fn const32_value(units: &[u16]) -> Option<i32> {
    let op = (units[0] & 0xff) as u8;
    match op {
        0x12 => {
            let mut n = (units[0] >> 12) as i32;
            if n & 0x8 != 0 {
                n |= !0x0f;
            }
            Some(n)
        }
        0x13 => Some(units[1] as i16 as i32),
        0x14 => Some((u32::from(units[1]) | (u32::from(units[2]) << 16)) as i32),
        0x15 => Some((units[1] as i16 as i32) << 16),
        _ => None,
    }
}

fn const64_value(units: &[u16]) -> Option<i64> {
    let op = (units[0] & 0xff) as u8;
    match op {
        0x16 => Some(i64::from(units[1] as i16)),
        0x17 => Some(i64::from(
            (u32::from(units[1]) | (u32::from(units[2]) << 16)) as i32,
        )),
        0x18 => {
            let mut bits = 0u64;
            for (i, unit) in units.iter().enumerate().skip(1).take(4) {
                bits |= u64::from(*unit) << (16 * (i - 1));
            }
            Some(bits as i64)
        }
        0x19 => Some((i64::from(units[1] as i16)) << 48),
        _ => None,
    }
}

fn encode_const_mark(dest: u16, value: i32) -> Vec<u16> {
    encode_const(dest, value).unwrap_or_else(|_| {
        vec![
            0x14 | (dest << 8),
            value as u16,
            (value as u32 >> 16) as u16,
        ]
    })
}

fn encode_const_wide_mark(dest: u16, value: i64) -> Vec<u16> {
    let bits = value as u64;
    vec![
        0x18 | (dest << 8),
        (bits & 0xffff) as u16,
        ((bits >> 16) & 0xffff) as u16,
        ((bits >> 32) & 0xffff) as u16,
        ((bits >> 48) & 0xffff) as u16,
    ]
}

fn binop23(op: u8, dest: u16, left: u16, right: u16) -> Vec<u16> {
    vec![u16::from(op) | (dest << 8), left | (right << 8)]
}

fn move32(dest: u16, src: u16) -> Vec<u16> {
    if dest == src {
        return Vec::new();
    }
    if dest <= 15 && src <= 15 {
        vec![0x01 | (dest << 8) | (src << 12)]
    } else {
        vec![0x02 | (dest << 8), src]
    }
}

fn move_wide(dest: u16, src: u16) -> Vec<u16> {
    if dest == src {
        return Vec::new();
    }
    if dest <= 15 && src <= 15 {
        vec![0x04 | (dest << 8) | (src << 12)]
    } else {
        vec![0x05 | (dest << 8), src]
    }
}

fn insn_units(insns: &[u16], pc: u32, width: usize) -> Result<Vec<u16>> {
    let start = pc as usize;
    let end = start + width;
    insns
        .get(start..end)
        .map(|s| s.to_vec())
        .ok_or_else(|| PassError::Message("truncated instruction".into()))
}

fn site_byte(master: &[u8; 32], class_name: &str, method: &str, pc: u32) -> u8 {
    let mut hasher = Sha256::new();
    hasher.update(master);
    hasher.update(b"takya-mba-v1");
    hasher.update(class_name.as_bytes());
    hasher.update(method.as_bytes());
    hasher.update(pc.to_le_bytes());
    hasher.finalize()[0]
}

fn opaque_key32(choice: u8, value: i32) -> i32 {
    let key = i32::from(choice).wrapping_mul(0x9e37).wrapping_add(0x51f3) ^ value.rotate_left(7);
    if key == 0 {
        0xA5A5_5A5A_u32 as i32
    } else {
        key
    }
}

fn class_has_arith(dex: &takya_dex::DexFile, class_i: usize) -> bool {
    let Some(dir) = &dex.classes[class_i].annotations else {
        return false;
    };
    dir.class_annotations.iter().any(|item| {
        dex.type_descriptor(item.annotation.type_idx)
            .is_some_and(|d| d == ARITHMETIC_DESC)
    })
}

fn method_has_arith(dex: &takya_dex::DexFile, class_i: usize, method_idx: u32) -> bool {
    let Some(dir) = &dex.classes[class_i].annotations else {
        return false;
    };
    dir.methods.iter().any(|method| {
        method.method_idx == method_idx
            && method.annotations.iter().any(|item| {
                dex.type_descriptor(item.annotation.type_idx)
                    .is_some_and(|d| d == ARITHMETIC_DESC)
            })
    })
}

fn method_listed(ctx: &PassContext<'_>, class_name: &str, method_name: &str) -> bool {
    let dotted = format!("{class_name}.{method_name}");
    ctx.config.arithmetic_methods.iter().any(|pattern| {
        pattern == &dotted
            || pattern == method_name
            || pattern
                .strip_suffix(".*")
                .is_some_and(|prefix| dotted.starts_with(prefix) || class_name.starts_with(prefix))
    })
}

fn method_name(dex: &takya_dex::DexFile, method_idx: u32) -> String {
    dex.methods
        .get(method_idx as usize)
        .and_then(|m| dex.string_lossy(m.name_idx))
        .unwrap_or_else(|| "?".into())
}

fn resolve_class(ctx: &PassContext<'_>, descriptor: &str) -> String {
    if let Some(mapping) = ctx.mapping {
        mapping.resolve_original_class(descriptor)
    } else {
        descriptor_to_dotted(descriptor)
    }
}

fn parameter_shorty(
    ctx: &PassContext<'_>,
    class_i: usize,
    direct: bool,
    method_i: usize,
) -> Option<String> {
    let data = ctx.dex.classes[class_i].class_data.as_ref()?;
    let method = if direct {
        data.direct_methods.get(method_i)?
    } else {
        data.virtual_methods.get(method_i)?
    };
    let id = ctx.dex.methods.get(method.method_idx as usize)?;
    let shorty = ctx
        .dex
        .string_lossy(ctx.dex.protos.get(id.proto_idx as usize)?.shorty_idx)?;
    let this = if method.access_flags & ACC_STATIC == 0 {
        "L"
    } else {
        ""
    };
    Some(format!("{this}{}", shorty.get(1..)?))
}

#[cfg(test)]
mod tests {
    #[test]
    fn mba_add_matches_wrapping_add() {
        let samples = [
            0,
            1,
            -1,
            2,
            0x7fff_ffff,
            i32::MIN,
            0x1234_5678,
            -0x0fed_cba9,
        ];
        for &x in &samples {
            for &y in &samples {
                let xor = x ^ y;
                let and = x & y;
                assert_eq!(xor.wrapping_add(and.wrapping_shl(1)), x.wrapping_add(y));
                assert_eq!((x | y).wrapping_add(x & y), x.wrapping_add(y));
                assert_eq!(x.wrapping_add(!y).wrapping_add(1), x.wrapping_sub(y));
                assert_eq!((x | y) & !(x & y), x ^ y);
                assert_eq!((x | y).wrapping_sub(x & y), x ^ y);
                assert_eq!(x.wrapping_add(y).wrapping_sub(x | y), x & y);
                assert_eq!((x & y).wrapping_add(x ^ y), x | y);
            }
        }
    }

    #[test]
    fn mba_long_add_matches_wrapping_add() {
        let samples = [0i64, 1, -1, i64::MIN, i64::MAX, 0x0123_4567_89ab_cdef];
        for &x in &samples {
            for &y in &samples {
                assert_eq!((x ^ y).wrapping_add((x & y) << 1), x.wrapping_add(y));
                assert_eq!((x | y).wrapping_add(x & y), x.wrapping_add(y));
            }
        }
    }
}
