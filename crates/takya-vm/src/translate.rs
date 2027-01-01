//! Translate a Dalvik method in the phase-1 subset into Takya VM bytecode.

use takya_dex::{CodeItem, walk_instructions};

use crate::blob::MethodBlob;
use crate::error::{Result, VmError};
use crate::isa::{Op, Prim};
use crate::rand_isa::IsaKeys;

const PACKED_SWITCH_IDENT: u16 = 0x0100;
const SPARSE_SWITCH_IDENT: u16 = 0x0200;

/// Why a selected method cannot be virtualized in phase 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reject {
    pub reason: String,
}

/// Translate `code` of a static method whose prototype shorty is `shorty`
/// (`return` + params, e.g. `III`).
pub fn translate_method(
    id: u32,
    code: &CodeItem,
    shorty: &str,
    isa: &IsaKeys,
) -> std::result::Result<MethodBlob, Reject> {
    if !code.tries.is_empty() || !code.handlers.is_empty() {
        return Err(Reject {
            reason: "try/catch is not supported in phase 1".into(),
        });
    }
    let (ret, args) = parse_shorty(shorty)?;
    let ins = args.iter().map(|p| p.slot_count()).sum::<u16>();
    if ins != code.ins_size {
        return Err(Reject {
            reason: format!(
                "ins_size {} does not match primitive prototype width {ins}",
                code.ins_size
            ),
        });
    }
    if code.registers_size > 255 {
        return Err(Reject {
            reason: "registers_size exceeds 255".into(),
        });
    }
    let decoded = walk_instructions(&code.insns).map_err(|e| Reject {
        reason: format!("cannot decode Dalvik: {e}"),
    })?;
    for insn in &decoded {
        reject_unsupported(insn.opcode)?;
    }
    let needs_scratch = decoded
        .iter()
        .any(|insn| (0xd0..=0xe2).contains(&insn.opcode));
    let registers = if needs_scratch {
        if code.registers_size >= 255 {
            return Err(Reject {
                reason: "literal arithmetic needs a scratch register".into(),
            });
        }
        code.registers_size + 1
    } else {
        code.registers_size
    };
    let scratch = code.registers_size as u8;

    let mut pc_map = vec![0i32; code.insns.len() + 1];
    let mut cursor = 0i32;
    for insn in &decoded {
        pc_map[insn.pc as usize] = cursor;
        cursor += vm_width(code, insn.pc, insn.opcode, insn.width)? as i32;
    }
    pc_map[code.insns.len()] = cursor;

    let mut out = Vec::with_capacity(cursor as usize);
    for insn in &decoded {
        emit_insn(
            &mut out,
            code,
            insn.pc,
            insn.opcode,
            insn.width,
            &pc_map,
            isa,
            scratch,
        )?;
    }
    if out.is_empty() {
        return Err(Reject {
            reason: "empty method body".into(),
        });
    }
    Ok(MethodBlob {
        id,
        registers,
        ins: code.ins_size,
        param_base: code.registers_size - code.ins_size,
        ret,
        args,
        code: out,
    })
}

fn parse_shorty(shorty: &str) -> std::result::Result<(Prim, Vec<Prim>), Reject> {
    let mut chars = shorty.chars();
    let ret = chars
        .next()
        .and_then(Prim::from_shorty)
        .ok_or_else(|| Reject {
            reason: format!("unsupported return type in shorty {shorty}"),
        })?;
    let mut args = Vec::new();
    for ch in chars {
        let prim = Prim::from_shorty(ch).ok_or_else(|| Reject {
            reason: format!("unsupported parameter type '{ch}' in shorty {shorty}"),
        })?;
        if prim == Prim::Void {
            return Err(Reject {
                reason: "void parameter".into(),
            });
        }
        args.push(prim);
    }
    Ok((ret, args))
}

fn reject_unsupported(opcode: u8) -> std::result::Result<(), Reject> {
    if is_supported(opcode) {
        Ok(())
    } else {
        Err(Reject {
            reason: format!("opcode {opcode:#04x} is outside the phase-1 subset"),
        })
    }
}

fn is_supported(opcode: u8) -> bool {
    matches!(
        opcode,
        0x00 | 0x01
            | 0x02
            | 0x03
            | 0x04
            | 0x05
            | 0x06
            | 0x0e
            | 0x0f
            | 0x10
            | 0x12
            | 0x13
            | 0x14
            | 0x15
            | 0x16
            | 0x17
            | 0x18
            | 0x19
            | 0x28
            | 0x29
            | 0x2a
            | 0x2b
            | 0x2c
            | 0x2d
            | 0x2e
            | 0x2f
            | 0x30
            | 0x31
            | 0x32..=0x3d
            | 0x7b..=0x8f
            | 0x90..=0xaf
            | 0xb0..=0xcf
            | 0xd0..=0xe2
    )
}

fn vm_width(
    code: &CodeItem,
    pc: u32,
    opcode: u8,
    dalvik_width: u8,
) -> std::result::Result<usize, Reject> {
    Ok(match opcode {
        0x00 | 0x0e => 1,
        0x0f | 0x10 => 2,
        0x01 | 0x02 | 0x03 | 0x04 | 0x05 | 0x06 | 0x7b..=0x8f | 0xb0..=0xcf => 3,
        0x12..=0x15 => 6,
        0x16..=0x19 => 10,
        0x90..=0xaf | 0x2d..=0x31 => 4,
        0xd0..=0xe2 => {
            let _ = dalvik_width;
            10
        }
        0x28..=0x2a => 5,
        0x32..=0x37 => 5,
        0x38..=0x3d => 4,
        0x2b => {
            let payload = switch_payload(&code.insns, pc, opcode)?;
            12 + payload.targets.len() * 4
        }
        0x2c => {
            let payload = switch_payload(&code.insns, pc, opcode)?;
            8 + payload.targets.len() * 8
        }
        _ => {
            return Err(Reject {
                reason: format!("opcode {opcode:#04x} is outside the phase-1 subset"),
            });
        }
    })
}

#[allow(clippy::too_many_arguments)]
fn emit_insn(
    out: &mut Vec<u8>,
    code: &CodeItem,
    pc: u32,
    opcode: u8,
    width: u8,
    pc_map: &[i32],
    isa: &IsaKeys,
    scratch: u8,
) -> std::result::Result<(), Reject> {
    let insns = &code.insns;
    let at = pc as usize;
    match opcode {
        0x00 => out.push(isa.encode_op(Op::Nop as u8)),
        0x01..=0x03 => {
            let (a, b) = regs_move(insns, at, opcode);
            emit_move(out, isa, Op::Move, a, b);
        }
        0x04..=0x06 => {
            let (a, b) = regs_move(insns, at, opcode);
            emit_move(out, isa, Op::MoveWide, a, b);
        }
        0x0e => out.push(isa.encode_op(Op::RetVoid as u8)),
        0x0f => {
            out.push(isa.encode_op(Op::Ret32 as u8));
            out.push(isa.encode_reg((insns[at] >> 8) as u8));
        }
        0x10 => {
            out.push(isa.encode_op(Op::Ret64 as u8));
            out.push(isa.encode_reg((insns[at] >> 8) as u8));
        }
        0x12 => {
            let dest = ((insns[at] >> 8) & 0x0f) as u8;
            let imm = nibble_signed((insns[at] >> 12) as u8);
            emit_const32(out, isa, dest, imm);
        }
        0x13 => {
            let dest = (insns[at] >> 8) as u8;
            emit_const32(out, isa, dest, insns[at + 1] as i16 as i32);
        }
        0x14 => {
            let dest = (insns[at] >> 8) as u8;
            emit_const32(out, isa, dest, read_i32(insns, at + 1));
        }
        0x15 => {
            let dest = (insns[at] >> 8) as u8;
            emit_const32(out, isa, dest, (insns[at + 1] as i16 as i32) << 16);
        }
        0x16 => {
            let dest = (insns[at] >> 8) as u8;
            emit_const64(out, isa, dest, insns[at + 1] as i16 as i64);
        }
        0x17 => {
            let dest = (insns[at] >> 8) as u8;
            emit_const64(out, isa, dest, read_i32(insns, at + 1) as i64);
        }
        0x18 => {
            let dest = (insns[at] >> 8) as u8;
            let lo = read_i32(insns, at + 1) as u32 as u64;
            let hi = read_i32(insns, at + 3) as u32 as u64;
            emit_const64(out, isa, dest, ((hi << 32) | lo) as i64);
        }
        0x19 => {
            let dest = (insns[at] >> 8) as u8;
            emit_const64(out, isa, dest, (insns[at + 1] as i16 as i64) << 48);
        }
        0x28..=0x2a => {
            let target = branch_target(insns, pc, opcode, width)?;
            emit_goto(out, isa, pc_map, out.len(), target)?;
        }
        0x2b | 0x2c => emit_switch(out, code, pc, opcode, pc_map, isa)?,
        0x2d..=0x31 => {
            let dest = (insns[at] >> 8) as u8;
            let b = (insns[at + 1] & 0xff) as u8;
            let c = (insns[at + 1] >> 8) as u8;
            let op = match opcode {
                0x2d => Op::CmplF,
                0x2e => Op::CmpgF,
                0x2f => Op::CmplD,
                0x30 => Op::CmpgD,
                _ => Op::CmpL,
            };
            emit_bin(out, isa, op, dest, b, c);
        }
        0x32..=0x37 => {
            let a = ((insns[at] >> 8) & 0x0f) as u8;
            let b = ((insns[at] >> 12) & 0x0f) as u8;
            let target = branch_target(insns, pc, opcode, width)?;
            let op = match opcode {
                0x32 => Op::IfEq,
                0x33 => Op::IfNe,
                0x34 => Op::IfLt,
                0x35 => Op::IfGe,
                0x36 => Op::IfGt,
                _ => Op::IfLe,
            };
            emit_if(out, isa, op, a, Some(b), pc_map, target)?;
        }
        0x38..=0x3d => {
            let a = (insns[at] >> 8) as u8;
            let target = branch_target(insns, pc, opcode, width)?;
            let op = match opcode {
                0x38 => Op::IfEqz,
                0x39 => Op::IfNez,
                0x3a => Op::IfLtz,
                0x3b => Op::IfGez,
                0x3c => Op::IfGtz,
                _ => Op::IfLez,
            };
            emit_if(out, isa, op, a, None, pc_map, target)?;
        }
        0x7b..=0x8f => {
            let a = ((insns[at] >> 8) & 0x0f) as u8;
            let b = ((insns[at] >> 12) & 0x0f) as u8;
            let op = unop(opcode);
            out.push(isa.encode_op(op as u8));
            out.push(isa.encode_reg(a));
            out.push(isa.encode_reg(b));
        }
        0x90..=0xaf => {
            let dest = (insns[at] >> 8) as u8;
            let b = (insns[at + 1] & 0xff) as u8;
            let c = (insns[at + 1] >> 8) as u8;
            emit_bin(out, isa, binop(opcode), dest, b, c);
        }
        0xb0..=0xcf => {
            let a = ((insns[at] >> 8) & 0x0f) as u8;
            let b = ((insns[at] >> 12) & 0x0f) as u8;
            emit_bin(out, isa, binop_2addr(opcode), a, a, b);
        }
        0xd0..=0xd7 => {
            let a = ((insns[at] >> 8) & 0x0f) as u8;
            let b = ((insns[at] >> 12) & 0x0f) as u8;
            let lit = insns[at + 1] as i16 as i32;
            emit_lit(out, isa, opcode, a, b, lit, scratch)?;
        }
        0xd8..=0xe2 => {
            let a = (insns[at] >> 8) as u8;
            let b = (insns[at + 1] & 0xff) as u8;
            let lit = (insns[at + 1] >> 8) as i8 as i32;
            emit_lit(out, isa, opcode, a, b, lit, scratch)?;
        }
        _ => {
            return Err(Reject {
                reason: format!("opcode {opcode:#04x} is outside the phase-1 subset"),
            });
        }
    }
    Ok(())
}

fn emit_lit(
    out: &mut Vec<u8>,
    isa: &IsaKeys,
    opcode: u8,
    dest: u8,
    src: u8,
    lit: i32,
    scratch: u8,
) -> std::result::Result<(), Reject> {
    emit_const32(out, isa, scratch, lit);
    let op = match opcode {
        0xd0 | 0xd8 => Op::AddI,
        0xd1 | 0xd9 => Op::RsubI,
        0xd2 | 0xda => Op::MulI,
        0xd3 | 0xdb => Op::DivI,
        0xd4 | 0xdc => Op::RemI,
        0xd5 | 0xdd => Op::AndI,
        0xd6 | 0xde => Op::OrI,
        0xd7 | 0xdf => Op::XorI,
        0xe0 => Op::ShlI,
        0xe1 => Op::ShrI,
        0xe2 => Op::UshrI,
        _ => {
            return Err(Reject {
                reason: format!("unexpected literal opcode {opcode:#04x}"),
            });
        }
    };
    emit_bin(out, isa, op, dest, src, scratch);
    Ok(())
}

fn emit_move(out: &mut Vec<u8>, isa: &IsaKeys, op: Op, dest: u8, src: u8) {
    out.push(isa.encode_op(op as u8));
    out.push(isa.encode_reg(dest));
    out.push(isa.encode_reg(src));
}

fn emit_const32(out: &mut Vec<u8>, isa: &IsaKeys, dest: u8, imm: i32) {
    out.push(isa.encode_op(Op::Const32 as u8));
    out.push(isa.encode_reg(dest));
    out.extend_from_slice(&isa.encode_imm32(imm as u32).to_le_bytes());
}

fn emit_const64(out: &mut Vec<u8>, isa: &IsaKeys, dest: u8, imm: i64) {
    out.push(isa.encode_op(Op::Const64 as u8));
    out.push(isa.encode_reg(dest));
    let bits = imm as u64;
    out.extend_from_slice(&isa.encode_imm32(bits as u32).to_le_bytes());
    out.extend_from_slice(&isa.encode_imm32((bits >> 32) as u32).to_le_bytes());
}

fn emit_bin(out: &mut Vec<u8>, isa: &IsaKeys, op: Op, dest: u8, a: u8, b: u8) {
    out.push(isa.encode_op(op as u8));
    out.push(isa.encode_reg(dest));
    out.push(isa.encode_reg(a));
    out.push(isa.encode_reg(b));
}

fn emit_goto(
    out: &mut Vec<u8>,
    isa: &IsaKeys,
    pc_map: &[i32],
    at: usize,
    target: u32,
) -> std::result::Result<(), Reject> {
    let dest = *pc_map.get(target as usize).ok_or_else(|| Reject {
        reason: format!("goto target {target} is out of range"),
    })?;
    let off = dest - at as i32;
    out.push(isa.encode_op(Op::Goto as u8));
    out.extend_from_slice(&off.to_le_bytes());
    Ok(())
}

fn emit_if(
    out: &mut Vec<u8>,
    isa: &IsaKeys,
    op: Op,
    a: u8,
    b: Option<u8>,
    pc_map: &[i32],
    target: u32,
) -> std::result::Result<(), Reject> {
    let at = out.len();
    let dest = *pc_map.get(target as usize).ok_or_else(|| Reject {
        reason: format!("branch target {target} is out of range"),
    })?;
    let width = if b.is_some() { 5 } else { 4 };
    let off = dest - at as i32;
    if !(-32768..=32767).contains(&off) {
        return Err(Reject {
            reason: "branch offset exceeds 16 bits after translation".into(),
        });
    }
    out.push(isa.encode_op(op as u8));
    out.push(isa.encode_reg(a));
    if let Some(b) = b {
        out.push(isa.encode_reg(b));
    }
    out.extend_from_slice(&(off as i16).to_le_bytes());
    let _ = width;
    Ok(())
}

fn emit_switch(
    out: &mut Vec<u8>,
    code: &CodeItem,
    pc: u32,
    opcode: u8,
    pc_map: &[i32],
    isa: &IsaKeys,
) -> std::result::Result<(), Reject> {
    let payload = switch_payload(&code.insns, pc, opcode)?;
    let at = out.len() as i32;
    let fallthrough = pc + 3;
    let default_vm = *pc_map.get(fallthrough as usize).ok_or_else(|| Reject {
        reason: "switch fallthrough is out of range".into(),
    })?;
    let reg = (code.insns[pc as usize] >> 8) as u8;
    if opcode == 0x2b {
        out.push(isa.encode_op(Op::PackedSwitch as u8));
        out.push(isa.encode_reg(reg));
        out.extend_from_slice(&(default_vm - at).to_le_bytes());
        out.extend_from_slice(&(payload.targets.len() as u16).to_le_bytes());
        out.extend_from_slice(&payload.first_key.to_le_bytes());
        for target in &payload.targets {
            let vm = map_target(pc_map, *target)?;
            out.extend_from_slice(&(vm - at).to_le_bytes());
        }
    } else {
        out.push(isa.encode_op(Op::SparseSwitch as u8));
        out.push(isa.encode_reg(reg));
        out.extend_from_slice(&(default_vm - at).to_le_bytes());
        out.extend_from_slice(&(payload.targets.len() as u16).to_le_bytes());
        for key in &payload.keys {
            out.extend_from_slice(&key.to_le_bytes());
        }
        for target in &payload.targets {
            let vm = map_target(pc_map, *target)?;
            out.extend_from_slice(&(vm - at).to_le_bytes());
        }
    }
    Ok(())
}

fn map_target(pc_map: &[i32], target: i32) -> std::result::Result<i32, Reject> {
    if target < 0 {
        return Err(Reject {
            reason: "negative switch target".into(),
        });
    }
    pc_map.get(target as usize).copied().ok_or_else(|| Reject {
        reason: format!("switch target {target} is out of range"),
    })
}

struct SwitchPayload {
    first_key: i32,
    keys: Vec<i32>,
    targets: Vec<i32>,
}

fn switch_payload(
    insns: &[u16],
    pc: u32,
    opcode: u8,
) -> std::result::Result<SwitchPayload, Reject> {
    let at = pc as usize;
    if at + 2 >= insns.len() {
        return Err(Reject {
            reason: "truncated switch".into(),
        });
    }
    let rel = read_i32(insns, at + 1);
    let payload_pc = pc as i32 + rel;
    if payload_pc < 0 || payload_pc as usize >= insns.len() {
        return Err(Reject {
            reason: "switch payload out of range".into(),
        });
    }
    let p = payload_pc as usize;
    let ident = insns[p];
    let size = insns[p + 1] as usize;
    if opcode == 0x2b {
        if ident != PACKED_SWITCH_IDENT {
            return Err(Reject {
                reason: "packed-switch payload ident mismatch".into(),
            });
        }
        let first_key = read_i32(insns, p + 2);
        let mut targets = Vec::with_capacity(size);
        for i in 0..size {
            targets.push(pc as i32 + read_i32(insns, p + 4 + i * 2));
        }
        Ok(SwitchPayload {
            first_key,
            keys: Vec::new(),
            targets,
        })
    } else {
        if ident != SPARSE_SWITCH_IDENT {
            return Err(Reject {
                reason: "sparse-switch payload ident mismatch".into(),
            });
        }
        let mut keys = Vec::with_capacity(size);
        let mut targets = Vec::with_capacity(size);
        for i in 0..size {
            keys.push(read_i32(insns, p + 2 + i * 2));
        }
        let targets_at = p + 2 + size * 2;
        for i in 0..size {
            targets.push(pc as i32 + read_i32(insns, targets_at + i * 2));
        }
        Ok(SwitchPayload {
            first_key: 0,
            keys,
            targets,
        })
    }
}

fn regs_move(insns: &[u16], at: usize, opcode: u8) -> (u8, u8) {
    match opcode {
        0x01 | 0x04 => (
            ((insns[at] >> 8) & 0x0f) as u8,
            ((insns[at] >> 12) & 0x0f) as u8,
        ),
        0x02 | 0x05 => ((insns[at] >> 8) as u8, insns[at + 1] as u8),
        _ => (insns[at + 1] as u8, insns[at + 2] as u8),
    }
}

fn branch_target(
    insns: &[u16],
    pc: u32,
    opcode: u8,
    _width: u8,
) -> std::result::Result<u32, Reject> {
    let at = pc as usize;
    let target = match opcode {
        0x28 => pc as i32 + (insns[at] >> 8) as i8 as i32,
        0x29 | 0x32..=0x3d => pc as i32 + insns[at + 1] as i16 as i32,
        0x2a => pc as i32 + read_i32(insns, at + 1),
        _ => {
            return Err(Reject {
                reason: "not a branch".into(),
            });
        }
    };
    if target < 0 {
        return Err(Reject {
            reason: "negative branch target".into(),
        });
    }
    Ok(target as u32)
}

fn unop(opcode: u8) -> Op {
    match opcode {
        0x7b => Op::NegI,
        0x7c => Op::NotI,
        0x7d => Op::NegL,
        0x7e => Op::NotL,
        0x7f => Op::NegF,
        0x80 => Op::NegD,
        0x81 => Op::IntToLong,
        0x82 => Op::IntToFloat,
        0x83 => Op::IntToDouble,
        0x84 => Op::LongToInt,
        0x85 => Op::LongToFloat,
        0x86 => Op::LongToDouble,
        0x87 => Op::FloatToInt,
        0x88 => Op::FloatToLong,
        0x89 => Op::FloatToDouble,
        0x8a => Op::DoubleToInt,
        0x8b => Op::DoubleToLong,
        0x8c => Op::DoubleToFloat,
        0x8d => Op::IntToByte,
        0x8e => Op::IntToChar,
        _ => Op::IntToShort,
    }
}

fn binop(opcode: u8) -> Op {
    match opcode {
        0x90 => Op::AddI,
        0x91 => Op::SubI,
        0x92 => Op::MulI,
        0x93 => Op::DivI,
        0x94 => Op::RemI,
        0x95 => Op::AndI,
        0x96 => Op::OrI,
        0x97 => Op::XorI,
        0x98 => Op::ShlI,
        0x99 => Op::ShrI,
        0x9a => Op::UshrI,
        0x9b => Op::AddL,
        0x9c => Op::SubL,
        0x9d => Op::MulL,
        0x9e => Op::DivL,
        0x9f => Op::RemL,
        0xa0 => Op::AndL,
        0xa1 => Op::OrL,
        0xa2 => Op::XorL,
        0xa3 => Op::ShlL,
        0xa4 => Op::ShrL,
        0xa5 => Op::UshrL,
        0xa6 => Op::AddF,
        0xa7 => Op::SubF,
        0xa8 => Op::MulF,
        0xa9 => Op::DivF,
        0xaa => Op::RemF,
        0xab => Op::AddD,
        0xac => Op::SubD,
        0xad => Op::MulD,
        0xae => Op::DivD,
        _ => Op::RemD,
    }
}

fn binop_2addr(opcode: u8) -> Op {
    binop(opcode - 0xb0 + 0x90)
}

fn nibble_signed(n: u8) -> i32 {
    let v = (n & 0x0f) as i32;
    if v >= 8 { v - 16 } else { v }
}

fn read_i32(insns: &[u16], pc: usize) -> i32 {
    let lo = insns[pc] as u32;
    let hi = insns[pc + 1] as u32;
    (lo | (hi << 16)) as i32
}

/// Translate helper used by tests.
pub fn translate_or_reject(
    id: u32,
    code: &CodeItem,
    shorty: &str,
    isa: &IsaKeys,
) -> Result<MethodBlob> {
    translate_method(id, code, shorty, isa).map_err(|r| VmError::Unsupported(r.reason))
}
