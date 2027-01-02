//! Bounds-checked interpreter for the randomized Takya VM ISA.

use crate::blob::{MethodBlob, VmVault};
use crate::error::{Result, VmError};
use crate::host::{ArrayKind, FieldKind, InvokeKind, NullHost, VmHost};
use crate::isa::{Op, Prim};
use crate::rand_isa::IsaKeys;

const STEP_LIMIT: u32 = 1_000_000;

/// Result of one virtualized call. Wide values occupy `bits` as i64 / f64 bits.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct VmValue {
    pub kind: Prim,
    pub bits: u64,
}

impl VmValue {
    pub fn int(value: i32) -> Self {
        Self {
            kind: Prim::Int,
            bits: value as u32 as u64,
        }
    }

    pub fn long(value: i64) -> Self {
        Self {
            kind: Prim::Long,
            bits: value as u64,
        }
    }

    pub fn as_i32(self) -> i32 {
        self.bits as i32
    }

    pub fn as_i64(self) -> i64 {
        self.bits as i64
    }
}

/// Execute method `id` from a decoded vault with a primitive-only host.
pub fn execute(vault: &VmVault, id: u32, args: &[u64]) -> Result<VmValue> {
    let mut host = NullHost;
    execute_with_host(vault, id, args, &mut host)
}

/// Execute method `id` with a host that can service object operations.
pub fn execute_with_host(
    vault: &VmVault,
    id: u32,
    args: &[u64],
    host: &mut dyn VmHost,
) -> Result<VmValue> {
    let method = vault.method(id)?;
    execute_method(&vault.isa, method, args, host)
}

/// Execute one decoded method blob.
pub fn execute_method(
    isa: &IsaKeys,
    method: &MethodBlob,
    args: &[u64],
    host: &mut dyn VmHost,
) -> Result<VmValue> {
    if args.len() != method.args.len() {
        return Err(VmError::Message(format!(
            "expected {} args, got {}",
            method.args.len(),
            args.len()
        )));
    }
    let regs_n = method.registers as usize;
    if regs_n == 0 || method.param_base + method.ins > method.registers {
        return Err(VmError::Message("invalid register frame".into()));
    }
    let mut regs = vec![0u64; regs_n];
    let mut slot = method.param_base as usize;
    for (i, arg) in method.args.iter().enumerate() {
        if slot >= regs_n {
            return Err(VmError::BadRegister(slot as u16));
        }
        regs[slot] = normalize_arg(*arg, args[i]);
        slot += arg.slot_count() as usize;
    }

    let code = &method.code;
    let mut pc = 0usize;
    let mut steps = 0u32;
    let mut pending_result: Option<u64> = None;
    let mut pending_exception: Option<u64> = None;
    loop {
        steps = steps.saturating_add(1);
        if steps > STEP_LIMIT {
            return Err(VmError::StepLimit);
        }
        if pc >= code.len() {
            return Err(VmError::BadPc(pc as i32));
        }
        let insn_pc = pc;
        let encoded = code[pc];
        let canonical = isa.decode_op(encoded).ok_or(VmError::InvalidOpcode {
            pc,
            opcode: encoded,
        })?;
        let op = Op::from_canonical(canonical).ok_or(VmError::InvalidOpcode {
            pc,
            opcode: encoded,
        })?;
        // Handler shuffle: look up the dispatch slot, then recover the canonical
        // opcode. A mismatched table traps instead of executing the wrong handler.
        let slot = isa.handler_slot[canonical as usize];
        let recovered = isa.handler_inv[slot as usize];
        if recovered != canonical {
            return Err(VmError::InvalidOpcode {
                pc,
                opcode: encoded,
            });
        }
        let step: Result<Option<VmValue>> = (|| {
            match op {
                Op::Nop | Op::MoveResultPad | Op::Halt | Op::Break => {
                    pc += 1;
                }
                Op::Move => {
                    let (d, s) = read_dd(isa, code, pc)?;
                    let value = get32(&regs, s)?;
                    set32(&mut regs, d, value)?;
                    pc += 3;
                }
                Op::MoveWide => {
                    let (d, s) = read_dd(isa, code, pc)?;
                    let value = get64(&regs, s)?;
                    set64(&mut regs, d, value)?;
                    pc += 3;
                }
                Op::Const32 | Op::Const32High => {
                    need(code, pc, 6)?;
                    let d = isa.decode_reg(code[pc + 1]);
                    let imm = isa
                        .decode_imm32(u32::from_le_bytes(code[pc + 2..pc + 6].try_into().unwrap()));
                    set32(&mut regs, d, imm as i32)?;
                    pc += 6;
                }
                Op::Const64 => {
                    need(code, pc, 10)?;
                    let d = isa.decode_reg(code[pc + 1]);
                    let lo = isa
                        .decode_imm32(u32::from_le_bytes(code[pc + 2..pc + 6].try_into().unwrap()));
                    let hi = isa.decode_imm32(u32::from_le_bytes(
                        code[pc + 6..pc + 10].try_into().unwrap(),
                    ));
                    set64(&mut regs, d, ((hi as u64) << 32) | u64::from(lo))?;
                    pc += 10;
                }
                Op::AddI
                | Op::SubI
                | Op::MulI
                | Op::DivI
                | Op::RemI
                | Op::AndI
                | Op::OrI
                | Op::XorI
                | Op::ShlI
                | Op::ShrI
                | Op::UshrI
                | Op::RsubI => {
                    let (d, a, b) = read_ddd(isa, code, pc)?;
                    let lhs = get32(&regs, a)?;
                    let rhs = get32(&regs, b)?;
                    let value = bin_i(op, lhs, rhs)?;
                    set32(&mut regs, d, value)?;
                    pc += 4;
                }
                Op::AddL
                | Op::SubL
                | Op::MulL
                | Op::DivL
                | Op::RemL
                | Op::AndL
                | Op::OrL
                | Op::XorL
                | Op::ShlL
                | Op::ShrL
                | Op::UshrL => {
                    let (d, a, b) = read_ddd(isa, code, pc)?;
                    let lhs = get64(&regs, a)? as i64;
                    let rhs = get64(&regs, b)? as i64;
                    let value = bin_l(op, lhs, rhs)?;
                    set64(&mut regs, d, value as u64)?;
                    pc += 4;
                }
                Op::AddF | Op::SubF | Op::MulF | Op::DivF | Op::RemF => {
                    let (d, a, b) = read_ddd(isa, code, pc)?;
                    let lhs = f32::from_bits(get32(&regs, a)? as u32);
                    let rhs = f32::from_bits(get32(&regs, b)? as u32);
                    let value = match op {
                        Op::AddF => lhs + rhs,
                        Op::SubF => lhs - rhs,
                        Op::MulF => lhs * rhs,
                        Op::DivF => lhs / rhs,
                        Op::RemF => lhs % rhs,
                        _ => unreachable!(),
                    };
                    set32(&mut regs, d, value.to_bits() as i32)?;
                    pc += 4;
                }
                Op::AddD | Op::SubD | Op::MulD | Op::DivD | Op::RemD => {
                    let (d, a, b) = read_ddd(isa, code, pc)?;
                    let lhs = f64::from_bits(get64(&regs, a)?);
                    let rhs = f64::from_bits(get64(&regs, b)?);
                    let value = match op {
                        Op::AddD => lhs + rhs,
                        Op::SubD => lhs - rhs,
                        Op::MulD => lhs * rhs,
                        Op::DivD => lhs / rhs,
                        Op::RemD => lhs % rhs,
                        _ => unreachable!(),
                    };
                    set64(&mut regs, d, value.to_bits())?;
                    pc += 4;
                }
                Op::NegI | Op::NotI | Op::NegL | Op::NotL | Op::NegF | Op::NegD => {
                    let (d, s) = read_dd(isa, code, pc)?;
                    match op {
                        Op::NegI => {
                            let value = get32(&regs, s)?.wrapping_neg();
                            set32(&mut regs, d, value)?;
                        }
                        Op::NotI => {
                            let value = !get32(&regs, s)?;
                            set32(&mut regs, d, value)?;
                        }
                        Op::NegL => {
                            let value = (get64(&regs, s)? as i64).wrapping_neg() as u64;
                            set64(&mut regs, d, value)?;
                        }
                        Op::NotL => {
                            let value = !get64(&regs, s)?;
                            set64(&mut regs, d, value)?;
                        }
                        Op::NegF => {
                            let v = f32::from_bits(get32(&regs, s)? as u32);
                            set32(&mut regs, d, (-v).to_bits() as i32)?;
                        }
                        Op::NegD => {
                            let v = f64::from_bits(get64(&regs, s)?);
                            set64(&mut regs, d, (-v).to_bits())?;
                        }
                        _ => unreachable!(),
                    }
                    pc += 3;
                }
                Op::IntToLong
                | Op::IntToFloat
                | Op::IntToDouble
                | Op::LongToInt
                | Op::LongToFloat
                | Op::LongToDouble
                | Op::FloatToInt
                | Op::FloatToLong
                | Op::FloatToDouble
                | Op::DoubleToInt
                | Op::DoubleToLong
                | Op::DoubleToFloat
                | Op::IntToByte
                | Op::IntToChar
                | Op::IntToShort => {
                    let (d, s) = read_dd(isa, code, pc)?;
                    convert(op, &mut regs, d, s)?;
                    pc += 3;
                }
                Op::CmpL | Op::CmplF | Op::CmpgF | Op::CmplD | Op::CmpgD => {
                    let (d, a, b) = read_ddd(isa, code, pc)?;
                    let value = match op {
                        Op::CmpL => {
                            let lhs = get64(&regs, a)? as i64;
                            let rhs = get64(&regs, b)? as i64;
                            (lhs > rhs) as i32 - (lhs < rhs) as i32
                        }
                        Op::CmplF | Op::CmpgF => {
                            let lhs = f32::from_bits(get32(&regs, a)? as u32);
                            let rhs = f32::from_bits(get32(&regs, b)? as u32);
                            cmp_f32(lhs, rhs, matches!(op, Op::CmpgF))
                        }
                        Op::CmplD | Op::CmpgD => {
                            let lhs = f64::from_bits(get64(&regs, a)?);
                            let rhs = f64::from_bits(get64(&regs, b)?);
                            cmp_f64(lhs, rhs, matches!(op, Op::CmpgD))
                        }
                        _ => unreachable!(),
                    };
                    set32(&mut regs, d, value)?;
                    pc += 4;
                }
                Op::IfEq | Op::IfNe | Op::IfLt | Op::IfGe | Op::IfGt | Op::IfLe => {
                    need(code, pc, 5)?;
                    let a = isa.decode_reg(code[pc + 1]);
                    let b = isa.decode_reg(code[pc + 2]);
                    let off = i16::from_le_bytes([code[pc + 3], code[pc + 4]]) as i32;
                    let lhs = get32(&regs, a)?;
                    let rhs = get32(&regs, b)?;
                    let take = match op {
                        Op::IfEq => get_slot(&regs, a)? == get_slot(&regs, b)?,
                        Op::IfNe => get_slot(&regs, a)? != get_slot(&regs, b)?,
                        Op::IfLt => lhs < rhs,
                        Op::IfGe => lhs >= rhs,
                        Op::IfGt => lhs > rhs,
                        Op::IfLe => lhs <= rhs,
                        _ => unreachable!(),
                    };
                    pc = branch(pc, 5, off, take, code.len())?;
                }
                Op::IfEqz | Op::IfNez | Op::IfLtz | Op::IfGez | Op::IfGtz | Op::IfLez => {
                    need(code, pc, 4)?;
                    let a = isa.decode_reg(code[pc + 1]);
                    let off = i16::from_le_bytes([code[pc + 2], code[pc + 3]]) as i32;
                    let lhs = get32(&regs, a)?;
                    let wide = get_slot(&regs, a)?;
                    let take = match op {
                        Op::IfEqz => wide == 0,
                        Op::IfNez => wide != 0,
                        Op::IfLtz => lhs < 0,
                        Op::IfGez => lhs >= 0,
                        Op::IfGtz => lhs > 0,
                        Op::IfLez => lhs <= 0,
                        _ => unreachable!(),
                    };
                    pc = branch(pc, 4, off, take, code.len())?;
                }
                Op::Goto => {
                    need(code, pc, 5)?;
                    let off = i32::from_le_bytes(code[pc + 1..pc + 5].try_into().unwrap());
                    pc = branch(pc, 5, off, true, code.len())?;
                }
                Op::PackedSwitch => {
                    pc = packed_switch(isa, code, pc, &regs)?;
                }
                Op::SparseSwitch => {
                    pc = sparse_switch(isa, code, pc, &regs)?;
                }
                Op::RetVoid => {
                    return Ok(Some(VmValue {
                        kind: Prim::Void,
                        bits: 0,
                    }));
                }
                Op::Ret32 => {
                    need(code, pc, 2)?;
                    let s = isa.decode_reg(code[pc + 1]);
                    return Ok(Some(VmValue {
                        kind: method.ret,
                        bits: get32(&regs, s)? as u32 as u64,
                    }));
                }
                Op::Ret64 => {
                    need(code, pc, 2)?;
                    let s = isa.decode_reg(code[pc + 1]);
                    return Ok(Some(VmValue {
                        kind: method.ret,
                        bits: get64(&regs, s)?,
                    }));
                }
                Op::RetObject => {
                    need(code, pc, 2)?;
                    let s = isa.decode_reg(code[pc + 1]);
                    return Ok(Some(VmValue {
                        kind: Prim::Object,
                        bits: get_slot(&regs, s)?,
                    }));
                }
                other => {
                    step_host(
                        other,
                        isa,
                        method,
                        code,
                        &mut regs,
                        &mut pc,
                        host,
                        &mut pending_result,
                        &mut pending_exception,
                    )?;
                }
            }
            Ok(None)
        })();
        match step {
            Ok(Some(value)) => return Ok(value),
            Ok(None) => {}
            Err(err) => {
                if let Some(next) =
                    dispatch_exception(method, host, insn_pc, &err, &mut pending_exception)?
                {
                    pc = next;
                } else {
                    return Err(err);
                }
            }
        }
    }
}

fn normalize_arg(kind: Prim, bits: u64) -> u64 {
    match kind {
        Prim::Boolean => u64::from(bits != 0),
        Prim::Byte => (bits as i8 as i32) as u32 as u64,
        Prim::Short => (bits as i16 as i32) as u32 as u64,
        Prim::Char => u64::from(bits as u16),
        Prim::Int | Prim::Float => bits as u32 as u64,
        Prim::Long | Prim::Double | Prim::Object => bits,
        Prim::Void => 0,
    }
}

fn bin_i(op: Op, lhs: i32, rhs: i32) -> Result<i32> {
    Ok(match op {
        Op::AddI => lhs.wrapping_add(rhs),
        Op::SubI => lhs.wrapping_sub(rhs),
        Op::MulI => lhs.wrapping_mul(rhs),
        Op::DivI => {
            if rhs == 0 {
                return Err(VmError::DivByZero);
            }
            if lhs == i32::MIN && rhs == -1 {
                i32::MIN
            } else {
                lhs / rhs
            }
        }
        Op::RemI => {
            if rhs == 0 {
                return Err(VmError::DivByZero);
            }
            if lhs == i32::MIN && rhs == -1 {
                0
            } else {
                lhs % rhs
            }
        }
        Op::AndI => lhs & rhs,
        Op::OrI => lhs | rhs,
        Op::XorI => lhs ^ rhs,
        Op::ShlI => lhs.wrapping_shl(rhs as u32),
        Op::ShrI => lhs.wrapping_shr(rhs as u32),
        Op::UshrI => ((lhs as u32).wrapping_shr(rhs as u32)) as i32,
        Op::RsubI => rhs.wrapping_sub(lhs),
        _ => unreachable!(),
    })
}

fn bin_l(op: Op, lhs: i64, rhs: i64) -> Result<i64> {
    Ok(match op {
        Op::AddL => lhs.wrapping_add(rhs),
        Op::SubL => lhs.wrapping_sub(rhs),
        Op::MulL => lhs.wrapping_mul(rhs),
        Op::DivL => {
            if rhs == 0 {
                return Err(VmError::DivByZero);
            }
            if lhs == i64::MIN && rhs == -1 {
                i64::MIN
            } else {
                lhs / rhs
            }
        }
        Op::RemL => {
            if rhs == 0 {
                return Err(VmError::DivByZero);
            }
            if lhs == i64::MIN && rhs == -1 {
                0
            } else {
                lhs % rhs
            }
        }
        Op::AndL => lhs & rhs,
        Op::OrL => lhs | rhs,
        Op::XorL => lhs ^ rhs,
        Op::ShlL => lhs.wrapping_shl(rhs as u32),
        Op::ShrL => lhs.wrapping_shr(rhs as u32),
        Op::UshrL => ((lhs as u64).wrapping_shr(rhs as u32)) as i64,
        _ => unreachable!(),
    })
}

fn convert(op: Op, regs: &mut [u64], d: u8, s: u8) -> Result<()> {
    let src32 = get32(regs, s).unwrap_or(0);
    let src64 = get64(regs, s).unwrap_or(0);
    match op {
        Op::IntToLong => set64(regs, d, src32 as i64 as u64),
        Op::IntToFloat => set32(regs, d, (src32 as f32).to_bits() as i32),
        Op::IntToDouble => set64(regs, d, (src32 as f64).to_bits()),
        Op::LongToInt => set32(regs, d, src64 as i32),
        Op::LongToFloat => set32(regs, d, ((src64 as i64) as f32).to_bits() as i32),
        Op::LongToDouble => set64(regs, d, ((src64 as i64) as f64).to_bits()),
        Op::FloatToInt => set32(regs, d, f32::from_bits(src32 as u32) as i32),
        Op::FloatToLong => set64(regs, d, (f32::from_bits(src32 as u32) as i64) as u64),
        Op::FloatToDouble => set64(regs, d, (f32::from_bits(src32 as u32) as f64).to_bits()),
        Op::DoubleToInt => set32(regs, d, f64::from_bits(src64) as i32),
        Op::DoubleToLong => set64(regs, d, (f64::from_bits(src64) as i64) as u64),
        Op::DoubleToFloat => set32(regs, d, (f64::from_bits(src64) as f32).to_bits() as i32),
        Op::IntToByte => set32(regs, d, src32 as i8 as i32),
        Op::IntToChar => set32(regs, d, src32 as u16 as i32),
        Op::IntToShort => set32(regs, d, src32 as i16 as i32),
        _ => unreachable!(),
    }
}

fn cmp_f32(lhs: f32, rhs: f32, nan_greater: bool) -> i32 {
    if lhs.is_nan() || rhs.is_nan() {
        if nan_greater { 1 } else { -1 }
    } else if lhs > rhs {
        1
    } else if lhs < rhs {
        -1
    } else {
        0
    }
}

fn cmp_f64(lhs: f64, rhs: f64, nan_greater: bool) -> i32 {
    if lhs.is_nan() || rhs.is_nan() {
        if nan_greater { 1 } else { -1 }
    } else if lhs > rhs {
        1
    } else if lhs < rhs {
        -1
    } else {
        0
    }
}

fn packed_switch(isa: &IsaKeys, code: &[u8], pc: usize, regs: &[u64]) -> Result<usize> {
    need(code, pc, 12)?;
    let reg = isa.decode_reg(code[pc + 1]);
    let default_rel = i32::from_le_bytes(code[pc + 2..pc + 6].try_into().unwrap());
    let size = u16::from_le_bytes(code[pc + 6..pc + 8].try_into().unwrap()) as usize;
    let first = i32::from_le_bytes(code[pc + 8..pc + 12].try_into().unwrap());
    let table = 12 + size * 4;
    need(code, pc, table)?;
    let key = get32(regs, reg)?;
    let idx = key.wrapping_sub(first);
    let target = if idx >= 0 && (idx as usize) < size {
        let at = pc + 12 + idx as usize * 4;
        i32::from_le_bytes(code[at..at + 4].try_into().unwrap())
    } else {
        default_rel
    };
    branch(pc, table, target, true, code.len())
}

fn sparse_switch(isa: &IsaKeys, code: &[u8], pc: usize, regs: &[u64]) -> Result<usize> {
    need(code, pc, 8)?;
    let reg = isa.decode_reg(code[pc + 1]);
    let default_rel = i32::from_le_bytes(code[pc + 2..pc + 6].try_into().unwrap());
    let size = u16::from_le_bytes(code[pc + 6..pc + 8].try_into().unwrap()) as usize;
    let table = 8 + size * 8;
    need(code, pc, table)?;
    let key = get32(regs, reg)?;
    let mut target = default_rel;
    for i in 0..size {
        let at = pc + 8 + i * 4;
        let case = i32::from_le_bytes(code[at..at + 4].try_into().unwrap());
        if case == key {
            let tat = pc + 8 + size * 4 + i * 4;
            target = i32::from_le_bytes(code[tat..tat + 4].try_into().unwrap());
            break;
        }
    }
    branch(pc, table, target, true, code.len())
}

fn branch(pc: usize, width: usize, off: i32, take: bool, len: usize) -> Result<usize> {
    let next = if take {
        pc as i32 + off
    } else {
        pc as i32 + width as i32
    };
    if next < 0 || next as usize >= len {
        return Err(VmError::BadPc(next));
    }
    Ok(next as usize)
}

fn read_dd(isa: &IsaKeys, code: &[u8], pc: usize) -> Result<(u8, u8)> {
    need(code, pc, 3)?;
    Ok((isa.decode_reg(code[pc + 1]), isa.decode_reg(code[pc + 2])))
}

fn read_ddd(isa: &IsaKeys, code: &[u8], pc: usize) -> Result<(u8, u8, u8)> {
    need(code, pc, 4)?;
    Ok((
        isa.decode_reg(code[pc + 1]),
        isa.decode_reg(code[pc + 2]),
        isa.decode_reg(code[pc + 3]),
    ))
}

fn need(code: &[u8], pc: usize, width: usize) -> Result<()> {
    if pc + width > code.len() {
        Err(VmError::Truncated(pc))
    } else {
        Ok(())
    }
}

fn get_slot(regs: &[u64], r: u8) -> Result<u64> {
    regs.get(r as usize)
        .copied()
        .ok_or(VmError::BadRegister(u16::from(r)))
}

fn set_slot(regs: &mut [u64], r: u8, value: u64) -> Result<()> {
    let slot = regs
        .get_mut(r as usize)
        .ok_or(VmError::BadRegister(u16::from(r)))?;
    *slot = value;
    Ok(())
}

fn get32(regs: &[u64], r: u8) -> Result<i32> {
    regs.get(r as usize)
        .map(|v| *v as i32)
        .ok_or(VmError::BadRegister(u16::from(r)))
}

fn get64(regs: &[u64], r: u8) -> Result<u64> {
    let i = r as usize;
    if i + 1 >= regs.len() {
        return Err(VmError::BadRegister(u16::from(r)));
    }
    Ok(regs[i])
}

fn set32(regs: &mut [u64], r: u8, value: i32) -> Result<()> {
    let slot = regs
        .get_mut(r as usize)
        .ok_or(VmError::BadRegister(u16::from(r)))?;
    *slot = value as u32 as u64;
    Ok(())
}

fn set64(regs: &mut [u64], r: u8, value: u64) -> Result<()> {
    let i = r as usize;
    if i + 1 >= regs.len() {
        return Err(VmError::BadRegister(u16::from(r)));
    }
    regs[i] = value;
    regs[i + 1] = 0;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn step_host(
    op: Op,
    isa: &IsaKeys,
    method: &MethodBlob,
    code: &[u8],
    regs: &mut [u64],
    pc: &mut usize,
    host: &mut dyn VmHost,
    pending_result: &mut Option<u64>,
    pending_exception: &mut Option<u64>,
) -> Result<()> {
    let at = *pc;
    match op {
        Op::MoveObject => {
            let (d, s) = read_dd(isa, code, at)?;
            let value = get_slot(regs, s)?;
            let previous = get_slot(regs, d)?;
            if previous != 0 && previous != value {
                host.release(previous);
            }
            set_slot(regs, d, value)?;
            *pc += 3;
        }
        Op::MoveResult | Op::MoveResultObject => {
            need(code, at, 2)?;
            let d = isa.decode_reg(code[at + 1]);
            let value = pending_result
                .take()
                .ok_or_else(|| VmError::Message("move-result without invoke".into()))?;
            set_slot(regs, d, value)?;
            *pc += 2;
        }
        Op::MoveResultWide => {
            need(code, at, 2)?;
            let d = isa.decode_reg(code[at + 1]);
            let value = pending_result
                .take()
                .ok_or_else(|| VmError::Message("move-result-wide without invoke".into()))?;
            set64(regs, d, value)?;
            *pc += 2;
        }
        Op::MoveException => {
            need(code, at, 2)?;
            let d = isa.decode_reg(code[at + 1]);
            let value = pending_exception.take().ok_or_else(|| {
                VmError::Message("move-exception without pending exception".into())
            })?;
            set_slot(regs, d, value)?;
            *pc += 2;
        }
        Op::ConstString => {
            need(code, at, 4)?;
            let d = isa.decode_reg(code[at + 1]);
            let idx = u16::from_le_bytes([code[at + 2], code[at + 3]]) as usize;
            let units = method
                .strings
                .get(idx)
                .ok_or_else(|| VmError::Message("const-string index out of range".into()))?;
            let handle = host.const_string(units)?;
            set_slot(regs, d, handle)?;
            *pc += 4;
        }
        Op::ConstClass | Op::NewInstance => {
            need(code, at, 4)?;
            let d = isa.decode_reg(code[at + 1]);
            let idx = u16::from_le_bytes([code[at + 2], code[at + 3]]) as usize;
            let desc = method
                .types
                .get(idx)
                .ok_or_else(|| VmError::Message("type index out of range".into()))?;
            let handle = if matches!(op, Op::ConstClass) {
                host.const_class(desc)?
            } else {
                host.new_instance(desc)?
            };
            set_slot(regs, d, handle)?;
            *pc += 4;
        }
        Op::NewArray => {
            need(code, at, 5)?;
            let d = isa.decode_reg(code[at + 1]);
            let size_reg = isa.decode_reg(code[at + 2]);
            let idx = u16::from_le_bytes([code[at + 3], code[at + 4]]) as usize;
            let desc = method
                .types
                .get(idx)
                .ok_or_else(|| VmError::Message("type index out of range".into()))?;
            let size = get32(regs, size_reg)?;
            if size < 0 {
                return Err(VmError::NegativeArraySize(size));
            }
            let handle = host.new_array(desc, size)?;
            set_slot(regs, d, handle)?;
            *pc += 5;
        }
        Op::ArrayLength => {
            let (d, s) = read_dd(isa, code, at)?;
            let array = get_slot(regs, s)?;
            if array == 0 {
                return Err(VmError::NullPointer);
            }
            let len = host.array_length(array)?;
            set32(regs, d, len)?;
            *pc += 3;
        }
        Op::Aget
        | Op::AgetWide
        | Op::AgetObject
        | Op::AgetBoolean
        | Op::AgetByte
        | Op::AgetChar
        | Op::AgetShort => {
            let (d, a, i) = read_ddd(isa, code, at)?;
            let array = get_slot(regs, a)?;
            if array == 0 {
                return Err(VmError::NullPointer);
            }
            let index = get32(regs, i)?;
            let kind = array_kind(op);
            let value = host.aget(array, index, kind)?;
            if matches!(kind, ArrayKind::Wide) {
                set64(regs, d, value)?;
            } else if matches!(kind, ArrayKind::Object) {
                set_slot(regs, d, value)?;
            } else {
                set32(regs, d, widen_array(kind, value))?;
            }
            *pc += 4;
        }
        Op::Aput
        | Op::AputWide
        | Op::AputObject
        | Op::AputBoolean
        | Op::AputByte
        | Op::AputChar
        | Op::AputShort => {
            let (v, a, i) = read_ddd(isa, code, at)?;
            let array = get_slot(regs, a)?;
            if array == 0 {
                return Err(VmError::NullPointer);
            }
            let index = get32(regs, i)?;
            let kind = array_kind_put(op);
            let value = if matches!(kind, ArrayKind::Wide) {
                get64(regs, v)?
            } else {
                get_slot(regs, v)?
            };
            host.aput(array, index, kind, value)?;
            *pc += 4;
        }
        Op::FillArrayData => {
            need(code, at, 4)?;
            let array_reg = isa.decode_reg(code[at + 1]);
            let array = get_slot(regs, array_reg)?;
            if array == 0 {
                return Err(VmError::NullPointer);
            }
            let width = u16::from_le_bytes([code[at + 2], code[at + 3]]);
            let mut cursor = at + 4;
            let len = read_u32_code(code, &mut cursor)? as usize;
            let nbytes = len.saturating_mul(width as usize);
            if cursor + nbytes > code.len() {
                return Err(VmError::Truncated(at));
            }
            host.fill_array(array, width, &code[cursor..cursor + nbytes])?;
            *pc = cursor + nbytes;
        }
        Op::FilledNewArray => {
            need(code, at, 4)?;
            let idx = u16::from_le_bytes([code[at + 1], code[at + 2]]) as usize;
            let argc = code[at + 3] as usize;
            need(code, at, 4 + argc)?;
            let desc = method
                .types
                .get(idx)
                .ok_or_else(|| VmError::Message("type index out of range".into()))?
                .clone();
            let array = host.new_array(&desc, argc as i32)?;
            let kind = array_kind_for_desc(&desc);
            for i in 0..argc {
                let reg = isa.decode_reg(code[at + 4 + i]);
                let value = get_slot(regs, reg)?;
                host.aput(array, i as i32, kind, value)?;
            }
            *pending_result = Some(array);
            *pc += 4 + argc;
        }
        Op::Iget
        | Op::IgetWide
        | Op::IgetObject
        | Op::IgetBoolean
        | Op::IgetByte
        | Op::IgetChar
        | Op::IgetShort => {
            need(code, at, 5)?;
            let d = isa.decode_reg(code[at + 1]);
            let obj_reg = isa.decode_reg(code[at + 2]);
            let idx = u16::from_le_bytes([code[at + 3], code[at + 4]]) as usize;
            let field = method
                .fields
                .get(idx)
                .ok_or_else(|| VmError::Message("field index out of range".into()))?;
            let obj = get_slot(regs, obj_reg)?;
            if obj == 0 {
                return Err(VmError::NullPointer);
            }
            let kind = field_kind_get(op);
            let value = host.iget(obj, field, kind)?;
            store_field(regs, d, kind, value)?;
            *pc += 5;
        }
        Op::Iput
        | Op::IputWide
        | Op::IputObject
        | Op::IputBoolean
        | Op::IputByte
        | Op::IputChar
        | Op::IputShort => {
            need(code, at, 5)?;
            let v = isa.decode_reg(code[at + 1]);
            let obj_reg = isa.decode_reg(code[at + 2]);
            let idx = u16::from_le_bytes([code[at + 3], code[at + 4]]) as usize;
            let field = method
                .fields
                .get(idx)
                .ok_or_else(|| VmError::Message("field index out of range".into()))?;
            let obj = get_slot(regs, obj_reg)?;
            if obj == 0 {
                return Err(VmError::NullPointer);
            }
            let kind = field_kind_put(op);
            let value = load_field(regs, v, kind)?;
            host.iput(obj, field, kind, value)?;
            *pc += 5;
        }
        Op::Sget
        | Op::SgetWide
        | Op::SgetObject
        | Op::SgetBoolean
        | Op::SgetByte
        | Op::SgetChar
        | Op::SgetShort => {
            need(code, at, 4)?;
            let d = isa.decode_reg(code[at + 1]);
            let idx = u16::from_le_bytes([code[at + 2], code[at + 3]]) as usize;
            let field = method
                .fields
                .get(idx)
                .ok_or_else(|| VmError::Message("field index out of range".into()))?;
            let kind = field_kind_sget(op);
            let value = host.sget(field, kind)?;
            store_field(regs, d, kind, value)?;
            *pc += 4;
        }
        Op::Sput
        | Op::SputWide
        | Op::SputObject
        | Op::SputBoolean
        | Op::SputByte
        | Op::SputChar
        | Op::SputShort => {
            need(code, at, 4)?;
            let v = isa.decode_reg(code[at + 1]);
            let idx = u16::from_le_bytes([code[at + 2], code[at + 3]]) as usize;
            let field = method
                .fields
                .get(idx)
                .ok_or_else(|| VmError::Message("field index out of range".into()))?;
            let kind = field_kind_sput(op);
            let value = load_field(regs, v, kind)?;
            host.sput(field, kind, value)?;
            *pc += 4;
        }
        Op::Invoke => {
            need(code, at, 4)?;
            let kind = InvokeKind::from_u8(code[at + 1])
                .ok_or_else(|| VmError::Message("bad invoke kind".into()))?;
            let idx = u16::from_le_bytes([code[at + 2], code[at + 3]]) as usize;
            let argc = *code.get(at + 4).ok_or(VmError::Truncated(at))? as usize;
            need(code, at, 5 + argc)?;
            let method_ref = method
                .methods
                .get(idx)
                .ok_or_else(|| VmError::Message("method index out of range".into()))?
                .clone();
            let mut listed = Vec::with_capacity(argc);
            for slot in 0..argc {
                listed.push(isa.decode_reg(code[at + 5 + slot]));
            }
            let mut args = Vec::new();
            let mut cursor = 0usize;
            if !matches!(kind, InvokeKind::Static) {
                let reg = *listed
                    .first()
                    .ok_or_else(|| VmError::Message("invoke missing receiver".into()))?;
                let recv = get_slot(regs, reg)?;
                if recv == 0 {
                    return Err(VmError::NullPointer);
                }
                args.push(recv);
                cursor = 1;
            }
            for prim in &method_ref.args {
                let reg = *listed
                    .get(cursor)
                    .ok_or_else(|| VmError::Message("invoke register list is short".into()))?;
                if prim.is_wide() {
                    args.push(get64(regs, reg)?);
                    cursor += 2;
                } else {
                    args.push(get_slot(regs, reg)?);
                    cursor += 1;
                }
            }
            let result = host.invoke(kind, &method_ref, &args)?;
            *pending_result = Some(widen_result(result.kind, result.bits));
            *pc += 5 + argc;
        }
        Op::CheckCast => {
            need(code, at, 4)?;
            let r = isa.decode_reg(code[at + 1]);
            let idx = u16::from_le_bytes([code[at + 2], code[at + 3]]) as usize;
            let desc = method
                .types
                .get(idx)
                .ok_or_else(|| VmError::Message("type index out of range".into()))?;
            let obj = get_slot(regs, r)?;
            if obj != 0 {
                host.check_cast(obj, desc)?;
            }
            *pc += 4;
        }
        Op::InstanceOf => {
            need(code, at, 5)?;
            let d = isa.decode_reg(code[at + 1]);
            let s = isa.decode_reg(code[at + 2]);
            let idx = u16::from_le_bytes([code[at + 3], code[at + 4]]) as usize;
            let desc = method
                .types
                .get(idx)
                .ok_or_else(|| VmError::Message("type index out of range".into()))?;
            let obj = get_slot(regs, s)?;
            let yes = if obj == 0 {
                false
            } else {
                host.instance_of(obj, desc)?
            };
            set32(regs, d, i32::from(yes))?;
            *pc += 5;
        }
        Op::Throw => {
            need(code, at, 2)?;
            let r = isa.decode_reg(code[at + 1]);
            let obj = get_slot(regs, r)?;
            if obj == 0 {
                return Err(VmError::NullPointer);
            }
            host.throw_object(obj)?;
            *pending_exception = Some(obj);
            return Err(VmError::Thrown);
        }
        Op::MonitorEnter | Op::MonitorExit => {
            need(code, at, 2)?;
            let r = isa.decode_reg(code[at + 1]);
            let obj = get_slot(regs, r)?;
            if obj == 0 {
                return Err(VmError::NullPointer);
            }
            if matches!(op, Op::MonitorEnter) {
                host.monitor_enter(obj)?;
            } else {
                host.monitor_exit(obj)?;
            }
            *pc += 2;
        }
        _ => {
            return Err(VmError::InvalidOpcode {
                pc: at,
                opcode: op as u8,
            });
        }
    }
    Ok(())
}

fn dispatch_exception(
    method: &MethodBlob,
    host: &mut dyn VmHost,
    pc: usize,
    err: &VmError,
    pending: &mut Option<u64>,
) -> Result<Option<usize>> {
    if method.tries.is_empty() {
        return Ok(None);
    }
    let exc = if let Some(existing) = *pending {
        existing
    } else {
        host.exception_for(err)?
    };
    for try_range in &method.tries {
        if (pc as u32) < try_range.start || (pc as u32) >= try_range.end {
            continue;
        }
        for catch in &try_range.catches {
            if host.is_instance(exc, &catch.ty)? {
                *pending = Some(exc);
                return Ok(Some(catch.handler as usize));
            }
        }
        if let Some(handler) = try_range.catch_all {
            *pending = Some(exc);
            return Ok(Some(handler as usize));
        }
    }
    Ok(None)
}

fn store_field(regs: &mut [u64], d: u8, kind: FieldKind, value: u64) -> Result<()> {
    match kind {
        FieldKind::Wide => set64(regs, d, value),
        FieldKind::Object => set_slot(regs, d, value),
        FieldKind::Byte => set32(regs, d, value as u8 as i8 as i32),
        FieldKind::Short => set32(regs, d, value as u16 as i16 as i32),
        FieldKind::Char => set32(regs, d, i32::from(value as u16)),
        _ => set32(regs, d, value as i32),
    }
}

/// The int a narrow array element widens to. A host may hand back only the bits of the
/// element, and `byte` and `short` are signed: 0xff read from a `byte[]` is -1.
fn widen_array(kind: ArrayKind, value: u64) -> i32 {
    match kind {
        ArrayKind::Byte => i32::from(value as u8 as i8),
        ArrayKind::Short => i32::from(value as u16 as i16),
        ArrayKind::Char => i32::from(value as u16),
        _ => value as i32,
    }
}

/// The int a narrow return value widens to, for the same reason.
fn widen_result(kind: Prim, bits: u64) -> u64 {
    match kind {
        Prim::Boolean => u64::from(bits & 0xff != 0),
        Prim::Byte => i32::from(bits as u8 as i8) as u32 as u64,
        Prim::Short => i32::from(bits as u16 as i16) as u32 as u64,
        Prim::Char => u64::from(bits as u16),
        _ => bits,
    }
}

fn load_field(regs: &[u64], r: u8, kind: FieldKind) -> Result<u64> {
    match kind {
        FieldKind::Wide => get64(regs, r),
        _ => get_slot(regs, r),
    }
}

fn array_kind(op: Op) -> ArrayKind {
    match op {
        Op::AgetWide => ArrayKind::Wide,
        Op::AgetObject => ArrayKind::Object,
        Op::AgetBoolean => ArrayKind::Boolean,
        Op::AgetByte => ArrayKind::Byte,
        Op::AgetChar => ArrayKind::Char,
        Op::AgetShort => ArrayKind::Short,
        _ => ArrayKind::Int,
    }
}

fn array_kind_put(op: Op) -> ArrayKind {
    match op {
        Op::AputWide => ArrayKind::Wide,
        Op::AputObject => ArrayKind::Object,
        Op::AputBoolean => ArrayKind::Boolean,
        Op::AputByte => ArrayKind::Byte,
        Op::AputChar => ArrayKind::Char,
        Op::AputShort => ArrayKind::Short,
        _ => ArrayKind::Int,
    }
}

fn array_kind_for_desc(desc: &str) -> ArrayKind {
    match desc.as_bytes().get(1).copied() {
        Some(b'J') | Some(b'D') => ArrayKind::Wide,
        Some(b'L') | Some(b'[') => ArrayKind::Object,
        Some(b'Z') => ArrayKind::Boolean,
        Some(b'B') => ArrayKind::Byte,
        Some(b'C') => ArrayKind::Char,
        Some(b'S') => ArrayKind::Short,
        _ => ArrayKind::Int,
    }
}

fn field_kind_get(op: Op) -> FieldKind {
    match op {
        Op::IgetWide => FieldKind::Wide,
        Op::IgetObject => FieldKind::Object,
        Op::IgetBoolean => FieldKind::Boolean,
        Op::IgetByte => FieldKind::Byte,
        Op::IgetChar => FieldKind::Char,
        Op::IgetShort => FieldKind::Short,
        _ => FieldKind::Int,
    }
}

fn field_kind_put(op: Op) -> FieldKind {
    match op {
        Op::IputWide => FieldKind::Wide,
        Op::IputObject => FieldKind::Object,
        Op::IputBoolean => FieldKind::Boolean,
        Op::IputByte => FieldKind::Byte,
        Op::IputChar => FieldKind::Char,
        Op::IputShort => FieldKind::Short,
        _ => FieldKind::Int,
    }
}

fn field_kind_sget(op: Op) -> FieldKind {
    match op {
        Op::SgetWide => FieldKind::Wide,
        Op::SgetObject => FieldKind::Object,
        Op::SgetBoolean => FieldKind::Boolean,
        Op::SgetByte => FieldKind::Byte,
        Op::SgetChar => FieldKind::Char,
        Op::SgetShort => FieldKind::Short,
        _ => FieldKind::Int,
    }
}

fn field_kind_sput(op: Op) -> FieldKind {
    match op {
        Op::SputWide => FieldKind::Wide,
        Op::SputObject => FieldKind::Object,
        Op::SputBoolean => FieldKind::Boolean,
        Op::SputByte => FieldKind::Byte,
        Op::SputChar => FieldKind::Char,
        Op::SputShort => FieldKind::Short,
        _ => FieldKind::Int,
    }
}

fn read_u32_code(code: &[u8], cursor: &mut usize) -> Result<u32> {
    if *cursor + 4 > code.len() {
        return Err(VmError::Truncated(*cursor));
    }
    let value = u32::from_le_bytes(code[*cursor..*cursor + 4].try_into().unwrap());
    *cursor += 4;
    Ok(value)
}
