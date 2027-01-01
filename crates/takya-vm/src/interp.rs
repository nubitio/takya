//! Bounds-checked interpreter for the randomized Takya VM ISA.

use crate::blob::{MethodBlob, VmVault};
use crate::error::{Result, VmError};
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

/// Execute method `id` from a decoded vault.
pub fn execute(vault: &VmVault, id: u32, args: &[u64]) -> Result<VmValue> {
    let method = vault.method(id)?;
    execute_method(&vault.isa, method, args)
}

/// Execute one decoded method blob.
pub fn execute_method(isa: &IsaKeys, method: &MethodBlob, args: &[u64]) -> Result<VmValue> {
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
    loop {
        steps = steps.saturating_add(1);
        if steps > STEP_LIMIT {
            return Err(VmError::StepLimit);
        }
        if pc >= code.len() {
            return Err(VmError::BadPc(pc as i32));
        }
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
                let imm =
                    isa.decode_imm32(u32::from_le_bytes(code[pc + 2..pc + 6].try_into().unwrap()));
                set32(&mut regs, d, imm as i32)?;
                pc += 6;
            }
            Op::Const64 => {
                need(code, pc, 10)?;
                let d = isa.decode_reg(code[pc + 1]);
                let lo =
                    isa.decode_imm32(u32::from_le_bytes(code[pc + 2..pc + 6].try_into().unwrap()));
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
                    Op::IfEq => lhs == rhs,
                    Op::IfNe => lhs != rhs,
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
                let take = match op {
                    Op::IfEqz => lhs == 0,
                    Op::IfNez => lhs != 0,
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
                return Ok(VmValue {
                    kind: Prim::Void,
                    bits: 0,
                });
            }
            Op::Ret32 => {
                need(code, pc, 2)?;
                let s = isa.decode_reg(code[pc + 1]);
                return Ok(VmValue {
                    kind: method.ret,
                    bits: get32(&regs, s)? as u32 as u64,
                });
            }
            Op::Ret64 => {
                need(code, pc, 2)?;
                let s = isa.decode_reg(code[pc + 1]);
                return Ok(VmValue {
                    kind: method.ret,
                    bits: get64(&regs, s)?,
                });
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
        Prim::Long | Prim::Double => bits,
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
