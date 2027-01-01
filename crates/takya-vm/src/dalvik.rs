//! Reference Dalvik interpreter for the phase-1 subset. Used by differential tests.

use takya_dex::{CodeItem, walk_instructions};

use crate::error::{Result, VmError};
use crate::interp::VmValue;
use crate::isa::Prim;

const STEP_LIMIT: u32 = 1_000_000;

/// Execute original Dalvik `code` with packed primitive `args`.
pub fn execute_dalvik(code: &CodeItem, shorty: &str, args: &[u64]) -> Result<VmValue> {
    let mut chars = shorty.chars();
    let ret = chars
        .next()
        .and_then(Prim::from_shorty)
        .ok_or_else(|| VmError::Unsupported(shorty.into()))?;
    let params: Vec<Prim> = chars
        .map(|ch| Prim::from_shorty(ch).ok_or_else(|| VmError::Unsupported(ch.to_string())))
        .collect::<Result<_>>()?;
    if params.len() != args.len() {
        return Err(VmError::Message("argument count mismatch".into()));
    }
    let mut regs = vec![0u64; code.registers_size as usize];
    let mut slot = (code.registers_size - code.ins_size) as usize;
    for (prim, bits) in params.iter().zip(args.iter()) {
        regs[slot] = *bits;
        slot += prim.slot_count() as usize;
    }
    let decoded = walk_instructions(&code.insns).map_err(|e| VmError::Message(e.to_string()))?;
    let mut pc_index = 0usize;
    let mut steps = 0u32;
    loop {
        steps += 1;
        if steps > STEP_LIMIT {
            return Err(VmError::StepLimit);
        }
        let insn = decoded
            .get(pc_index)
            .ok_or(VmError::BadPc(pc_index as i32))?;
        let at = insn.pc as usize;
        let insns = &code.insns;
        match insn.opcode {
            0x00 => pc_index += 1,
            0x01..=0x03 => {
                let (a, b) = move_regs(insns, at, insn.opcode);
                regs[a] = regs[b] as u32 as u64;
                pc_index += 1;
            }
            0x04..=0x06 => {
                let (a, b) = move_regs(insns, at, insn.opcode);
                regs[a] = regs[b];
                pc_index += 1;
            }
            0x0e => {
                return Ok(VmValue {
                    kind: Prim::Void,
                    bits: 0,
                });
            }
            0x0f => {
                let s = (insns[at] >> 8) as usize;
                return Ok(VmValue {
                    kind: ret,
                    bits: regs[s] as u32 as u64,
                });
            }
            0x10 => {
                let s = (insns[at] >> 8) as usize;
                return Ok(VmValue {
                    kind: ret,
                    bits: regs[s],
                });
            }
            0x12 => {
                let dest = ((insns[at] >> 8) & 0x0f) as usize;
                regs[dest] = nibble((insns[at] >> 12) as u8) as u32 as u64;
                pc_index += 1;
            }
            0x13 => {
                let dest = (insns[at] >> 8) as usize;
                regs[dest] = insns[at + 1] as i16 as i32 as u32 as u64;
                pc_index += 1;
            }
            0x14 => {
                let dest = (insns[at] >> 8) as usize;
                regs[dest] = read_i32(insns, at + 1) as u32 as u64;
                pc_index += 1;
            }
            0x15 => {
                let dest = (insns[at] >> 8) as usize;
                regs[dest] = ((insns[at + 1] as i16 as i32) << 16) as u32 as u64;
                pc_index += 1;
            }
            0x16 => {
                let dest = (insns[at] >> 8) as usize;
                regs[dest] = insns[at + 1] as i16 as i64 as u64;
                pc_index += 1;
            }
            0x17 => {
                let dest = (insns[at] >> 8) as usize;
                regs[dest] = read_i32(insns, at + 1) as i64 as u64;
                pc_index += 1;
            }
            0x18 => {
                let dest = (insns[at] >> 8) as usize;
                let lo = read_i32(insns, at + 1) as u32 as u64;
                let hi = read_i32(insns, at + 3) as u32 as u64;
                regs[dest] = (hi << 32) | lo;
                pc_index += 1;
            }
            0x19 => {
                let dest = (insns[at] >> 8) as usize;
                regs[dest] = ((insns[at + 1] as i16 as i64) << 48) as u64;
                pc_index += 1;
            }
            0x28..=0x2a => {
                let target = dalvik_target(insns, insn.pc, insn.opcode)?;
                pc_index = index_of(&decoded, target)?;
            }
            0x2b | 0x2c => {
                let target = dalvik_switch(code, insn.pc, insn.opcode, &regs)?;
                pc_index = index_of(&decoded, target)?;
            }
            0x2d..=0x31 => {
                let dest = (insns[at] >> 8) as usize;
                let b = (insns[at + 1] & 0xff) as usize;
                let c = (insns[at + 1] >> 8) as usize;
                regs[dest] = cmp(insn.opcode, &regs, b, c) as u32 as u64;
                pc_index += 1;
            }
            0x32..=0x37 => {
                let a = ((insns[at] >> 8) & 0x0f) as usize;
                let b = ((insns[at] >> 12) & 0x0f) as usize;
                let take = if_cmp(insn.opcode, regs[a] as i32, regs[b] as i32);
                if take {
                    let target = dalvik_target(insns, insn.pc, insn.opcode)?;
                    pc_index = index_of(&decoded, target)?;
                } else {
                    pc_index += 1;
                }
            }
            0x38..=0x3d => {
                let a = (insns[at] >> 8) as usize;
                let take = if_cmpz(insn.opcode, regs[a] as i32);
                if take {
                    let target = dalvik_target(insns, insn.pc, insn.opcode)?;
                    pc_index = index_of(&decoded, target)?;
                } else {
                    pc_index += 1;
                }
            }
            0x7b..=0x8f => {
                let a = ((insns[at] >> 8) & 0x0f) as usize;
                let b = ((insns[at] >> 12) & 0x0f) as usize;
                unop(insn.opcode, &mut regs, a, b);
                pc_index += 1;
            }
            0x90..=0xaf => {
                let dest = (insns[at] >> 8) as usize;
                let b = (insns[at + 1] & 0xff) as usize;
                let c = (insns[at + 1] >> 8) as usize;
                bin(insn.opcode, &mut regs, dest, b, c)?;
                pc_index += 1;
            }
            0xb0..=0xcf => {
                let a = ((insns[at] >> 8) & 0x0f) as usize;
                let b = ((insns[at] >> 12) & 0x0f) as usize;
                bin(insn.opcode - 0xb0 + 0x90, &mut regs, a, a, b)?;
                pc_index += 1;
            }
            0xd0..=0xd7 => {
                let a = ((insns[at] >> 8) & 0x0f) as usize;
                let b = ((insns[at] >> 12) & 0x0f) as usize;
                let lit = insns[at + 1] as i16 as i32;
                litop(insn.opcode, &mut regs, a, b, lit)?;
                pc_index += 1;
            }
            0xd8..=0xe2 => {
                let a = (insns[at] >> 8) as usize;
                let b = (insns[at + 1] & 0xff) as usize;
                let lit = (insns[at + 1] >> 8) as i8 as i32;
                litop(insn.opcode, &mut regs, a, b, lit)?;
                pc_index += 1;
            }
            other => {
                return Err(VmError::Unsupported(format!(
                    "dalvik opcode {other:#04x} is outside the phase-1 subset"
                )));
            }
        }
    }
}

fn index_of(decoded: &[takya_dex::DecodedInsn], pc: u32) -> Result<usize> {
    decoded
        .iter()
        .position(|insn| insn.pc == pc)
        .ok_or(VmError::BadPc(pc as i32))
}

fn move_regs(insns: &[u16], at: usize, opcode: u8) -> (usize, usize) {
    match opcode {
        0x01 | 0x04 => (
            ((insns[at] >> 8) & 0x0f) as usize,
            ((insns[at] >> 12) & 0x0f) as usize,
        ),
        0x02 | 0x05 => ((insns[at] >> 8) as usize, insns[at + 1] as usize),
        _ => (insns[at + 1] as usize, insns[at + 2] as usize),
    }
}

fn dalvik_target(insns: &[u16], pc: u32, opcode: u8) -> Result<u32> {
    let at = pc as usize;
    let target = match opcode {
        0x28 => pc as i32 + (insns[at] >> 8) as i8 as i32,
        0x29 | 0x32..=0x3d => pc as i32 + insns[at + 1] as i16 as i32,
        0x2a => pc as i32 + read_i32(insns, at + 1),
        _ => return Err(VmError::Message("not a branch".into())),
    };
    if target < 0 {
        Err(VmError::BadPc(target))
    } else {
        Ok(target as u32)
    }
}

fn dalvik_switch(code: &CodeItem, pc: u32, opcode: u8, regs: &[u64]) -> Result<u32> {
    let insns = &code.insns;
    let at = pc as usize;
    let rel = read_i32(insns, at + 1);
    let payload = (pc as i32 + rel) as usize;
    let size = insns[payload + 1] as usize;
    let key = regs[(insns[at] >> 8) as usize] as i32;
    let fallthrough = pc + 3;
    if opcode == 0x2b {
        let first = read_i32(insns, payload + 2);
        let idx = key.wrapping_sub(first);
        if idx >= 0 && (idx as usize) < size {
            let target = pc as i32 + read_i32(insns, payload + 4 + idx as usize * 2);
            Ok(target as u32)
        } else {
            Ok(fallthrough)
        }
    } else {
        for i in 0..size {
            if read_i32(insns, payload + 2 + i * 2) == key {
                let targets_at = payload + 2 + size * 2;
                let target = pc as i32 + read_i32(insns, targets_at + i * 2);
                return Ok(target as u32);
            }
        }
        Ok(fallthrough)
    }
}

fn cmp(opcode: u8, regs: &[u64], b: usize, c: usize) -> i32 {
    match opcode {
        0x31 => {
            let lhs = regs[b] as i64;
            let rhs = regs[c] as i64;
            (lhs > rhs) as i32 - (lhs < rhs) as i32
        }
        0x2d | 0x2e => {
            let lhs = f32::from_bits(regs[b] as u32);
            let rhs = f32::from_bits(regs[c] as u32);
            let nan = if opcode == 0x2e { 1 } else { -1 };
            if lhs.is_nan() || rhs.is_nan() {
                nan
            } else {
                (lhs > rhs) as i32 - (lhs < rhs) as i32
            }
        }
        _ => {
            let lhs = f64::from_bits(regs[b]);
            let rhs = f64::from_bits(regs[c]);
            let nan = if opcode == 0x30 { 1 } else { -1 };
            if lhs.is_nan() || rhs.is_nan() {
                nan
            } else {
                (lhs > rhs) as i32 - (lhs < rhs) as i32
            }
        }
    }
}

fn if_cmp(opcode: u8, a: i32, b: i32) -> bool {
    match opcode {
        0x32 => a == b,
        0x33 => a != b,
        0x34 => a < b,
        0x35 => a >= b,
        0x36 => a > b,
        _ => a <= b,
    }
}

fn if_cmpz(opcode: u8, a: i32) -> bool {
    match opcode {
        0x38 => a == 0,
        0x39 => a != 0,
        0x3a => a < 0,
        0x3b => a >= 0,
        0x3c => a > 0,
        _ => a <= 0,
    }
}

fn unop(opcode: u8, regs: &mut [u64], a: usize, b: usize) {
    match opcode {
        0x7b => regs[a] = (regs[b] as i32).wrapping_neg() as u32 as u64,
        0x7c => regs[a] = !(regs[b] as i32) as u32 as u64,
        0x7d => regs[a] = (regs[b] as i64).wrapping_neg() as u64,
        0x7e => regs[a] = !(regs[b]),
        0x7f => regs[a] = (-f32::from_bits(regs[b] as u32)).to_bits() as u64,
        0x80 => regs[a] = (-f64::from_bits(regs[b])).to_bits(),
        0x81 => regs[a] = regs[b] as i32 as i64 as u64,
        0x82 => regs[a] = (regs[b] as i32 as f32).to_bits() as u64,
        0x83 => regs[a] = (regs[b] as i32 as f64).to_bits(),
        0x84 => regs[a] = regs[b] as i32 as u32 as u64,
        0x85 => regs[a] = (regs[b] as i64 as f32).to_bits() as u64,
        0x86 => regs[a] = (regs[b] as i64 as f64).to_bits(),
        0x87 => regs[a] = f32::from_bits(regs[b] as u32) as i32 as u32 as u64,
        0x88 => regs[a] = f32::from_bits(regs[b] as u32) as i64 as u64,
        0x89 => regs[a] = (f32::from_bits(regs[b] as u32) as f64).to_bits(),
        0x8a => regs[a] = f64::from_bits(regs[b]) as i32 as u32 as u64,
        0x8b => regs[a] = f64::from_bits(regs[b]) as i64 as u64,
        0x8c => regs[a] = (f64::from_bits(regs[b]) as f32).to_bits() as u64,
        0x8d => regs[a] = regs[b] as i32 as i8 as i32 as u32 as u64,
        0x8e => regs[a] = u64::from(regs[b] as u16),
        0x8f => regs[a] = regs[b] as i32 as i16 as i32 as u32 as u64,
        _ => {}
    }
}

fn bin(opcode: u8, regs: &mut [u64], dest: usize, b: usize, c: usize) -> Result<()> {
    match opcode {
        0x90..=0x9a => {
            regs[dest] = bin_i(opcode, regs[b] as i32, regs[c] as i32)? as u32 as u64;
        }
        0x9b..=0xa5 => {
            regs[dest] = bin_l(opcode, regs[b] as i64, regs[c] as i64)? as u64;
        }
        0xa6..=0xaa => {
            let lhs = f32::from_bits(regs[b] as u32);
            let rhs = f32::from_bits(regs[c] as u32);
            let v = match opcode {
                0xa6 => lhs + rhs,
                0xa7 => lhs - rhs,
                0xa8 => lhs * rhs,
                0xa9 => lhs / rhs,
                _ => lhs % rhs,
            };
            regs[dest] = v.to_bits() as u64;
        }
        _ => {
            let lhs = f64::from_bits(regs[b]);
            let rhs = f64::from_bits(regs[c]);
            let v = match opcode {
                0xab => lhs + rhs,
                0xac => lhs - rhs,
                0xad => lhs * rhs,
                0xae => lhs / rhs,
                _ => lhs % rhs,
            };
            regs[dest] = v.to_bits();
        }
    }
    Ok(())
}

fn litop(opcode: u8, regs: &mut [u64], dest: usize, src: usize, lit: i32) -> Result<()> {
    let lhs = regs[src] as i32;
    let value = match opcode {
        0xd0 | 0xd8 => lhs.wrapping_add(lit),
        0xd1 | 0xd9 => lit.wrapping_sub(lhs),
        0xd2 | 0xda => lhs.wrapping_mul(lit),
        0xd3 | 0xdb => bin_i(0x93, lhs, lit)?,
        0xd4 | 0xdc => bin_i(0x94, lhs, lit)?,
        0xd5 | 0xdd => lhs & lit,
        0xd6 | 0xde => lhs | lit,
        0xd7 | 0xdf => lhs ^ lit,
        0xe0 => lhs.wrapping_shl(lit as u32),
        0xe1 => lhs.wrapping_shr(lit as u32),
        _ => ((lhs as u32).wrapping_shr(lit as u32)) as i32,
    };
    regs[dest] = value as u32 as u64;
    Ok(())
}

fn bin_i(opcode: u8, lhs: i32, rhs: i32) -> Result<i32> {
    Ok(match opcode {
        0x90 => lhs.wrapping_add(rhs),
        0x91 => lhs.wrapping_sub(rhs),
        0x92 => lhs.wrapping_mul(rhs),
        0x93 => {
            if rhs == 0 {
                return Err(VmError::DivByZero);
            }
            if lhs == i32::MIN && rhs == -1 {
                i32::MIN
            } else {
                lhs / rhs
            }
        }
        0x94 => {
            if rhs == 0 {
                return Err(VmError::DivByZero);
            }
            if lhs == i32::MIN && rhs == -1 {
                0
            } else {
                lhs % rhs
            }
        }
        0x95 => lhs & rhs,
        0x96 => lhs | rhs,
        0x97 => lhs ^ rhs,
        0x98 => lhs.wrapping_shl(rhs as u32),
        0x99 => lhs.wrapping_shr(rhs as u32),
        _ => ((lhs as u32).wrapping_shr(rhs as u32)) as i32,
    })
}

fn bin_l(opcode: u8, lhs: i64, rhs: i64) -> Result<i64> {
    Ok(match opcode {
        0x9b => lhs.wrapping_add(rhs),
        0x9c => lhs.wrapping_sub(rhs),
        0x9d => lhs.wrapping_mul(rhs),
        0x9e => {
            if rhs == 0 {
                return Err(VmError::DivByZero);
            }
            if lhs == i64::MIN && rhs == -1 {
                i64::MIN
            } else {
                lhs / rhs
            }
        }
        0x9f => {
            if rhs == 0 {
                return Err(VmError::DivByZero);
            }
            if lhs == i64::MIN && rhs == -1 {
                0
            } else {
                lhs % rhs
            }
        }
        0xa0 => lhs & rhs,
        0xa1 => lhs | rhs,
        0xa2 => lhs ^ rhs,
        0xa3 => lhs.wrapping_shl(rhs as u32),
        0xa4 => lhs.wrapping_shr(rhs as u32),
        _ => ((lhs as u64).wrapping_shr(rhs as u32)) as i64,
    })
}

fn nibble(n: u8) -> i32 {
    let v = (n & 0x0f) as i32;
    if v >= 8 { v - 16 } else { v }
}

fn read_i32(insns: &[u16], pc: usize) -> i32 {
    let lo = insns[pc] as u32;
    let hi = insns[pc + 1] as u32;
    (lo | (hi << 16)) as i32
}
