//! Safe `CodeItem` rewriting: instruction replacement, branch/payload/try/debug fixups.

use std::collections::BTreeMap;

use crate::encoded::{DebugInfo, DebugOp};
use crate::error::{DexError, Result};
use crate::ir::CodeItem;
use crate::opcodes::{
    FILL_ARRAY_DATA_IDENT, InsnFormat, PACKED_SWITCH_IDENT, SPARSE_SWITCH_IDENT, opcode_info,
    payload_width, walk_instructions,
};

const DBG_FIRST_SPECIAL: u8 = 0x0a;
const DBG_LINE_BASE: i32 = -4;
const DBG_LINE_RANGE: i32 = 15;
/// Special opcode that emits a position without moving the address or the line.
const DBG_EMIT_POSITION: u8 = DBG_FIRST_SPECIAL + (-DBG_LINE_BASE) as u8;

/// Replace instructions at the given start PCs with new code-unit sequences.
///
/// Relative offsets (`goto`, `if-*`, switch payloads, `fill-array-data`), `try_item`
/// ranges, catch handler addresses and `debug_info` PC advances are rewritten so the
/// method remains equivalent. `goto` / `if-*` are promoted when the new offset no
/// longer fits.
pub fn replace_instructions(
    code: &mut CodeItem,
    replacements: &BTreeMap<u32, Vec<u16>>,
) -> Result<()> {
    replace_instructions_with_prologue(code, replacements, &[])
}

/// Like [`replace_instructions`], with straight-line code that runs once on method entry.
/// Branches to the original first instruction land after the prologue.
pub fn replace_instructions_with_prologue(
    code: &mut CodeItem,
    replacements: &BTreeMap<u32, Vec<u16>>,
    prologue: &[u16],
) -> Result<()> {
    if replacements.is_empty() && prologue.is_empty() {
        return Ok(());
    }
    let original = code.insns.clone();
    let original_end = original.len() as u32;
    let mut items = split_items(&original)?;
    for item in &mut items {
        if let Item::Insn {
            pc,
            units,
            orig_opcode,
            ..
        } = item
        {
            if let Some(repl) = replacements.get(pc) {
                if repl.is_empty() {
                    return Err(DexError::Mutation(format!(
                        "empty replacement at code unit {pc}"
                    )));
                }
                *units = repl.clone();
                *orig_opcode = (repl[0] & 0xff) as u8;
            }
        }
    }

    for _ in 0..24 {
        let layout = emit_items(&items, prologue)?;
        if promote_if_needed(&mut items, &original, &layout)? {
            continue;
        }
        let mut patched = layout.insns.clone();
        patch_relative_offsets(&original, &mut patched, &layout)?;
        remap_tries_and_handlers(code, &layout.old_to_new, original_end, layout.new_len)?;
        if let Some(debug) = &mut code.debug_info {
            remap_debug_pcs(debug, &layout.old_to_new, original_end, layout.new_len)?;
        }
        code.insns = patched;
        walk_instructions(&code.insns)?;
        return Ok(());
    }
    Err(DexError::Mutation(
        "branch promotion did not converge while rewriting CodeItem".into(),
    ))
}

#[derive(Debug, Clone)]
enum Item {
    Insn {
        pc: u32,
        units: Vec<u16>,
        orig_opcode: u8,
        expanded_if: bool,
    },
    Payload {
        pc: u32,
        units: Vec<u16>,
    },
}

struct Layout {
    insns: Vec<u16>,
    old_to_new: BTreeMap<u32, u32>,
    new_len: u32,
}

fn split_items(insns: &[u16]) -> Result<Vec<Item>> {
    let decoded = walk_instructions(insns)?;
    let mut payload_at = vec![false; insns.len()];
    for insn in &decoded {
        let info = opcode_info(insn.opcode);
        if info.format == InsnFormat::F31t {
            let rel = read_i32(insns, insn.pc as usize + 1);
            let target = insn.pc as i32 + rel;
            if target >= 0 && (target as usize) < insns.len() {
                payload_at[target as usize] = true;
            }
        }
    }
    let mut items = Vec::new();
    let mut pc = 0usize;
    let mut insn_i = 0usize;
    while pc < insns.len() {
        if payload_at[pc]
            || insns[pc] == PACKED_SWITCH_IDENT
            || insns[pc] == SPARSE_SWITCH_IDENT
            || insns[pc] == FILL_ARRAY_DATA_IDENT
        {
            let width = payload_width(insns, pc)?.ok_or_else(|| DexError::InvalidInstruction {
                pc: pc as u32,
                reason: "expected payload".into(),
            })?;
            items.push(Item::Payload {
                pc: pc as u32,
                units: insns[pc..pc + width].to_vec(),
            });
            pc += width;
            continue;
        }
        let insn = decoded.get(insn_i).ok_or_else(|| {
            DexError::Mutation(format!("instruction walk desync at code unit {pc}"))
        })?;
        if insn.pc as usize != pc {
            return Err(DexError::Mutation(format!(
                "instruction walk desync: expected pc {pc}, got {}",
                insn.pc
            )));
        }
        let width = insn.width as usize;
        items.push(Item::Insn {
            pc: insn.pc,
            units: insns[pc..pc + width].to_vec(),
            orig_opcode: insn.opcode,
            expanded_if: false,
        });
        pc += width;
        insn_i += 1;
    }
    Ok(items)
}

fn emit_items(items: &[Item], prologue: &[u16]) -> Result<Layout> {
    let mut insns = prologue.to_vec();
    let mut old_to_new = BTreeMap::new();
    for item in items {
        match item {
            Item::Insn { pc, units, .. } => {
                old_to_new.insert(*pc, insns.len() as u32);
                insns.extend_from_slice(units);
            }
            Item::Payload { pc, units } => {
                if insns.len() % 2 == 1 {
                    insns.push(0x0000);
                }
                old_to_new.insert(*pc, insns.len() as u32);
                insns.extend_from_slice(units);
            }
        }
    }
    let new_len = insns.len() as u32;
    Ok(Layout {
        insns,
        old_to_new,
        new_len,
    })
}

fn map_pc(
    old_to_new: &BTreeMap<u32, u32>,
    old: u32,
    original_end: u32,
    new_end: u32,
) -> Result<u32> {
    if old == original_end {
        return Ok(new_end);
    }
    old_to_new
        .get(&old)
        .copied()
        .ok_or_else(|| DexError::Mutation(format!("no rewritten PC for original code unit {old}")))
}

/// Branch offset encoded in the original code. Reads the original opcode, never the promoted one:
/// the two have different layouts.
fn original_branch_offset(original: &[u16], pc: u32) -> i32 {
    let pc = pc as usize;
    match opcode_info((original[pc] & 0xff) as u8).format {
        InsnFormat::F10t => i32::from((original[pc] >> 8) as i8),
        InsnFormat::F20t | InsnFormat::F21t | InsnFormat::F22t => {
            i32::from(original[pc + 1] as i16)
        }
        InsnFormat::F30t | InsnFormat::F31t => read_i32(original, pc + 1),
        _ => 0,
    }
}

fn promote_if_needed(items: &mut [Item], original: &[u16], layout: &Layout) -> Result<bool> {
    let original_end = original.len() as u32;
    let mut promoted = false;
    for item in items.iter_mut() {
        let Item::Insn {
            pc,
            units,
            orig_opcode,
            expanded_if,
        } = item
        else {
            continue;
        };
        if replacements_changed_opcode(*orig_opcode, units) {
            continue;
        }
        let format = opcode_info(*orig_opcode).format;
        if !matches!(
            format,
            InsnFormat::F10t | InsnFormat::F20t | InsnFormat::F21t | InsnFormat::F22t
        ) {
            continue;
        }
        let old_off = original_branch_offset(original, *pc);
        let old_target = *pc as i32 + old_off;
        if old_target < 0 {
            return Err(DexError::Mutation(format!(
                "negative branch target from pc {pc}"
            )));
        }
        let new_pc = map_pc(&layout.old_to_new, *pc, original_end, layout.new_len)?;
        let new_target = map_pc(
            &layout.old_to_new,
            old_target as u32,
            original_end,
            layout.new_len,
        )?;
        let new_off = new_target as i32 - new_pc as i32;
        match format {
            InsnFormat::F10t => {
                if new_off < i32::from(i8::MIN) || new_off > i32::from(i8::MAX) {
                    *units = vec![0x0029, new_off as u16];
                    *orig_opcode = 0x29;
                    promoted = true;
                }
            }
            InsnFormat::F20t => {
                if new_off < i32::from(i16::MIN) || new_off > i32::from(i16::MAX) {
                    *units = encode_goto32(new_off);
                    *orig_opcode = 0x2a;
                    promoted = true;
                }
            }
            InsnFormat::F21t | InsnFormat::F22t
                if !*expanded_if
                    && !(i32::from(i16::MIN)..=i32::from(i16::MAX)).contains(&new_off) =>
            {
                *units = expand_if_with_goto32(units);
                *expanded_if = true;
                promoted = true;
            }
            _ => {}
        }
    }
    Ok(promoted)
}

fn replacements_changed_opcode(orig_opcode: u8, units: &[u16]) -> bool {
    let current = (units[0] & 0xff) as u8;
    current != orig_opcode && !matches!(orig_opcode, 0x28 | 0x29 | 0x2a | 0x32..=0x3d)
}

fn encode_goto32(off: i32) -> Vec<u16> {
    vec![
        0x002a,
        (off as u32 & 0xffff) as u16,
        ((off as u32) >> 16) as u16,
    ]
}

fn invert_if_opcode(opcode: u8) -> Option<u8> {
    match opcode {
        0x32 => Some(0x33),
        0x33 => Some(0x32),
        0x34 => Some(0x35),
        0x35 => Some(0x34),
        0x36 => Some(0x37),
        0x37 => Some(0x36),
        0x38 => Some(0x39),
        0x39 => Some(0x38),
        0x3a => Some(0x3b),
        0x3b => Some(0x3a),
        0x3c => Some(0x3d),
        0x3d => Some(0x3c),
        _ => None,
    }
}

fn expand_if_with_goto32(units: &[u16]) -> Vec<u16> {
    let opcode = (units[0] & 0xff) as u8;
    let inverted = invert_if_opcode(opcode).unwrap_or(opcode);
    let mut out = units.to_vec();
    out[0] = (out[0] & 0xff00) | u16::from(inverted);
    out[1] = 3;
    out.extend(encode_goto32(0));
    out
}

fn patch_relative_offsets(original: &[u16], rewritten: &mut [u16], layout: &Layout) -> Result<()> {
    let original_end = original.len() as u32;
    let decoded = walk_instructions(original)?;
    for insn in decoded {
        let old_pc = insn.pc;
        let new_pc = map_pc(&layout.old_to_new, old_pc, original_end, layout.new_len)?;
        let info = opcode_info(insn.opcode);
        match info.format {
            InsnFormat::F10t | InsnFormat::F20t | InsnFormat::F30t => {
                let old_off = original_branch_offset(original, old_pc);
                let old_target = old_pc as i32 + old_off;
                let new_target = map_pc(
                    &layout.old_to_new,
                    old_target as u32,
                    original_end,
                    layout.new_len,
                )? as i32;
                let new_off = new_target - new_pc as i32;
                write_goto_offset(rewritten, new_pc as usize, new_off)?;
            }
            InsnFormat::F21t | InsnFormat::F22t => {
                let old_off = original_branch_offset(original, old_pc);
                let old_target = old_pc as i32 + old_off;
                let new_target = map_pc(
                    &layout.old_to_new,
                    old_target as u32,
                    original_end,
                    layout.new_len,
                )? as i32;
                let rewritten_op = (rewritten[new_pc as usize] & 0xff) as u8;
                if rewritten_op != insn.opcode {
                    rewritten[new_pc as usize + 1] = 3;
                    let goto_pc = new_pc + 2;
                    let new_off = new_target - goto_pc as i32;
                    write_goto_offset(rewritten, goto_pc as usize, new_off)?;
                } else {
                    let new_off = new_target - new_pc as i32;
                    if !(i32::from(i16::MIN)..=i32::from(i16::MAX)).contains(&new_off) {
                        return Err(DexError::Mutation(format!(
                            "if-* offset {new_off} still out of range after promotion"
                        )));
                    }
                    rewritten[new_pc as usize + 1] = new_off as u16;
                }
            }
            InsnFormat::F31t => {
                let old_off = read_i32(original, old_pc as usize + 1);
                let old_target = old_pc as i32 + old_off;
                let new_payload = map_pc(
                    &layout.old_to_new,
                    old_target as u32,
                    original_end,
                    layout.new_len,
                )?;
                let new_off = new_payload as i32 - new_pc as i32;
                write_i32(rewritten, new_pc as usize + 1, new_off);
                if insn.opcode == 0x2b || insn.opcode == 0x2c {
                    patch_switch_payload(
                        original,
                        rewritten,
                        old_target as u32,
                        new_payload,
                        old_pc,
                        new_pc,
                        layout,
                        original_end,
                    )?;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn patch_switch_payload(
    original: &[u16],
    rewritten: &mut [u16],
    old_payload: u32,
    new_payload: u32,
    old_switch_pc: u32,
    new_switch_pc: u32,
    layout: &Layout,
    original_end: u32,
) -> Result<()> {
    let ident = original[old_payload as usize];
    let size = original[old_payload as usize + 1] as usize;
    let (old_targets_at, new_targets_at) = match ident {
        PACKED_SWITCH_IDENT => (old_payload as usize + 4, new_payload as usize + 4),
        SPARSE_SWITCH_IDENT => (
            old_payload as usize + 2 + size * 2,
            new_payload as usize + 2 + size * 2,
        ),
        _ => return Ok(()),
    };
    for i in 0..size {
        let old_rel = read_i32(original, old_targets_at + i * 2);
        let old_target = old_switch_pc as i32 + old_rel;
        let new_target = map_pc(
            &layout.old_to_new,
            old_target as u32,
            original_end,
            layout.new_len,
        )? as i32;
        let new_rel = new_target - new_switch_pc as i32;
        write_i32(rewritten, new_targets_at + i * 2, new_rel);
    }
    Ok(())
}

fn remap_tries_and_handlers(
    code: &mut CodeItem,
    old_to_new: &BTreeMap<u32, u32>,
    original_end: u32,
    new_len: u32,
) -> Result<()> {
    for try_item in &mut code.tries {
        let old_start = try_item.start_addr;
        let old_stop = old_start + u32::from(try_item.insn_count);
        let new_start = map_pc(old_to_new, old_start, original_end, new_len)?;
        let new_stop = map_pc(old_to_new, old_stop, original_end, new_len)?;
        if new_stop < new_start {
            return Err(DexError::Mutation(
                "try range inverted after rewrite".into(),
            ));
        }
        let count = new_stop - new_start;
        if count > u32::from(u16::MAX) {
            return Err(DexError::Mutation("try insn_count overflow".into()));
        }
        try_item.start_addr = new_start;
        try_item.insn_count = count as u16;
    }
    for handler in &mut code.handlers {
        for (_, addr) in &mut handler.typed {
            *addr = map_pc(old_to_new, *addr, original_end, new_len)?;
        }
        if let Some(addr) = &mut handler.catch_all {
            *addr = map_pc(old_to_new, *addr, original_end, new_len)?;
        }
    }
    Ok(())
}

fn remap_debug_pcs(
    debug: &mut DebugInfo,
    old_to_new: &BTreeMap<u32, u32>,
    original_end: u32,
    new_end: u32,
) -> Result<()> {
    let mut old_pc = 0u32;
    // The debug state machine always starts at address 0, even when a prologue moved the code.
    let mut new_pc = 0u32;
    let mut rebuilt = Vec::new();
    for op in &debug.ops {
        match op {
            DebugOp::AdvancePc(delta) => {
                old_pc = old_pc.saturating_add(*delta);
                let mapped = map_pc(old_to_new, old_pc, original_end, new_end)?;
                emit_advance_pc(&mut rebuilt, mapped.saturating_sub(new_pc));
                new_pc = mapped;
            }
            DebugOp::Special { opcode } if *opcode >= DBG_FIRST_SPECIAL => {
                let adjusted = i32::from(*opcode - DBG_FIRST_SPECIAL);
                let pc_delta = (adjusted / DBG_LINE_RANGE) as u32;
                let line_delta = (adjusted % DBG_LINE_RANGE) + DBG_LINE_BASE;
                old_pc = old_pc.saturating_add(pc_delta);
                let mapped = if old_pc == original_end {
                    new_end
                } else {
                    map_pc(old_to_new, old_pc, original_end, new_end).unwrap_or(new_pc)
                };
                emit_position(&mut rebuilt, mapped.saturating_sub(new_pc), line_delta);
                new_pc = mapped;
            }
            other => rebuilt.push(other.clone()),
        }
    }
    debug.ops = rebuilt;
    Ok(())
}

fn emit_advance_pc(ops: &mut Vec<DebugOp>, delta: u32) {
    if delta != 0 {
        ops.push(DebugOp::AdvancePc(delta));
    }
}

/// Move the address and the line and add a row to the line table. Only special opcodes add rows;
/// one is enough when both deltas are small.
fn emit_position(ops: &mut Vec<DebugOp>, pc_delta: u32, line_delta: i32) {
    let line_step = line_delta - DBG_LINE_BASE;
    if (0..DBG_LINE_RANGE).contains(&line_step) {
        let adjusted = u64::from(pc_delta) * DBG_LINE_RANGE as u64 + line_step as u64;
        if let Ok(opcode) = u8::try_from(adjusted + u64::from(DBG_FIRST_SPECIAL)) {
            ops.push(DebugOp::Special { opcode });
            return;
        }
    }
    emit_advance_pc(ops, pc_delta);
    if line_delta != 0 {
        ops.push(DebugOp::AdvanceLine(line_delta));
    }
    ops.push(DebugOp::Special {
        opcode: DBG_EMIT_POSITION,
    });
}

/// Line table where the line of every instruction is its own address.
///
/// For minSdk 26+ R8 drops `debug_info`: ART then reports the address as the line and
/// `mapping.txt` translates it. Rewriting moves the addresses, so a method without debug info
/// needs this table *before* the rewrite to keep reporting the ones R8 wrote in the mapping.
pub fn pc_line_table(code: &CodeItem, parameter_count: usize) -> Result<DebugInfo> {
    let mut ops = Vec::new();
    let mut last = 0;
    for insn in walk_instructions(&code.insns)? {
        let delta = insn.pc - last;
        emit_position(&mut ops, delta, delta as i32);
        last = insn.pc;
    }
    Ok(DebugInfo {
        line_start: 0,
        parameter_names: vec![None; parameter_count],
        ops,
    })
}

fn write_goto_offset(insns: &mut [u16], pc: usize, off: i32) -> Result<()> {
    if pc >= insns.len() {
        return Err(DexError::Mutation(format!("goto pc {pc} out of range")));
    }
    let opcode = (insns[pc] & 0xff) as u8;
    match opcode {
        0x28 => {
            if !(i32::from(i8::MIN)..=i32::from(i8::MAX)).contains(&off) || off == 0 {
                return Err(DexError::Mutation(format!(
                    "goto offset {off} does not fit in i8"
                )));
            }
            insns[pc] = ((off as i8 as u8 as u16) << 8) | 0x28;
            Ok(())
        }
        0x29 => {
            if !(i32::from(i16::MIN)..=i32::from(i16::MAX)).contains(&off) {
                return Err(DexError::Mutation(format!(
                    "goto/16 offset {off} does not fit in i16"
                )));
            }
            insns[pc + 1] = off as u16;
            Ok(())
        }
        0x2a => {
            write_i32(insns, pc + 1, off);
            Ok(())
        }
        _ => Err(DexError::Mutation(format!(
            "expected goto at {pc}, found opcode {opcode:#04x}"
        ))),
    }
}

fn read_i32(insns: &[u16], pc: usize) -> i32 {
    let lo = u32::from(insns[pc]);
    let hi = u32::from(insns[pc + 1]);
    (lo | (hi << 16)) as i32
}

fn write_i32(insns: &mut [u16], pc: usize, value: i32) {
    let v = value as u32;
    insns[pc] = (v & 0xffff) as u16;
    insns[pc + 1] = (v >> 16) as u16;
}

/// Grow the frame by one register without disturbing the existing register numbers.
///
/// Dalvik passes arguments in the *last* `ins_size` registers, so a bigger frame moves every
/// parameter up by one. The returned prologue moves them back to the registers the method body
/// uses, which leaves the new last register free as scratch. `parameters` is the shorty of the
/// arguments (`L` for `this`), without the return type.
///
/// Returns `None`, leaving `code` untouched, when the scratch register would not fit in 8 bits.
pub fn add_scratch_register(
    code: &mut CodeItem,
    parameters: &str,
) -> Result<Option<(u16, Vec<u16>)>> {
    let scratch = code.registers_size;
    if scratch > 255 {
        return Ok(None);
    }
    let width: u16 = parameters
        .chars()
        .map(|kind| if matches!(kind, 'J' | 'D') { 2 } else { 1 })
        .sum();
    if width != code.ins_size || width > code.registers_size {
        return Err(DexError::Mutation(format!(
            "parameters {parameters:?} take {width} registers but ins_size is {}",
            code.ins_size
        )));
    }
    let mut prologue = Vec::new();
    let mut register = code.registers_size - code.ins_size;
    for kind in parameters.chars() {
        let (opcode, size) = match kind {
            'L' => (0x08, 1),       // move-object/from16
            'J' | 'D' => (0x05, 2), // move-wide/from16
            _ => (0x02, 1),         // move/from16
        };
        prologue.extend([opcode | (register << 8), register + 1]);
        register += size;
    }
    code.registers_size += 1;
    Ok(Some((scratch, prologue)))
}

/// Allocate `count` scratch registers in one prologue so parameters move once.
pub fn add_scratch_registers(
    code: &mut CodeItem,
    parameters: &str,
    count: u16,
) -> Result<Option<(u16, Vec<u16>)>> {
    if count == 0 {
        return Ok(Some((code.registers_size, Vec::new())));
    }
    let first = code.registers_size;
    if first.saturating_add(count - 1) > 255 {
        return Ok(None);
    }
    let width: u16 = parameters
        .chars()
        .map(|kind| if matches!(kind, 'J' | 'D') { 2 } else { 1 })
        .sum();
    if width != code.ins_size || width > code.registers_size {
        return Err(DexError::Mutation(format!(
            "parameters {parameters:?} take {width} registers but ins_size is {}",
            code.ins_size
        )));
    }
    let mut prologue = Vec::new();
    let mut register = code.registers_size - code.ins_size;
    for kind in parameters.chars() {
        let (opcode, size) = match kind {
            'L' => (0x08, 1),
            'J' | 'D' => (0x05, 2),
            _ => (0x02, 1),
        };
        prologue.extend([opcode | (register << 8), register + count]);
        register += size;
    }
    code.registers_size += count;
    Ok(Some((first, prologue)))
}

/// Encode a constant integer load into `dest`.
pub fn encode_const(dest: u16, value: i32) -> Result<Vec<u16>> {
    if dest > 255 {
        return Err(DexError::Mutation(format!(
            "register v{dest} exceeds 8-bit encoding"
        )));
    }
    if dest <= 15 && (-8..=7).contains(&value) {
        let nibble = (value as u8) & 0x0f;
        return Ok(vec![0x12 | (u16::from(nibble) << 12) | (dest << 8)]);
    }
    if (-32768..=32767).contains(&value) {
        return Ok(vec![0x13 | (dest << 8), value as u16]);
    }
    Ok(vec![
        0x14 | (dest << 8),
        (value as u32 & 0xffff) as u16,
        ((value as u32) >> 16) as u16,
    ])
}

/// Encode `invoke-static` / `invoke-static/range` of a single register argument.
pub fn encode_invoke_static(method_idx: u16, arg: u16) -> Result<Vec<u16>> {
    if arg <= 15 {
        Ok(vec![0x1071, method_idx, arg])
    } else if arg <= 255 {
        Ok(vec![0x0177, method_idx, arg])
    } else {
        Err(DexError::Mutation(format!(
            "invoke argument register v{arg} exceeds 8-bit encoding"
        )))
    }
}

/// Encode `invoke-static` of two register arguments.
///
/// Format 35c needs both registers in `v0`–`v15`. Otherwise the arguments must
/// sit in consecutive registers so `invoke-static/range` can address them.
pub fn encode_invoke_static_2(method_idx: u16, arg0: u16, arg1: u16) -> Result<Vec<u16>> {
    if arg0 <= 15 && arg1 <= 15 {
        Ok(vec![0x2071, method_idx, arg0 | (arg1 << 4)])
    } else if arg0 <= 255 && arg1 == arg0 + 1 {
        Ok(vec![0x0277, method_idx, arg0])
    } else {
        Err(DexError::Mutation(format!(
            "invoke-static/2 needs v0-v15 or consecutive registers, got v{arg0}, v{arg1}"
        )))
    }
}

/// Encode `move-result-object vAA`.
pub fn encode_move_result_object(dest: u16) -> Result<Vec<u16>> {
    if dest > 255 {
        return Err(DexError::Mutation(format!(
            "register v{dest} exceeds 8-bit encoding"
        )));
    }
    Ok(vec![0x0c | (dest << 8)])
}

/// Destination register of `const-string` / `const-string/jumbo`.
pub fn const_string_dest(insns: &[u16], pc: usize) -> u16 {
    insns[pc] >> 8
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{CatchHandler, TryItem};

    #[test]
    fn replace_const_string_adjusts_if_and_goto() {
        // pc0 const-string (2)
        // pc2 if-eqz +4 -> pc6
        // pc4 goto +2 -> pc6
        // pc5 const/4
        // pc6 return-void
        let mut code = CodeItem {
            registers_size: 1,
            ins_size: 0,
            outs_size: 0,
            debug_info: None,
            insns: vec![0x001a, 0x0000, 0x0038, 0x0004, 0x0228, 0x1012, 0x000e],
            tries: vec![],
            handlers: vec![],
        };
        let mut repl = BTreeMap::new();
        repl.insert(0, vec![0x1012, 0x1071, 0x0000, 0x0000, 0x000c]);
        replace_instructions(&mut code, &repl).unwrap();
        walk_instructions(&code.insns).unwrap();
        let decoded = walk_instructions(&code.insns).unwrap();
        let if_insn = decoded.iter().find(|i| i.opcode == 0x38).unwrap();
        let off = code.insns[if_insn.pc as usize + 1] as i16 as i32;
        let target = if_insn.pc as i32 + off;
        let ret = decoded.iter().rev().find(|i| i.opcode == 0x0e).unwrap();
        assert_eq!(target, ret.pc as i32);
        let goto = decoded.iter().find(|i| i.opcode == 0x28).unwrap();
        let goff = i32::from((code.insns[goto.pc as usize] >> 8) as i8);
        assert_eq!(goto.pc as i32 + goff, ret.pc as i32);
    }

    #[test]
    fn promoted_goto_keeps_its_target_when_promotion_takes_several_rounds() {
        // goto over 120 units of const-string: replacing them pushes the target out of i8 range.
        let mut insns = vec![0x7928];
        for _ in 0..60 {
            insns.extend([0x001a, 0x0000]);
        }
        insns.push(0x000e);
        let mut code = CodeItem {
            registers_size: 1,
            ins_size: 0,
            outs_size: 1,
            debug_info: None,
            insns,
            tries: vec![],
            handlers: vec![],
        };
        let repl = (0..60)
            .map(|i| (1 + i * 2, vec![0x0013, 0x0100, 0x1071, 0, 0, 0x000c]))
            .collect();
        replace_instructions(&mut code, &repl).unwrap();
        assert_eq!(code.insns[0], 0x0029);
        assert_eq!(code.insns[code.insns[1] as usize], 0x000e);
        assert_eq!(usize::from(code.insns[1]), code.insns.len() - 1);
    }

    #[test]
    fn scratch_register_restores_parameters_and_keeps_loops_out_of_the_prologue() {
        // Instance method (int, long): v0 local, v1 this, v2 int, v3/v4 long.
        let mut code = CodeItem {
            registers_size: 5,
            ins_size: 4,
            outs_size: 0,
            debug_info: None,
            // pc0 const-string v0; pc2 goto -2 -> pc0
            insns: vec![0x001a, 0x0000, 0xfe28],
            tries: vec![],
            handlers: vec![],
        };
        let (scratch, prologue) = add_scratch_register(&mut code, "LIJ").unwrap().unwrap();
        assert_eq!(scratch, 5);
        assert_eq!(code.registers_size, 6);
        assert_eq!(prologue, vec![0x0108, 2, 0x0202, 3, 0x0305, 4]);
        replace_instructions_with_prologue(&mut code, &BTreeMap::new(), &prologue).unwrap();
        assert_eq!(code.insns[..6], prologue);
        assert_eq!(code.insns[8], 0xfe28);
    }

    #[test]
    fn scratch_register_is_refused_when_it_does_not_fit() {
        let mut code = CodeItem {
            registers_size: 256,
            ins_size: 0,
            outs_size: 0,
            debug_info: None,
            insns: vec![0x000e],
            tries: vec![],
            handlers: vec![],
        };
        assert_eq!(add_scratch_register(&mut code, "").unwrap(), None);
        assert_eq!(code.registers_size, 256);
    }

    #[test]
    fn debug_positions_survive_a_rewrite() {
        let mut debug = DebugInfo {
            line_start: 10,
            parameter_names: vec![],
            // line 10 at pc0, then line 11 at pc2.
            ops: vec![
                DebugOp::Special { opcode: 0x0e },
                DebugOp::Special {
                    opcode: 0x0a + 2 * 15 + 5,
                },
            ],
        };
        let map = BTreeMap::from([(0, 4), (2, 9)]);
        remap_debug_pcs(&mut debug, &map, 3, 10).unwrap();
        assert_eq!(
            debug.ops,
            vec![
                DebugOp::Special {
                    opcode: 0x0a + 4 * 15 + 4,
                },
                DebugOp::Special {
                    opcode: 0x0a + 5 * 15 + 5,
                },
            ]
        );
    }

    /// Runs the debug state machine and returns the (address, line) rows.
    fn rows(debug: &DebugInfo) -> Vec<(u32, i32)> {
        let (mut pc, mut line) = (0, debug.line_start as i32);
        let mut rows = Vec::new();
        for op in &debug.ops {
            match op {
                DebugOp::AdvancePc(delta) => pc += delta,
                DebugOp::AdvanceLine(delta) => line += delta,
                DebugOp::Special { opcode } => {
                    let adjusted = i32::from(opcode - DBG_FIRST_SPECIAL);
                    pc += (adjusted / DBG_LINE_RANGE) as u32;
                    line += adjusted % DBG_LINE_RANGE + DBG_LINE_BASE;
                    rows.push((pc, line));
                }
                _ => {}
            }
        }
        rows
    }

    #[test]
    fn pc_line_table_reports_the_original_addresses_after_a_rewrite() {
        let mut insns = vec![0x001a, 0x0000];
        insns.extend([0x0018, 1, 2, 3, 4]); // const-wide, 5 units
        insns.push(0x000e);
        let mut code = CodeItem {
            registers_size: 2,
            ins_size: 0,
            outs_size: 1,
            debug_info: None,
            insns,
            tries: vec![],
            handlers: vec![],
        };
        code.debug_info = Some(pc_line_table(&code, 0).unwrap());
        assert_eq!(
            rows(code.debug_info.as_ref().unwrap()),
            [(0, 0), (2, 2), (7, 7)]
        );
        let repl = BTreeMap::from([(0, vec![0x0013, 0x0100, 0x1071, 0, 0, 0x000c])]);
        replace_instructions_with_prologue(&mut code, &repl, &[0; 40]).unwrap();
        assert_eq!(
            rows(code.debug_info.as_ref().unwrap()),
            [(40, 0), (46, 2), (51, 7)]
        );
    }

    #[test]
    fn replace_updates_try_and_handler() {
        let mut code = CodeItem {
            registers_size: 2,
            ins_size: 0,
            outs_size: 0,
            debug_info: None,
            insns: vec![0x001a, 0, 0x011a, 0, 0x000e, 0x000e],
            tries: vec![TryItem {
                start_addr: 0,
                insn_count: 4,
                handler_idx: 0,
            }],
            handlers: vec![CatchHandler {
                typed: vec![(0, 5)],
                catch_all: None,
            }],
        };
        let mut repl = BTreeMap::new();
        repl.insert(0, vec![0x1012, 0x1071, 0, 0, 0x000c]);
        replace_instructions(&mut code, &repl).unwrap();
        assert_eq!(code.tries[0].start_addr, 0);
        assert!(code.tries[0].insn_count > 4);
        assert!(code.handlers[0].typed[0].1 > 5);
        walk_instructions(&code.insns).unwrap();
    }

    #[test]
    fn packed_switch_targets_follow_inserted_units() {
        // pc0 const-string
        // pc2 packed-switch v0 +6 -> payload at pc 8
        // pc5 const/4 v0,1
        // pc6 return v0
        // pc7 nop? layout:
        // We'll build explicitly.
        let mut insns = vec![
            0x001a,
            0x0000, // pc0 const-string
            0x002b,
            0x0006,
            0x0000, // pc2 packed-switch +6 -> pc8
            0x1012, // pc5
            0x000f, // pc6 return
            0x0000, // pc7 padding
            PACKED_SWITCH_IDENT,
            1,
            0,
            0, // first key 0
            3,
            0, // target relative to switch: 2+3=5
        ];
        let mut code = CodeItem {
            registers_size: 1,
            ins_size: 0,
            outs_size: 0,
            debug_info: None,
            insns: insns.clone(),
            tries: vec![],
            handlers: vec![],
        };
        let mut repl = BTreeMap::new();
        repl.insert(0, vec![0x1012, 0x1071, 0, 0, 0x000c]);
        replace_instructions(&mut code, &repl).unwrap();
        walk_instructions(&code.insns).unwrap();
        let decoded = walk_instructions(&code.insns).unwrap();
        let sw = decoded.iter().find(|i| i.opcode == 0x2b).unwrap();
        let payload_rel = read_i32(&code.insns, sw.pc as usize + 1);
        let payload = (sw.pc as i32 + payload_rel) as usize;
        assert_eq!(code.insns[payload], PACKED_SWITCH_IDENT);
        let target_rel = read_i32(&code.insns, payload + 4);
        let target = sw.pc as i32 + target_rel;
        let case = decoded.iter().rev().find(|i| i.opcode == 0x12).unwrap();
        assert_eq!(target, case.pc as i32);
        let _ = &mut insns;
    }
}
