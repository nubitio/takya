//! Conservative, opt-in control-flow flattening.
//!
//! Only methods annotated with `@TakyaFlatten` or listed in
//! `controlFlowFlattening.methods` are rewritten. Constructors, methods that
//! contain `fill-array-data`, and frames that cannot spare a state register
//! are left unchanged and reported. `try`/`catch` ranges and
//! `packed-switch` / `sparse-switch` payloads are remapped onto the flattened
//! layout so ART/D8 verification and exception/`switch` semantics stay intact.

use std::collections::{BTreeMap, BTreeSet};

use takya_dex::{
    CatchHandler, CodeItem, DecodedInsn, EncodedMethod, InsnFormat, TryItem, add_scratch_registers,
    encode_const, insn_def_use, opcode_info, payload_width, walk_instructions,
};
use takya_mapping::descriptor_to_dotted;

use crate::error::{PassError, Result};
use crate::pass::{Pass, PassContext, PassReport};
use crate::vault::FLATTEN_DESC;

const ACC_STATIC: u32 = 0x0008;
const ACC_CONSTRUCTOR: u32 = 0x1_0000;
const PACKED_SWITCH_IDENT: u16 = 0x0100;
const SPARSE_SWITCH_IDENT: u16 = 0x0200;
const FILL_ARRAY_DATA_IDENT: u16 = 0x0300;

/// Flatten annotated / listed methods with a packed-switch dispatcher.
#[derive(Debug, Default)]
pub struct ControlFlowFlattenPass;

impl Pass for ControlFlowFlattenPass {
    fn name(&self) -> &'static str {
        "control-flow-flatten"
    }

    fn run(&self, ctx: &mut PassContext<'_>) -> Result<PassReport> {
        if !ctx.config.flatten_enabled && ctx.config.flatten_methods.is_empty() {
            // Annotation-only opt-in still runs: flatten_enabled gates the pass
            // only when the caller wants a global off switch. We always scan
            // annotations; config.flatten_enabled defaults to false and empty
            // method list means "annotations only".
        }
        flatten_dex(ctx)
    }
}

fn flatten_dex(ctx: &mut PassContext<'_>) -> Result<PassReport> {
    let mut flattened = 0u64;
    let class_count = ctx.dex.classes.len();
    for class_i in 0..class_count {
        let class_desc = ctx
            .dex
            .type_descriptor(ctx.dex.classes[class_i].class_idx)
            .unwrap_or_default();
        if class_desc.starts_with("Lio/nubit/takya/runtime/") {
            continue;
        }
        let class_flatten = class_has_flatten(ctx.dex, class_i);
        let original = resolve_class(ctx, &class_desc);
        let Some(data) = ctx.dex.classes[class_i].class_data.clone() else {
            continue;
        };
        for (direct, methods) in [(true, data.direct_methods), (false, data.virtual_methods)] {
            for (method_i, method) in methods.into_iter().enumerate() {
                let Some(code) = method.code.as_ref() else {
                    continue;
                };
                let method_name = method_name(ctx.dex, method.method_idx);
                let selected = class_flatten
                    || method_has_flatten(ctx.dex, class_i, method.method_idx)
                    || method_listed(ctx, &original, &method_name);
                if !selected {
                    continue;
                }
                if method.access_flags & ACC_CONSTRUCTOR != 0
                    || method_name == "<init>"
                    || method_name == "<clinit>"
                {
                    skip(ctx, &original, &method_name, "constructor preserved");
                    continue;
                }
                match flatten_method(
                    code,
                    method.access_flags & ACC_STATIC != 0,
                    ctx,
                    class_i,
                    direct,
                    method_i,
                    &original,
                    &method_name,
                )? {
                    FlattenOutcome::Changed => flattened += 1,
                    FlattenOutcome::Skipped(reason) => {
                        skip(ctx, &original, &method_name, &reason);
                    }
                }
            }
        }
    }
    if flattened > 0 {
        ctx.report
            .notes
            .push(format!("{}: flattened {flattened} method(s)", ctx.dex_name));
        ctx.report.methods_flattened += flattened;
    }
    Ok(PassReport {
        name: "control-flow-flatten".into(),
        changed: flattened > 0,
        encrypted: flattened,
        excluded: 0,
    })
}

fn skip(ctx: &mut PassContext<'_>, class_name: &str, method_name: &str, reason: &str) {
    ctx.report.warn(
        "control_flow_flatten",
        format!("{class_name}.{method_name}: skipped ({reason})"),
        Some(class_name.to_string()),
        Some(method_name.to_string()),
    );
}

enum FlattenOutcome {
    Changed,
    Skipped(String),
}

#[allow(clippy::too_many_arguments)]
fn flatten_method(
    code: &CodeItem,
    is_static: bool,
    ctx: &mut PassContext<'_>,
    class_i: usize,
    direct: bool,
    method_i: usize,
    class_name: &str,
    method_name: &str,
) -> Result<FlattenOutcome> {
    if code.registers_size >= 254 {
        return Ok(FlattenOutcome::Skipped("registers_size near 255".into()));
    }
    let decoded = walk_instructions(&code.insns)?;
    if decoded.iter().any(|insn| insn.opcode == 0x26) {
        return Ok(FlattenOutcome::Skipped("fill-array-data payload".into()));
    }
    if decoded.iter().any(|insn| {
        matches!(insn.opcode, 0x2b | 0x2c)
            && switch_payload(&code.insns, insn.pc, insn.opcode).is_none()
    }) {
        return Ok(FlattenOutcome::Skipped("malformed switch payload".into()));
    }
    if decoded.len() < 2 {
        return Ok(FlattenOutcome::Skipped("method too small".into()));
    }
    if split_blocks(code)?.len() < 2 {
        return Ok(FlattenOutcome::Skipped("single basic block".into()));
    }

    // Liveness safety gate. Flattening routes every block through one
    // dispatcher, so the ART verifier meets register types across all incoming
    // edges at each block entry. A register read in a block but defined in a
    // different block becomes `Undefined` on that merge and ART rejects the
    // method. We only flatten when the sole registers live across a block
    // boundary are method parameters that are never reassigned (their type is
    // fixed by the prologue on every path); every other value must be produced
    // inside the block that reads it. Run on the original frame, before the
    // scratch registers below change registers_size.
    let gate_blocks = split_blocks(code)?;
    if let Some(reason) = cross_block_liveness_reason(code, &gate_blocks)? {
        return Ok(FlattenOutcome::Skipped(reason));
    }

    let parameters = parameter_shorty(ctx, class_i, direct, method_i)
        .ok_or_else(|| PassError::Message("method prototype is missing".into()))?;
    let returns_void = method_returns_void(ctx, class_i, direct, method_i);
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
    let original_registers = code.registers_size;
    let Some((state, prologue)) = add_scratch_registers(code, &parameters, 2)? else {
        return Ok(FlattenOutcome::Skipped("no scratch register".into()));
    };
    let tmp = state + 1;
    let _ = is_static;

    let blocks = split_blocks(code)?;
    let plan = FlattenPlan::derive(ctx.vault.master(), class_name, method_name, blocks.len());
    match emit_flattened(code, &blocks, state, tmp, &prologue, &plan, returns_void) {
        Ok(rewritten) => {
            code.insns = rewritten.insns;
            code.tries = rewritten.tries;
            code.handlers = rewritten.handlers;
            // Flattening relocates every instruction; stale debug PCs would
            // desynchronise the ART/D8 verifier.
            code.debug_info = None;
            if !code.tries.is_empty() && code.insns.len() % 2 == 1 {
                code.insns.push(0x0000);
            }
            walk_instructions(&code.insns)?;
            Ok(FlattenOutcome::Changed)
        }
        Err(err) => {
            // Leave the original method untouched when remapping cannot be
            // proven safe (offset overflow, unmapped handler, …).
            code.registers_size = original_registers;
            let _ = (class_name, method_name);
            Ok(FlattenOutcome::Skipped(err.to_string()))
        }
    }
}

struct Block {
    start: u32,
    insns: Vec<(u32, Vec<u16>, u8)>,
}

struct FlattenedCode {
    insns: Vec<u16>,
    tries: Vec<TryItem>,
    handlers: Vec<CatchHandler>,
}

struct InsnSpan {
    old_pc: u32,
    new_start: u32,
    new_end: u32,
}

/// Addresses where a basic block starts: the entry, every branch and switch target, the
/// instruction after a terminator, the edges of every `try` range and every catch handler.
pub(crate) fn block_leaders(code: &CodeItem, decoded: &[DecodedInsn]) -> BTreeSet<u32> {
    let mut leaders = BTreeSet::new();
    leaders.insert(0);
    for insn in decoded {
        if let Some(target) = branch_target(&code.insns, insn.pc, insn.opcode, insn.width) {
            leaders.insert(target);
        }
        if is_switch(insn.opcode) {
            if let Some(payload) = switch_payload(&code.insns, insn.pc, insn.opcode) {
                for target in payload.targets {
                    if target >= 0 {
                        leaders.insert(target as u32);
                    }
                }
            }
            let next = insn.pc + u32::from(insn.width);
            if (next as usize) < code.insns.len() {
                leaders.insert(next);
            }
        }
        if is_terminator(insn.opcode) {
            let next = insn.pc + u32::from(insn.width);
            if (next as usize) < code.insns.len() {
                leaders.insert(next);
            }
        }
        // keep move-result with the preceding invoke
        if matches!(insn.opcode, 0x0a..=0x0c) {
            leaders.remove(&insn.pc);
        }
    }
    for try_item in &code.tries {
        leaders.insert(try_item.start_addr);
        let stop = try_item.start_addr + u32::from(try_item.insn_count);
        if (stop as usize) < code.insns.len() {
            leaders.insert(stop);
        }
    }
    for handler in &code.handlers {
        for (_, addr) in &handler.typed {
            leaders.insert(*addr);
        }
        if let Some(addr) = handler.catch_all {
            leaders.insert(addr);
        }
    }
    leaders
}

fn split_blocks(code: &CodeItem) -> Result<Vec<Block>> {
    let decoded = walk_instructions(&code.insns)?;
    let leaders = block_leaders(code, &decoded);
    let mut blocks = Vec::new();
    let mut current: Option<Block> = None;
    for insn in decoded {
        if leaders.contains(&insn.pc) {
            if let Some(block) = current.take() {
                blocks.push(block);
            }
            current = Some(Block {
                start: insn.pc,
                insns: Vec::new(),
            });
        }
        let width = insn.width as usize;
        let units = code.insns[insn.pc as usize..insn.pc as usize + width].to_vec();
        current
            .as_mut()
            .ok_or_else(|| PassError::Message("flatten: instruction before first leader".into()))?
            .insns
            .push((insn.pc, units, insn.opcode));
    }
    if let Some(block) = current {
        blocks.push(block);
    }
    Ok(blocks)
}

struct FlattenPlan {
    state_ids: Vec<i32>,
    emit_order: Vec<usize>,
    xor_key: i32,
    decoy_ids: Vec<i32>,
}

impl FlattenPlan {
    fn derive(master: &[u8; 32], class_name: &str, method_name: &str, blocks: usize) -> Self {
        let mut used = BTreeSet::new();
        let mut state_ids = Vec::with_capacity(blocks);
        for i in 0..blocks {
            let mut salt = 0u32;
            loop {
                let label = format!("flatten-state|{class_name}|{method_name}|{i}|{salt}");
                let digest = crate::seed::derive_key_bytes(master, label.as_bytes());
                let id = i32::from_le_bytes(digest[..4].try_into().unwrap());
                salt = salt.wrapping_add(1);
                if used.insert(id) {
                    state_ids.push(id);
                    break;
                }
            }
        }
        let mut emit_order: Vec<usize> = (0..blocks).collect();
        for i in (1..emit_order.len()).rev() {
            let label = format!("flatten-order|{class_name}|{method_name}|{i}");
            let digest = crate::seed::derive_key_bytes(master, label.as_bytes());
            let j = (u32::from_le_bytes(digest[..4].try_into().unwrap()) as usize) % (i + 1);
            emit_order.swap(i, j);
        }
        let xor_digest = crate::seed::derive_key_bytes(
            master,
            format!("flatten-xor|{class_name}|{method_name}").as_bytes(),
        );
        let xor_key = i32::from_le_bytes(xor_digest[..4].try_into().unwrap());
        let mut decoy_ids = Vec::new();
        for d in 0..2 {
            let mut salt = 0u32;
            loop {
                let label = format!("flatten-decoy|{class_name}|{method_name}|{d}|{salt}");
                let digest = crate::seed::derive_key_bytes(master, label.as_bytes());
                let id = i32::from_le_bytes(digest[..4].try_into().unwrap());
                salt = salt.wrapping_add(1);
                if used.insert(id) {
                    decoy_ids.push(id);
                    break;
                }
            }
        }
        Self {
            state_ids,
            emit_order,
            xor_key,
            decoy_ids,
        }
    }
}

fn emit_flattened(
    code: &CodeItem,
    blocks: &[Block],
    state: u16,
    tmp: u16,
    prologue: &[u16],
    plan: &FlattenPlan,
    returns_void: bool,
) -> Result<FlattenedCode> {
    let mut pc_to_block = BTreeMap::new();
    for (i, block) in blocks.iter().enumerate() {
        pc_to_block.insert(block.start, i as i32);
    }
    let mut out = Vec::new();
    out.extend_from_slice(prologue);
    emit_encoded_state(&mut out, state, tmp, plan.state_ids[0], plan.xor_key)?;
    let dispatcher_pc = out.len();
    if state > 255 {
        return Err(PassError::Message(
            "flatten state register exceeds 8 bits".into(),
        ));
    }
    // sparse-switch dispatcher: keys are the per-build 32-bit state ids.
    out.push(0x002c | (state << 8));
    out.push(0);
    out.push(0);
    // Fall-through of the dispatcher switch. It is unreachable (state always
    // selects a case), but ART still type-checks it: `return-void` is only
    // legal in a void method. In a value-returning method, loop back to the
    // dispatcher instead (goto -3), which carries no return-type obligation and
    // is the same one code unit, so the sparse-switch offset math is unchanged.
    if returns_void {
        out.push(0x000e); // return-void
    } else {
        out.push(0x0028 | ((0xffu16 - 2) << 8)); // goto -3 -> dispatcher
    }

    let mut block_pcs = vec![0i32; blocks.len()];
    let mut spans = Vec::new();
    let mut switches = Vec::new();
    for &block_i in &plan.emit_order {
        block_pcs[block_i] = out.len() as i32;
        emit_block(
            &mut out,
            code,
            &blocks[block_i],
            &pc_to_block,
            state,
            tmp,
            dispatcher_pc,
            plan,
            &mut spans,
            &mut switches,
        )?;
    }

    let mut decoy_pcs = Vec::new();
    for _ in &plan.decoy_ids {
        decoy_pcs.push(out.len() as i32);
        // Unreachable decoy: bounce back to the dispatcher with a nonsense state.
        emit_encoded_state(&mut out, state, tmp, plan.decoy_ids[0], plan.xor_key)?;
        let goto_pc = out.len();
        let rel = dispatcher_pc as i32 - goto_pc as i32;
        if (-32768..=32767).contains(&rel) {
            out.push(0x0029);
            out.push(rel as u16);
        } else {
            out.push(0x002a);
            out.push((rel as u32 & 0xffff) as u16);
            out.push(((rel as u32) >> 16) as u16);
        }
    }

    if out.len() % 2 == 1 {
        out.push(0x0000);
    }
    let payload_pc = out.len();
    let rel = payload_pc as i32 - dispatcher_pc as i32;
    out[dispatcher_pc + 1] = (rel as u32 & 0xffff) as u16;
    out[dispatcher_pc + 2] = ((rel as u32) >> 16) as u16;

    let mut cases: Vec<(i32, i32)> = plan
        .state_ids
        .iter()
        .enumerate()
        .map(|(i, id)| (*id, block_pcs[i]))
        .collect();
    for (id, pc) in plan.decoy_ids.iter().zip(decoy_pcs.iter()) {
        cases.push((*id, *pc));
    }
    cases.sort_by_key(|(id, _)| *id);
    out.push(SPARSE_SWITCH_IDENT);
    out.push(cases.len() as u16);
    for (id, _) in &cases {
        let v = *id as u32;
        out.push((v & 0xffff) as u16);
        out.push((v >> 16) as u16);
    }
    for (_, pc) in &cases {
        let target_rel = *pc - dispatcher_pc as i32;
        out.push((target_rel as u32 & 0xffff) as u16);
        out.push(((target_rel as u32) >> 16) as u16);
    }

    for site in &switches {
        if out.len() % 2 == 1 {
            out.push(0x0000);
        }
        let new_payload = out.len();
        let rel = new_payload as i32 - site.new_pc as i32;
        write_i32(&mut out, site.new_pc + 1, rel);
        emit_relocated_switch_payload(&mut out, code, site, &pc_to_block, &block_pcs)?;
    }

    let tries = remap_tries(code, &spans)?;
    let handlers = remap_handlers(code, &spans)?;
    Ok(FlattenedCode {
        insns: out,
        tries,
        handlers,
    })
}

struct SwitchSite {
    old_pc: u32,
    new_pc: usize,
    opcode: u8,
}

#[allow(clippy::too_many_arguments)]
fn emit_block(
    out: &mut Vec<u16>,
    code: &CodeItem,
    block: &Block,
    pc_to_block: &BTreeMap<u32, i32>,
    state: u16,
    tmp: u16,
    dispatcher_pc: usize,
    plan: &FlattenPlan,
    spans: &mut Vec<InsnSpan>,
    switches: &mut Vec<SwitchSite>,
) -> Result<()> {
    let last = block.insns.len().saturating_sub(1);
    for (i, (pc, units, opcode)) in block.insns.iter().enumerate() {
        let new_start = out.len() as u32;
        if i == last && is_goto(*opcode) {
            let target = branch_target(&code.insns, *pc, *opcode, units.len() as u8)
                .ok_or_else(|| PassError::Message("flatten: goto without target".into()))?;
            let next_state = *pc_to_block.get(&target).ok_or_else(|| {
                PassError::Message(format!("flatten: goto target {target} is not a leader"))
            })?;
            emit_dispatch(out, state, tmp, plan, next_state, dispatcher_pc)?;
            spans.push(InsnSpan {
                old_pc: *pc,
                new_start,
                new_end: out.len() as u32,
            });
            continue;
        }
        if i == last && is_if(*opcode) {
            let target = branch_target(&code.insns, *pc, *opcode, units.len() as u8)
                .ok_or_else(|| PassError::Message("flatten: if without target".into()))?;
            let taken = *pc_to_block.get(&target).ok_or_else(|| {
                PassError::Message(format!("flatten: if target {target} is not a leader"))
            })?;
            let fallthrough_pc = *pc + units.len() as u32;
            let fallthrough = *pc_to_block.get(&fallthrough_pc).unwrap_or(&taken);
            let if_pc = out.len();
            out.extend_from_slice(units);
            let skip_pc = out.len();
            out.push(0x0029);
            out.push(0);
            let taken_stub = out.len();
            emit_dispatch(out, state, tmp, plan, taken, dispatcher_pc)?;
            let fall_stub = out.len();
            emit_dispatch(out, state, tmp, plan, fallthrough, dispatcher_pc)?;
            let taken_rel = taken_stub as i32 - if_pc as i32;
            let fall_rel = fall_stub as i32 - skip_pc as i32;
            if !(-32768..=32767).contains(&taken_rel) || !(-32768..=32767).contains(&fall_rel) {
                return Err(PassError::Message("flatten: if offset overflow".into()));
            }
            out[if_pc + 1] = taken_rel as u16;
            out[skip_pc + 1] = fall_rel as u16;
            spans.push(InsnSpan {
                old_pc: *pc,
                new_start,
                new_end: out.len() as u32,
            });
            continue;
        }
        if is_switch(*opcode) {
            out.extend_from_slice(units);
            switches.push(SwitchSite {
                old_pc: *pc,
                new_pc: new_start as usize,
                opcode: *opcode,
            });
            if i == last {
                let next_pc = *pc + units.len() as u32;
                if let Some(next_state) = pc_to_block.get(&next_pc) {
                    emit_dispatch(out, state, tmp, plan, *next_state, dispatcher_pc)?;
                }
            }
            spans.push(InsnSpan {
                old_pc: *pc,
                new_start,
                new_end: out.len() as u32,
            });
            continue;
        }
        out.extend_from_slice(units);
        if i == last && !is_terminator(*opcode) {
            let next_pc = *pc + units.len() as u32;
            if let Some(next_state) = pc_to_block.get(&next_pc) {
                emit_dispatch(out, state, tmp, plan, *next_state, dispatcher_pc)?;
            }
        }
        spans.push(InsnSpan {
            old_pc: *pc,
            new_start,
            new_end: out.len() as u32,
        });
    }
    Ok(())
}

fn emit_relocated_switch_payload(
    out: &mut Vec<u16>,
    code: &CodeItem,
    site: &SwitchSite,
    pc_to_block: &BTreeMap<u32, i32>,
    block_pcs: &[i32],
) -> Result<()> {
    let payload = switch_payload(&code.insns, site.old_pc, site.opcode)
        .ok_or_else(|| PassError::Message("flatten: switch payload missing during remap".into()))?;
    let old_payload = payload.payload_pc;
    let width = payload_width(&code.insns, old_payload)?
        .ok_or_else(|| PassError::Message("flatten: switch payload width missing".into()))?;
    let mut units = code.insns[old_payload..old_payload + width].to_vec();
    let ident = units[0];
    let size = units[1] as usize;
    let targets_at = match ident {
        PACKED_SWITCH_IDENT => 4,
        SPARSE_SWITCH_IDENT => 2 + size * 2,
        _ => {
            return Err(PassError::Message(
                "flatten: unexpected switch payload ident".into(),
            ));
        }
    };
    for (i, old_target) in payload.targets.iter().enumerate() {
        if *old_target < 0 {
            return Err(PassError::Message(
                "flatten: switch target is negative".into(),
            ));
        }
        let block = *pc_to_block.get(&(*old_target as u32)).ok_or_else(|| {
            PassError::Message(format!(
                "flatten: switch target {old_target} is not a leader"
            ))
        })?;
        // Point the case at the flattened block. The dispatcher is not used
        // here so a switch remains a single relative jump, matching Dalvik.
        let new_target = *block_pcs
            .get(block as usize)
            .ok_or_else(|| PassError::Message("flatten: switch target block is missing".into()))?;
        let new_rel = new_target - site.new_pc as i32;
        write_i32_vec(&mut units, targets_at + i * 2, new_rel);
    }
    out.extend(units);
    Ok(())
}

fn emit_encoded_state(
    out: &mut Vec<u16>,
    state: u16,
    tmp: u16,
    plain: i32,
    xor_key: i32,
) -> Result<()> {
    out.extend(encode_const(tmp, xor_key)?);
    out.extend(encode_const(state, plain ^ xor_key)?);
    // xor-int vAA, vBB, vCC
    if state > 255 || tmp > 255 {
        return Err(PassError::Message(
            "flatten xor registers exceed 8 bits".into(),
        ));
    }
    out.push(0x0097 | (state << 8));
    out.push(state | (tmp << 8));
    Ok(())
}

fn emit_dispatch(
    out: &mut Vec<u16>,
    state: u16,
    tmp: u16,
    plan: &FlattenPlan,
    next_block: i32,
    dispatcher_pc: usize,
) -> Result<()> {
    let next = *plan
        .state_ids
        .get(next_block as usize)
        .ok_or_else(|| PassError::Message("flatten: next block is missing a state id".into()))?;
    emit_encoded_state(out, state, tmp, next, plan.xor_key)?;
    let goto_pc = out.len();
    let rel = dispatcher_pc as i32 - goto_pc as i32;
    if (-128..=127).contains(&rel) {
        out.push(0x0028 | (((rel as i8) as u8 as u16) << 8));
    } else if (-32768..=32767).contains(&rel) {
        out.push(0x0029);
        out.push(rel as u16);
    } else {
        out.push(0x002a);
        out.push((rel as u32 & 0xffff) as u16);
        out.push(((rel as u32) >> 16) as u16);
    }
    Ok(())
}

fn remap_tries(code: &CodeItem, spans: &[InsnSpan]) -> Result<Vec<TryItem>> {
    let mut tries = Vec::new();
    for try_item in &code.tries {
        let old_start = try_item.start_addr;
        let old_stop = old_start + u32::from(try_item.insn_count);
        let overlapping: Vec<&InsnSpan> = spans
            .iter()
            .filter(|span| span.old_pc >= old_start && span.old_pc < old_stop)
            .collect();
        if overlapping.is_empty() {
            return Err(PassError::Message(
                "flatten: try range covers no remapped instruction".into(),
            ));
        }
        // Flattening inserts dispatcher stubs between original blocks, so a
        // contiguous try becomes one try_item per overlapping remapped span
        // group that stayed contiguous in the new layout.
        let mut group_start = overlapping[0].new_start;
        let mut group_end = overlapping[0].new_end;
        for span in overlapping.iter().skip(1) {
            if span.new_start == group_end {
                group_end = span.new_end;
            } else {
                tries.push(try_item_from_range(
                    group_start,
                    group_end,
                    try_item.handler_idx,
                )?);
                group_start = span.new_start;
                group_end = span.new_end;
            }
        }
        tries.push(try_item_from_range(
            group_start,
            group_end,
            try_item.handler_idx,
        )?);
    }
    tries.sort_by_key(|item| item.start_addr);
    Ok(tries)
}

fn try_item_from_range(start: u32, stop: u32, handler_idx: u16) -> Result<TryItem> {
    if stop <= start {
        return Err(PassError::Message(
            "flatten: try range inverted after rewrite".into(),
        ));
    }
    let count = stop - start;
    if count > u32::from(u16::MAX) {
        return Err(PassError::Message(
            "flatten: try insn_count overflow".into(),
        ));
    }
    Ok(TryItem {
        start_addr: start,
        insn_count: count as u16,
        handler_idx,
    })
}

fn remap_handlers(code: &CodeItem, spans: &[InsnSpan]) -> Result<Vec<CatchHandler>> {
    let mut handlers = Vec::with_capacity(code.handlers.len());
    for handler in &code.handlers {
        let mut typed = Vec::with_capacity(handler.typed.len());
        for (ty, addr) in &handler.typed {
            typed.push((*ty, map_old_pc(spans, *addr)?));
        }
        let catch_all = match handler.catch_all {
            Some(addr) => Some(map_old_pc(spans, addr)?),
            None => None,
        };
        handlers.push(CatchHandler { typed, catch_all });
    }
    Ok(handlers)
}

fn map_old_pc(spans: &[InsnSpan], old_pc: u32) -> Result<u32> {
    spans
        .iter()
        .find(|span| span.old_pc == old_pc)
        .map(|span| span.new_start)
        .ok_or_else(|| {
            PassError::Message(format!(
                "flatten: handler or try address {old_pc} was not remapped"
            ))
        })
}

fn is_goto(opcode: u8) -> bool {
    matches!(opcode, 0x28..=0x2a)
}

fn is_if(opcode: u8) -> bool {
    matches!(opcode, 0x32..=0x3d)
}

fn is_switch(opcode: u8) -> bool {
    matches!(opcode, 0x2b | 0x2c)
}

pub(crate) fn is_terminator(opcode: u8) -> bool {
    is_goto(opcode) || is_if(opcode) || is_switch(opcode) || matches!(opcode, 0x0e..=0x11 | 0x27)
}

fn branch_target(insns: &[u16], pc: u32, opcode: u8, width: u8) -> Option<u32> {
    let info = opcode_info(opcode);
    let target = match info.format {
        InsnFormat::F10t => {
            let off = (insns[pc as usize] >> 8) as i8 as i32;
            pc as i32 + off
        }
        InsnFormat::F20t | InsnFormat::F21t | InsnFormat::F22t => {
            let off = insns[pc as usize + 1] as i16 as i32;
            pc as i32 + off
        }
        InsnFormat::F30t => {
            let lo = insns[pc as usize + 1] as u32;
            let hi = insns[pc as usize + 2] as u32;
            pc as i32 + (lo | (hi << 16)) as i32
        }
        _ => return None,
    };
    let _ = width;
    if target < 0 {
        None
    } else {
        Some(target as u32)
    }
}

struct SwitchPayload {
    payload_pc: usize,
    targets: Vec<i32>,
}

fn switch_payload(insns: &[u16], pc: u32, opcode: u8) -> Option<SwitchPayload> {
    if !is_switch(opcode) {
        return None;
    }
    let pc = pc as usize;
    if pc + 2 >= insns.len() {
        return None;
    }
    let rel = read_i32(insns, pc + 1);
    let payload_pc = pc as i32 + rel;
    if payload_pc < 0 {
        return None;
    }
    let payload_pc = payload_pc as usize;
    if payload_pc >= insns.len() {
        return None;
    }
    let ident = insns[payload_pc];
    if opcode == 0x2b && ident != PACKED_SWITCH_IDENT {
        return None;
    }
    if opcode == 0x2c && ident != SPARSE_SWITCH_IDENT {
        return None;
    }
    if ident == FILL_ARRAY_DATA_IDENT {
        return None;
    }
    let size = *insns.get(payload_pc + 1)? as usize;
    let targets_at = match ident {
        PACKED_SWITCH_IDENT => payload_pc + 4,
        SPARSE_SWITCH_IDENT => payload_pc + 2 + size * 2,
        _ => return None,
    };
    let mut targets = Vec::with_capacity(size);
    for i in 0..size {
        let at = targets_at + i * 2;
        if at + 1 >= insns.len() {
            return None;
        }
        let target_rel = read_i32(insns, at);
        targets.push(pc as i32 + target_rel);
    }
    Some(SwitchPayload {
        payload_pc,
        targets,
    })
}

fn read_i32(insns: &[u16], pc: usize) -> i32 {
    let lo = insns[pc] as u32;
    let hi = insns[pc + 1] as u32;
    (lo | (hi << 16)) as i32
}

fn write_i32(insns: &mut [u16], pc: usize, value: i32) {
    let v = value as u32;
    insns[pc] = (v & 0xffff) as u16;
    insns[pc + 1] = (v >> 16) as u16;
}

fn write_i32_vec(insns: &mut [u16], pc: usize, value: i32) {
    write_i32(insns, pc, value);
}

fn class_has_flatten(dex: &takya_dex::DexFile, class_i: usize) -> bool {
    let Some(dir) = &dex.classes[class_i].annotations else {
        return false;
    };
    dir.class_annotations.iter().any(|item| {
        dex.type_descriptor(item.annotation.type_idx)
            .is_some_and(|d| d == FLATTEN_DESC)
    })
}

fn method_has_flatten(dex: &takya_dex::DexFile, class_i: usize, method_idx: u32) -> bool {
    let Some(dir) = &dex.classes[class_i].annotations else {
        return false;
    };
    dir.methods.iter().any(|method| {
        method.method_idx == method_idx
            && method.annotations.iter().any(|item| {
                dex.type_descriptor(item.annotation.type_idx)
                    .is_some_and(|d| d == FLATTEN_DESC)
            })
    })
}

fn method_listed(ctx: &PassContext<'_>, class_name: &str, method_name: &str) -> bool {
    let dotted = format!("{class_name}.{method_name}");
    ctx.config.flatten_methods.iter().any(|pattern| {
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
    parameter_shorty_of(ctx.dex, method)
}

fn parameter_shorty_of(dex: &takya_dex::DexFile, method: &EncodedMethod) -> Option<String> {
    let id = dex.methods.get(method.method_idx as usize)?;
    let shorty = dex.string_lossy(dex.protos.get(id.proto_idx as usize)?.shorty_idx)?;
    let this = if method.access_flags & ACC_STATIC == 0 {
        "L"
    } else {
        ""
    };
    Some(format!("{this}{}", shorty.get(1..)?))
}

/// Returns `Some(reason)` when flattening `code` would not be provably safe:
/// some basic block reads a register that is neither defined earlier in that
/// same block nor a never-reassigned method parameter. Such a register's value
/// would have to cross a block boundary, which the flattened dispatcher cannot
/// preserve through the ART verifier's type merge.
fn cross_block_liveness_reason(code: &CodeItem, blocks: &[Block]) -> Result<Option<String>> {
    // Parameters occupy the last `ins_size` registers of the original frame.
    // They are the only registers defined on the dispatcher's first (prologue)
    // incoming edge, so they are the only values that may legally be live-in.
    let param_lo = code.registers_size.saturating_sub(code.ins_size);
    let param_hi = code.registers_size; // exclusive
    let is_param = |r: u16| r >= param_lo && r < param_hi;

    // A terminal block (ending in `return`/`throw`) never dispatches back, so
    // its writes never reach the dispatcher merge. A parameter written by a
    // *non-terminal* block could carry a changed type to the merge, so reading
    // it across a boundary is then unsafe. Collect those "unstable" parameters.
    let mut unstable_params: BTreeSet<u16> = BTreeSet::new();
    for block in blocks {
        let terminal = block
            .insns
            .last()
            .is_some_and(|(_, _, op)| is_return_or_throw(*op));
        if terminal {
            continue;
        }
        for (_, units, _) in &block.insns {
            for r in insn_def_use(units, 0)?.defs {
                if is_param(r) {
                    unstable_params.insert(r);
                }
            }
        }
    }

    for block in blocks {
        // Registers defined earlier in this block; a later read of one of these
        // is block-local, not carried across a boundary.
        let mut defined: BTreeSet<u16> = BTreeSet::new();
        for (_, units, _) in &block.insns {
            let du = insn_def_use(units, 0)?;
            // Uses are read before this instruction's own defs take effect.
            for r in du.uses {
                if defined.contains(&r) {
                    continue;
                }
                if !is_param(r) {
                    return Ok(Some(format!(
                        "register v{r} is live across a block boundary"
                    )));
                }
                if unstable_params.contains(&r) {
                    return Ok(Some(format!(
                        "parameter v{r} is reassigned and read across a block boundary"
                    )));
                }
            }
            for r in du.defs {
                defined.insert(r);
            }
        }
    }
    Ok(None)
}

/// `return-void` / `return` / `return-wide` / `return-object` / `throw`.
pub(crate) fn is_return_or_throw(opcode: u8) -> bool {
    matches!(opcode, 0x0e..=0x11 | 0x27)
}

/// True when the method's return type is `void` (shorty starts with `V`).
fn method_returns_void(
    ctx: &PassContext<'_>,
    class_i: usize,
    direct: bool,
    method_i: usize,
) -> bool {
    let Some(data) = ctx.dex.classes[class_i].class_data.as_ref() else {
        return false;
    };
    let method = if direct {
        data.direct_methods.get(method_i)
    } else {
        data.virtual_methods.get(method_i)
    };
    let Some(method) = method else {
        return false;
    };
    ctx.dex
        .methods
        .get(method.method_idx as usize)
        .and_then(|id| ctx.dex.protos.get(id.proto_idx as usize))
        .and_then(|proto| ctx.dex.string_lossy(proto.shorty_idx))
        .map(|shorty| shorty.starts_with('V'))
        .unwrap_or(false)
}
