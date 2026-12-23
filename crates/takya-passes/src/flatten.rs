//! Conservative, opt-in control-flow flattening.
//!
//! Only methods annotated with `@TakyaFlatten` or listed in
//! `controlFlowFlattening.methods` are rewritten. Methods with `try`/`catch`,
//! switch/fill-array payloads, or a frame that cannot spare a state register
//! are left unchanged and reported.

use std::collections::{BTreeMap, BTreeSet};

use takya_dex::{
    CodeItem, EncodedMethod, InsnFormat, add_scratch_register, encode_const, opcode_info,
    walk_instructions,
};
use takya_mapping::descriptor_to_dotted;

use crate::error::{PassError, Result};
use crate::pass::{Pass, PassContext, PassReport};
use crate::vault::FLATTEN_DESC;

const ACC_STATIC: u32 = 0x0008;
const ACC_CONSTRUCTOR: u32 = 0x1_0000;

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
                if method.access_flags & ACC_CONSTRUCTOR != 0 {
                    continue;
                }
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
                        ctx.report.warn(
                            "control_flow_flatten",
                            format!("{original}.{method_name}: skipped ({reason})"),
                            Some(original.clone()),
                            Some(method_name),
                        );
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

enum FlattenOutcome {
    Changed,
    Skipped(&'static str),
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
    if !code.tries.is_empty() {
        return Ok(FlattenOutcome::Skipped("try/catch preserved"));
    }
    if code.registers_size >= 255 {
        return Ok(FlattenOutcome::Skipped("registers_size near 255"));
    }
    let decoded = walk_instructions(&code.insns)?;
    if decoded
        .iter()
        .any(|insn| matches!(insn.opcode, 0x26 | 0x2b | 0x2c))
    {
        return Ok(FlattenOutcome::Skipped("switch or fill-array payload"));
    }
    if decoded.len() < 2 {
        return Ok(FlattenOutcome::Skipped("method too small"));
    }
    if split_blocks(code)?.len() < 2 {
        return Ok(FlattenOutcome::Skipped("single basic block"));
    }

    let parameters = parameter_shorty(ctx, class_i, direct, method_i)
        .ok_or_else(|| PassError::Message("method prototype is missing".into()))?;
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
    let (state, prologue) = add_scratch_register(code, &parameters)?.ok_or_else(|| {
        PassError::Message(format!(
            "{class_name}.{method_name}: no scratch register for flatten dispatcher"
        ))
    })?;
    let _ = is_static;

    let blocks = split_blocks(code)?;
    let rewritten = emit_flattened(code, &blocks, state, &prologue)?;
    code.insns = rewritten;
    walk_instructions(&code.insns)?;
    Ok(FlattenOutcome::Changed)
}

struct Block {
    start: u32,
    insns: Vec<(u32, Vec<u16>, u8)>,
}

fn split_blocks(code: &CodeItem) -> Result<Vec<Block>> {
    let decoded = walk_instructions(&code.insns)?;
    let mut leaders = BTreeSet::new();
    leaders.insert(0);
    for insn in &decoded {
        if let Some(target) = branch_target(&code.insns, insn.pc, insn.opcode, insn.width) {
            leaders.insert(target);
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

fn emit_flattened(
    code: &CodeItem,
    blocks: &[Block],
    state: u16,
    prologue: &[u16],
) -> Result<Vec<u16>> {
    let mut pc_to_block = BTreeMap::new();
    for (i, block) in blocks.iter().enumerate() {
        pc_to_block.insert(block.start, i as i32);
    }
    let mut out = Vec::new();
    out.extend_from_slice(prologue);
    out.extend(encode_const(state, 0)?);
    let dispatcher_pc = out.len();
    // packed-switch vState, +offset (patched later)
    if state > 255 {
        return Err(PassError::Message(
            "flatten state register exceeds 8 bits".into(),
        ));
    }
    out.push(0x002b | (state << 8));
    out.push(0);
    out.push(0);
    // default: return-void (should be unreachable)
    let default_pc = out.len();
    out.push(0x000e);

    let mut block_pcs = Vec::new();
    for block in blocks {
        block_pcs.push(out.len() as i32);
        emit_block(
            &mut out,
            code,
            block,
            blocks,
            &pc_to_block,
            state,
            dispatcher_pc,
        )?;
    }

    // payload must be 4-byte aligned (even code units? packed-switch payload is  ident at even? )
    // Dalvik payloads are aligned to 4 bytes = 2 code units.
    if out.len() % 2 == 1 {
        out.push(0x0000);
    }
    let payload_pc = out.len();
    let rel = payload_pc as i32 - dispatcher_pc as i32;
    out[dispatcher_pc + 1] = (rel as u32 & 0xffff) as u16;
    out[dispatcher_pc + 2] = ((rel as u32) >> 16) as u16;
    out.push(0x0100);
    out.push(blocks.len() as u16);
    out.push(0); // first_key = 0
    out.push(0);
    for pc in &block_pcs {
        let target_rel = *pc - dispatcher_pc as i32;
        out.push((target_rel as u32 & 0xffff) as u16);
        out.push(((target_rel as u32) >> 16) as u16);
    }
    let _ = default_pc;
    Ok(out)
}

fn emit_block(
    out: &mut Vec<u16>,
    code: &CodeItem,
    block: &Block,
    blocks: &[Block],
    pc_to_block: &BTreeMap<u32, i32>,
    state: u16,
    dispatcher_pc: usize,
) -> Result<()> {
    let last = block.insns.len().saturating_sub(1);
    for (i, (pc, units, opcode)) in block.insns.iter().enumerate() {
        if i == last && is_goto(*opcode) {
            let target = branch_target(&code.insns, *pc, *opcode, units.len() as u8)
                .ok_or_else(|| PassError::Message("flatten: goto without target".into()))?;
            let next_state = *pc_to_block.get(&target).ok_or_else(|| {
                PassError::Message(format!("flatten: goto target {target} is not a leader"))
            })?;
            emit_dispatch(out, state, next_state, dispatcher_pc)?;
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
            // keep the if, but retarget to local stubs
            let if_pc = out.len();
            out.extend_from_slice(units);
            // Not-taken path must skip the taken stub.
            let skip_pc = out.len();
            out.push(0x0029);
            out.push(0);
            let taken_stub = out.len();
            emit_dispatch(out, state, taken, dispatcher_pc)?;
            let fall_stub = out.len();
            emit_dispatch(out, state, fallthrough, dispatcher_pc)?;
            let taken_rel = taken_stub as i32 - if_pc as i32;
            let fall_rel = fall_stub as i32 - skip_pc as i32;
            if !(-32768..=32767).contains(&taken_rel) || !(-32768..=32767).contains(&fall_rel) {
                return Err(PassError::Message("flatten: if offset overflow".into()));
            }
            out[if_pc + 1] = taken_rel as u16;
            out[skip_pc + 1] = fall_rel as u16;
            continue;
        }
        out.extend_from_slice(units);
        if i == last && !is_terminator(*opcode) {
            let next_pc = *pc + units.len() as u32;
            if let Some(next_state) = pc_to_block.get(&next_pc) {
                emit_dispatch(out, state, *next_state, dispatcher_pc)?;
            }
        }
    }
    let _ = blocks;
    Ok(())
}

fn emit_dispatch(out: &mut Vec<u16>, state: u16, next: i32, dispatcher_pc: usize) -> Result<()> {
    out.extend(encode_const(state, next)?);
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

fn is_goto(opcode: u8) -> bool {
    matches!(opcode, 0x28..=0x2a)
}

fn is_if(opcode: u8) -> bool {
    matches!(opcode, 0x32..=0x3d)
}

fn is_terminator(opcode: u8) -> bool {
    is_goto(opcode) || is_if(opcode) || matches!(opcode, 0x0e..=0x11 | 0x27)
}

fn branch_target(insns: &[u16], pc: u32, opcode: u8, width: u8) -> Option<u32> {
    let info = opcode_info(opcode);
    let target = match info.format {
        InsnFormat::F10t => {
            let off = (insns[pc as usize] >> 8) as i8 as i32;
            pc as i32 + off
        }
        InsnFormat::F20t | InsnFormat::F21t => {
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
