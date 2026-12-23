//! Property tests: damaged files are errors, never panics, and rewriting keeps the control flow.

use std::collections::BTreeMap;

use proptest::prelude::*;
use takya_dex::{
    CatchHandler, CodeItem, DexString, TryItem, build_stage1_dex, parse_container, read_sleb128,
    read_uleb128, replace_instructions_with_prologue, string_literals, verify_container,
    walk_instructions, write_container, write_sleb128, write_uleb128,
};

const D8_CONTAINER: &[u8] = include_bytes!("fixtures/d8-container-v041.dex");

fn seeds() -> Vec<Vec<u8>> {
    let dex = parse_container(D8_CONTAINER).unwrap().remove(0);
    vec![
        build_stage1_dex().unwrap(),
        D8_CONTAINER.to_vec(),
        write_container(&[dex.clone(), dex]).unwrap(),
    ]
}

/// What the CLI does with a file, without its hash check: that one hides everything behind it.
fn exercise(bytes: &[u8]) {
    let _ = verify_container(bytes);
    let Ok(files) = parse_container(bytes) else {
        return;
    };
    for dex in &files {
        let _ = string_literals(dex);
        let _ = takya_dex::inspect_dex(dex);
    }
    let Ok(written) = write_container(&files) else {
        return;
    };
    // A file accepted once is written in a form that is accepted again.
    if let Ok(again) = parse_container(&written) {
        assert_eq!(again.len(), files.len());
    }
}

proptest! {

    #[test]
    fn damaged_files_never_panic(
        seed in 0usize..3,
        edits in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..12),
        cut in prop::option::of(any::<prop::sample::Index>()),
    ) {
        let mut bytes = seeds().swap_remove(seed);
        for (at, value) in edits {
            let at = at.index(bytes.len());
            bytes[at] = value;
        }
        if let Some(cut) = cut {
            bytes.truncate(cut.index(bytes.len()));
        }
        exercise(&bytes);
    }

    /// Sizes and offsets live in aligned words, where random bytes rarely make a plausible value.
    #[test]
    fn damaged_words_never_panic(
        seed in 0usize..3,
        edits in prop::collection::vec(
            (
                any::<prop::sample::Index>(),
                prop_oneof![0u32..64, any::<u32>(), Just(u32::MAX), 0u32..12_000],
            ),
            1..4,
        ),
        in_header in any::<bool>(),
    ) {
        let mut bytes = seeds().swap_remove(seed);
        let words = if in_header { 30 } else { bytes.len() / 4 };
        for (at, value) in edits {
            let at = at.index(words) * 4;
            bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        exercise(&bytes);
    }

    #[test]
    fn leb128_roundtrips(value in any::<u32>(), signed in any::<i32>()) {
        let mut buf = Vec::new();
        write_uleb128(&mut buf, value);
        prop_assert_eq!(read_uleb128(&buf, 0).unwrap(), (value, buf.len()));
        buf.clear();
        write_sleb128(&mut buf, signed);
        prop_assert_eq!(read_sleb128(&buf, 0).unwrap(), (signed, buf.len()));
    }

    #[test]
    fn mutf8_roundtrips(text in any::<String>()) {
        prop_assert_eq!(DexString::from_utf8(&text).to_string_lossy(), text);
    }

    #[test]
    fn rewriting_keeps_the_control_flow(
        method in method(),
        prologue in 0usize..80,
    ) {
        check_rewrite(method, prologue)?;
    }
}

/// Instructions of a synthetic method. Targets are indices into the list.
#[derive(Debug, Clone)]
enum Op {
    /// `const/4 v0, #n`: marks the position so the result can be compared.
    Plain(u8),
    ConstString,
    Goto(prop::sample::Index),
    IfEqz(prop::sample::Index),
    PackedSwitch(Vec<prop::sample::Index>),
}

#[derive(Debug, Clone)]
struct Method {
    ops: Vec<Op>,
    try_range: (prop::sample::Index, prop::sample::Index),
    handler: prop::sample::Index,
}

fn method() -> impl Strategy<Value = Method> {
    let target = any::<prop::sample::Index>;
    let op = prop_oneof![
        3 => (0u8..8).prop_map(Op::Plain),
        6 => Just(Op::ConstString),
        2 => target().prop_map(Op::Goto),
        2 => target().prop_map(Op::IfEqz),
        1 => prop::collection::vec(target(), 1..5).prop_map(Op::PackedSwitch),
    ];
    (
        prop::collection::vec(op, 2..160),
        (target(), target()),
        target(),
    )
        .prop_map(|(ops, try_range, handler)| Method {
            ops,
            try_range,
            handler,
        })
}

/// Assemble with `const_string` standing for every string load. Returns the code units and the
/// address of each instruction. Jumps use the forms that fit, as a compiler would.
fn assemble(method: &Method) -> Option<(CodeItem, Vec<u32>)> {
    let width = |op: &Op| match op {
        Op::Plain(_) => 1,
        Op::ConstString | Op::Goto(_) | Op::IfEqz(_) => 2,
        Op::PackedSwitch(_) => 3,
    };
    let mut pcs = Vec::new();
    let mut end = 0u32;
    for op in &method.ops {
        pcs.push(end);
        end += width(op);
    }
    let count = pcs.len();
    let mut insns: Vec<u16> = Vec::new();
    let mut payloads = Vec::new();
    for (i, op) in method.ops.iter().enumerate() {
        let pc = pcs[i];
        let offset = |target: &prop::sample::Index| pcs[target.index(count)] as i32 - pc as i32;
        match op {
            Op::Plain(n) => insns.push(0x0012 | u16::from(*n) << 12),
            Op::ConstString => insns.extend([0x001a, 0]),
            Op::Goto(target) => {
                // A jump to itself is only valid as goto/32; use a different instruction.
                let offset = offset(target);
                if offset == 0 {
                    return None;
                }
                match i8::try_from(offset) {
                    // goto + nop keeps the width fixed.
                    Ok(short) => insns.extend([0x0028 | u16::from(short as u8) << 8, 0]),
                    Err(_) => insns.extend([0x0029, offset as i16 as u16]),
                }
            }
            Op::IfEqz(target) => {
                let offset = offset(target);
                if offset == 0 {
                    return None;
                }
                insns.extend([0x0038, offset as i16 as u16]);
            }
            Op::PackedSwitch(targets) => {
                payloads.push((pc, targets.iter().map(offset).collect::<Vec<_>>()));
                insns.extend([0x002b, 0, 0]);
            }
        }
    }
    insns.push(0x000e);
    for (pc, targets) in payloads {
        if insns.len() % 2 == 1 {
            insns.push(0);
        }
        let rel = insns.len() as u32 - pc;
        insns[pc as usize + 1] = rel as u16;
        insns[pc as usize + 2] = (rel >> 16) as u16;
        insns.extend([0x0100, targets.len() as u16, 0, 0]);
        for target in targets {
            insns.extend([target as u32 as u16, (target as u32 >> 16) as u16]);
        }
    }
    let (a, b) = (
        pcs[method.try_range.0.index(count)],
        pcs[method.try_range.1.index(count)],
    );
    let (start, stop) = (a.min(b), a.max(b));
    let tries = if start == stop {
        vec![]
    } else {
        vec![TryItem {
            start_addr: start,
            insn_count: (stop - start) as u16,
            handler_idx: 0,
        }]
    };
    let handlers = vec![CatchHandler {
        typed: vec![],
        catch_all: Some(pcs[method.handler.index(count)]),
    }];
    let code = CodeItem {
        registers_size: 1,
        ins_size: 0,
        outs_size: 1,
        debug_info: None,
        insns,
        tries,
        handlers,
    };
    Some((code, pcs))
}

/// Every address an instruction can jump to, in order, ignoring how the jump is encoded.
fn targets(insns: &[u16], pc: usize) -> Vec<u32> {
    let word = |at: usize| (u32::from(insns[at]) | u32::from(insns[at + 1]) << 16) as i32;
    let to = |offset: i32| (pc as i32 + offset) as u32;
    match insns[pc] & 0xff {
        0x28 => vec![to(i32::from((insns[pc] >> 8) as i8))],
        0x29 => vec![to(i32::from(insns[pc + 1] as i16))],
        0x2a => vec![to(word(pc + 1))],
        0x38 => vec![to(i32::from(insns[pc + 1] as i16))],
        // Inverted `if` over a goto/32, the form used when the target got too far.
        0x39 => vec![(pc + 2) as u32 + word(pc + 3) as u32],
        0x2b => {
            let payload = to(word(pc + 1)) as usize;
            assert_eq!(insns[payload], 0x0100);
            assert_eq!(payload % 2, 0);
            (0..usize::from(insns[payload + 1]))
                .map(|i| to(word(payload + 4 + i * 2)))
                .collect()
        }
        _ => vec![],
    }
}

fn check_rewrite(method: Method, prologue: usize) -> Result<(), TestCaseError> {
    let Some((original, pcs)) = assemble(&method) else {
        return Ok(());
    };
    let replacement = vec![0x0013, 0x0100, 0x1071, 0, 0, 0x000c];
    let replacements: BTreeMap<_, _> = walk_instructions(&original.insns)
        .unwrap()
        .iter()
        .filter(|insn| insn.opcode == 0x1a)
        .map(|insn| (insn.pc, replacement.clone()))
        .collect();
    let mut code = original.clone();
    let prologue = vec![0u16; prologue];
    replace_instructions_with_prologue(&mut code, &replacements, &prologue).unwrap();

    // Where each original instruction went, recomputed from the emitted code alone.
    let mut moved = BTreeMap::new();
    let mut at = prologue.len();
    for (op, &pc) in method.ops.iter().zip(&pcs) {
        moved.insert(pc, at as u32);
        at += match op {
            Op::ConstString => {
                prop_assert_eq!(&code.insns[at..at + 6], &replacement[..]);
                6
            }
            Op::Plain(n) => {
                prop_assert_eq!(code.insns[at], 0x0012 | u16::from(*n) << 12);
                1
            }
            Op::Goto(_) => match (original.insns[pc as usize] & 0xff, code.insns[at] & 0xff) {
                (0x28, 0x28) => 2,
                (0x28, 0x29) => 3,
                (0x29, 0x29) => 2,
                (0x29, 0x2a) => 3,
                other => panic!("goto became {other:x?}"),
            },
            Op::IfEqz(_) => {
                if code.insns[at] & 0xff == 0x38 {
                    2
                } else {
                    5
                }
            }
            Op::PackedSwitch(_) => 3,
        };
    }
    prop_assert_eq!(code.insns[at], 0x000e);
    for &pc in &pcs {
        let expected: Vec<_> = targets(&original.insns, pc as usize)
            .iter()
            .map(|target| moved[target])
            .collect();
        if original.insns[pc as usize] & 0xff != 0x1a {
            prop_assert_eq!(targets(&code.insns, moved[&pc] as usize), expected);
        }
    }
    for (before, after) in original.tries.iter().zip(&code.tries) {
        let stop = before.start_addr + u32::from(before.insn_count);
        prop_assert_eq!(after.start_addr, moved[&before.start_addr]);
        prop_assert_eq!(after.start_addr + u32::from(after.insn_count), moved[&stop]);
    }
    prop_assert_eq!(
        code.handlers[0].catch_all.unwrap(),
        moved[&original.handlers[0].catch_all.unwrap()]
    );
    Ok(())
}
