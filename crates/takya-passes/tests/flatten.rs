use takya_dex::{
    CatchHandler, CodeItem, TryItem, parse_dex, verify_dex, walk_instructions, write_dex,
};
use takya_mapping::TakyaReport;
use takya_passes::{PassConfig, protect_dex};

fn stage1() -> Vec<u8> {
    takya_dex::build_stage1_dex().unwrap()
}

fn flatten_named(bytes: &[u8], method: &str) -> (Vec<u8>, TakyaReport) {
    let mut report = TakyaReport::new();
    let protected = protect_dex(
        bytes,
        "classes.dex",
        None,
        &PassConfig {
            seed: Some(b"flatten-try-switch".to_vec()),
            flatten_methods: vec![method.into()],
            min_length: 100,
            ..PassConfig::default()
        },
        &mut report,
    )
    .unwrap();
    verify_dex(&protected).unwrap();
    (protected, report)
}

fn method_code<'a>(dex: &'a takya_dex::DexFile, name: &str) -> &'a CodeItem {
    let class = &dex.classes[1];
    let data = class.class_data.as_ref().unwrap();
    data.direct_methods
        .iter()
        .chain(data.virtual_methods.iter())
        .find(|m| {
            dex.string_lossy(dex.methods[m.method_idx as usize].name_idx)
                .as_deref()
                == Some(name)
        })
        .and_then(|m| m.code.as_ref())
        .unwrap()
}

#[test]
fn flatten_try_catch_preserves_handler_and_result() {
    let mut dex = parse_dex(&stage1()).unwrap();
    let greet_idx = dex.classes[1]
        .class_data
        .as_ref()
        .unwrap()
        .virtual_methods
        .iter()
        .position(|m| {
            dex.string_lossy(dex.methods[m.method_idx as usize].name_idx)
                .as_deref()
                == Some("greet")
        })
        .unwrap();
    // v0 is a local, v1 = this, v2 = k (int). The try computes *and* returns its
    // value in one block, and the handler is self-contained, so no local is live
    // across a block boundary: the liveness gate flattens it. (A value computed
    // in the try and read in a *later* block would be correctly skipped.)
    dex.classes[1].class_data.as_mut().unwrap().virtual_methods[greet_idx].code = Some(CodeItem {
        registers_size: 3,
        ins_size: 2,
        outs_size: 0,
        debug_info: None,
        // try block:
        //   const/4 v0, #0
        //   div-int/lit8 v0, v2, #0   -> always throws (div by zero)
        //   return v0                 (dead, computed+returned in-block)
        // handler:
        //   move-exception v0; const/16 v0, 7; return v0
        insns: vec![
            0x0012, // const/4 v0, #0
            0x00db, 0x0002, // div-int/lit8 v0, v2, #0
            0x000f, // return v0
            0x000d, // move-exception v0
            0x0013, 7,      // const/16 v0, 7
            0x000f, // return v0
        ],
        tries: vec![TryItem {
            start_addr: 0,
            insn_count: 4,
            handler_idx: 0,
        }],
        handlers: vec![CatchHandler {
            typed: vec![],
            catch_all: Some(4),
        }],
    });
    let bytes = write_dex(&dex).unwrap();
    let before = interpret_int_method(&parse_dex(&bytes).unwrap(), "greet").unwrap();
    assert_eq!(before, 7);
    let (protected, report) = flatten_named(&bytes, "greet");
    assert!(report.methods_flattened >= 1, "{:?}", report.warnings);
    let parsed = parse_dex(&protected).unwrap();
    let after = interpret_int_method(&parsed, "greet").unwrap();
    assert_eq!(after, before);
    let code = method_code(&parsed, "greet");
    assert!(
        !code.tries.is_empty(),
        "flattened method must keep try items"
    );
    assert!(
        code.handlers.iter().any(|h| h.catch_all.is_some()),
        "catch-all handler must survive flattening"
    );
    let handler = code.handlers[0].catch_all.unwrap() as usize;
    assert_eq!(
        code.insns[handler] & 0xff,
        0x0d,
        "handler must still start with move-exception"
    );
    dump_for_dexdump("try-catch.dex", &protected);
}

fn dump_for_dexdump(name: &str, bytes: &[u8]) {
    let dir = std::path::Path::new("/tmp/takya-flatten");
    let _ = std::fs::create_dir_all(dir);
    let _ = std::fs::write(dir.join(name), bytes);
}

/// Mirrors the register flow of R8-compiled `catchDivide`, where a local (`v1`,
/// the dividend/quotient) is defined in the entry block and read inside the
/// `try` block. Routing that through a single dispatcher would leave `v1`
/// `Undefined` on the prologue edge of the merge — the real "register v1 has
/// type Undefined but expected Integer" ART rejection. The liveness gate must
/// skip the method and report it, leaving the original bytecode untouched.
#[test]
fn flatten_skips_method_with_local_live_across_try() {
    let mut dex = parse_dex(&stage1()).unwrap();
    let greet_idx = dex.classes[1]
        .class_data
        .as_ref()
        .unwrap()
        .virtual_methods
        .iter()
        .position(|m| {
            dex.string_lossy(dex.methods[m.method_idx as usize].name_idx)
                .as_deref()
                == Some("greet")
        })
        .unwrap();
    // v2 = parameter; v1 = local defined in the entry block, read in the try.
    //   const/16 v1, #84           (entry block)
    //   div-int/2addr v1, v2       (try block: reads v1 from the entry block)
    //   return v1
    //   move-exception v0 ; const/4 v1, #7 ; return v1   (handler)
    dex.classes[1].class_data.as_mut().unwrap().virtual_methods[greet_idx].code = Some(CodeItem {
        registers_size: 3,
        ins_size: 1,
        outs_size: 0,
        debug_info: None,
        insns: vec![
            0x0013, 84,     // const/16 v1, #84
            0x21b3, // div-int/2addr v1, v2
            0x000f, // return v1
            0x000d, // move-exception v0
            0x7112, // const/4 v1, #7
            0x000f, // return v1
        ],
        tries: vec![TryItem {
            start_addr: 2,
            insn_count: 1,
            handler_idx: 0,
        }],
        handlers: vec![CatchHandler {
            typed: vec![],
            catch_all: Some(4),
        }],
    });
    let bytes = write_dex(&dex).unwrap();
    let (_protected, report) = flatten_named(&bytes, "greet");
    assert_eq!(
        report.methods_flattened, 0,
        "method must be skipped, not flattened"
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.message.contains("live across a block boundary")),
        "expected a liveness skip warning, got {:?}",
        report.warnings
    );
}

#[test]
fn flatten_packed_switch_preserves_targets() {
    let mut dex = parse_dex(&stage1()).unwrap();
    let choose_idx = dex.classes[1]
        .class_data
        .as_ref()
        .unwrap()
        .direct_methods
        .iter()
        .position(|m| {
            dex.string_lossy(dex.methods[m.method_idx as usize].name_idx)
                .as_deref()
                == Some("choose")
        })
        .unwrap();
    // packed-switch v0 with keys 1,2 ; default 10; case 1 -> 20; case 2 -> 30
    // choose is static, proto (I)I so ins_size=1
    dex.classes[1].class_data.as_mut().unwrap().direct_methods[choose_idx].code = Some(CodeItem {
        registers_size: 1,
        ins_size: 1,
        outs_size: 0,
        debug_info: None,
        insns: packed_switch_method(),
        tries: vec![],
        handlers: vec![],
    });
    let bytes = write_dex(&dex).unwrap();
    for (input, expected) in [(0, 10), (1, 20), (2, 30), (3, 10)] {
        let before =
            interpret_int_method_with(&parse_dex(&bytes).unwrap(), "choose", input).unwrap();
        assert_eq!(before, expected, "original packed-switch input {input}");
    }
    let (protected, report) = flatten_named(&bytes, "choose");
    assert!(report.methods_flattened >= 1, "{:?}", report.warnings);
    let parsed = parse_dex(&protected).unwrap();
    for (input, expected) in [(0, 10), (1, 20), (2, 30), (3, 10)] {
        let after = interpret_int_method_with(&parsed, "choose", input).unwrap();
        assert_eq!(after, expected, "flattened packed-switch input {input}");
    }
    let code = method_code(&parsed, "choose");
    let decoded = walk_instructions(&code.insns).unwrap();
    assert!(decoded.iter().any(|i| i.opcode == 0x2c));
    assert!(decoded.iter().any(|i| i.opcode == 0x2b));
    dump_for_dexdump("packed-switch.dex", &protected);
}

#[test]
fn flatten_sparse_switch_preserves_targets() {
    let mut dex = parse_dex(&stage1()).unwrap();
    let choose_idx = dex.classes[1]
        .class_data
        .as_ref()
        .unwrap()
        .direct_methods
        .iter()
        .position(|m| {
            dex.string_lossy(dex.methods[m.method_idx as usize].name_idx)
                .as_deref()
                == Some("choose")
        })
        .unwrap();
    dex.classes[1].class_data.as_mut().unwrap().direct_methods[choose_idx].code = Some(CodeItem {
        registers_size: 1,
        ins_size: 1,
        outs_size: 0,
        debug_info: None,
        insns: sparse_switch_method(),
        tries: vec![],
        handlers: vec![],
    });
    let bytes = write_dex(&dex).unwrap();
    for (input, expected) in [(0, 10), (7, 70), (42, 99), (8, 10)] {
        let before =
            interpret_int_method_with(&parse_dex(&bytes).unwrap(), "choose", input).unwrap();
        assert_eq!(before, expected, "original sparse-switch input {input}");
    }
    let (protected, report) = flatten_named(&bytes, "choose");
    assert!(report.methods_flattened >= 1, "{:?}", report.warnings);
    let parsed = parse_dex(&protected).unwrap();
    for (input, expected) in [(0, 10), (7, 70), (42, 99), (8, 10)] {
        let after = interpret_int_method_with(&parsed, "choose", input).unwrap();
        assert_eq!(after, expected, "flattened sparse-switch input {input}");
    }
    dump_for_dexdump("sparse-switch.dex", &protected);
}

#[test]
fn flatten_if_eq_22t_preserves_result() {
    let mut dex = parse_dex(&stage1()).unwrap();
    let greet_idx = dex.classes[1]
        .class_data
        .as_ref()
        .unwrap()
        .virtual_methods
        .iter()
        .position(|m| {
            dex.string_lossy(dex.methods[m.method_idx as usize].name_idx)
                .as_deref()
                == Some("greet")
        })
        .unwrap();
    dex.classes[1].class_data.as_mut().unwrap().virtual_methods[greet_idx].code = Some(CodeItem {
        registers_size: 3,
        ins_size: 2,
        outs_size: 0,
        debug_info: None,
        // const/4 v0, #1
        // const/4 v1, #1
        // if-eq v0, v1, +5 -> pc 7
        // const/16 v0, 1
        // return v0
        // const/16 v0, 42
        // return v0
        insns: vec![
            0x1012, 0x1112, 0x1032, 0x0005, 0x0013, 1, 0x000f, 0x0013, 42, 0x000f,
        ],
        tries: vec![],
        handlers: vec![],
    });
    let bytes = write_dex(&dex).unwrap();
    let before = interpret_int_method(&parse_dex(&bytes).unwrap(), "greet").unwrap();
    assert_eq!(before, 42);
    let (protected, report) = flatten_named(&bytes, "greet");
    assert!(report.methods_flattened >= 1, "{:?}", report.warnings);
    let after = interpret_int_method(&parse_dex(&protected).unwrap(), "greet").unwrap();
    assert_eq!(after, 42);
}

#[test]
fn flatten_skips_constructor_and_fill_array_with_report() {
    let mut dex = parse_dex(&stage1()).unwrap();
    // fill-array-data in greet
    let greet_idx = 0usize;
    dex.classes[1].class_data.as_mut().unwrap().virtual_methods[greet_idx].code = Some(CodeItem {
        registers_size: 3,
        ins_size: 2,
        outs_size: 0,
        debug_info: None,
        // const/4 v0, #0; fill-array-data v0, +4; return-void; pad; payload
        insns: vec![
            0x0012, 0x0026, 0x0004, 0x0000, 0x000e, 0x0300, 0x0001, 0x0001, 0x0000, 0x0000,
        ],
        tries: vec![],
        handlers: vec![],
    });
    let bytes = write_dex(&dex).unwrap();
    let mut report = TakyaReport::new();
    let _ = protect_dex(
        &bytes,
        "classes.dex",
        None,
        &PassConfig {
            seed: Some(b"flatten-skip".to_vec()),
            flatten_methods: vec!["greet".into(), "<init>".into()],
            min_length: 100,
            ..PassConfig::default()
        },
        &mut report,
    )
    .unwrap();
    let messages: Vec<_> = report.warnings.iter().map(|w| w.message.clone()).collect();
    assert!(
        messages.iter().any(|m| m.contains("fill-array-data")),
        "{messages:?}"
    );
    assert!(
        messages.iter().any(|m| m.contains("constructor preserved")),
        "{messages:?}"
    );
}

fn packed_switch_method() -> Vec<u16> {
    // pc0 packed-switch v0, payload
    // pc3 const/16 v0, 10; return v0     default
    // pc6 const/16 v0, 20; return v0     key 1
    // pc9 const/16 v0, 30; return v0     key 2
    // pc12 pad; payload
    let mut insns = vec![
        0x002b, 0, 0, // packed-switch v0
        0x0013, 10, 0x000f, // default
        0x0013, 20, 0x000f, // case 1
        0x0013, 30, 0x000f, // case 2
    ];
    if insns.len() % 2 == 1 {
        insns.push(0);
    }
    let payload = insns.len() as i32;
    let rel = payload; // switch at pc 0
    insns[1] = (rel as u32 & 0xffff) as u16;
    insns[2] = ((rel as u32) >> 16) as u16;
    insns.extend([
        0x0100, 2, // size
        1, 0, // first_key = 1
        6, 0, // target key 1 -> pc 6
        9, 0, // target key 2 -> pc 9
    ]);
    insns
}

fn sparse_switch_method() -> Vec<u16> {
    // keys 7 and 42
    let mut insns = vec![
        0x002c, 0, 0, // sparse-switch v0
        0x0013, 10, 0x000f, // default
        0x0013, 70, 0x000f, // key 7
        0x0013, 99, 0x000f, // key 42
    ];
    if insns.len() % 2 == 1 {
        insns.push(0);
    }
    let payload = insns.len() as i32;
    insns[1] = (payload as u32 & 0xffff) as u16;
    insns[2] = ((payload as u32) >> 16) as u16;
    insns.extend([
        0x0200, 2, // size
        7, 0, // key 7
        42, 0, // key 42
        6, 0, // target 7
        9, 0, // target 42
    ]);
    insns
}

fn interpret_int_method(dex: &takya_dex::DexFile, name: &str) -> Result<i32, String> {
    interpret_int_method_with(dex, name, 0)
}

fn interpret_int_method_with(
    dex: &takya_dex::DexFile,
    name: &str,
    arg: i32,
) -> Result<i32, String> {
    let class = &dex.classes[1];
    let data = class.class_data.as_ref().unwrap();
    let method = data
        .direct_methods
        .iter()
        .chain(data.virtual_methods.iter())
        .find(|m| {
            dex.string_lossy(dex.methods[m.method_idx as usize].name_idx)
                .as_deref()
                == Some(name)
        })
        .unwrap();
    let code = method.code.as_ref().unwrap();
    let decoded = walk_instructions(&code.insns).map_err(|e| e.to_string())?;
    let mut regs = vec![0i32; code.registers_size as usize];
    if code.ins_size > 0 {
        let arg_reg = (code.registers_size - code.ins_size) as usize;
        // static choose: last register is the int argument
        // instance greet: last two are this, k — tests pass 0
        regs[arg_reg + (code.ins_size as usize - 1)] = arg;
    }
    let mut pc_index = 0usize;
    let mut steps = 0;
    let mut pending_exception = false;
    while pc_index < decoded.len() {
        steps += 1;
        if steps > 20_000 {
            return Err("interpreter exceeded step limit".into());
        }
        let insn = &decoded[pc_index];
        let pc = insn.pc as usize;
        if pending_exception {
            if let Some(handler) = handler_for(code, insn.pc) {
                pending_exception = false;
                pc_index = decoded
                    .iter()
                    .position(|d| d.pc == handler)
                    .ok_or_else(|| format!("handler {handler} is not an instruction"))?;
                continue;
            }
            return Err("uncaught exception".into());
        }
        match insn.opcode {
            0x01 | 0x07 => {
                let dest = ((code.insns[pc] >> 8) & 0x0f) as usize;
                let src = ((code.insns[pc] >> 12) & 0x0f) as usize;
                regs[dest] = regs[src];
                pc_index += 1;
            }
            0x02 | 0x08 => {
                let dest = (code.insns[pc] >> 8) as usize;
                let src = code.insns[pc + 1] as usize;
                regs[dest] = regs[src];
                pc_index += 1;
            }
            0x12 => {
                let dest = ((code.insns[pc] >> 8) & 0x0f) as usize;
                let mut n = (code.insns[pc] >> 12) as i32;
                if n & 0x8 != 0 {
                    n |= !0x0f;
                }
                regs[dest] = n;
                pc_index += 1;
            }
            0x13 => {
                let dest = (code.insns[pc] >> 8) as usize;
                regs[dest] = code.insns[pc + 1] as i16 as i32;
                pc_index += 1;
            }
            0x14 => {
                let dest = (code.insns[pc] >> 8) as usize;
                let lo = code.insns[pc + 1] as u32;
                let hi = code.insns[pc + 2] as u32;
                regs[dest] = (lo | (hi << 16)) as i32;
                pc_index += 1;
            }
            0x97 => {
                let dest = (code.insns[pc] >> 8) as usize;
                let left = (code.insns[pc + 1] & 0xff) as usize;
                let right = (code.insns[pc + 1] >> 8) as usize;
                regs[dest] = regs[left] ^ regs[right];
                pc_index += 1;
            }
            0x32 => {
                let a = ((code.insns[pc] >> 8) & 0x0f) as usize;
                let b = ((code.insns[pc] >> 12) & 0x0f) as usize;
                let off = code.insns[pc + 1] as i16 as i32;
                if regs[a] == regs[b] {
                    pc_index = jump(&decoded, insn.pc as i32 + off)?;
                } else {
                    pc_index += 1;
                }
            }
            0x38 => {
                let reg = (code.insns[pc] >> 8) as usize;
                let off = code.insns[pc + 1] as i16 as i32;
                if regs[reg] == 0 {
                    pc_index = jump(&decoded, insn.pc as i32 + off)?;
                } else {
                    pc_index += 1;
                }
            }
            0x28 => {
                let off = (code.insns[pc] >> 8) as i8 as i32;
                pc_index = jump(&decoded, insn.pc as i32 + off)?;
            }
            0x29 => {
                let off = code.insns[pc + 1] as i16 as i32;
                pc_index = jump(&decoded, insn.pc as i32 + off)?;
            }
            0x2a => {
                let rel = (code.insns[pc + 1] as u32 | ((code.insns[pc + 2] as u32) << 16)) as i32;
                pc_index = jump(&decoded, insn.pc as i32 + rel)?;
            }
            0x2b => {
                let reg = (code.insns[pc] >> 8) as usize;
                let rel = (code.insns[pc + 1] as u32 | ((code.insns[pc + 2] as u32) << 16)) as i32;
                let payload = (insn.pc as i32 + rel) as usize;
                let size = code.insns[payload + 1] as usize;
                let first = (code.insns[payload + 2] as u32
                    | ((code.insns[payload + 3] as u32) << 16)) as i32;
                let key = regs[reg];
                if key >= first && (key - first) < size as i32 {
                    let t = payload + 4 + ((key - first) as usize) * 2;
                    let toff = (code.insns[t] as u32 | ((code.insns[t + 1] as u32) << 16)) as i32;
                    pc_index = jump(&decoded, insn.pc as i32 + toff)?;
                } else {
                    pc_index += 1;
                }
            }
            0x2c => {
                let reg = (code.insns[pc] >> 8) as usize;
                let rel = (code.insns[pc + 1] as u32 | ((code.insns[pc + 2] as u32) << 16)) as i32;
                let payload = (insn.pc as i32 + rel) as usize;
                let size = code.insns[payload + 1] as usize;
                let key = regs[reg];
                let mut matched = None;
                for i in 0..size {
                    let k = (code.insns[payload + 2 + i * 2] as u32
                        | ((code.insns[payload + 3 + i * 2] as u32) << 16))
                        as i32;
                    if k == key {
                        let t = payload + 2 + size * 2 + i * 2;
                        matched = Some(
                            (code.insns[t] as u32 | ((code.insns[t + 1] as u32) << 16)) as i32,
                        );
                        break;
                    }
                }
                if let Some(toff) = matched {
                    pc_index = jump(&decoded, insn.pc as i32 + toff)?;
                } else {
                    pc_index += 1;
                }
            }
            0xdb => {
                let dest = (code.insns[pc] >> 8) as usize;
                let src = (code.insns[pc + 1] & 0xff) as usize;
                let lit = (code.insns[pc + 1] >> 8) as i8 as i32;
                if lit == 0 {
                    pending_exception = true;
                    // stay on this pc so handler lookup uses the throwing address
                    if handler_for(code, insn.pc).is_none() {
                        return Err("division by zero without handler".into());
                    }
                    continue;
                }
                regs[dest] = regs[src] / lit;
                pc_index += 1;
            }
            0x0d => {
                let dest = (code.insns[pc] >> 8) as usize;
                regs[dest] = 1;
                pc_index += 1;
            }
            0x0f => return Ok(regs[(code.insns[pc] >> 8) as usize]),
            0x0e => return Ok(0),
            0x00 => pc_index += 1,
            other => return Err(format!("unsupported opcode 0x{other:02x} at {pc}")),
        }
    }
    Err("fell off method".into())
}

fn handler_for(code: &CodeItem, pc: u32) -> Option<u32> {
    for try_item in &code.tries {
        let start = try_item.start_addr;
        let stop = start + u32::from(try_item.insn_count);
        if pc >= start && pc < stop {
            let handler = &code.handlers[try_item.handler_idx as usize];
            if let Some(addr) = handler.catch_all {
                return Some(addr);
            }
            if let Some((_, addr)) = handler.typed.first() {
                return Some(*addr);
            }
        }
    }
    None
}

fn jump(decoded: &[takya_dex::DecodedInsn], target: i32) -> Result<usize, String> {
    decoded
        .iter()
        .position(|d| d.pc as i32 == target)
        .ok_or_else(|| format!("jump target {target} is not an instruction"))
}
