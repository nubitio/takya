use takya_dex::{parse_dex, verify_dex, walk_instructions, write_dex};
use takya_mapping::TakyaReport;
use takya_passes::{PassConfig, protect_dex};

fn stage1() -> Vec<u8> {
    takya_dex::build_stage1_dex().unwrap()
}

fn protect_choose(bytes: &[u8], intensity: &str) -> (Vec<u8>, TakyaReport) {
    let mut report = TakyaReport::new();
    let protected = protect_dex(
        bytes,
        "classes.dex",
        None,
        &PassConfig {
            seed: Some(b"mba-arith-seed".to_vec()),
            string_encryption_enabled: false,
            arithmetic_methods: vec!["choose".into()],
            arithmetic_intensity: intensity.into(),
            min_length: 100,
            ..PassConfig::default()
        },
        &mut report,
    )
    .unwrap();
    verify_dex(&protected).unwrap();
    (protected, report)
}

fn choose_arith_dex() -> Vec<u8> {
    let mut dex = parse_dex(&stage1()).unwrap();
    let idx = dex.classes[1]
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
    dex.classes[1].class_data.as_mut().unwrap().direct_methods[idx].code =
        Some(takya_dex::CodeItem {
            registers_size: 3,
            ins_size: 1,
            outs_size: 0,
            debug_info: None,
            // v2 = arg
            // const/16 v0, 100
            // add-int v0, v0, v2
            // xor-int/lit8 v0, v0, #3
            // const/16 v1, 7
            // sub-int v0, v0, v1
            // return v0
            insns: vec![
                0x0013, 100, // const/16 v0, 100
                0x0090, 0x0200, // add-int v0, v0, v2
                0x00df, 0x0300, // xor-int/lit8 v0, v0, #3
                0x0113, 7, // const/16 v1, 7
                0x0091, 0x0100, // sub-int v0, v0, v1
                0x000f, // return v0
            ],
            tries: vec![],
            handlers: vec![],
        });
    write_dex(&dex).unwrap()
}

#[test]
fn arithmetic_rewrite_preserves_wrapping_semantics() {
    let bytes = choose_arith_dex();
    let original = parse_dex(&bytes).unwrap();
    let samples = [0, 1, -1, 2, 7, 42, 0x7fff_ffff, i32::MIN, -123456];
    let before: Vec<i32> = samples
        .iter()
        .map(|&arg| interpret_int(&original, "choose", arg).unwrap())
        .collect();
    for intensity in ["low", "medium", "high"] {
        let (protected, report) = protect_choose(&bytes, intensity);
        assert!(
            report.methods_arithmetic_obfuscated >= 1,
            "{intensity}: {:?}",
            report.warnings
        );
        let parsed = parse_dex(&protected).unwrap();
        for (arg, expect) in samples.iter().zip(before.iter()) {
            let got = interpret_int(&parsed, "choose", *arg).unwrap();
            assert_eq!(got, *expect, "intensity={intensity} arg={arg}");
        }
        let code = method_insns(&parsed, "choose");
        assert!(
            code.len() > 12,
            "MBA expansion should grow the method, intensity={intensity}"
        );
    }
}

#[test]
fn arithmetic_is_polymorphic_across_seeds() {
    let bytes = choose_arith_dex();
    let mut a = TakyaReport::new();
    let mut b = TakyaReport::new();
    let cfg = |seed: &[u8]| PassConfig {
        seed: Some(seed.to_vec()),
        string_encryption_enabled: false,
        arithmetic_methods: vec!["choose".into()],
        min_length: 100,
        ..PassConfig::default()
    };
    let left = protect_dex(&bytes, "classes.dex", None, &cfg(b"seed-a"), &mut a).unwrap();
    let right = protect_dex(&bytes, "classes.dex", None, &cfg(b"seed-b"), &mut b).unwrap();
    assert_ne!(left, right);
}

#[test]
fn arithmetic_skips_constructors() {
    let mut report = TakyaReport::new();
    let _ = protect_dex(
        &stage1(),
        "classes.dex",
        None,
        &PassConfig {
            seed: Some(b"mba-ctor".to_vec()),
            string_encryption_enabled: false,
            arithmetic_methods: vec!["<init>".into()],
            min_length: 100,
            ..PassConfig::default()
        },
        &mut report,
    )
    .unwrap();
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.category == "arithmetic_obfuscation"),
        "{:?}",
        report.warnings
    );
}

fn method_insns(dex: &takya_dex::DexFile, name: &str) -> Vec<u16> {
    let data = dex.classes[1].class_data.as_ref().unwrap();
    data.direct_methods
        .iter()
        .chain(data.virtual_methods.iter())
        .find(|m| {
            dex.string_lossy(dex.methods[m.method_idx as usize].name_idx)
                .as_deref()
                == Some(name)
        })
        .and_then(|m| m.code.as_ref())
        .map(|c| c.insns.clone())
        .unwrap()
}

fn interpret_int(dex: &takya_dex::DexFile, name: &str, arg: i32) -> Result<i32, String> {
    let data = dex.classes[1].class_data.as_ref().unwrap();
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
        regs[arg_reg + (code.ins_size as usize - 1)] = arg;
    }
    let mut pc_index = 0usize;
    let mut steps = 0;
    while pc_index < decoded.len() {
        steps += 1;
        if steps > 50_000 {
            return Err("step limit".into());
        }
        let insn = &decoded[pc_index];
        let pc = insn.pc as usize;
        match insn.opcode {
            0x00 => pc_index += 1,
            0x01 => {
                let dest = ((code.insns[pc] >> 8) & 0x0f) as usize;
                let src = ((code.insns[pc] >> 12) & 0x0f) as usize;
                regs[dest] = regs[src];
                pc_index += 1;
            }
            0x02 => {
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
            0x15 => {
                let dest = (code.insns[pc] >> 8) as usize;
                regs[dest] = (code.insns[pc + 1] as i16 as i32) << 16;
                pc_index += 1;
            }
            0x28 => {
                let off = (code.insns[pc] >> 8) as i8 as i32;
                pc_index = jump(&decoded, insn.pc as i32 + off)?;
            }
            0x29 => {
                let off = code.insns[pc + 1] as i16 as i32;
                pc_index = jump(&decoded, insn.pc as i32 + off)?;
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
            0x39 => {
                let reg = (code.insns[pc] >> 8) as usize;
                let off = code.insns[pc + 1] as i16 as i32;
                if regs[reg] != 0 {
                    pc_index = jump(&decoded, insn.pc as i32 + off)?;
                } else {
                    pc_index += 1;
                }
            }
            0x90 | 0x91 | 0x95 | 0x96 | 0x97 | 0x98 | 0x99 | 0x9a => {
                let dest = (code.insns[pc] >> 8) as usize;
                let left = (code.insns[pc + 1] & 0xff) as usize;
                let right = (code.insns[pc + 1] >> 8) as usize;
                regs[dest] = bin(insn.opcode, regs[left], regs[right]);
                pc_index += 1;
            }
            0xb0 | 0xb1 | 0xb5 | 0xb6 | 0xb7 => {
                let dest = ((code.insns[pc] >> 8) & 0x0f) as usize;
                let src = (code.insns[pc] >> 12) as usize;
                let op = 0x90 + (insn.opcode - 0xb0);
                regs[dest] = bin(op, regs[dest], regs[src]);
                pc_index += 1;
            }
            0xd8 | 0xdf => {
                let dest = (code.insns[pc] >> 8) as usize;
                let src = (code.insns[pc + 1] & 0xff) as usize;
                let lit = (code.insns[pc + 1] >> 8) as i8 as i32;
                let op = if insn.opcode == 0xd8 { 0x90 } else { 0x97 };
                regs[dest] = bin(op, regs[src], lit);
                pc_index += 1;
            }
            0xe0..=0xe2 => {
                let dest = (code.insns[pc] >> 8) as usize;
                let src = (code.insns[pc + 1] & 0xff) as usize;
                let lit = ((code.insns[pc + 1] >> 8) as i8 as i32) & 31;
                regs[dest] = match insn.opcode {
                    0xe0 => regs[src].wrapping_shl(lit as u32),
                    0xe1 => regs[src].wrapping_shr(lit as u32),
                    _ => ((regs[src] as u32).wrapping_shr(lit as u32)) as i32,
                };
                pc_index += 1;
            }
            0x0f => return Ok(regs[(code.insns[pc] >> 8) as usize]),
            other => return Err(format!("unsupported opcode 0x{other:02x} at {pc}")),
        }
    }
    Err("fell off method".into())
}

fn bin(op: u8, left: i32, right: i32) -> i32 {
    match op {
        0x90 => left.wrapping_add(right),
        0x91 => left.wrapping_sub(right),
        0x95 => left & right,
        0x96 => left | right,
        0x97 => left ^ right,
        0x98 => left.wrapping_shl((right & 31) as u32),
        0x99 => left.wrapping_shr((right & 31) as u32),
        0x9a => ((left as u32).wrapping_shr((right & 31) as u32)) as i32,
        _ => unreachable!(),
    }
}

fn jump(decoded: &[takya_dex::DecodedInsn], target: i32) -> Result<usize, String> {
    decoded
        .iter()
        .position(|d| d.pc as i32 == target)
        .ok_or_else(|| format!("jump target {target} is not an instruction"))
}
