//! Rewrite every `const-string` of a DEX to stress the instruction rewriter: `probe classes.dex`.
use std::collections::BTreeMap;
use takya_dex::*;

fn main() {
    let path = std::env::args().nth(1).expect("usage: probe classes.dex");
    let dex = parse_dex(&std::fs::read(path).expect("readable DEX")).expect("valid DEX");
    let (mut methods, mut failed) = (0, 0);
    for class in &dex.classes {
        let Some(data) = &class.class_data else {
            continue;
        };
        for method in data.direct_methods.iter().chain(&data.virtual_methods) {
            let Some(code) = &method.code else { continue };
            methods += 1;
            let mut rewritten = code.clone();
            let replacements: BTreeMap<_, _> = walk_instructions(&code.insns)
                .expect("decodable code")
                .iter()
                .filter(|insn| matches!(insn.opcode, 0x1a | 0x1b))
                .map(|insn| {
                    let dest = const_string_dest(&code.insns, insn.pc as usize);
                    let mut units = encode_const(dest, 0x12345).expect("8-bit register");
                    units.extend(encode_invoke_static(0, dest).expect("8-bit register"));
                    units.extend(encode_move_result_object(dest).expect("8-bit register"));
                    (insn.pc, units)
                })
                .collect();
            if let Err(error) =
                replace_instructions_with_prologue(&mut rewritten, &replacements, &[0])
            {
                failed += 1;
                let class = dex.type_descriptor(class.class_idx).unwrap_or_default();
                println!("{class} method_idx={}: {error}", method.method_idx);
            }
        }
    }
    println!("{methods} methods, {failed} failed");
    std::process::exit(i32::from(failed > 0));
}
