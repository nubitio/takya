//! Shared by the class encryption tests.

use takya_dex::{DexFile, IndexKind, opcode_info, walk_instructions};

fn method_text(dex: &DexFile, index: u32) -> String {
    let method = &dex.methods[index as usize];
    let proto = &dex.protos[usize::from(method.proto_idx)];
    let parameters: Vec<String> = proto
        .parameters
        .iter()
        .map(|p| dex.type_descriptor(u32::from(*p)).unwrap())
        .collect();
    format!(
        "{}->{}({}){}",
        dex.type_descriptor(u32::from(method.class_idx)).unwrap(),
        dex.string_lossy(method.name_idx).unwrap(),
        parameters.concat(),
        dex.type_descriptor(proto.return_type_idx).unwrap()
    )
}

/// The methods of a class and what each of their instructions names, by name and not by index.
pub fn named_code(dex: &DexFile, descriptor: &str) -> Vec<String> {
    let class = &dex.classes[dex.class_by_descriptor(descriptor).unwrap()];
    let data = class.class_data.as_ref().unwrap();
    let mut out = vec![dex.type_descriptor(class.superclass_idx).unwrap()];
    for method in data.direct_methods.iter().chain(&data.virtual_methods) {
        out.push(method_text(dex, method.method_idx));
        let Some(code) = &method.code else { continue };
        for insn in walk_instructions(&code.insns).unwrap() {
            let Some(index) = insn.index else { continue };
            out.push(match opcode_info(insn.opcode).index {
                IndexKind::String => dex.string_lossy(index).unwrap(),
                IndexKind::Type => dex.type_descriptor(index).unwrap(),
                IndexKind::Field => {
                    let field = &dex.fields[index as usize];
                    format!(
                        "{}->{}:{}",
                        dex.type_descriptor(u32::from(field.class_idx)).unwrap(),
                        dex.string_lossy(field.name_idx).unwrap(),
                        dex.type_descriptor(u32::from(field.type_idx)).unwrap()
                    )
                }
                IndexKind::Method => method_text(dex, index),
                _ => String::new(),
            });
        }
    }
    out
}
