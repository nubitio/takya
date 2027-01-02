//! Opt-in code virtualization (`@TakyaVirtualize`, ADR-017).
//!
//! Phase 2 accepts static and instance methods whose body stays inside the
//! supported subset (ADR-017 / ADR-020). Selected methods that fall outside
//! fail the build (`onUnsupported = error`) or are left unchanged with a warning.

use takya_dex::{ClassData, ClassDef, CodeItem, DexFile, EncodedField, EncodedMethod, NO_INDEX};
use takya_mapping::descriptor_to_dotted;
use takya_vm::{IsaKeys, MethodBlob, Prim, VmVault, translate_method, vm_key};

use crate::error::{PassError, Result};
use crate::pass::PassConfig;
use crate::sig_bind::build_bind_table;

pub const VIRTUALIZE_DESC: &str = "Lio/nubit/takya/runtime/TakyaVirtualize;";
pub const VM_CLASS: &str = "Lio/nubit/takya/runtime/TakyaVm;";
pub const VM_VAULT_CLASS: &str = "Lio/nubit/takya/runtime/TakyaVmVault;";

const ACC_PUBLIC: u32 = 0x0001;
const ACC_PRIVATE: u32 = 0x0002;
const ACC_STATIC: u32 = 0x0008;
const ACC_FINAL: u32 = 0x0010;
const ACC_SYNCHRONIZED: u32 = 0x0020;
const ACC_BRIDGE: u32 = 0x0040;
const ACC_NATIVE: u32 = 0x0100;
const ACC_ABSTRACT: u32 = 0x0400;
const ACC_CONSTRUCTOR: u32 = 0x1_0000;

struct Candidate {
    file_i: usize,
    dex_i: usize,
    class_i: usize,
    direct: bool,
    method_i: usize,
    class_name: String,
    method_name: String,
}

/// Virtualize selected methods across every DEX of the app and install the vault.
pub fn virtualize_app(
    containers: &mut [Vec<DexFile>],
    mapping: Option<&takya_mapping::MappingFile>,
    config: &PassConfig,
    master: &[u8; 32],
    report: &mut takya_mapping::TakyaReport,
) -> Result<u64> {
    let isa = IsaKeys::from_master(&takya_vm::isa_seed(master, &config.bind_certs));
    let mut blobs = Vec::new();
    let mut next_id = 1u32;
    let mut rewritten = 0u64;

    let mut candidates = Vec::new();
    for (file_i, logical) in containers.iter().enumerate() {
        for (dex_i, dex) in logical.iter().enumerate() {
            collect_candidates(dex, mapping, config, file_i, dex_i, &mut candidates);
        }
    }
    if candidates.is_empty() {
        return Ok(0);
    }

    for cand in &candidates {
        let dex = &containers[cand.file_i][cand.dex_i];
        let method = method_ref(dex, cand)?;
        let shorty = method_shorty(dex, method.method_idx).unwrap_or_default();
        let class_name = cand.class_name.clone();
        let method_name = cand.method_name.clone();
        if method.access_flags
            & (ACC_NATIVE | ACC_CONSTRUCTOR | ACC_ABSTRACT | ACC_SYNCHRONIZED | ACC_BRIDGE)
            != 0
            || method_name == "<init>"
            || method_name == "<clinit>"
        {
            reject(
                config,
                report,
                &class_name,
                &method_name,
                "constructor, native, abstract, synchronized or bridge method",
            )?;
            continue;
        }
        let is_static = method.access_flags & ACC_STATIC != 0;
        let Some(code) = method.code.as_ref() else {
            reject(
                config,
                report,
                &class_name,
                &method_name,
                "method has no code",
            )?;
            continue;
        };
        match translate_method(next_id, dex, code, &shorty, is_static, &isa) {
            Ok(blob) => {
                blobs.push((
                    cand.file_i,
                    cand.dex_i,
                    cand.class_i,
                    cand.direct,
                    cand.method_i,
                    blob,
                ));
                next_id += 1;
            }
            Err(reject_reason) => {
                reject(
                    config,
                    report,
                    &class_name,
                    &method_name,
                    &reject_reason.reason,
                )?;
            }
        }
    }

    if blobs.is_empty() {
        return Ok(0);
    }

    let key = vm_key(master);
    let vault = VmVault {
        isa: isa.clone(),
        encrypted: config.virtualize_encrypt,
        methods: blobs.iter().map(|item| item.5.clone()).collect(),
    };
    let encoded = vault.encode(&key);
    let isa_bytes = isa.to_bytes();
    let bound = config.signature_binding && !config.bind_certs.is_empty();
    let bind = if bound {
        build_bind_table(&key, &config.bind_certs)
    } else {
        Vec::new()
    };
    let key_bytes = if bound { Vec::new() } else { key.to_vec() };

    for (file_i, dex_i, class_i, direct, method_i, blob) in &blobs {
        let dex = &mut containers[*file_i][*dex_i];
        rewrite_stub(dex, *class_i, *direct, *method_i, blob)?;
        rewritten += 1;
    }

    let home = containers
        .iter()
        .enumerate()
        .find_map(|(fi, logical)| {
            logical.iter().enumerate().find_map(|(di, dex)| {
                dex.class_by_descriptor(VM_VAULT_CLASS)
                    .or_else(|| dex.class_by_descriptor(VM_CLASS))
                    .map(|_| (fi, di))
            })
        })
        .unwrap_or((0, 0));
    if containers[home.0][home.1]
        .class_by_descriptor(VM_CLASS)
        .is_none()
    {
        report.warn(
            "code_virtualization",
            "the app does not contain io.nubit.takya.runtime.TakyaVm: add the Takya runtime or virtualized methods will crash",
            None,
            None,
        );
    }
    install_vm_vault(
        &mut containers[home.0][home.1],
        &encoded,
        &key_bytes,
        &isa_bytes,
        &bind,
        bound,
    )?;

    report
        .notes
        .push(format!("virtualized {rewritten} method(s)"));
    report.methods_virtualized += rewritten;
    Ok(rewritten)
}

fn collect_candidates(
    dex: &DexFile,
    mapping: Option<&takya_mapping::MappingFile>,
    config: &PassConfig,
    file_i: usize,
    dex_i: usize,
    out: &mut Vec<Candidate>,
) {
    for class_i in 0..dex.classes.len() {
        let class_desc = dex
            .type_descriptor(dex.classes[class_i].class_idx)
            .unwrap_or_default();
        if class_desc.starts_with("Lio/nubit/takya/runtime/") {
            continue;
        }
        let original = if let Some(mapping) = mapping {
            mapping.resolve_original_class(&class_desc)
        } else {
            descriptor_to_dotted(&class_desc)
        };
        let class_ann = class_has_virtualize(dex, class_i);
        let Some(data) = dex.classes[class_i].class_data.as_ref() else {
            continue;
        };
        for (direct, methods) in [(true, &data.direct_methods), (false, &data.virtual_methods)] {
            for (method_i, method) in methods.iter().enumerate() {
                let method_name = dex
                    .methods
                    .get(method.method_idx as usize)
                    .and_then(|m| dex.string_lossy(m.name_idx))
                    .unwrap_or_else(|| "?".into());
                let selected = class_ann
                    || method_has_virtualize(dex, class_i, method.method_idx)
                    || method_listed(config, &original, &method_name);
                if selected {
                    out.push(Candidate {
                        file_i,
                        dex_i,
                        class_i,
                        direct,
                        method_i,
                        class_name: original.clone(),
                        method_name,
                    });
                }
            }
        }
    }
}

/// True when this method is selected for virtualization. MBA and call hiding
/// skip such methods so the translator sees the original body.
pub fn selected_for_virtualize(
    dex: &DexFile,
    mapping: Option<&takya_mapping::MappingFile>,
    config: &PassConfig,
    class_i: usize,
    method_idx: u32,
) -> bool {
    let class_desc = dex
        .type_descriptor(dex.classes[class_i].class_idx)
        .unwrap_or_default();
    if class_desc.starts_with("Lio/nubit/takya/runtime/") {
        return false;
    }
    let original = if let Some(mapping) = mapping {
        mapping.resolve_original_class(&class_desc)
    } else {
        descriptor_to_dotted(&class_desc)
    };
    let method_name = dex
        .methods
        .get(method_idx as usize)
        .and_then(|m| dex.string_lossy(m.name_idx))
        .unwrap_or_else(|| "?".into());
    class_has_virtualize(dex, class_i)
        || method_has_virtualize(dex, class_i, method_idx)
        || method_listed(config, &original, &method_name)
}

fn method_listed(config: &PassConfig, class_name: &str, method_name: &str) -> bool {
    let dotted = format!("{class_name}.{method_name}");
    config.virtualize_methods.iter().any(|pattern| {
        pattern == &dotted
            || pattern == method_name
            || pattern
                .strip_suffix(".*")
                .is_some_and(|prefix| dotted.starts_with(prefix) || class_name.starts_with(prefix))
    })
}

fn class_has_virtualize(dex: &DexFile, class_i: usize) -> bool {
    dex.classes[class_i]
        .annotations
        .as_ref()
        .is_some_and(|dir| {
            dir.class_annotations.iter().any(|item| {
                dex.type_descriptor(item.annotation.type_idx)
                    .is_some_and(|d| d == VIRTUALIZE_DESC)
            })
        })
}

fn method_has_virtualize(dex: &DexFile, class_i: usize, method_idx: u32) -> bool {
    dex.classes[class_i]
        .annotations
        .as_ref()
        .is_some_and(|dir| {
            dir.methods.iter().any(|method| {
                method.method_idx == method_idx
                    && method.annotations.iter().any(|item| {
                        dex.type_descriptor(item.annotation.type_idx)
                            .is_some_and(|d| d == VIRTUALIZE_DESC)
                    })
            })
        })
}

fn method_ref<'a>(dex: &'a DexFile, cand: &Candidate) -> Result<&'a EncodedMethod> {
    let data = dex.classes[cand.class_i]
        .class_data
        .as_ref()
        .ok_or_else(|| PassError::Message("missing class_data".into()))?;
    let method = if cand.direct {
        data.direct_methods.get(cand.method_i)
    } else {
        data.virtual_methods.get(cand.method_i)
    };
    method.ok_or_else(|| PassError::Message("missing method".into()))
}

fn method_shorty(dex: &DexFile, method_idx: u32) -> Option<String> {
    let id = dex.methods.get(method_idx as usize)?;
    let proto = dex.protos.get(id.proto_idx as usize)?;
    dex.string_lossy(proto.shorty_idx)
}

fn reject(
    config: &PassConfig,
    report: &mut takya_mapping::TakyaReport,
    class_name: &str,
    method_name: &str,
    reason: &str,
) -> Result<()> {
    let message = format!("{class_name}.{method_name}: cannot virtualize ({reason})");
    if config.virtualize_on_unsupported == "warn" {
        report.warn(
            "code_virtualization",
            message,
            Some(class_name.to_string()),
            Some(method_name.to_string()),
        );
        Ok(())
    } else {
        Err(PassError::Message(message))
    }
}

fn rewrite_stub(
    dex: &mut DexFile,
    class_i: usize,
    direct: bool,
    method_i: usize,
    blob: &MethodBlob,
) -> Result<()> {
    let shorty = {
        let data = dex.classes[class_i]
            .class_data
            .as_ref()
            .ok_or_else(|| PassError::Message("missing class_data".into()))?;
        let method = if direct {
            &data.direct_methods[method_i]
        } else {
            &data.virtual_methods[method_i]
        };
        method_shorty(dex, method.method_idx).unwrap_or_default()
    };
    // The stub picks the native entry, and only the `*2` entries run with an object host.
    // Chosen by the signature alone, a method of primitives that calls another method ran
    // without one and failed with "object host is not available".
    if blob.needs_host() {
        return rewrite_object_stub(dex, class_i, direct, method_i, blob);
    }
    let exec_name = match blob.ret {
        Prim::Long => "execJ",
        Prim::Float => "execF",
        Prim::Double => "execD",
        Prim::Void => "execI",
        _ => "execI",
    };
    let ret_desc = match blob.ret {
        Prim::Long => "J",
        Prim::Float => "F",
        Prim::Double => "D",
        Prim::Void => "I",
        _ => "I",
    };
    let exec_idx = dex.intern_method(VM_CLASS, exec_name, ret_desc, &["I", "[J"]);
    if exec_idx > 0xffff {
        return Err(PassError::Message(
            "method_ids overflow while emitting VM stub".into(),
        ));
    }
    let long_array = dex.intern_type("[J");
    if long_array > 0xffff {
        return Err(PassError::Message("type_ids overflow for [J".into()));
    }
    let float_bits = dex.intern_method("Ljava/lang/Float;", "floatToRawIntBits", "I", &["F"]);
    let double_bits = dex.intern_method("Ljava/lang/Double;", "doubleToRawLongBits", "J", &["D"]);

    let ins = blob.ins;
    let registers = ins.saturating_add(6);
    if registers > 255 {
        return Err(PassError::Message(
            "VM stub frame exceeds 255 registers".into(),
        ));
    }
    let param_base = registers - ins;
    let mut insns = Vec::new();
    let argc = blob.args.len() as i32;
    emit_const(&mut insns, 0, argc);
    // new-array v1, v0, [J
    insns.push(0x0123);
    insns.push(long_array as u16);

    let mut slot = param_base;
    for (i, arg) in blob.args.iter().enumerate() {
        match arg {
            Prim::Long => {
                emit_move_wide_from16(&mut insns, 2, slot);
            }
            Prim::Double => {
                emit_move_wide_from16(&mut insns, 4, slot);
                emit_invoke_static_wide(&mut insns, double_bits as u16, 4);
                insns.push(0x020b); // move-result-wide v2
            }
            Prim::Float => {
                emit_move_from16(&mut insns, 5, slot);
                emit_invoke_static_1(&mut insns, float_bits as u16, 5);
                insns.push(0x050a); // move-result v5
                insns.push(0x5281); // int-to-long v2, v5
            }
            _ => {
                emit_move_from16(&mut insns, 5, slot);
                insns.push(0x5281); // int-to-long v2, v5
            }
        }
        emit_const(&mut insns, 4, i as i32);
        // aput-wide v2, v1, v4
        insns.push(0x024c);
        insns.push(0x0401);
        slot += arg.slot_count();
    }

    emit_const(&mut insns, 0, blob.id as i32);
    // invoke-static {v0, v1} exec
    insns.push(0x2071);
    insns.push(exec_idx as u16);
    insns.push(0x0010);
    match blob.ret {
        Prim::Void => insns.push(0x000e),
        Prim::Long => {
            insns.push(0x000b); // move-result-wide v0
            insns.push(0x0010); // return-wide v0
        }
        Prim::Double => {
            insns.push(0x000b); // move-result-wide v0
            insns.push(0x0010); // return-wide v0
        }
        Prim::Float => {
            insns.push(0x000a); // move-result v0
            insns.push(0x000f); // return v0
        }
        _ => {
            insns.push(0x000a);
            insns.push(0x000f);
        }
    }
    let _ = shorty;

    let data = dex.classes[class_i]
        .class_data
        .as_mut()
        .ok_or_else(|| PassError::Message("missing class_data".into()))?;
    let method = if direct {
        &mut data.direct_methods[method_i]
    } else {
        &mut data.virtual_methods[method_i]
    };
    method.code = Some(CodeItem {
        registers_size: registers,
        ins_size: ins,
        outs_size: 2,
        debug_info: None,
        insns,
        tries: vec![],
        handlers: vec![],
    });
    Ok(())
}

fn rewrite_object_stub(
    dex: &mut DexFile,
    class_i: usize,
    direct: bool,
    method_i: usize,
    blob: &MethodBlob,
) -> Result<()> {
    let exec_name = match blob.ret {
        Prim::Void => "execV2",
        Prim::Long => "execJ2",
        Prim::Float => "execF2",
        Prim::Double => "execD2",
        Prim::Object => "execO2",
        _ => "execI2",
    };
    let ret_desc = match blob.ret {
        Prim::Void => "V",
        Prim::Long => "J",
        Prim::Float => "F",
        Prim::Double => "D",
        Prim::Object => "Ljava/lang/Object;",
        _ => "I",
    };
    let exec_idx = dex.intern_method(
        VM_CLASS,
        exec_name,
        ret_desc,
        &["I", "[J", "[Ljava/lang/Object;"],
    );
    let long_array = dex.intern_type("[J");
    let obj_array = dex.intern_type("[Ljava/lang/Object;");
    let float_bits = dex.intern_method("Ljava/lang/Float;", "floatToRawIntBits", "I", &["F"]);
    let double_bits = dex.intern_method("Ljava/lang/Double;", "doubleToRawLongBits", "J", &["D"]);
    if exec_idx > 0xffff || long_array > 0xffff || obj_array > 0xffff {
        return Err(PassError::Message(
            "ids overflow while emitting object VM stub".into(),
        ));
    }
    // `execO2` returns `Object`: the verifier wants the declared type back before the return.
    let return_cast = {
        let data = dex.classes[class_i]
            .class_data
            .as_ref()
            .ok_or_else(|| PassError::Message("missing class_data".into()))?;
        let method = if direct {
            &data.direct_methods[method_i]
        } else {
            &data.virtual_methods[method_i]
        };
        let return_type = dex
            .methods
            .get(method.method_idx as usize)
            .and_then(|id| dex.protos.get(id.proto_idx as usize))
            .map(|proto| proto.return_type_idx)
            .ok_or_else(|| PassError::Message("method prototype is missing".into()))?;
        let is_object = dex.type_descriptor(return_type).as_deref() == Some("Ljava/lang/Object;");
        if blob.ret != Prim::Object || is_object {
            None
        } else if return_type > 0xffff {
            return Err(PassError::Message(
                "type_ids overflow for the VM stub return type".into(),
            ));
        } else {
            Some(return_type as u16)
        }
    };
    let ins = blob.ins;
    let registers = ins.saturating_add(8);
    if registers > 255 {
        return Err(PassError::Message(
            "VM stub frame exceeds 255 registers".into(),
        ));
    }
    let param_base = registers - ins;
    let prim_count = blob.args.iter().filter(|arg| **arg != Prim::Object).count() as i32;
    let obj_count = blob.args.iter().filter(|arg| **arg == Prim::Object).count() as i32;
    let mut insns = Vec::new();
    // v0 id / counts, v1 long[], v2/v3 wide, v4 index, v5 Object[], v6 scratch, v7 scratch
    emit_const(&mut insns, 0, prim_count);
    insns.push(0x0123);
    insns.push(long_array as u16);
    emit_const(&mut insns, 0, obj_count);
    insns.push(0x0523);
    insns.push(obj_array as u16);

    let mut slot = param_base;
    let mut prim_i = 0i32;
    let mut obj_i = 0i32;
    for arg in &blob.args {
        if *arg == Prim::Object {
            emit_move_object_from16(&mut insns, 6, slot);
            emit_const(&mut insns, 4, obj_i);
            // aput-object v6, v5, v4
            insns.push(0x064d);
            insns.push(0x0405);
            obj_i += 1;
        } else {
            match arg {
                Prim::Long => emit_move_wide_from16(&mut insns, 2, slot),
                Prim::Double => {
                    emit_move_wide_from16(&mut insns, 2, slot);
                    emit_invoke_static_wide(&mut insns, double_bits as u16, 2);
                    insns.push(0x020b); // move-result-wide v2
                }
                Prim::Float => {
                    emit_move_from16(&mut insns, 6, slot);
                    emit_invoke_static_1(&mut insns, float_bits as u16, 6);
                    insns.push(0x060a); // move-result v6
                    insns.push(0x6281); // int-to-long v2, v6
                }
                _ => {
                    emit_move_from16(&mut insns, 6, slot);
                    insns.push(0x6281); // int-to-long v2, v6
                }
            }
            emit_const(&mut insns, 4, prim_i);
            insns.push(0x024c);
            insns.push(0x0401);
            prim_i += 1;
        }
        slot += arg.slot_count();
    }
    emit_const(&mut insns, 0, blob.id as i32);
    // invoke-static {v0, v1, v5} exec*2
    insns.push(0x3071);
    insns.push(exec_idx as u16);
    insns.push(0x0510); // 35c lists its registers from the low nibble: v0, v1, v5
    match blob.ret {
        Prim::Void => insns.push(0x000e),
        Prim::Long | Prim::Double => {
            insns.push(0x000b);
            insns.push(0x0010);
        }
        Prim::Object => {
            insns.push(0x000c); // move-result-object v0
            if let Some(type_idx) = return_cast {
                insns.push(0x001f); // check-cast v0, <declared return type>
                insns.push(type_idx);
            }
            insns.push(0x0011); // return-object v0
        }
        Prim::Float => {
            insns.push(0x000a);
            insns.push(0x000f);
        }
        _ => {
            insns.push(0x000a);
            insns.push(0x000f);
        }
    }
    let data = dex.classes[class_i]
        .class_data
        .as_mut()
        .ok_or_else(|| PassError::Message("missing class_data".into()))?;
    let method = if direct {
        &mut data.direct_methods[method_i]
    } else {
        &mut data.virtual_methods[method_i]
    };
    method.code = Some(CodeItem {
        registers_size: registers,
        ins_size: ins,
        outs_size: 3,
        debug_info: None,
        insns,
        tries: vec![],
        handlers: vec![],
    });
    Ok(())
}

fn emit_move_object_from16(insns: &mut Vec<u16>, dest: u16, src: u16) {
    insns.push(0x08 | (dest << 8));
    insns.push(src);
}

fn emit_const(insns: &mut Vec<u16>, dest: u16, value: i32) {
    if dest <= 15 && (-8..=7).contains(&value) {
        let nibble = (value as u8) & 0x0f;
        insns.push(0x12 | (u16::from(nibble) << 12) | (dest << 8));
    } else if (-32768..=32767).contains(&value) {
        insns.push(0x13 | (dest << 8));
        insns.push(value as u16);
    } else {
        insns.push(0x14 | (dest << 8));
        insns.push((value as u32 & 0xffff) as u16);
        insns.push(((value as u32) >> 16) as u16);
    }
}

fn emit_move_from16(insns: &mut Vec<u16>, dest: u16, src: u16) {
    insns.push(0x02 | (dest << 8));
    insns.push(src);
}

fn emit_move_wide_from16(insns: &mut Vec<u16>, dest: u16, src: u16) {
    insns.push(0x05 | (dest << 8));
    insns.push(src);
}

fn emit_invoke_static_1(insns: &mut Vec<u16>, method_idx: u16, arg: u16) {
    if arg <= 15 {
        insns.push(0x1071);
        insns.push(method_idx);
        insns.push(arg);
    } else {
        insns.push(0x0177);
        insns.push(method_idx);
        insns.push(arg);
    }
}

/// `invoke-static` of one `long`/`double` argument held in `arg` and `arg + 1`: a wide value
/// takes both registers of its pair in the argument list.
fn emit_invoke_static_wide(insns: &mut Vec<u16>, method_idx: u16, arg: u16) {
    if arg < 15 {
        insns.push(0x2071);
        insns.push(method_idx);
        insns.push(arg | ((arg + 1) << 4));
    } else {
        insns.push(0x0277);
        insns.push(method_idx);
        insns.push(arg);
    }
}

fn install_vm_vault(
    dex: &mut DexFile,
    blobs: &[u8],
    key: &[u8],
    isa: &[u8],
    bind: &[u8],
    bound: bool,
) -> Result<()> {
    let class_idx = dex.intern_type(VM_VAULT_CLASS);
    let object_idx = dex.intern_type("Ljava/lang/Object;");
    let blobs_field = dex.intern_field(VM_VAULT_CLASS, "BLOBS", "[B");
    let key_field = dex.intern_field(VM_VAULT_CLASS, "KEY", "[B");
    let isa_field = dex.intern_field(VM_VAULT_CLASS, "ISA", "[B");
    let bind_field = dex.intern_field(VM_VAULT_CLASS, "BIND", "[B");
    let mode_field = dex.intern_field(VM_VAULT_CLASS, "MODE", "I");
    let clinit_idx = dex.intern_method(VM_VAULT_CLASS, "<clinit>", "V", &[]);
    let init_idx = dex.intern_method(VM_VAULT_CLASS, "<init>", "V", &[]);
    let object_init = dex.intern_method("Ljava/lang/Object;", "<init>", "V", &[]);
    let byte_array_type = dex.intern_type("[B");
    if [blobs_field, key_field, isa_field, bind_field, mode_field]
        .iter()
        .any(|idx| *idx > 0xffff)
        || clinit_idx > 0xffff
        || init_idx > 0xffff
        || object_init > 0xffff
        || byte_array_type > 0xffff
    {
        return Err(PassError::Message(
            "ids overflow while injecting TakyaVmVault".into(),
        ));
    }

    let init_code = CodeItem {
        registers_size: 1,
        ins_size: 1,
        outs_size: 1,
        debug_info: None,
        insns: vec![0x1070, object_init as u16, 0x0000, 0x000e],
        tries: vec![],
        handlers: vec![],
    };
    let clinit = build_vm_clinit(
        byte_array_type as u16,
        blobs_field as u16,
        key_field as u16,
        isa_field as u16,
        bind_field as u16,
        mode_field as u16,
        blobs,
        key,
        isa,
        bind,
        bound,
    )?;
    let class_data = ClassData {
        static_fields: vec![
            EncodedField {
                field_idx: blobs_field,
                access_flags: ACC_PUBLIC | ACC_STATIC,
            },
            EncodedField {
                field_idx: key_field,
                access_flags: ACC_PUBLIC | ACC_STATIC,
            },
            EncodedField {
                field_idx: isa_field,
                access_flags: ACC_PUBLIC | ACC_STATIC,
            },
            EncodedField {
                field_idx: bind_field,
                access_flags: ACC_PUBLIC | ACC_STATIC,
            },
            EncodedField {
                field_idx: mode_field,
                access_flags: ACC_PUBLIC | ACC_STATIC,
            },
        ],
        instance_fields: vec![],
        direct_methods: vec![
            EncodedMethod {
                method_idx: clinit_idx,
                access_flags: ACC_STATIC | ACC_CONSTRUCTOR,
                code: Some(clinit),
            },
            EncodedMethod {
                method_idx: init_idx,
                access_flags: ACC_PRIVATE | ACC_CONSTRUCTOR,
                code: Some(init_code),
            },
        ],
        virtual_methods: vec![],
    };
    if let Some(existing) = dex.class_by_descriptor(VM_VAULT_CLASS) {
        let class = &mut dex.classes[existing];
        class.access_flags = ACC_PUBLIC | ACC_FINAL;
        class.superclass_idx = object_idx;
        class.class_data = Some(class_data);
        class.static_values = None;
        return Ok(());
    }
    dex.classes.push(ClassDef {
        class_idx,
        access_flags: ACC_PUBLIC | ACC_FINAL,
        superclass_idx: object_idx,
        interfaces: vec![],
        source_file_idx: NO_INDEX,
        annotations: None,
        class_data: Some(class_data),
        static_values: None,
    });
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn build_vm_clinit(
    byte_array_type: u16,
    blobs_field: u16,
    key_field: u16,
    isa_field: u16,
    bind_field: u16,
    mode_field: u16,
    blobs: &[u8],
    key: &[u8],
    isa: &[u8],
    bind: &[u8],
    bound: bool,
) -> Result<CodeItem> {
    let mut prefix = Vec::new();
    let mut arrays = Vec::new();
    let mode = if bound { 1u16 } else { 0 };
    prefix.push(0x0012 | (mode << 12));
    prefix.push(0x0067);
    prefix.push(mode_field);
    emit_array(
        &mut prefix,
        byte_array_type,
        blobs_field,
        blobs,
        &mut arrays,
    )?;
    emit_array(&mut prefix, byte_array_type, key_field, key, &mut arrays)?;
    emit_array(&mut prefix, byte_array_type, isa_field, isa, &mut arrays)?;
    emit_array(&mut prefix, byte_array_type, bind_field, bind, &mut arrays)?;
    prefix.push(0x000e);
    if prefix.len() % 2 == 1 {
        prefix.push(0x0000);
    }
    let mut insns = prefix;
    for (fill_pc, data) in arrays {
        if insns.len() % 2 == 1 {
            insns.push(0x0000);
        }
        let payload_pc = insns.len();
        let rel = payload_pc as i32 - fill_pc as i32;
        insns[fill_pc + 1] = (rel as u32 & 0xffff) as u16;
        insns[fill_pc + 2] = ((rel as u32) >> 16) as u16;
        insns.push(0x0300);
        insns.push(1);
        insns.push((data.len() as u32 & 0xffff) as u16);
        insns.push((data.len() as u32 >> 16) as u16);
        let mut i = 0usize;
        while i < data.len() {
            let lo = data[i];
            let hi = if i + 1 < data.len() { data[i + 1] } else { 0 };
            insns.push(u16::from(lo) | (u16::from(hi) << 8));
            i += 2;
        }
    }
    Ok(CodeItem {
        registers_size: 1,
        ins_size: 0,
        outs_size: 0,
        debug_info: None,
        insns,
        tries: vec![],
        handlers: vec![],
    })
}

fn emit_array(
    insns: &mut Vec<u16>,
    byte_array_type: u16,
    field_idx: u16,
    data: &[u8],
    arrays: &mut Vec<(usize, Vec<u8>)>,
) -> Result<()> {
    if data.len() > 32767 {
        insns.push(0x0014);
        insns.push((data.len() as u32 & 0xffff) as u16);
        insns.push((data.len() as u32 >> 16) as u16);
    } else if data.len() <= 7 {
        insns.push(0x0012 | ((data.len() as u16) << 12));
    } else {
        insns.push(0x0013);
        insns.push(data.len() as u16);
    }
    insns.push(0x0023);
    insns.push(byte_array_type);
    let fill_pc = insns.len();
    insns.push(0x0026);
    insns.push(0);
    insns.push(0);
    insns.push(0x0069);
    insns.push(field_idx);
    arrays.push((fill_pc, data.to_vec()));
    Ok(())
}
