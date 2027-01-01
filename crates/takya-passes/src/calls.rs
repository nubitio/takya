//! Opt-in call hiding: selected `invoke-*` sites become generated trampolines.
//!
//! Targets come from `callHiding.targets`. Callers are methods annotated with
//! `@TakyaHideCalls`, listed in `callHiding.methods`, or every app method when
//! `callHiding.enabled` is true and the caller list is empty. Trampolines
//! resolve the original member through [`TakyaCalls`] using vault-encrypted
//! class, method and prototype names. `invoke-super`, `invoke-polymorphic` and
//! constructors whose `new-instance` is not adjacent are left unchanged.

use std::collections::{BTreeMap, BTreeSet};

use takya_dex::{
    ClassData, ClassDef, CodeItem, DexFile, EncodedMethod, NO_INDEX, encode_const,
    replace_instructions, walk_instructions,
};
use takya_mapping::descriptor_to_dotted;

use crate::error::{PassError, Result};
use crate::pass::{Pass, PassContext, PassReport};
use crate::vault::{STRINGS_CLASS, site_salt};

pub const HIDE_CALLS_DESC: &str = "Lio/nubit/takya/runtime/TakyaHideCalls;";
pub const CALLS_CLASS: &str = "Lio/nubit/takya/runtime/TakyaCalls;";
pub const TRAMPOLINE_CLASS: &str = "Lio/nubit/takya/runtime/TakyaCallTrampoline;";

const ACC_PUBLIC: u32 = 0x0001;
const ACC_STATIC: u32 = 0x0008;
const ACC_FINAL: u32 = 0x0010;
const ACC_CONSTRUCTOR: u32 = 0x1_0000;

const KIND_STATIC: i32 = 0;
const KIND_VIRTUAL: i32 = 1;
const KIND_INTERFACE: i32 = 2;
const KIND_CTOR: i32 = 3;

/// One hidden invoke, collected before the vault layout is finalized.
#[derive(Debug, Clone)]
pub(crate) struct HiddenCall {
    pub class_i: usize,
    pub direct: bool,
    pub method_i: usize,
    pub pc: u32,
    pub new_instance_pc: Option<u32>,
    #[allow(dead_code)]
    pub opcode: u8,
    pub registers: Vec<u16>,
    pub target_class: String,
    pub target_name: String,
    pub proto: String,
    pub return_desc: String,
    pub params: Vec<String>,
    pub kind: i32,
    pub trampoline_name: String,
    pub class_logical: u32,
    pub name_logical: u32,
    pub proto_logical: u32,
}

/// Collect matching invokes and intern their names in the vault.
pub(crate) fn collect_call_hiding(ctx: &mut PassContext<'_>) -> Result<Vec<HiddenCall>> {
    if !call_hiding_active(ctx) {
        return Ok(Vec::new());
    }
    let mut hidden = Vec::new();
    let class_count = ctx.dex.classes.len();
    for class_i in 0..class_count {
        collect_class(ctx, class_i, &mut hidden)?;
    }
    Ok(hidden)
}

/// Rewrite collected invokes and install trampoline methods.
pub(crate) fn rewrite_call_hiding(ctx: &mut PassContext<'_>, hidden: &[HiddenCall]) -> Result<u64> {
    if hidden.is_empty() {
        return Ok(0);
    }
    intern_runtime_methods(ctx.dex)?;
    let mut trampolines: BTreeMap<String, TrampolineSpec> = BTreeMap::new();
    for call in hidden {
        trampolines
            .entry(call.trampoline_name.clone())
            .or_insert_with(|| TrampolineSpec::from_call(call));
    }
    install_trampolines(ctx, &trampolines)?;
    let mut rewritten = 0u64;
    let mut by_method: BTreeMap<(usize, bool, usize), Vec<&HiddenCall>> = BTreeMap::new();
    for call in hidden {
        by_method
            .entry((call.class_i, call.direct, call.method_i))
            .or_default()
            .push(call);
    }
    for ((class_i, direct, method_i), group) in by_method {
        rewrite_method(ctx, class_i, direct, method_i, &group)?;
        rewritten += group.len() as u64;
    }
    ctx.report.calls_hidden += rewritten;
    ctx.report.notes.push(format!(
        "{}: hid {rewritten} call site(s) behind {} trampoline(s)",
        ctx.dex_name,
        trampolines.len()
    ));
    for spec in trampolines.values() {
        ctx.report.notes.push(format!(
            "call-hide {} -> {}.{}{}",
            spec.original, TRAMPOLINE_CLASS, spec.name, spec.trampoline_proto
        ));
    }
    Ok(rewritten)
}

/// Pass wrapper used when collect+rewrite happen together after vault finalize.
/// Prefer the two-phase helpers from `protect_app`.
#[derive(Debug, Default)]
pub struct CallHidingPass;

impl Pass for CallHidingPass {
    fn name(&self) -> &'static str {
        "call-hiding"
    }

    fn run(&self, ctx: &mut PassContext<'_>) -> Result<PassReport> {
        let hidden = collect_call_hiding(ctx)?;
        let n = rewrite_call_hiding(ctx, &hidden)?;
        Ok(PassReport {
            name: "call-hiding".into(),
            changed: n > 0,
            encrypted: n,
            excluded: 0,
        })
    }
}

fn call_hiding_active(ctx: &PassContext<'_>) -> bool {
    ctx.config.call_hiding_enabled
        || !ctx.config.call_hiding_targets.is_empty()
        || !ctx.config.call_hiding_methods.is_empty()
        || dex_has_hide_annotation(ctx.dex)
}

fn dex_has_hide_annotation(dex: &DexFile) -> bool {
    dex.classes.iter().any(|class| {
        class.annotations.as_ref().is_some_and(|dir| {
            dir.class_annotations.iter().any(|item| {
                dex.type_descriptor(item.annotation.type_idx)
                    .is_some_and(|d| d == HIDE_CALLS_DESC)
            }) || dir.methods.iter().any(|method| {
                method.annotations.iter().any(|item| {
                    dex.type_descriptor(item.annotation.type_idx)
                        .is_some_and(|d| d == HIDE_CALLS_DESC)
                })
            })
        })
    })
}

fn collect_class(
    ctx: &mut PassContext<'_>,
    class_i: usize,
    hidden: &mut Vec<HiddenCall>,
) -> Result<()> {
    let class_desc = ctx
        .dex
        .type_descriptor(ctx.dex.classes[class_i].class_idx)
        .unwrap_or_default();
    if class_desc.starts_with("Lio/nubit/takya/runtime/") {
        return Ok(());
    }
    let class_marked = class_has_hide(ctx.dex, class_i);
    let original = resolve_class(ctx, &class_desc);
    let Some(data) = ctx.dex.classes[class_i].class_data.clone() else {
        return Ok(());
    };
    for (direct, methods) in [(true, data.direct_methods), (false, data.virtual_methods)] {
        for (method_i, method) in methods.into_iter().enumerate() {
            let Some(code) = method.code.as_ref() else {
                continue;
            };
            let method_name = method_name(ctx.dex, method.method_idx);
            let caller_selected = class_marked
                || method_has_hide(ctx.dex, class_i, method.method_idx)
                || caller_listed(ctx, &original, &method_name)
                || (ctx.config.call_hiding_enabled && ctx.config.call_hiding_methods.is_empty());
            if !caller_selected {
                continue;
            }
            if crate::virtualize::selected_for_virtualize(
                ctx.dex,
                ctx.mapping,
                ctx.config,
                class_i,
                method.method_idx,
            ) {
                ctx.report.warn(
                    "call_hiding",
                    format!(
                        "{original}.{method_name}: skipped (virtualization wins over call hiding)"
                    ),
                    Some(original.clone()),
                    Some(method_name.clone()),
                );
                continue;
            }
            collect_method(ctx, class_i, direct, method_i, code, hidden)?;
        }
    }
    Ok(())
}

fn collect_method(
    ctx: &mut PassContext<'_>,
    class_i: usize,
    direct: bool,
    method_i: usize,
    code: &CodeItem,
    hidden: &mut Vec<HiddenCall>,
) -> Result<()> {
    let decoded = walk_instructions(&code.insns)?;
    let mut i = 0usize;
    while i < decoded.len() {
        let insn = &decoded[i];
        if !is_invoke(insn.opcode) {
            i += 1;
            continue;
        }
        if matches!(insn.opcode, 0x6f | 0x75 | 0xfa | 0xfb | 0xfc | 0xfd) {
            skip_call(ctx, "unsupported invoke kind");
            i += 1;
            continue;
        }
        let Some(method_idx) = insn.index else {
            i += 1;
            continue;
        };
        let Some(info) = method_info(ctx.dex, method_idx) else {
            i += 1;
            continue;
        };
        if info.class.starts_with("Lio/nubit/takya/runtime/")
            || !target_matches(ctx, &info.class, &info.name, &info.proto)
        {
            i += 1;
            continue;
        }
        let registers = invoke_registers(&code.insns, insn.pc, insn.opcode)?;
        if registers.len() > 5 || registers.iter().any(|&r| r > 15) {
            let consecutive =
                registers.windows(2).all(|w| w[1] == w[0] + 1) || registers.len() <= 1;
            if !consecutive {
                skip_call(ctx, "invoke registers are not consecutive");
                i += 1;
                continue;
            }
        }
        let mut new_instance_pc = None;
        let mut kind = match insn.opcode {
            0x71 | 0x77 => KIND_STATIC,
            0x72 | 0x78 => KIND_INTERFACE,
            0x70 | 0x76 if info.name == "<init>" => KIND_CTOR,
            _ => KIND_VIRTUAL,
        };
        if kind == KIND_CTOR {
            if i == 0 {
                skip_call(ctx, "constructor invoke without new-instance");
                i += 1;
                continue;
            }
            let prev = &decoded[i - 1];
            if prev.opcode != 0x22 {
                skip_call(ctx, "constructor new-instance is not adjacent");
                i += 1;
                continue;
            }
            new_instance_pc = Some(prev.pc);
            kind = KIND_CTOR;
        }
        let master = *ctx.vault.master();
        let class_desc = ctx
            .dex
            .type_descriptor(ctx.dex.classes[class_i].class_idx)
            .unwrap_or_default();
        let caller = method_name(
            ctx.dex,
            if direct {
                ctx.dex.classes[class_i]
                    .class_data
                    .as_ref()
                    .unwrap()
                    .direct_methods[method_i]
                    .method_idx
            } else {
                ctx.dex.classes[class_i]
                    .class_data
                    .as_ref()
                    .unwrap()
                    .virtual_methods[method_i]
                    .method_idx
            },
        );
        let salt_base = site_salt(&master, &ctx.dex_name, &class_desc, &caller, insn.pc);
        let class_logical = ctx
            .vault
            .intern_site(&java_class_name(&info.class), salt_base);
        let name_logical = ctx.vault.intern_site(&info.name, salt_base ^ 0x9e37_79b9);
        let proto_logical = ctx.vault.intern_site(&info.proto, salt_base ^ 0x85eb_ca6b);
        let trampoline_name = format!("t{}", hidden.len());
        hidden.push(HiddenCall {
            class_i,
            direct,
            method_i,
            pc: insn.pc,
            new_instance_pc,
            opcode: insn.opcode,
            registers,
            target_class: info.class,
            target_name: info.name,
            proto: info.proto,
            return_desc: info.return_desc,
            params: info.params,
            kind,
            trampoline_name,
            class_logical,
            name_logical,
            proto_logical,
        });
        i += 1;
    }
    Ok(())
}

struct MethodInfo {
    class: String,
    name: String,
    proto: String,
    return_desc: String,
    params: Vec<String>,
}

fn method_info(dex: &DexFile, method_idx: u32) -> Option<MethodInfo> {
    let method = dex.methods.get(method_idx as usize)?;
    let class = dex.type_descriptor(u32::from(method.class_idx))?;
    let name = dex.string_lossy(method.name_idx)?;
    let proto = dex.protos.get(method.proto_idx as usize)?;
    let return_desc = dex.type_descriptor(proto.return_type_idx)?;
    let mut params = Vec::new();
    let mut proto_text = String::from("(");
    for &p in &proto.parameters {
        let desc = dex.type_descriptor(u32::from(p))?;
        proto_text.push_str(&desc);
        params.push(desc);
    }
    proto_text.push(')');
    proto_text.push_str(&return_desc);
    Some(MethodInfo {
        class,
        name,
        proto: proto_text,
        return_desc,
        params,
    })
}

fn target_matches(ctx: &PassContext<'_>, class: &str, name: &str, proto: &str) -> bool {
    if ctx.config.call_hiding_targets.is_empty() {
        return false;
    }
    let dotted = descriptor_to_dotted(class);
    let full = format!("{class}->{name}{proto}");
    let dotted_method = format!("{dotted}.{name}");
    ctx.config.call_hiding_targets.iter().any(|pattern| {
        pattern == &full
            || pattern == &dotted_method
            || pattern == name
            || pattern == class
            || pattern == &dotted
            || pattern
                .strip_suffix(".*")
                .is_some_and(|prefix| dotted.starts_with(prefix) || class.starts_with(prefix))
    })
}

fn invoke_registers(insns: &[u16], pc: u32, opcode: u8) -> Result<Vec<u16>> {
    let i = pc as usize;
    if matches!(opcode, 0x74..=0x78) {
        let count = (insns[i] >> 8) as usize;
        let start = insns[i + 2];
        return Ok((0..count).map(|n| start + n as u16).collect());
    }
    let count = (insns[i] >> 12) as usize;
    let packed = insns[i + 2];
    let g = insns[i] >> 8 & 0x0f;
    let mut regs = Vec::new();
    let nibbles = [
        packed & 0x0f,
        (packed >> 4) & 0x0f,
        (packed >> 8) & 0x0f,
        (packed >> 12) & 0x0f,
        g,
    ];
    for &reg in nibbles.iter().take(count) {
        regs.push(reg);
    }
    Ok(regs)
}

fn is_invoke(opcode: u8) -> bool {
    matches!(opcode, 0x6e..=0x72 | 0x74..=0x78)
}

struct TrampolineSpec {
    name: String,
    original: String,
    trampoline_proto: String,
    return_desc: String,
    params: Vec<String>,
    kind: i32,
    class_logical: u32,
    name_logical: u32,
    proto_logical: u32,
}

impl TrampolineSpec {
    fn from_call(call: &HiddenCall) -> Self {
        let mut params = Vec::new();
        if call.kind != KIND_STATIC && call.kind != KIND_CTOR {
            params.push(call.target_class.clone());
        }
        params.extend(call.params.clone());
        let return_desc = if call.kind == KIND_CTOR {
            call.target_class.clone()
        } else {
            call.return_desc.clone()
        };
        let mut trampoline_proto = String::from("(");
        for p in &params {
            trampoline_proto.push_str(p);
        }
        trampoline_proto.push(')');
        trampoline_proto.push_str(&return_desc);
        Self {
            name: call.trampoline_name.clone(),
            original: format!("{}->{}{}", call.target_class, call.target_name, call.proto),
            trampoline_proto,
            return_desc,
            params,
            kind: call.kind,
            class_logical: call.class_logical,
            name_logical: call.name_logical,
            proto_logical: call.proto_logical,
        }
    }
}

fn intern_runtime_methods(dex: &mut DexFile) -> Result<()> {
    let invoke = dex.intern_method(
        CALLS_CLASS,
        "invoke",
        "Ljava/lang/Object;",
        &[
            "I",
            "I",
            "I",
            "I",
            "I",
            "I",
            "I",
            "Ljava/lang/Object;",
            "[Ljava/lang/Object;",
        ],
    );
    let decoder = dex.intern_method(STRINGS_CLASS, "d", "Ljava/lang/String;", &["I", "I"]);
    if invoke > 0xffff || decoder > 0xffff {
        return Err(PassError::Message(
            "method_ids overflow while hiding calls".into(),
        ));
    }
    Ok(())
}

fn install_trampolines(
    ctx: &mut PassContext<'_>,
    trampolines: &BTreeMap<String, TrampolineSpec>,
) -> Result<()> {
    if trampolines.is_empty() {
        return Ok(());
    }
    let class_idx = ctx.dex.intern_type(TRAMPOLINE_CLASS);
    let object_idx = ctx.dex.intern_type("Ljava/lang/Object;");
    let init_idx = ctx.dex.intern_method(TRAMPOLINE_CLASS, "<init>", "V", &[]);
    let object_init = ctx
        .dex
        .intern_method("Ljava/lang/Object;", "<init>", "V", &[]);
    let mut directs = vec![EncodedMethod {
        method_idx: init_idx,
        access_flags: ACC_PUBLIC | ACC_CONSTRUCTOR,
        code: Some(CodeItem {
            registers_size: 1,
            ins_size: 1,
            outs_size: 1,
            debug_info: None,
            insns: vec![0x1070, object_init as u16, 0x0000, 0x000e],
            tries: vec![],
            handlers: vec![],
        }),
    }];
    for spec in trampolines.values() {
        let param_refs: Vec<&str> = spec.params.iter().map(String::as_str).collect();
        let method_idx =
            ctx.dex
                .intern_method(TRAMPOLINE_CLASS, &spec.name, &spec.return_desc, &param_refs);
        if method_idx > 0xffff {
            return Err(PassError::Message(
                "method_ids overflow while installing trampolines".into(),
            ));
        }
        let code = emit_trampoline(ctx, spec)?;
        directs.push(EncodedMethod {
            method_idx,
            access_flags: ACC_PUBLIC | ACC_STATIC,
            code: Some(code),
        });
    }
    let class_data = ClassData {
        static_fields: vec![],
        instance_fields: vec![],
        direct_methods: directs,
        virtual_methods: vec![],
    };
    if let Some(existing) = ctx.dex.class_by_descriptor(TRAMPOLINE_CLASS) {
        ctx.dex.classes[existing].class_data = Some(class_data);
        return Ok(());
    }
    ctx.dex.classes.push(ClassDef {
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

fn emit_trampoline(ctx: &mut PassContext<'_>, spec: &TrampolineSpec) -> Result<CodeItem> {
    let class_site = ctx.vault.site(spec.class_logical);
    let name_site = ctx.vault.site(spec.name_logical);
    let proto_site = ctx.vault.site(spec.proto_logical);
    let ins_size = param_width(&spec.params);
    let locals = 12u16;
    let registers_size = locals + ins_size;
    let param_base = locals;
    let mut insns = Vec::new();
    let arg_count =
        spec.params.len() as i32 - i32::from(spec.kind != KIND_STATIC && spec.kind != KIND_CTOR);
    insns.extend(encode_const(11, arg_count)?);
    let array_type = ctx.dex.intern_type("[Ljava/lang/Object;") as u16;
    // new-array v9, v11, type
    insns.push(0x23 | (9 << 8) | (11 << 12));
    insns.push(array_type);

    let mut cursor = param_base;
    if spec.kind != KIND_STATIC && spec.kind != KIND_CTOR {
        cursor += 1; // receiver stays in its register; packed args start after
    }
    let packed_params: Vec<(u16, String)> = spec
        .params
        .iter()
        .skip(usize::from(
            spec.kind != KIND_STATIC && spec.kind != KIND_CTOR,
        ))
        .map(|desc| {
            let reg = cursor;
            cursor += width_of(desc);
            (reg, desc.clone())
        })
        .collect();
    for (arg_i, (reg, desc)) in packed_params.into_iter().enumerate() {
        box_and_store(ctx, &mut insns, &desc, reg, arg_i as i32)?;
    }

    insns.extend(encode_const(0, spec.kind)?);
    insns.extend(encode_const(1, class_site.mixed_id)?);
    insns.extend(encode_const(2, class_site.salt as i32)?);
    insns.extend(encode_const(3, name_site.mixed_id)?);
    insns.extend(encode_const(4, name_site.salt as i32)?);
    insns.extend(encode_const(5, proto_site.mixed_id)?);
    insns.extend(encode_const(6, proto_site.salt as i32)?);
    if spec.kind == KIND_STATIC || spec.kind == KIND_CTOR {
        insns.push(0x12 | (7 << 8)); // const/4 v7, #0  (null)
    } else {
        insns.push(0x07 | (7 << 8) | (param_base << 12)); // move-object v7, recv
        if param_base > 15 {
            insns.pop();
            insns.push(0x08 | (7 << 8));
            insns.push(param_base);
        }
    }
    insns.push(0x07 | (8 << 8) | (9 << 12)); // move-object v8, v9
    let invoke_idx = ctx.dex.intern_method(
        CALLS_CLASS,
        "invoke",
        "Ljava/lang/Object;",
        &[
            "I",
            "I",
            "I",
            "I",
            "I",
            "I",
            "I",
            "Ljava/lang/Object;",
            "[Ljava/lang/Object;",
        ],
    ) as u16;
    // invoke-static/range {v0 .. v8}
    insns.push(0x0977);
    insns.push(invoke_idx);
    insns.push(0);
    insns.push(0x0c | (10 << 8)); // move-result-object v10
    emit_return(ctx, &mut insns, spec)?;
    Ok(CodeItem {
        registers_size,
        ins_size,
        outs_size: 9,
        debug_info: None,
        insns,
        tries: vec![],
        handlers: vec![],
    })
}

fn box_and_store(
    ctx: &mut PassContext<'_>,
    insns: &mut Vec<u16>,
    desc: &str,
    reg: u16,
    index: i32,
) -> Result<()> {
    match desc {
        "I" | "Z" | "B" | "S" | "C" => {
            let (owner, meth) = match desc {
                "Z" => ("Ljava/lang/Boolean;", "valueOf"),
                "B" => ("Ljava/lang/Byte;", "valueOf"),
                "S" => ("Ljava/lang/Short;", "valueOf"),
                "C" => ("Ljava/lang/Character;", "valueOf"),
                _ => ("Ljava/lang/Integer;", "valueOf"),
            };
            let ret = match desc {
                "Z" => "Ljava/lang/Boolean;",
                "B" => "Ljava/lang/Byte;",
                "S" => "Ljava/lang/Short;",
                "C" => "Ljava/lang/Character;",
                _ => "Ljava/lang/Integer;",
            };
            let idx = ctx.dex.intern_method(owner, meth, ret, &[desc]) as u16;
            emit_invoke_static_reg(insns, idx, reg, 1)?;
            insns.push(0x0c | (10 << 8));
        }
        "J" => {
            let idx =
                ctx.dex
                    .intern_method("Ljava/lang/Long;", "valueOf", "Ljava/lang/Long;", &["J"])
                    as u16;
            emit_invoke_static_reg(insns, idx, reg, 2)?;
            insns.push(0x0c | (10 << 8));
        }
        "F" => {
            let idx =
                ctx.dex
                    .intern_method("Ljava/lang/Float;", "valueOf", "Ljava/lang/Float;", &["F"])
                    as u16;
            emit_invoke_static_reg(insns, idx, reg, 1)?;
            insns.push(0x0c | (10 << 8));
        }
        "D" => {
            let idx = ctx.dex.intern_method(
                "Ljava/lang/Double;",
                "valueOf",
                "Ljava/lang/Double;",
                &["D"],
            ) as u16;
            emit_invoke_static_reg(insns, idx, reg, 2)?;
            insns.push(0x0c | (10 << 8));
        }
        _ => {
            if reg <= 15 {
                insns.push(0x07 | (10 << 8) | (reg << 12));
            } else {
                insns.push(0x08 | (10 << 8));
                insns.push(reg);
            }
        }
    }
    insns.extend(encode_const(11, index)?);
    // aput-object v10, v9, v11
    insns.push(0x4d | (10 << 8));
    insns.push(9 | (11 << 8));
    Ok(())
}

fn emit_invoke_static_reg(
    insns: &mut Vec<u16>,
    method_idx: u16,
    reg: u16,
    width: u16,
) -> Result<()> {
    if width == 1 && reg <= 15 {
        insns.push(0x1071);
        insns.push(method_idx);
        insns.push(reg);
        return Ok(());
    }
    if width == 2 && reg < 15 {
        insns.push(0x2071);
        insns.push(method_idx);
        insns.push(reg | ((reg + 1) << 4));
        return Ok(());
    }
    insns.push(0x77 | (width << 8));
    insns.push(method_idx);
    insns.push(reg);
    Ok(())
}

fn emit_return(
    ctx: &mut PassContext<'_>,
    insns: &mut Vec<u16>,
    spec: &TrampolineSpec,
) -> Result<()> {
    match spec.return_desc.as_str() {
        "V" => {
            insns.push(0x000e);
        }
        "I" | "Z" | "B" | "S" | "C" => {
            let (owner, meth) = match spec.return_desc.as_str() {
                "Z" => ("Ljava/lang/Boolean;", "booleanValue"),
                "B" => ("Ljava/lang/Byte;", "byteValue"),
                "S" => ("Ljava/lang/Short;", "shortValue"),
                "C" => ("Ljava/lang/Character;", "charValue"),
                _ => ("Ljava/lang/Integer;", "intValue"),
            };
            let cast = ctx.dex.intern_type(owner) as u16;
            insns.push(0x1f | (10 << 8));
            insns.push(cast);
            let idx = ctx
                .dex
                .intern_method(owner, meth, spec.return_desc.as_str(), &[])
                as u16;
            insns.push(0x106e);
            insns.push(idx);
            insns.push(10);
            insns.push(0x0a | (10 << 8));
            insns.push(0x0f | (10 << 8));
        }
        "J" => {
            let cast = ctx.dex.intern_type("Ljava/lang/Long;") as u16;
            insns.push(0x1f | (10 << 8));
            insns.push(cast);
            let idx = ctx
                .dex
                .intern_method("Ljava/lang/Long;", "longValue", "J", &[])
                as u16;
            insns.push(0x106e);
            insns.push(idx);
            insns.push(10);
            insns.push(0x0b | (10 << 8));
            insns.push(0x10 | (10 << 8));
        }
        "F" => {
            let cast = ctx.dex.intern_type("Ljava/lang/Float;") as u16;
            insns.push(0x1f | (10 << 8));
            insns.push(cast);
            let idx = ctx
                .dex
                .intern_method("Ljava/lang/Float;", "floatValue", "F", &[])
                as u16;
            insns.push(0x106e);
            insns.push(idx);
            insns.push(10);
            insns.push(0x0a | (10 << 8));
            insns.push(0x0f | (10 << 8));
        }
        "D" => {
            let cast = ctx.dex.intern_type("Ljava/lang/Double;") as u16;
            insns.push(0x1f | (10 << 8));
            insns.push(cast);
            let idx = ctx
                .dex
                .intern_method("Ljava/lang/Double;", "doubleValue", "D", &[])
                as u16;
            insns.push(0x106e);
            insns.push(idx);
            insns.push(10);
            insns.push(0x0b | (10 << 8));
            insns.push(0x10 | (10 << 8));
        }
        other => {
            if other != "Ljava/lang/Object;" {
                let cast = ctx.dex.intern_type(other) as u16;
                insns.push(0x1f | (10 << 8));
                insns.push(cast);
            }
            insns.push(0x11 | (10 << 8));
        }
    }
    Ok(())
}

fn rewrite_method(
    ctx: &mut PassContext<'_>,
    class_i: usize,
    direct: bool,
    method_i: usize,
    group: &[&HiddenCall],
) -> Result<()> {
    let mut tramp_ids = Vec::new();
    for call in group {
        let spec_name = call.trampoline_name.as_str();
        let tramp_idx = ctx
            .dex
            .methods
            .iter()
            .position(|m| {
                ctx.dex.type_descriptor(u32::from(m.class_idx)).as_deref() == Some(TRAMPOLINE_CLASS)
                    && ctx.dex.string_lossy(m.name_idx).as_deref() == Some(spec_name)
            })
            .ok_or_else(|| PassError::Message("trampoline method missing".into()))?
            as u16;
        tramp_ids.push(tramp_idx);
    }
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
    let mut replacements = BTreeMap::new();
    for (call, tramp_idx) in group.iter().zip(tramp_ids) {
        if let Some(new_pc) = call.new_instance_pc {
            replacements.insert(new_pc, vec![0x0000]);
        }
        let mut regs = call.registers.clone();
        if call.kind == KIND_CTOR && !regs.is_empty() {
            regs.remove(0);
        }
        let mut units = encode_invoke_static_regs(tramp_idx, &regs)?;
        match call.return_desc.as_str() {
            "V" if call.kind != KIND_CTOR => {}
            "J" | "D" if call.kind != KIND_CTOR => {
                // move-result-wide must stay if the original had one; leave following insn.
            }
            _ => {}
        }
        if call.kind == KIND_CTOR {
            let dest = call.registers.first().copied().unwrap_or(0);
            units.extend(takya_dex::encode_move_result_object(dest)?);
        }
        replacements.insert(call.pc, units);
        code.outs_size = code.outs_size.max(regs.len() as u16);
    }
    replace_instructions(code, &replacements)?;
    Ok(())
}

fn encode_invoke_static_regs(method_idx: u16, regs: &[u16]) -> Result<Vec<u16>> {
    if regs.len() > 5 || regs.iter().any(|&r| r > 15) {
        let consecutive = regs.windows(2).all(|w| w[1] == w[0] + 1) || regs.len() <= 1;
        if !consecutive {
            return Err(PassError::Message(
                "hidden invoke registers are not consecutive for invoke/range".into(),
            ));
        }
        let start = regs.first().copied().unwrap_or(0);
        if start > 255 {
            return Err(PassError::Message("invoke register overflow".into()));
        }
        return Ok(vec![0x77 | ((regs.len() as u16) << 8), method_idx, start]);
    }
    let count = regs.len() as u16;
    let g = regs.get(4).copied().unwrap_or(0);
    let c = regs.first().copied().unwrap_or(0);
    let d = regs.get(1).copied().unwrap_or(0);
    let e = regs.get(2).copied().unwrap_or(0);
    let f = regs.get(3).copied().unwrap_or(0);
    Ok(vec![
        0x71 | (count << 12) | (g << 8),
        method_idx,
        c | (d << 4) | (e << 8) | (f << 12),
    ])
}

fn param_width(params: &[String]) -> u16 {
    params.iter().map(|p| width_of(p)).sum()
}

fn width_of(desc: &str) -> u16 {
    if desc == "J" || desc == "D" { 2 } else { 1 }
}

fn java_class_name(desc: &str) -> String {
    if let Some(inner) = desc.strip_prefix('L').and_then(|s| s.strip_suffix(';')) {
        inner.replace('/', ".")
    } else {
        desc.replace('/', ".")
    }
}

fn skip_call(ctx: &mut PassContext<'_>, reason: &str) {
    ctx.report.warn(
        "call_hiding",
        format!("skipped call ({reason})"),
        None,
        None,
    );
}

fn class_has_hide(dex: &DexFile, class_i: usize) -> bool {
    let Some(dir) = &dex.classes[class_i].annotations else {
        return false;
    };
    dir.class_annotations.iter().any(|item| {
        dex.type_descriptor(item.annotation.type_idx)
            .is_some_and(|d| d == HIDE_CALLS_DESC)
    })
}

fn method_has_hide(dex: &DexFile, class_i: usize, method_idx: u32) -> bool {
    let Some(dir) = &dex.classes[class_i].annotations else {
        return false;
    };
    dir.methods.iter().any(|method| {
        method.method_idx == method_idx
            && method.annotations.iter().any(|item| {
                dex.type_descriptor(item.annotation.type_idx)
                    .is_some_and(|d| d == HIDE_CALLS_DESC)
            })
    })
}

fn caller_listed(ctx: &PassContext<'_>, class_name: &str, method_name: &str) -> bool {
    let dotted = format!("{class_name}.{method_name}");
    ctx.config.call_hiding_methods.iter().any(|pattern| {
        pattern == &dotted
            || pattern == method_name
            || pattern
                .strip_suffix(".*")
                .is_some_and(|prefix| dotted.starts_with(prefix) || class_name.starts_with(prefix))
    })
}

fn method_name(dex: &DexFile, method_idx: u32) -> String {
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

#[allow(dead_code)]
fn unique_targets(hidden: &[HiddenCall]) -> BTreeSet<String> {
    hidden.iter().map(|c| c.trampoline_name.clone()).collect()
}
