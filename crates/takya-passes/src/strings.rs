//! Conservative `const-string` encryption pass (ADR-004).

use std::collections::{BTreeMap, HashMap, HashSet};

use takya_dex::{
    CodeItem, DexFile, EncodedMethod, const_string_dest, encode_const, encode_invoke_static_2,
    encode_move_result_object, pc_line_table, replace_instructions_with_prologue,
    walk_instructions,
};
use takya_mapping::{descriptor_to_dotted, package_of};

use crate::error::{PassError, Result};
use crate::pass::{Pass, PassContext, PassReport};
use crate::vault::{KEEP_DESC, STRINGS_CLASS, StringVault, VAULT_CLASS, site_salt};

const ACC_STATIC: u32 = 0x0008;
const ACC_ENUM: u32 = 0x4000;
const ENUM_SUPER: &str = "Ljava/lang/Enum;";

const DEFAULT_EXCLUDE_PREFIXES: &[&str] = &[
    "android.",
    "androidx.",
    "kotlin.",
    "kotlinx.",
    "java.",
    "javax.",
    "com.google.android.",
    "io.nubit.takya.runtime.",
];

/// Encrypt eligible Dalvik string literals and install the runtime vault.
#[derive(Debug, Default)]
pub struct StringEncryptionPass;

impl Pass for StringEncryptionPass {
    fn name(&self) -> &'static str {
        "string-encryption"
    }

    fn run(&self, ctx: &mut PassContext<'_>) -> Result<PassReport> {
        if !ctx.config.string_encryption_enabled {
            return Ok(PassReport {
                name: "string-encryption".into(),
                changed: false,
                encrypted: 0,
                excluded: 0,
            });
        }
        collect_dex(ctx).map(|(report, _)| report)
    }
}

pub(crate) struct Candidate {
    pub class_idx: usize,
    pub direct: bool,
    pub method_i: usize,
    pub pc: u32,
    pub text: String,
    pub logical: u32,
}

/// Collect eligible literals and intern one vault slot per call-site.
pub(crate) fn collect_dex(ctx: &mut PassContext<'_>) -> Result<(PassReport, Vec<Candidate>)> {
    let mut excluded = 0u64;
    let mut candidates = Vec::new();

    let wrappers = collect_wrapper_methods(ctx)?;
    let class_count = ctx.dex.classes.len();
    for class_i in 0..class_count {
        analyze_class(ctx, class_i, &mut candidates, &mut excluded, &wrappers)?;
    }

    ctx.report.strings_analyzed += candidates.len() as u64 + excluded;

    if candidates.is_empty() {
        return Ok((
            PassReport {
                name: "string-encryption".into(),
                changed: false,
                encrypted: 0,
                excluded,
            },
            candidates,
        ));
    }

    let has_decoder = ctx.dex.has_method(STRINGS_CLASS, "d");
    if !has_decoder && ctx.dex.methods.len() > usize::from(u16::MAX) {
        let skipped = candidates.len() as u64;
        for _ in 0..skipped {
            ctx.report.exclude("method_ids_full");
        }
        ctx.report.warn(
            "string_encryption",
            format!(
                "{}: no method_ids left to reference the decoder; {skipped} strings stay in clear text",
                ctx.dex_name
            ),
            None,
            None,
        );
        candidates.clear();
        return Ok((
            PassReport {
                name: "string-encryption".into(),
                changed: false,
                encrypted: 0,
                excluded: excluded + skipped,
            },
            candidates,
        ));
    }

    let master = *ctx.vault.master();
    for cand in &mut candidates {
        let class_desc = ctx
            .dex
            .type_descriptor(ctx.dex.classes[cand.class_idx].class_idx)
            .unwrap_or_default();
        let method_name = {
            let data = ctx.dex.classes[cand.class_idx].class_data.as_ref();
            data.and_then(|data| {
                let method = if cand.direct {
                    data.direct_methods.get(cand.method_i)
                } else {
                    data.virtual_methods.get(cand.method_i)
                }?;
                Some(method_name(ctx.dex, method.method_idx))
            })
            .unwrap_or_else(|| "?".into())
        };
        let salt = site_salt(&master, &ctx.dex_name, &class_desc, &method_name, cand.pc);
        cand.logical = ctx.vault.intern_site(&cand.text, salt);
    }

    Ok((
        PassReport {
            name: "string-encryption".into(),
            changed: false,
            encrypted: candidates.len() as u64,
            excluded,
        },
        candidates,
    ))
}

/// Rewrite previously collected call-sites. The vault layout must be finalized.
pub(crate) fn rewrite_collected(
    ctx: &mut PassContext<'_>,
    candidates: &[Candidate],
) -> Result<u64> {
    if !ctx.config.string_encryption_enabled {
        return Ok(0);
    }
    let before_strings = ctx.dex.strings.len();
    if candidates.is_empty() || ctx.vault.is_empty() {
        return Ok(0);
    }
    let has_decoder = ctx.dex.has_method(STRINGS_CLASS, "d");
    if !has_decoder && ctx.dex.methods.len() > usize::from(u16::MAX) {
        return Ok(0);
    }

    let decrypt_idx = ctx
        .dex
        .intern_method(STRINGS_CLASS, "d", "Ljava/lang/String;", &["I", "I"]);
    rewrite_candidates(ctx.dex, candidates, ctx.vault, decrypt_idx as u16)?;
    let removed = ctx.dex.gc_unused_strings()?;
    if removed > 0 {
        ctx.report.notes.push(format!(
            "{}: removed {removed} unreferenced string_ids (pool {before_strings} -> {})",
            ctx.dex_name,
            ctx.dex.strings.len()
        ));
    }
    ctx.report.strings_encrypted += candidates.len() as u64;
    Ok(candidates.len() as u64)
}

fn analyze_class(
    ctx: &mut PassContext<'_>,
    class_i: usize,
    candidates: &mut Vec<Candidate>,
    excluded: &mut u64,
    wrappers: &HashSet<u32>,
) -> Result<()> {
    let class_desc = ctx
        .dex
        .type_descriptor(ctx.dex.classes[class_i].class_idx)
        .unwrap_or_default();
    if class_desc == STRINGS_CLASS || class_desc == VAULT_CLASS {
        return Ok(());
    }
    let original = resolve_class(ctx, &class_desc);
    let class_keep = class_has_keep(ctx.dex, class_i);
    let is_enum = is_enum_class(ctx.dex, class_i);
    let package_reason = package_exclusion(ctx, &original);

    // A class the pass leaves alone has nothing to be warned about: on a real app the report
    // was thousands of lines about libraries, and none about the app.
    let in_scope = package_reason.is_none() && !class_keep;
    if in_scope && (original.contains("compose") || class_desc.contains("compose")) {
        ctx.report.warn(
            "compose",
            format!("Compose-related class observed: {original}"),
            Some(original.clone()),
            None,
        );
    }

    let Some(data) = ctx.dex.classes[class_i].class_data.clone() else {
        return Ok(());
    };
    for (direct, methods) in [(true, &data.direct_methods), (false, &data.virtual_methods)] {
        for (method_i, method) in methods.iter().enumerate() {
            analyze_method(
                ctx,
                class_i,
                direct,
                method_i,
                method,
                &original,
                class_keep,
                is_enum,
                package_reason.as_deref(),
                candidates,
                excluded,
                wrappers,
            )?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn analyze_method(
    ctx: &mut PassContext<'_>,
    class_i: usize,
    direct: bool,
    method_i: usize,
    method: &EncodedMethod,
    original_class: &str,
    class_keep: bool,
    is_enum: bool,
    package_reason: Option<&str>,
    candidates: &mut Vec<Candidate>,
    excluded: &mut u64,
    wrappers: &HashSet<u32>,
) -> Result<()> {
    let Some(code) = &method.code else {
        return Ok(());
    };
    let method_name = method_name(ctx.dex, method.method_idx);
    let method_keep = method_has_keep(ctx.dex, class_i, method.method_idx);
    // The literals of a kept or excluded method stay in clear text whatever they feed, so the
    // search for reflection and JNI arguments, and its warnings, is for the others.
    let mut sensitive = Default::default();
    if !(class_keep || method_keep || package_reason.is_some()) {
        sensitive = sensitive_argument_pcs(ctx, code, original_class, &method_name)?;
        sensitive.extend(wrapper_argument_pcs(ctx, class_i, code, wrappers)?);
    }
    let decoded = walk_instructions(&code.insns)?;
    for insn in decoded {
        if insn.opcode != 0x1a && insn.opcode != 0x1b {
            continue;
        }
        let Some(string_idx) = insn.index else {
            continue;
        };
        let text = ctx.dex.string_lossy(string_idx).unwrap_or_default();
        let reason = if class_keep || method_keep {
            Some("takya_keep")
        } else if let Some(pkg) = package_reason {
            Some(pkg)
        } else if is_enum && method_name == "<clinit>" && !ctx.config.enum_initializers {
            // ADR-004 leaves an enum's static initialiser alone unless asked otherwise: it
            // builds the constants that `values()` and `valueOf` hand out. Every other method
            // of the class is ordinary code.
            Some("enum")
        } else if text.chars().count() < ctx.config.min_length {
            Some("min_length")
        } else if sensitive.contains(&insn.pc) {
            Some("reflection_or_jni")
        } else if !is_well_formed_utf16(ctx.dex, string_idx) {
            // The vault stores UTF-8, which cannot represent an unpaired surrogate.
            Some("unpaired_surrogate")
        } else if dest_register_too_wide(code, insn.pc) {
            Some("high_register")
        } else if code.registers_size >= 254 {
            // Two scratch registers hold the mixed id and the call-site salt.
            Some("no_scratch_register")
        } else {
            None
        };
        if let Some(reason) = reason {
            ctx.report.exclude(reason);
            *excluded += 1;
            continue;
        }
        candidates.push(Candidate {
            class_idx: class_i,
            direct,
            method_i,
            pc: insn.pc,
            text,
            logical: 0,
        });
    }
    Ok(())
}

fn dest_register_too_wide(code: &CodeItem, pc: u32) -> bool {
    const_string_dest(&code.insns, pc as usize) > 255
}

fn is_well_formed_utf16(dex: &DexFile, string_idx: u32) -> bool {
    dex.strings
        .get(string_idx as usize)
        .and_then(|s| s.as_utf16().ok())
        .is_some_and(|units| String::from_utf16(&units).is_ok())
}

fn rewrite_candidates(
    dex: &mut DexFile,
    candidates: &[Candidate],
    vault: &mut StringVault,
    decrypt_idx: u16,
) -> Result<()> {
    let mut by_method: BTreeMap<(usize, bool, usize), Vec<&Candidate>> = BTreeMap::new();
    for cand in candidates {
        by_method
            .entry((cand.class_idx, cand.direct, cand.method_i))
            .or_default()
            .push(cand);
    }
    for ((class_i, direct, method_i), group) in by_method {
        let parameters = dex.classes[class_i]
            .class_data
            .as_ref()
            .map(|data| {
                if direct {
                    &data.direct_methods[method_i]
                } else {
                    &data.virtual_methods[method_i]
                }
            })
            .and_then(|method| parameter_shorty(dex, method))
            .ok_or_else(|| PassError::Message("method prototype is missing".into()))?;
        let data = dex.classes[class_i]
            .class_data
            .as_mut()
            .ok_or_else(|| PassError::Message("missing class_data during rewrite".into()))?;
        let method = if direct {
            &mut data.direct_methods[method_i]
        } else {
            &mut data.virtual_methods[method_i]
        };
        let is_static = method.access_flags & ACC_STATIC != 0;
        let code = method
            .code
            .as_mut()
            .ok_or_else(|| PassError::Message("missing code during rewrite".into()))?;
        rewrite_method(code, &parameters, is_static, &group, vault, decrypt_idx)?;
    }
    Ok(())
}

fn rewrite_method(
    code: &mut CodeItem,
    parameters: &str,
    is_static: bool,
    group: &[&Candidate],
    vault: &mut StringVault,
    decrypt_idx: u16,
) -> Result<()> {
    // Two consecutive scratches hold the mixed vault id and the call-site salt so
    // invoke-static/range stays valid when the frame is wider than v15.
    let (id_register, prologue) = takya_dex::add_scratch_registers(code, parameters, 2)?
        .ok_or_else(|| PassError::Message("no room for vault scratch registers".into()))?;
    let salt_register = id_register + 1;
    if code.debug_info.is_none() {
        let declared = parameters.len() - usize::from(!is_static);
        code.debug_info = Some(pc_line_table(code, declared)?);
    }
    code.outs_size = code.outs_size.max(2);
    let mut replacements = BTreeMap::new();
    for cand in group {
        let dest = const_string_dest(&code.insns, cand.pc as usize);
        let site = vault.site(cand.logical);
        let mut units = encode_const(id_register, site.mixed_id)?;
        units.extend(encode_const(salt_register, site.salt as i32)?);
        units.extend(encode_invoke_static_2(
            decrypt_idx,
            id_register,
            salt_register,
        )?);
        units.extend(encode_move_result_object(dest)?);
        replacements.insert(cand.pc, units);
    }
    replace_instructions_with_prologue(code, &replacements, &prologue)?;
    Ok(())
}

/// Shorty of the arguments, including `this` and without the return type.
fn parameter_shorty(dex: &DexFile, method: &EncodedMethod) -> Option<String> {
    let id = dex.methods.get(method.method_idx as usize)?;
    let shorty = dex.string_lossy(dex.protos.get(id.proto_idx as usize)?.shorty_idx)?;
    let this = if method.access_flags & ACC_STATIC == 0 {
        "L"
    } else {
        ""
    };
    Some(format!("{this}{}", shorty.get(1..)?))
}

fn resolve_class(ctx: &PassContext<'_>, descriptor: &str) -> String {
    if let Some(mapping) = ctx.mapping {
        mapping.resolve_original_class(descriptor)
    } else {
        descriptor_to_dotted(descriptor)
    }
}

fn package_exclusion(ctx: &PassContext<'_>, original_dotted: &str) -> Option<String> {
    let pkg = package_of(original_dotted);
    let qualified = if pkg.is_empty() {
        original_dotted.to_string()
    } else {
        pkg.clone()
    };
    if DEFAULT_EXCLUDE_PREFIXES
        .iter()
        .any(|prefix| qualified.starts_with(prefix) || original_dotted.starts_with(prefix))
    {
        return Some("framework_package".into());
    }
    if ctx
        .config
        .exclude_packages
        .iter()
        .any(|p| package_matches(&qualified, p) || package_matches(original_dotted, p))
    {
        return Some("exclude_package".into());
    }
    if !ctx.config.include_packages.is_empty()
        && !ctx
            .config
            .include_packages
            .iter()
            .any(|p| package_matches(&qualified, p) || package_matches(original_dotted, p))
    {
        return Some("not_in_include_packages".into());
    }
    None
}

/// A pattern names a package and everything below it: `com.app`, `com.app.` and `com.app.*`
/// are the same pattern.
pub(crate) fn package_matches(name: &str, pattern: &str) -> bool {
    let pat = pattern.trim_end_matches(['.', '*']);
    name == pat || name.starts_with(&format!("{pat}."))
}

fn is_enum_class(dex: &DexFile, class_i: usize) -> bool {
    let class = &dex.classes[class_i];
    if class.access_flags & ACC_ENUM != 0 {
        return true;
    }
    dex.type_descriptor(class.superclass_idx)
        .is_some_and(|d| d == ENUM_SUPER)
}

fn class_has_keep(dex: &DexFile, class_i: usize) -> bool {
    let Some(dir) = &dex.classes[class_i].annotations else {
        return false;
    };
    dir.class_annotations.iter().any(|item| {
        dex.type_descriptor(item.annotation.type_idx)
            .is_some_and(|d| d == KEEP_DESC)
    })
}

fn method_has_keep(dex: &DexFile, class_i: usize, method_idx: u32) -> bool {
    let Some(dir) = &dex.classes[class_i].annotations else {
        return false;
    };
    dir.methods.iter().any(|method| {
        method.method_idx == method_idx
            && method.annotations.iter().any(|item| {
                dex.type_descriptor(item.annotation.type_idx)
                    .is_some_and(|d| d == KEEP_DESC)
            })
    })
}

fn method_name(dex: &DexFile, method_idx: u32) -> String {
    dex.methods
        .get(method_idx as usize)
        .and_then(|m| dex.string_lossy(m.name_idx))
        .unwrap_or_else(|| "?".into())
}

fn method_class_and_name(dex: &DexFile, method_idx: u32) -> (String, String) {
    let Some(method) = dex.methods.get(method_idx as usize) else {
        return ("?".into(), "?".into());
    };
    let class = dex
        .type_descriptor(u32::from(method.class_idx))
        .unwrap_or_else(|| "?".into());
    let name = dex
        .string_lossy(method.name_idx)
        .unwrap_or_else(|| "?".into());
    (class, name)
}

fn sensitive_argument_pcs(
    ctx: &mut PassContext<'_>,
    code: &CodeItem,
    class_name: &str,
    method_name: &str,
) -> Result<HashSet<u32>> {
    let decoded = walk_instructions(&code.insns)?;
    let mut last_const: HashMap<u16, (u32, u32)> = HashMap::new();
    let mut excluded = HashSet::new();
    for insn in &decoded {
        if insn.opcode == 0x1a || insn.opcode == 0x1b {
            if let Some(idx) = insn.index {
                let dest = const_string_dest(&code.insns, insn.pc as usize);
                last_const.insert(dest, (insn.pc, idx));
            }
            continue;
        }
        if !is_invoke(insn.opcode) {
            continue;
        }
        let Some(method_idx) = insn.index else {
            continue;
        };
        let (target_class, target_name) = method_class_and_name(ctx.dex, method_idx);
        let Some(kind) = sensitive_call(&target_class, &target_name) else {
            continue;
        };
        let regs = invoke_registers(&code.insns, insn.pc as usize, insn.opcode);
        ctx.report.warn(
            kind,
            format!("{target_class}->{target_name} in {class_name}.{method_name}"),
            Some(class_name.to_string()),
            Some(method_name.to_string()),
        );
        for reg in regs {
            if let Some((pc, _)) = last_const.get(&reg) {
                excluded.insert(*pc);
            }
        }
    }
    Ok(excluded)
}

fn is_invoke(opcode: u8) -> bool {
    matches!(opcode, 0x6e..=0x72 | 0x74..=0x78 | 0xfa | 0xfb)
}

fn sensitive_call(class_desc: &str, name: &str) -> Option<&'static str> {
    match (class_desc, name) {
        ("Ljava/lang/Class;", "forName") => Some("reflection"),
        (
            "Ljava/lang/Class;",
            "getDeclaredMethod"
            | "getMethod"
            | "getDeclaredField"
            | "getField"
            | "getConstructor"
            | "getDeclaredConstructor",
        ) => Some("reflection"),
        ("Landroid/content/res/Resources;", "getIdentifier") => Some("reflection"),
        ("Ljava/lang/System;", "loadLibrary" | "load") => Some("jni"),
        ("Ljava/lang/Runtime;", "loadLibrary" | "load") => Some("jni"),
        _ => None,
    }
}

/// One-hop heuristic: if this method calls a same-class/same-package wrapper that
/// itself performs reflection or JNI lookup, exclude the literals passed into it.
fn wrapper_argument_pcs(
    ctx: &mut PassContext<'_>,
    class_i: usize,
    code: &CodeItem,
    wrappers: &HashSet<u32>,
) -> Result<HashSet<u32>> {
    if wrappers.is_empty() {
        return Ok(HashSet::new());
    }
    let decoded = walk_instructions(&code.insns)?;
    let mut last_const: HashMap<u16, (u32, u32)> = HashMap::new();
    let mut excluded = HashSet::new();
    let self_desc = ctx
        .dex
        .type_descriptor(ctx.dex.classes[class_i].class_idx)
        .unwrap_or_default();
    let self_pkg = package_of(&descriptor_to_dotted(&self_desc));
    for insn in &decoded {
        if insn.opcode == 0x1a || insn.opcode == 0x1b {
            if let Some(idx) = insn.index {
                let dest = const_string_dest(&code.insns, insn.pc as usize);
                last_const.insert(dest, (insn.pc, idx));
            }
            continue;
        }
        if !is_invoke(insn.opcode) {
            continue;
        }
        let Some(method_idx) = insn.index else {
            continue;
        };
        if !wrappers.contains(&method_idx) {
            continue;
        }
        let (target_class, target_name) = method_class_and_name(ctx.dex, method_idx);
        let target_pkg = package_of(&descriptor_to_dotted(&target_class));
        if target_class != self_desc && target_pkg != self_pkg {
            continue;
        }
        ctx.report.warn(
            "reflection",
            format!("wrapper {target_class}->{target_name} keeps caller literals in clear text"),
            Some(descriptor_to_dotted(&self_desc)),
            Some(target_name),
        );
        for reg in invoke_registers(&code.insns, insn.pc as usize, insn.opcode) {
            if let Some((pc, _)) = last_const.get(&reg) {
                excluded.insert(*pc);
            }
        }
    }
    Ok(excluded)
}

fn collect_wrapper_methods(ctx: &PassContext<'_>) -> Result<HashSet<u32>> {
    let mut wrappers = HashSet::new();
    for class in &ctx.dex.classes {
        let Some(data) = &class.class_data else {
            continue;
        };
        for method in data
            .direct_methods
            .iter()
            .chain(data.virtual_methods.iter())
        {
            let Some(code) = &method.code else {
                continue;
            };
            let decoded = walk_instructions(&code.insns)?;
            for insn in decoded {
                if !is_invoke(insn.opcode) {
                    continue;
                }
                let Some(method_idx) = insn.index else {
                    continue;
                };
                let (target_class, target_name) = method_class_and_name(ctx.dex, method_idx);
                if sensitive_call(&target_class, &target_name).is_some() {
                    wrappers.insert(method.method_idx);
                    break;
                }
            }
        }
    }
    Ok(wrappers)
}

fn invoke_registers(insns: &[u16], pc: usize, opcode: u8) -> Vec<u16> {
    if matches!(opcode, 0x74..=0x78 | 0xfb) {
        let count = insns[pc] >> 8;
        let first = insns[pc + 2];
        return (0..count).map(|i| first + i).collect();
    }
    let ag = insns[pc] >> 8;
    let count = ag >> 4;
    let g = ag & 0x0f;
    let packed = insns[pc + 2];
    let c = packed & 0x0f;
    let d = (packed >> 4) & 0x0f;
    let e = (packed >> 8) & 0x0f;
    let f = (packed >> 12) & 0x0f;
    let regs = [c, d, e, f, g];
    regs.iter().take(count as usize).copied().collect()
}

#[cfg(test)]
mod tests {
    use super::package_matches;

    #[test]
    fn a_pattern_is_a_package_and_what_is_below_it() {
        for pattern in ["com.app", "com.app.", "com.app.*", "com.app*"] {
            assert!(package_matches("com.app", pattern), "{pattern}");
            assert!(package_matches("com.app.ui", pattern), "{pattern}");
            assert!(!package_matches("com.apple", pattern), "{pattern}");
            assert!(!package_matches("com", pattern), "{pattern}");
        }
    }
}
