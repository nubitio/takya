//! Distributed, polymorphic inline integrity probes (ADR-015).
//!
//! Selected methods receive a prologue `TakyaIntegrity.probe(token)`. Each
//! token names a fragment kind (signature byte, DEX-hash nibble, pin byte)
//! so there is no single check to patch out. Density, exclusions and hot-path
//! avoidance are configurable. The pass is opt-in and off by default.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};
use takya_dex::{
    add_scratch_register, encode_const, encode_invoke_static, replace_instructions_with_prologue,
};
use takya_mapping::{descriptor_to_dotted, package_of};

use crate::error::{PassError, Result};
use crate::pass::{Pass, PassContext, PassReport};

pub const PROBE_DESC: &str = "Lio/nubit/takya/runtime/TakyaIntegrityProbe;";
pub const INTEGRITY_CLASS: &str = "Lio/nubit/takya/runtime/TakyaIntegrity;";

const ACC_STATIC: u32 = 0x0008;
const ACC_NATIVE: u32 = 0x0100;
const ACC_ABSTRACT: u32 = 0x0400;
const ACC_CONSTRUCTOR: u32 = 0x1_0000;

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

const DEFAULT_HOT_PATHS: &[&str] = &[
    "onDraw",
    "onMeasure",
    "onLayout",
    "draw",
    "dispatchDraw",
    "onBindViewHolder",
    "onCreateViewHolder",
    "getItemCount",
    "onTouchEvent",
    "onInterceptTouchEvent",
    "compose",
    "invoke",
];

/// Inject polymorphic integrity probes into eligible methods.
#[derive(Debug, Default)]
pub struct DistributedIntegrityPass;

impl Pass for DistributedIntegrityPass {
    fn name(&self) -> &'static str {
        "distributed-integrity"
    }

    fn run(&self, ctx: &mut PassContext<'_>) -> Result<PassReport> {
        if !ctx.config.distributed_integrity_enabled {
            return Ok(PassReport {
                name: self.name().into(),
                ..PassReport::default()
            });
        }
        inject_probes(ctx)
    }
}

fn inject_probes(ctx: &mut PassContext<'_>) -> Result<PassReport> {
    let probe_idx = ctx.dex.intern_method(INTEGRITY_CLASS, "probe", "V", &["I"]);
    if probe_idx > 0xffff {
        return Err(PassError::Message(
            "method_ids overflow while injecting integrity probes".into(),
        ));
    }
    let probe_idx = probe_idx as u16;
    let density = ctx.config.distributed_integrity_density.clamp(1, 100);
    let master = *ctx.vault.master();
    let mut injected = 0u64;
    let mut skipped = 0u64;
    let class_count = ctx.dex.classes.len();

    for class_i in 0..class_count {
        let class_desc = ctx
            .dex
            .type_descriptor(ctx.dex.classes[class_i].class_idx)
            .unwrap_or_default();
        if class_desc.starts_with("Lio/nubit/takya/runtime/") {
            continue;
        }
        let original = resolve_class(ctx, &class_desc);
        let package = package_of(&original);
        if excluded_package(&package, ctx) {
            continue;
        }
        let class_probe = class_has_probe(ctx.dex, class_i);
        let Some(data) = ctx.dex.classes[class_i].class_data.clone() else {
            continue;
        };
        for (direct, methods) in [(true, data.direct_methods), (false, data.virtual_methods)] {
            for (method_i, method) in methods.into_iter().enumerate() {
                if method.code.is_none() {
                    continue;
                }
                if method.access_flags & (ACC_NATIVE | ACC_ABSTRACT | ACC_CONSTRUCTOR) != 0 {
                    continue;
                }
                let method_name = method_name(ctx.dex, method.method_idx);
                if method_name == "<init>" || method_name == "<clinit>" {
                    continue;
                }
                if excluded_method(ctx, &original, &method_name) {
                    skipped += 1;
                    continue;
                }
                let annotated =
                    class_probe || method_has_probe(ctx.dex, class_i, method.method_idx);
                if !annotated {
                    if ctx.config.distributed_integrity_hot_path_avoidance
                        && is_hot_path(ctx, &method_name)
                    {
                        skipped += 1;
                        continue;
                    }
                    if !selected_by_density(&master, &original, &method_name, density) {
                        continue;
                    }
                }
                let parameters = parameter_shorty(ctx.dex, &method)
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
                if code.insns.is_empty() {
                    skipped += 1;
                    continue;
                }
                let Some((scratch, prologue_moves)) = add_scratch_register(code, &parameters)?
                else {
                    ctx.report.warn(
                        "distributed_integrity",
                        "no scratch register; probe skipped",
                        Some(original.clone()),
                        Some(method_name.clone()),
                    );
                    skipped += 1;
                    continue;
                };
                let token = probe_token(&master, &original, &method_name, injected as u32);
                let mut prologue = prologue_moves;
                prologue.extend(encode_const(scratch, token)?);
                prologue.extend(encode_invoke_static(probe_idx, scratch)?);
                code.outs_size = code.outs_size.max(1);
                replace_instructions_with_prologue(code, &BTreeMap::new(), &prologue)?;
                injected += 1;
            }
        }
    }

    ctx.report.integrity_probes_injected += injected;
    ctx.report.integrity_probes_skipped += skipped;
    Ok(PassReport {
        name: "distributed-integrity".into(),
        changed: injected > 0,
        encrypted: injected,
        excluded: skipped,
    })
}

fn selected_by_density(master: &[u8; 32], class: &str, method: &str, density: u8) -> bool {
    let mut hasher = Sha256::new();
    hasher.update(master);
    hasher.update(b"takya-probe-select-v1");
    hasher.update(class.as_bytes());
    hasher.update(b"|");
    hasher.update(method.as_bytes());
    let digest = hasher.finalize();
    digest[0] % 100 < density
}

fn probe_token(master: &[u8; 32], class: &str, method: &str, seq: u32) -> i32 {
    let mut hasher = Sha256::new();
    hasher.update(master);
    hasher.update(b"takya-probe-token-v1");
    hasher.update(class.as_bytes());
    hasher.update(method.as_bytes());
    hasher.update(seq.to_le_bytes());
    let digest = hasher.finalize();
    i32::from_le_bytes(digest[..4].try_into().unwrap())
}

fn excluded_package(package: &str, ctx: &PassContext<'_>) -> bool {
    if DEFAULT_EXCLUDE_PREFIXES
        .iter()
        .any(|prefix| package.starts_with(prefix) || format!("{package}.").starts_with(prefix))
    {
        return true;
    }
    ctx.config
        .distributed_integrity_exclude_packages
        .iter()
        .any(|prefix| package.starts_with(prefix))
}

fn excluded_method(ctx: &PassContext<'_>, class: &str, method: &str) -> bool {
    let dotted = format!("{class}.{method}");
    ctx.config
        .distributed_integrity_exclude_methods
        .iter()
        .any(|pattern| pattern == &dotted || pattern == method)
}

fn is_hot_path(ctx: &PassContext<'_>, method: &str) -> bool {
    DEFAULT_HOT_PATHS.contains(&method)
        || ctx
            .config
            .distributed_integrity_hot_paths
            .iter()
            .any(|name| name == method)
}

fn class_has_probe(dex: &takya_dex::DexFile, class_i: usize) -> bool {
    let Some(dir) = &dex.classes[class_i].annotations else {
        return false;
    };
    dir.class_annotations.iter().any(|item| {
        dex.type_descriptor(item.annotation.type_idx)
            .is_some_and(|d| d == PROBE_DESC)
    })
}

fn method_has_probe(dex: &takya_dex::DexFile, class_i: usize, method_idx: u32) -> bool {
    let Some(dir) = &dex.classes[class_i].annotations else {
        return false;
    };
    dir.methods.iter().any(|method| {
        method.method_idx == method_idx
            && method.annotations.iter().any(|item| {
                dex.type_descriptor(item.annotation.type_idx)
                    .is_some_and(|d| d == PROBE_DESC)
            })
    })
}

fn method_name(dex: &takya_dex::DexFile, method_idx: u32) -> String {
    dex.methods
        .get(method_idx as usize)
        .and_then(|id| dex.string_lossy(id.name_idx))
        .unwrap_or_default()
}

fn parameter_shorty(dex: &takya_dex::DexFile, method: &takya_dex::EncodedMethod) -> Option<String> {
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
