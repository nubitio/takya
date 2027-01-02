//! Distributed, polymorphic inline integrity probes (ADR-015).
//!
//! Selected methods receive a prologue `TakyaIntegrity.probe(token)`. Each
//! token names a fragment kind (signature byte, DEX-hash byte, pin magic) that
//! the runtime compares with what the pin and the manifest say. Density,
//! exclusions and hot-path avoidance are configurable. The pass is opt-in and
//! off by default.
//!
//! Those comparisons trust the pin: a build repackaged with another pin (its
//! own certificate, or the signature check turned off) passes all of them.
//! So when the build knows the pin it is about to install, the probes whose
//! kind compares nothing (3) or only the magic (2) call
//! `TakyaIntegrity.probeExpected(token)` instead, and that token carries the
//! byte the build expects: of the pin itself (policy, flags, certificate) or
//! of the signing certificate. It also carries the policy of the build, so
//! the reaction does not depend on the pin either. Those have to be patched
//! call site by call site. It needs a runtime that has `probeExpected`; with
//! an older one every probe stays a `probe`.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};
use takya_dex::{
    add_scratch_register, encode_const, encode_invoke_static, replace_instructions_with_prologue,
    walk_instructions,
};
use takya_mapping::{descriptor_to_dotted, package_of};

use crate::error::{PassError, Result};
use crate::pass::{Pass, PassContext, PassReport};

pub const PROBE_DESC: &str = "Lio/nubit/takya/runtime/TakyaIntegrityProbe;";
pub const INTEGRITY_CLASS: &str = "Lio/nubit/takya/runtime/TakyaIntegrity;";
/// The runtime method whose token carries the expected byte.
pub const EXPECTED_PROBE: &str = "probeExpected";
/// `TKI1 | policy:u8 | flags:u8 | cert_sha256:[u8; 32]`: the part of the pin every version has.
pub const PIN_HEAD_LEN: usize = 38;

const PIN_POLICY_AT: u8 = 4;
const PIN_FLAGS_AT: u8 = 5;
const PIN_CERT_AT: u8 = 6;
/// Bit 0 of the flags byte of the pin.
const PIN_FLAG_CHECK_SIGNATURE: u8 = 1;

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
pub struct DistributedIntegrityPass {
    /// The head of the pin, when probes may carry what they expect: the build knows the pin and
    /// the runtime in the app has `probeExpected`. See [`expected_probes`].
    pub pin_head: Option<[u8; PIN_HEAD_LEN]>,
}

/// The pin head to hand to [`DistributedIntegrityPass`] for this app, or `None` with a warning
/// when the build knows the pin but the runtime in the app is too old to be asked.
pub fn expected_probes(
    config: &crate::pass::PassConfig,
    dexes: &[&takya_dex::DexFile],
    report: &mut takya_mapping::TakyaReport,
) -> Option<[u8; PIN_HEAD_LEN]> {
    if !config.distributed_integrity_enabled {
        return None;
    }
    let head = config.distributed_integrity_pin_head?;
    if dexes.iter().any(|dex| defines_expected_probe(dex)) {
        return Some(head);
    }
    report.warn(
        "distributed_integrity",
        "the Takya runtime in the app has no TakyaIntegrity.probeExpected: no probe carries the \
         byte it expects. Update takya-runtime-android to the version of the CLI",
        None,
        None,
    );
    None
}

fn defines_expected_probe(dex: &takya_dex::DexFile) -> bool {
    let Some(class_i) = dex.class_by_descriptor(INTEGRITY_CLASS) else {
        return false;
    };
    dex.classes[class_i]
        .class_data
        .as_ref()
        .is_some_and(|data| {
            data.direct_methods
                .iter()
                .any(|method| method_name(dex, method.method_idx) == EXPECTED_PROBE)
        })
}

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
        inject_probes(ctx, self.pin_head.as_ref())
    }
}

fn inject_probes(
    ctx: &mut PassContext<'_>,
    pin_head: Option<&[u8; PIN_HEAD_LEN]>,
) -> Result<PassReport> {
    let mut intern = |name: &str| {
        u16::try_from(ctx.dex.intern_method(INTEGRITY_CLASS, name, "V", &["I"])).map_err(|_| {
            PassError::Message("method_ids overflow while injecting integrity probes".into())
        })
    };
    let probe_idx = intern("probe")?;
    let expected_idx = match pin_head {
        Some(_) => Some(intern(EXPECTED_PROBE)?),
        None => None,
    };
    let density = ctx.config.distributed_integrity_density.clamp(1, 100);
    let master = *ctx.vault.master();
    let mut injected = 0u64;
    let mut pinned = 0u64;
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
        let in_scope = included_package(&package, ctx);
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
                    if !in_scope {
                        continue;
                    }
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
                let expected = pin_head.and_then(|head| expected_token(head, token));
                let (callee, token) = match (expected, expected_idx) {
                    (Some(expected), Some(expected_idx)) => {
                        pinned += 1;
                        (expected_idx, expected)
                    }
                    _ => (probe_idx, token),
                };
                let mut prologue = prologue_moves;
                prologue.extend(encode_const(scratch, token)?);
                prologue.extend(encode_invoke_static(callee, scratch)?);
                code.outs_size = code.outs_size.max(1);
                replace_instructions_with_prologue(code, &BTreeMap::new(), &prologue)?;
                injected += 1;
            }
        }
    }

    ctx.report.integrity_probes_injected += injected;
    ctx.report.integrity_probes_pinned += pinned;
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

/// The token of `TakyaIntegrity.probeExpected` that takes the place of `token`, for the kinds
/// of `probe` that compare nothing (3) or only the magic of the pin (2). Layout, low bit first:
/// `expected:8 | index:6 | source:1 | policy:2 | filler:15`. Source 1 reads byte `index` of the
/// pin, source 0 byte `index` of the SHA-256 of the signing certificate. The policy is the one
/// of the build, applied when the byte is not there. The filler keeps the bits of `token`, so
/// two sites that compare the same byte do not share a constant.
fn expected_token(head: &[u8; PIN_HEAD_LEN], token: i32) -> Option<i32> {
    let bits = token as u32;
    let kind = bits & 3;
    if kind < 2 {
        return None;
    }
    let cert_index = ((bits >> 4) & 31) as u8;
    let policy = head[usize::from(PIN_POLICY_AT)];
    let signature_checked = head[usize::from(PIN_FLAGS_AT)] & PIN_FLAG_CHECK_SIGNATURE != 0
        && head[usize::from(PIN_CERT_AT)..].iter().any(|b| *b != 0);
    if kind == 3 && signature_checked {
        let expected = head[usize::from(PIN_CERT_AT + cert_index)];
        return Some(pack_expected(false, cert_index, expected, policy, bits));
    }
    // The policy and the flags are one byte each and the cheapest to patch: a quarter of these
    // probes each, the rest over the 32 bytes of the certificate.
    let index = match (bits >> 2) & 3 {
        0 => PIN_POLICY_AT,
        1 => PIN_FLAGS_AT,
        _ => PIN_CERT_AT + cert_index,
    };
    Some(pack_expected(
        true,
        index,
        head[usize::from(index)],
        policy,
        bits,
    ))
}

/// How many probes already in `dex` expect a byte that the pin `head` does not have. A pin
/// installed over them would make the app fail its own probes, so whoever installs a pin asks
/// first. Only the probes this pass writes are read: a constant and the call, one after the
/// other. A call the app makes with a value it computes says nothing here.
pub fn probes_contradicting(dex: &takya_dex::DexFile, head: &[u8; PIN_HEAD_LEN]) -> Result<u64> {
    let callees: Vec<u32> = (0u32..)
        .zip(&dex.methods)
        .filter(|(_, m)| {
            dex.type_descriptor(u32::from(m.class_idx)).as_deref() == Some(INTEGRITY_CLASS)
                && dex.string_lossy(m.name_idx).as_deref() == Some(EXPECTED_PROBE)
        })
        .map(|(idx, _)| idx)
        .collect();
    if callees.is_empty() {
        return Ok(0);
    }
    let mut contradicting = 0u64;
    for class in &dex.classes {
        let Some(data) = &class.class_data else {
            continue;
        };
        for method in data.direct_methods.iter().chain(&data.virtual_methods) {
            let Some(code) = &method.code else {
                continue;
            };
            let decoded = walk_instructions(&code.insns)?;
            for pair in decoded.windows(2) {
                let (load, call) = (&pair[0], &pair[1]);
                let (load_at, call_at) = (load.pc as usize, call.pc as usize);
                // invoke-static {vC} and invoke-static/range {vCCCC}, one argument.
                let argument = match code.insns[call_at] {
                    0x1071 => code.insns[call_at + 2] & 0x000f,
                    0x0177 => code.insns[call_at + 2],
                    _ => continue,
                };
                if !call.index.is_some_and(|idx| callees.contains(&idx)) {
                    continue;
                }
                let unit = code.insns[load_at];
                let (dest, token) = match load.opcode {
                    0x12 => ((unit >> 8) & 0x0f, i32::from((unit as i16) >> 12)),
                    0x13 => (unit >> 8, i32::from(code.insns[load_at + 1] as i16)),
                    0x14 => (
                        unit >> 8,
                        (u32::from(code.insns[load_at + 1])
                            | u32::from(code.insns[load_at + 2]) << 16)
                            as i32,
                    ),
                    _ => continue,
                };
                if dest == argument && !expected_holds(head, token) {
                    contradicting += 1;
                }
            }
        }
    }
    Ok(contradicting)
}

/// Whether the pin `head`, and the certificate it names, have the byte `token` expects, under
/// the policy `token` carries.
fn expected_holds(head: &[u8; PIN_HEAD_LEN], token: i32) -> bool {
    let bits = token as u32;
    if (bits >> 15) & 3 != u32::from(head[usize::from(PIN_POLICY_AT)]) {
        return false;
    }
    let expected = (bits & 0xff) as u8;
    let index = ((bits >> 8) & 63) as usize;
    let at = if bits & 0x4000 != 0 {
        index
    } else {
        usize::from(PIN_CERT_AT) + index
    };
    head.get(at) == Some(&expected)
}

fn pack_expected(from_pin: bool, index: u8, expected: u8, policy: u8, filler: u32) -> i32 {
    let low = u32::from(expected)
        | u32::from(index & 63) << 8
        | u32::from(from_pin) << 14
        | u32::from(policy & 3) << 15;
    ((filler & !0x1_ffff) | low) as i32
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

/// Whether the density may pick methods of `package`. `@TakyaIntegrityProbe` does not ask.
fn included_package(package: &str, ctx: &PassContext<'_>) -> bool {
    let include = &ctx.config.distributed_integrity_include_packages;
    include.is_empty()
        || include
            .iter()
            .any(|pattern| crate::strings::package_matches(package, pattern))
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

#[cfg(test)]
mod tests {
    use super::*;

    fn head() -> [u8; PIN_HEAD_LEN] {
        let mut head = [0u8; PIN_HEAD_LEN];
        head[..4].copy_from_slice(b"TKI1");
        head[4] = 2;
        head[5] = 0x03;
        for (i, byte) in head[6..].iter_mut().enumerate() {
            *byte = 0x8c + i as u8;
        }
        head
    }

    /// The same tokens as `TakyaIntegritySignalsCheck.java`: the layout is shared by hand.
    #[test]
    fn the_token_layout_matches_the_java_vectors() {
        assert_eq!(pack_expected(true, 4, 2, 2, 0), 0x1_4402);
        assert_eq!(pack_expected(true, 5, 3, 2, 0), 0x1_4503);
        assert_eq!(pack_expected(true, 4, 0, 0, 0), 0x4400);
        assert_eq!(pack_expected(true, 4, 1, 1, 0), 0xc401);
        assert_eq!(
            pack_expected(false, 31, 0xab, 2, 0xffff_ffff),
            0xffff_1fab_u32 as i32
        );
        let head = head();
        assert!(expected_holds(&head, 0x1_4402));
        assert!(expected_holds(&head, 0x1_4503));
        assert!(expected_holds(&head, 0xffff_1fab_u32 as i32));
        assert!(!expected_holds(&head, 0x4400), "another policy");
        assert!(
            !expected_holds(&head, 0x4503),
            "the flags, under another policy"
        );
        assert!(!expected_holds(&head, 0x1_4502), "the signature check off");
        assert!(!expected_holds(&head, 0x1_1f00), "another certificate");
        assert!(!expected_holds(&head, pack_expected(true, 40, 0, 2, 0)));
    }

    #[test]
    fn only_the_kinds_that_compared_nothing_change_and_what_they_expect_holds() {
        let head = head();
        let (mut policy, mut flags, mut pin_cert, mut cert) = (0, 0, 0, 0);
        for token in 0..4096i32 {
            let token = token.wrapping_mul(0x9e37_79b1_u32 as i32);
            let Some(expected) = expected_token(&head, token) else {
                assert!(token & 3 < 2, "kinds 2 and 3 carry what they expect");
                continue;
            };
            assert!(token & 3 >= 2, "kinds 0 and 1 stay as they are");
            assert!(expected_holds(&head, expected), "{expected:#x}");
            assert_eq!(expected as u32 >> 17, token as u32 >> 17, "the filler");
            assert_eq!((expected >> 15) & 3, 2, "the policy of the build");
            match (expected & 0x4000 != 0, (expected >> 8) & 63) {
                (true, 4) => policy += 1,
                (true, 5) => flags += 1,
                (true, _) => pin_cert += 1,
                (false, _) => cert += 1,
            }
        }
        assert!(
            policy > 100 && flags > 100 && pin_cert > 200 && cert > 500,
            "{policy} {flags} {pin_cert} {cert}"
        );
    }

    #[test]
    fn without_a_signature_to_check_every_site_reads_the_pin() {
        let mut head = head();
        head[5] = 0x02;
        for token in 0..512i32 {
            if let Some(expected) = expected_token(&head, token) {
                assert!(expected & 0x4000 != 0, "{token}");
            }
        }
    }
}
