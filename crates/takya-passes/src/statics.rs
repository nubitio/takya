//! Opt-in encryption of `static final String` constants.
//!
//! Matching fields lose their `static_values` entry and are initialized from
//! `<clinit>` with a `const-string` that the string pass can then encrypt.
//! Annotation payloads and framework packages are left alone.

use takya_dex::{CodeItem, EncodedMethod, EncodedValue, encode_const};
use takya_mapping::{descriptor_to_dotted, package_of};

use crate::error::{PassError, Result};
use crate::pass::{Pass, PassContext, PassReport};
use crate::vault::ENCRYPT_DESC;

const ACC_STATIC: u32 = 0x0008;
const ACC_FINAL: u32 = 0x0010;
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

/// Move selected static final strings into `<clinit>` so they can be encrypted.
#[derive(Debug, Default)]
pub struct StaticStringPass;

impl Pass for StaticStringPass {
    fn name(&self) -> &'static str {
        "static-string-encryption"
    }

    fn run(&self, ctx: &mut PassContext<'_>) -> Result<PassReport> {
        encrypt_static_strings(ctx)
    }
}

fn encrypt_static_strings(ctx: &mut PassContext<'_>) -> Result<PassReport> {
    let mut moved = 0u64;
    let class_count = ctx.dex.classes.len();
    for class_i in 0..class_count {
        moved += rewrite_class(ctx, class_i)?;
    }
    if moved > 0 {
        ctx.report.static_strings_encrypted += moved;
        ctx.report.notes.push(format!(
            "{}: moved {moved} static final String field(s) into <clinit>",
            ctx.dex_name
        ));
    }
    Ok(PassReport {
        name: "static-string-encryption".into(),
        changed: moved > 0,
        encrypted: moved,
        excluded: 0,
    })
}

fn rewrite_class(ctx: &mut PassContext<'_>, class_i: usize) -> Result<u64> {
    let class_desc = ctx
        .dex
        .type_descriptor(ctx.dex.classes[class_i].class_idx)
        .unwrap_or_default();
    let original = if let Some(mapping) = ctx.mapping {
        mapping.resolve_original_class(&class_desc)
    } else {
        descriptor_to_dotted(&class_desc)
    };
    if excluded_package(&original) {
        return Ok(0);
    }
    let class_encrypt = class_has_encrypt(ctx, class_i);
    let Some(data) = ctx.dex.classes[class_i].class_data.clone() else {
        return Ok(0);
    };
    let static_values = ctx.dex.classes[class_i]
        .static_values
        .clone()
        .unwrap_or_default();
    if static_values.is_empty() {
        return Ok(0);
    }

    let mut assignments = Vec::new();
    let mut new_values = static_values.clone();
    for (field_i, field) in data.static_fields.iter().enumerate() {
        if field.access_flags & (ACC_STATIC | ACC_FINAL) != (ACC_STATIC | ACC_FINAL) {
            continue;
        }
        let Some(field_id) = ctx.dex.fields.get(field.field_idx as usize) else {
            continue;
        };
        let type_desc = ctx
            .dex
            .type_descriptor(u32::from(field_id.type_idx))
            .unwrap_or_default();
        if type_desc != "Ljava/lang/String;" {
            continue;
        }
        let name = ctx
            .dex
            .string_lossy(field_id.name_idx)
            .unwrap_or_else(|| "?".into());
        let selected = class_encrypt
            || field_has_encrypt(ctx, class_i, field.field_idx)
            || field_listed(ctx, &original, &name);
        if !selected {
            continue;
        }
        let Some(EncodedValue::String(string_idx)) = static_values.get(field_i).cloned() else {
            continue;
        };
        let text = ctx.dex.string_lossy(string_idx).unwrap_or_default();
        assignments.push((field.field_idx, text));
        if field_i < new_values.len() {
            new_values[field_i] = EncodedValue::Null;
        }
    }
    if assignments.is_empty() {
        return Ok(0);
    }

    // Drop trailing nulls so the writer keeps a compact static_values array.
    while matches!(new_values.last(), Some(EncodedValue::Null)) {
        new_values.pop();
    }
    ctx.dex.classes[class_i].static_values = if new_values.is_empty() {
        None
    } else {
        Some(new_values)
    };

    append_clinit_assignments(ctx, class_i, &assignments)?;
    Ok(assignments.len() as u64)
}

fn append_clinit_assignments(
    ctx: &mut PassContext<'_>,
    class_i: usize,
    assignments: &[(u32, String)],
) -> Result<()> {
    let class_desc = ctx
        .dex
        .type_descriptor(ctx.dex.classes[class_i].class_idx)
        .unwrap_or_default();
    let clinit_idx = ctx.dex.intern_method(&class_desc, "<clinit>", "V", &[]);
    let mut extra = Vec::new();
    for (field_idx, text) in assignments {
        if *field_idx > 0xffff {
            return Err(PassError::Message(
                "field_ids overflow in static string pass".into(),
            ));
        }
        let string_idx = ctx.dex.intern_string(text);
        extra.extend(encode_const_string(0, string_idx)?);
        extra.push(0x0069); // sput-object v0
        extra.push(*field_idx as u16);
    }

    let data = ctx.dex.classes[class_i]
        .class_data
        .as_mut()
        .ok_or_else(|| PassError::Message("missing class_data".into()))?;
    if let Some(method) = data
        .direct_methods
        .iter_mut()
        .find(|m| m.method_idx == clinit_idx)
    {
        let code = method
            .code
            .as_mut()
            .ok_or_else(|| PassError::Message("<clinit> has no code".into()))?;
        if code.registers_size == 0 {
            code.registers_size = 1;
        }
        // Insert before the final return-void when present.
        if code.insns.last() == Some(&0x000e) {
            let ret = code.insns.pop().unwrap();
            code.insns.extend(extra);
            code.insns.push(ret);
        } else {
            code.insns.extend(extra);
            code.insns.push(0x000e);
        }
        return Ok(());
    }

    extra.push(0x000e);
    data.direct_methods.insert(
        0,
        EncodedMethod {
            method_idx: clinit_idx,
            access_flags: ACC_STATIC | ACC_CONSTRUCTOR,
            code: Some(CodeItem {
                registers_size: 1,
                ins_size: 0,
                outs_size: 0,
                debug_info: None,
                insns: extra,
                tries: vec![],
                handlers: vec![],
            }),
        },
    );
    let _ = encode_const(0, 0);
    Ok(())
}

fn encode_const_string(dest: u16, string_idx: u32) -> Result<Vec<u16>> {
    if dest > 255 {
        return Err(PassError::Message(
            "const-string dest exceeds 8 bits".into(),
        ));
    }
    if string_idx <= 0xffff {
        Ok(vec![0x001a | (dest << 8), string_idx as u16])
    } else {
        Ok(vec![
            0x001b | (dest << 8),
            (string_idx & 0xffff) as u16,
            (string_idx >> 16) as u16,
        ])
    }
}

fn excluded_package(original: &str) -> bool {
    DEFAULT_EXCLUDE_PREFIXES
        .iter()
        .any(|prefix| original.starts_with(prefix) || package_of(original).starts_with(prefix))
}

fn class_has_encrypt(ctx: &PassContext<'_>, class_i: usize) -> bool {
    let Some(dir) = &ctx.dex.classes[class_i].annotations else {
        return false;
    };
    dir.class_annotations.iter().any(|item| {
        ctx.dex
            .type_descriptor(item.annotation.type_idx)
            .is_some_and(|d| d == ENCRYPT_DESC)
    })
}

fn field_has_encrypt(ctx: &PassContext<'_>, class_i: usize, field_idx: u32) -> bool {
    let Some(dir) = &ctx.dex.classes[class_i].annotations else {
        return false;
    };
    dir.fields.iter().any(|field| {
        field.field_idx == field_idx
            && field.annotations.iter().any(|item| {
                ctx.dex
                    .type_descriptor(item.annotation.type_idx)
                    .is_some_and(|d| d == ENCRYPT_DESC)
            })
    })
}

fn field_listed(ctx: &PassContext<'_>, class_name: &str, field_name: &str) -> bool {
    if !ctx.config.static_string_encryption && ctx.config.static_string_fields.is_empty() {
        return false;
    }
    let dotted = format!("{class_name}.{field_name}");
    ctx.config.static_string_encryption
        || ctx
            .config
            .static_string_fields
            .iter()
            .any(|pattern| pattern == &dotted || pattern == field_name)
}
