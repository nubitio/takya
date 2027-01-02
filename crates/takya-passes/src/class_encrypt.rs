//! Opt-in DEX class encryption (`@TakyaEncryptClass`, ADR-022).
//!
//! Selected classes are copied into a standalone DEX, encrypted as `TKC1`,
//! and replaced in the app DEX by a throwing stub. The runtime decrypts the
//! payload in `libtakya_runtime_jni` and loads it with `InMemoryDexClassLoader`.

use std::collections::BTreeSet;

use sha2::{Digest, Sha256};
use takya_dex::{
    ClassData, ClassDef, CodeItem, DebugOp, DexFile, EncodedAnnotation, EncodedField,
    EncodedMethod, EncodedValue, IndexKind, IndexMaps, NO_INDEX, opcode_info,
    remap_annotations_directory, remap_debug_info, remap_encoded_value, remap_instruction_indices,
    verify_dex, walk_instructions, write_dex,
};
use takya_mapping::descriptor_to_dotted;

use crate::crypto::chacha20_xor;
use crate::error::{PassError, Result};
use crate::pass::PassConfig;
use crate::sig_bind::build_bind_table;

pub const ENCRYPT_CLASS_DESC: &str = "Lio/nubit/takya/runtime/TakyaEncryptClass;";
pub const CLASS_VAULT_CLASS: &str = "Lio/nubit/takya/runtime/TakyaClassVault;";
pub const CLASSES_CLASS: &str = "Lio/nubit/takya/runtime/TakyaClasses;";
pub const PAYLOAD_MAGIC: &[u8; 4] = b"TKC1";
pub const ASSET_NAME: &str = "takya-classes.tkc";

const KEY_DOMAIN: &[u8] = b"takya-class-key-v1";
const NONCE_DOMAIN: &[u8] = b"takya-class-v1";
const ACC_PUBLIC: u32 = 0x0001;
const ACC_PRIVATE: u32 = 0x0002;
const ACC_STATIC: u32 = 0x0008;
const ACC_FINAL: u32 = 0x0010;
const ACC_NATIVE: u32 = 0x0100;
const ACC_CONSTRUCTOR: u32 = 0x1_0000;

/// Derive the per-build class-payload key from the vault master.
pub fn class_payload_key(master: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(master);
    hasher.update(KEY_DOMAIN);
    hasher.finalize().into()
}

fn class_payload_nonce(key: &[u8; 32]) -> [u8; 12] {
    let mut hasher = Sha256::new();
    hasher.update(key);
    hasher.update(NONCE_DOMAIN);
    let digest = hasher.finalize();
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&digest[..12]);
    nonce
}

/// Encrypt a plaintext payload DEX into a `TKC1` blob.
pub fn encrypt_class_payload(master: &[u8; 32], dex: &[u8]) -> Vec<u8> {
    let key = class_payload_key(master);
    encrypt_class_payload_with_key(&key, dex)
}

fn encrypt_class_payload_with_key(key: &[u8; 32], dex: &[u8]) -> Vec<u8> {
    let nonce = class_payload_nonce(key);
    let digest = Sha256::digest(dex);
    let ciphertext = chacha20_xor(key, &nonce, dex);
    let mut out = Vec::with_capacity(4 + 4 + 32 + 12 + 4 + ciphertext.len());
    out.extend_from_slice(PAYLOAD_MAGIC);
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&digest);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&(ciphertext.len() as u32).to_le_bytes());
    out.extend_from_slice(&ciphertext);
    out
}

/// Decrypt a `TKC1` blob. Checks magic, length and the plaintext SHA-256.
pub fn decrypt_class_payload(key: &[u8; 32], blob: &[u8]) -> Result<Vec<u8>> {
    if blob.len() < 56 || &blob[..4] != PAYLOAD_MAGIC {
        return Err(PassError::Message(
            "Takya class payload magic mismatch".into(),
        ));
    }
    let mut expected = [0u8; 32];
    expected.copy_from_slice(&blob[8..40]);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&blob[40..52]);
    let len = u32::from_le_bytes(blob[52..56].try_into().unwrap()) as usize;
    if blob.len() != 56 + len {
        return Err(PassError::Message(
            "Takya class payload length mismatch".into(),
        ));
    }
    let plain = chacha20_xor(key, &nonce, &blob[56..]);
    let digest = Sha256::digest(&plain);
    if digest.as_slice() != expected {
        return Err(PassError::Message(
            "Takya class payload integrity check failed".into(),
        ));
    }
    Ok(plain)
}

/// Encrypt selected classes across every DEX of the app.
pub fn encrypt_classes_app(
    containers: &mut [Vec<DexFile>],
    mapping: Option<&takya_mapping::MappingFile>,
    config: &PassConfig,
    master: &[u8; 32],
    report: &mut takya_mapping::TakyaReport,
) -> Result<u64> {
    if !config.class_encryption_enabled
        && config.class_encryption_classes.is_empty()
        && config.class_encryption_packages.is_empty()
        && !any_annotation(containers)
    {
        return Ok(0);
    }

    let mut selected = BTreeSet::new();
    for logical in containers.iter() {
        for dex in logical {
            collect_selected(dex, mapping, config, &mut selected);
        }
    }
    expand_nested(containers, &mut selected);
    if selected.is_empty() {
        if config.class_encryption_enabled {
            report.warn(
                "class_encryption",
                "classEncryption is enabled but no class matched @TakyaEncryptClass, classes or packages",
                None,
                None,
            );
        }
        return Ok(0);
    }

    reject_forbidden(containers, &selected)?;
    validate_references(containers, config, report, &selected)?;

    let payload_dex = build_payload_dex(containers, &selected)?;
    let payload_bytes = write_dex(&payload_dex)?;
    verify_dex(&payload_bytes)?;

    let key = class_payload_key(master);
    let bound = config.signature_binding && !config.bind_certs.is_empty();
    let blob = encrypt_class_payload_with_key(&key, &payload_bytes);
    let bind = if bound {
        build_bind_table(&key, &config.bind_certs)
    } else {
        Vec::new()
    };
    let key_bytes = if bound { Vec::new() } else { key.to_vec() };
    let hash = Sha256::digest(&payload_bytes);
    let names = selected
        .iter()
        .map(|desc| descriptor_to_dotted(desc))
        .collect::<Vec<_>>()
        .join("\n");

    for logical in containers.iter_mut() {
        for dex in logical {
            stub_selected(dex, &selected)?;
        }
    }

    let home = vault_home(containers);
    if containers[home.0][home.1]
        .class_by_descriptor(CLASSES_CLASS)
        .is_none()
    {
        report.warn(
            "class_encryption",
            "the app does not contain io.nubit.takya.runtime.TakyaClasses: add the Takya runtime or encrypted classes will crash",
            None,
            None,
        );
    }
    let embed_payload = !config.class_encryption_payload_asset;
    install_class_vault(
        &mut containers[home.0][home.1],
        if embed_payload { &blob } else { &[] },
        &key_bytes,
        &bind,
        hash.as_slice(),
        names.as_bytes(),
        config.class_encryption_payload_asset,
        bound,
    )?;

    report.class_encryption_payload = blob;
    report.classes_encrypted = selected.len() as u64;
    report.notes.push(format!(
        "encrypted {} class(es) into TKC1 ({})",
        selected.len(),
        if config.class_encryption_payload_asset {
            "asset"
        } else {
            "dex vault"
        }
    ));
    if config.class_encryption_min_sdk_policy != "refuse" {
        report.warn(
            "class_encryption",
            "classEncryption.minSdkPolicy only supports refuse; API < 26 cannot load InMemoryDexClassLoader",
            None,
            None,
        );
    }
    report.warn(
        "class_encryption",
        "in-memory DEX is interpreted/JIT and is not AOT-compiled by dex2oat; memory dumping of the decrypted payload is still possible",
        None,
        None,
    );
    Ok(selected.len() as u64)
}

fn any_annotation(containers: &[Vec<DexFile>]) -> bool {
    containers.iter().any(|logical| {
        logical
            .iter()
            .any(|dex| (0..dex.classes.len()).any(|i| class_has_encrypt(dex, i)))
    })
}

fn collect_selected(
    dex: &DexFile,
    mapping: Option<&takya_mapping::MappingFile>,
    config: &PassConfig,
    out: &mut BTreeSet<String>,
) {
    for class_i in 0..dex.classes.len() {
        let desc = dex
            .type_descriptor(dex.classes[class_i].class_idx)
            .unwrap_or_default();
        if desc.starts_with("Lio/nubit/takya/runtime/") {
            continue;
        }
        let original = if let Some(mapping) = mapping {
            mapping.resolve_original_class(&desc)
        } else {
            descriptor_to_dotted(&desc)
        };
        let listed =
            class_listed(config, &original) || class_listed(config, &descriptor_to_dotted(&desc));
        let packaged = package_listed(config, &original)
            || package_listed(config, &descriptor_to_dotted(&desc));
        if class_has_encrypt(dex, class_i) || listed || packaged {
            out.insert(desc);
        }
    }
}

fn expand_nested(containers: &[Vec<DexFile>], selected: &mut BTreeSet<String>) {
    let roots: Vec<String> = selected.iter().cloned().collect();
    for logical in containers {
        for dex in logical {
            for class in &dex.classes {
                let Some(desc) = dex.type_descriptor(class.class_idx) else {
                    continue;
                };
                if desc.starts_with("Lio/nubit/takya/runtime/") {
                    continue;
                }
                for root in &roots {
                    let prefix = root.trim_end_matches(';');
                    if desc.starts_with(&format!("{prefix}$")) {
                        selected.insert(desc.clone());
                    }
                }
            }
        }
    }
}

fn class_listed(config: &PassConfig, dotted: &str) -> bool {
    config.class_encryption_classes.iter().any(|pattern| {
        pattern == dotted
            || pattern
                .strip_suffix(".*")
                .is_some_and(|prefix| dotted == prefix || dotted.starts_with(&format!("{prefix}.")))
    })
}

fn package_listed(config: &PassConfig, dotted: &str) -> bool {
    config
        .class_encryption_packages
        .iter()
        .any(|pkg| dotted == *pkg || dotted.starts_with(&format!("{pkg}.")))
}

fn class_has_encrypt(dex: &DexFile, class_i: usize) -> bool {
    dex.classes[class_i]
        .annotations
        .as_ref()
        .is_some_and(|dir| {
            dir.class_annotations.iter().any(|item| {
                dex.type_descriptor(item.annotation.type_idx)
                    .is_some_and(|d| d == ENCRYPT_CLASS_DESC)
            })
        })
}

fn reject_forbidden(containers: &[Vec<DexFile>], selected: &BTreeSet<String>) -> Result<()> {
    for logical in containers {
        for dex in logical {
            for class in &dex.classes {
                let Some(desc) = dex.type_descriptor(class.class_idx) else {
                    continue;
                };
                if !selected.contains(&desc) {
                    continue;
                }
                if let Some(super_desc) = dex.type_descriptor(class.superclass_idx)
                    && is_framework_component(&super_desc)
                {
                    return Err(PassError::Message(format!(
                        "cannot encrypt {desc}: framework component superclass {super_desc}"
                    )));
                }
                if let Some(data) = &class.class_data {
                    let native = data
                        .direct_methods
                        .iter()
                        .chain(data.virtual_methods.iter())
                        .any(|m| m.access_flags & ACC_NATIVE != 0);
                    if native {
                        return Err(PassError::Message(format!(
                            "cannot encrypt {desc}: class declares native methods"
                        )));
                    }
                }
            }
        }
    }
    Ok(())
}

fn is_framework_component(desc: &str) -> bool {
    matches!(
        desc,
        "Landroid/app/Activity;"
            | "Landroid/app/Service;"
            | "Landroid/app/Application;"
            | "Landroid/content/BroadcastReceiver;"
            | "Landroid/content/ContentProvider;"
            | "Landroid/app/Fragment;"
            | "Landroidx/fragment/app/Fragment;"
    ) || desc.starts_with("Landroid/app/Activity")
}

fn validate_references(
    containers: &[Vec<DexFile>],
    config: &PassConfig,
    report: &mut takya_mapping::TakyaReport,
    selected: &BTreeSet<String>,
) -> Result<()> {
    let warn_only = config.class_encryption_on_direct_reference == "warn";
    for logical in containers {
        for dex in logical {
            for class in &dex.classes {
                let Some(desc) = dex.type_descriptor(class.class_idx) else {
                    continue;
                };
                if selected.contains(&desc) || desc.starts_with("Lio/nubit/takya/runtime/") {
                    continue;
                }
                let dotted = descriptor_to_dotted(&desc);
                if entry_point(config, &dotted) {
                    continue;
                }
                if let Some(hit) = class_direct_reference(dex, class, selected) {
                    let message = format!(
                        "{dotted} directly references encrypted class {hit}; use an interface, TakyaClasses.load, or classEncryption.entryPoints"
                    );
                    if warn_only {
                        report.warn("class_encryption", message, Some(dotted), None);
                    } else {
                        return Err(PassError::Message(message));
                    }
                }
            }
        }
    }
    Ok(())
}

fn entry_point(config: &PassConfig, dotted: &str) -> bool {
    config
        .class_encryption_entry_points
        .iter()
        .any(|item| item == dotted)
}

fn class_direct_reference(
    dex: &DexFile,
    class: &ClassDef,
    selected: &BTreeSet<String>,
) -> Option<String> {
    if let Some(super_desc) = dex.type_descriptor(class.superclass_idx)
        && selected_type(&super_desc, selected)
    {
        return Some(super_desc);
    }
    for iface in &class.interfaces {
        if let Some(desc) = dex.type_descriptor(u32::from(*iface))
            && selected_type(&desc, selected)
        {
            return Some(desc);
        }
    }
    if let Some(data) = &class.class_data {
        for field in data.static_fields.iter().chain(data.instance_fields.iter()) {
            if let Some(field_id) = dex.fields.get(field.field_idx as usize)
                && let Some(desc) = dex.type_descriptor(u32::from(field_id.type_idx))
                && selected_type(&desc, selected)
            {
                return Some(desc);
            }
        }
        for method in data
            .direct_methods
            .iter()
            .chain(data.virtual_methods.iter())
        {
            if let Some(hit) = method_direct_reference(dex, method, selected) {
                return Some(hit);
            }
        }
    }
    None
}

fn method_direct_reference(
    dex: &DexFile,
    method: &EncodedMethod,
    selected: &BTreeSet<String>,
) -> Option<String> {
    if let Some(method_id) = dex.methods.get(method.method_idx as usize)
        && let Some(proto) = dex.protos.get(method_id.proto_idx as usize)
    {
        if let Some(desc) = dex.type_descriptor(proto.return_type_idx)
            && selected_type(&desc, selected)
        {
            return Some(desc);
        }
        for param in &proto.parameters {
            if let Some(desc) = dex.type_descriptor(u32::from(*param))
                && selected_type(&desc, selected)
            {
                return Some(desc);
            }
        }
    }
    let code = method.code.as_ref()?;
    let decoded = walk_instructions(&code.insns).ok()?;
    for insn in decoded {
        let Some(index) = insn.index else {
            continue;
        };
        let info = opcode_info(insn.opcode);
        match info.index {
            IndexKind::Type => {
                if let Some(desc) = dex.type_descriptor(index)
                    && selected_type(&desc, selected)
                {
                    return Some(desc);
                }
            }
            IndexKind::Method => {
                if let Some(method_id) = dex.methods.get(index as usize)
                    && let Some(desc) = dex.type_descriptor(u32::from(method_id.class_idx))
                    && selected_type(&desc, selected)
                {
                    return Some(desc);
                }
            }
            IndexKind::Field => {
                if let Some(field_id) = dex.fields.get(index as usize)
                    && let Some(desc) = dex.type_descriptor(u32::from(field_id.class_idx))
                    && selected_type(&desc, selected)
                {
                    return Some(desc);
                }
            }
            _ => {}
        }
    }
    for handler in &code.handlers {
        for (ty, _) in &handler.typed {
            if let Some(desc) = dex.type_descriptor(*ty)
                && selected_type(&desc, selected)
            {
                return Some(desc);
            }
        }
    }
    None
}

fn selected_type(desc: &str, selected: &BTreeSet<String>) -> bool {
    let element = desc.trim_start_matches('[');
    selected.contains(element)
}

fn build_payload_dex(containers: &[Vec<DexFile>], selected: &BTreeSet<String>) -> Result<DexFile> {
    let mut dest: Option<DexFile> = None;
    for logical in containers {
        for dex in logical {
            let local: Vec<ClassDef> = dex
                .classes
                .iter()
                .filter(|class| {
                    dex.type_descriptor(class.class_idx)
                        .is_some_and(|d| selected.contains(&d))
                })
                .cloned()
                .collect();
            if local.is_empty() {
                continue;
            }
            let used = Used::by(dex, &local)?;
            let target = match dest.as_mut() {
                // Call sites and method handles name ids by position: with one in use the
                // tables stay whole, as they are in the app.
                None if used.dynamic => {
                    let mut whole = dex.clone();
                    whole.classes = local;
                    dest = Some(whole);
                    continue;
                }
                None => dest.insert(empty_like(dex)),
                Some(target) => target,
            };
            let maps = build_maps(target, dex, &used)?;
            for class in &local {
                copy_class(target, class, &maps)?;
            }
        }
    }
    dest.ok_or_else(|| PassError::Message("class encryption produced an empty payload".into()))
}

/// A DEX of the same version as `dex` with nothing in it.
fn empty_like(dex: &DexFile) -> DexFile {
    let mut empty = dex.clone();
    empty.strings.clear();
    empty.types.clear();
    empty.protos.clear();
    empty.fields.clear();
    empty.methods.clear();
    empty.classes.clear();
    empty.call_sites.clear();
    empty.method_handles.clear();
    empty.hiddenapi = None;
    empty
}

/// The ids of a DEX that a set of its classes names, directly or through another id. The
/// payload carries these and no more: the rest of the app's tables would only add weight and
/// hand whoever decrypts it the names of the whole app.
#[derive(Default)]
struct Used {
    strings: BTreeSet<u32>,
    types: BTreeSet<u32>,
    protos: BTreeSet<u32>,
    fields: BTreeSet<u32>,
    methods: BTreeSet<u32>,
    /// A call site or a method handle is in use.
    dynamic: bool,
}

impl Used {
    fn by(dex: &DexFile, classes: &[ClassDef]) -> Result<Self> {
        let mut used = Self::default();
        for class in classes {
            used.class(class)?;
        }
        if used.dynamic {
            // Not followed: every id stays.
            used.strings = (0..dex.strings.len() as u32).collect();
            used.types = (0..dex.types.len() as u32).collect();
            used.protos = (0..dex.protos.len() as u32).collect();
            used.fields = (0..dex.fields.len() as u32).collect();
            used.methods = (0..dex.methods.len() as u32).collect();
            return Ok(used);
        }
        let missing = |table: &str| PassError::Message(format!("payload names a missing {table}"));
        for index in &used.methods {
            let method = dex
                .methods
                .get(*index as usize)
                .ok_or_else(|| missing("method id"))?;
            used.types.insert(u32::from(method.class_idx));
            used.protos.insert(u32::from(method.proto_idx));
            used.strings.insert(method.name_idx);
        }
        for index in &used.fields {
            let field = dex
                .fields
                .get(*index as usize)
                .ok_or_else(|| missing("field id"))?;
            used.types.insert(u32::from(field.class_idx));
            used.types.insert(u32::from(field.type_idx));
            used.strings.insert(field.name_idx);
        }
        for index in &used.protos {
            let proto = dex
                .protos
                .get(*index as usize)
                .ok_or_else(|| missing("proto id"))?;
            used.strings.insert(proto.shorty_idx);
            used.types.insert(proto.return_type_idx);
            used.types
                .extend(proto.parameters.iter().map(|p| u32::from(*p)));
        }
        for index in &used.types {
            used.strings.insert(
                *dex.types
                    .get(*index as usize)
                    .ok_or_else(|| missing("type id"))?,
            );
        }
        Ok(used)
    }

    fn class(&mut self, class: &ClassDef) -> Result<()> {
        self.types.insert(class.class_idx);
        if class.superclass_idx != NO_INDEX {
            self.types.insert(class.superclass_idx);
        }
        self.types
            .extend(class.interfaces.iter().map(|i| u32::from(*i)));
        if class.source_file_idx != NO_INDEX {
            self.strings.insert(class.source_file_idx);
        }
        if let Some(dir) = &class.annotations {
            for item in &dir.class_annotations {
                self.annotation(&item.annotation);
            }
            for field in &dir.fields {
                self.fields.insert(field.field_idx);
                for item in &field.annotations {
                    self.annotation(&item.annotation);
                }
            }
            for method in &dir.methods {
                self.methods.insert(method.method_idx);
                for item in &method.annotations {
                    self.annotation(&item.annotation);
                }
            }
            for parameter in &dir.parameters {
                self.methods.insert(parameter.method_idx);
                for item in parameter.parameter_annotations.iter().flatten() {
                    self.annotation(&item.annotation);
                }
            }
        }
        for value in class.static_values.iter().flatten() {
            self.value(value);
        }
        let Some(data) = &class.class_data else {
            return Ok(());
        };
        for field in data.static_fields.iter().chain(&data.instance_fields) {
            self.fields.insert(field.field_idx);
        }
        for method in data.direct_methods.iter().chain(&data.virtual_methods) {
            self.methods.insert(method.method_idx);
            if let Some(code) = &method.code {
                self.code(code)?;
            }
        }
        Ok(())
    }

    fn code(&mut self, code: &CodeItem) -> Result<()> {
        for insn in walk_instructions(&code.insns)? {
            let Some(index) = insn.index else {
                continue;
            };
            match opcode_info(insn.opcode).index {
                IndexKind::None => {}
                IndexKind::String => {
                    self.strings.insert(index);
                }
                IndexKind::Type => {
                    self.types.insert(index);
                }
                IndexKind::Field => {
                    self.fields.insert(index);
                }
                IndexKind::Method => {
                    self.methods.insert(index);
                    self.protos.extend(insn.proto_index);
                }
                IndexKind::Proto => {
                    self.protos.insert(index);
                }
                IndexKind::CallSite | IndexKind::MethodHandle => self.dynamic = true,
            }
        }
        if let Some(debug) = &code.debug_info {
            self.strings.extend(debug.parameter_names.iter().flatten());
            for op in &debug.ops {
                match op {
                    DebugOp::StartLocal {
                        name_idx, type_idx, ..
                    } => {
                        self.strings.extend(name_idx);
                        self.types.extend(type_idx);
                    }
                    DebugOp::StartLocalExtended {
                        name_idx,
                        type_idx,
                        sig_idx,
                        ..
                    } => {
                        self.strings.extend(name_idx);
                        self.types.extend(type_idx);
                        self.strings.extend(sig_idx);
                    }
                    DebugOp::SetFile(file) => self.strings.extend(file),
                    _ => {}
                }
            }
        }
        for handler in &code.handlers {
            self.types.extend(handler.typed.iter().map(|(ty, _)| *ty));
        }
        Ok(())
    }

    fn annotation(&mut self, annotation: &EncodedAnnotation) {
        self.types.insert(annotation.type_idx);
        for (name, value) in &annotation.elements {
            self.strings.insert(*name);
            self.value(value);
        }
    }

    /// The same reading of each value as `remap_encoded_value`, which rewrites them.
    fn value(&mut self, value: &EncodedValue) {
        match value {
            EncodedValue::String(index) | EncodedValue::Enum(index) => {
                self.strings.insert(*index);
            }
            EncodedValue::Type(index) => {
                self.types.insert(*index);
            }
            EncodedValue::Field(index) => {
                self.fields.insert(*index);
            }
            EncodedValue::Method(index) => {
                self.methods.insert(*index);
            }
            EncodedValue::MethodType(index) => {
                self.protos.insert(*index);
            }
            EncodedValue::MethodHandle(_) => self.dynamic = true,
            EncodedValue::Array(values) => values.iter().for_each(|v| self.value(v)),
            EncodedValue::Annotation(annotation) => self.annotation(annotation),
            _ => {}
        }
    }
}

/// In a map, the place of an id the payload does not carry. Past every table, so a reference
/// the search for used ids missed fails when the payload is written or verified.
const UNUSED: u32 = u32::MAX;

struct OwnedMaps {
    strings: Vec<u32>,
    types: Vec<u32>,
    fields: Vec<u32>,
    methods: Vec<u32>,
    protos: Vec<u32>,
    call_sites: Vec<u32>,
    method_handles: Vec<u32>,
}

/// Where the ids of `src` that `used` names are in `dst`, interning them there. An id that is not
/// used has no place: [`UNUSED`].
fn build_maps(dst: &mut DexFile, src: &DexFile, used: &Used) -> Result<OwnedMaps> {
    let bad = |what: &str| PassError::Message(format!("bad {what} while merging payload"));
    let descriptor = |index: u32, what: &str| src.type_descriptor(index).ok_or_else(|| bad(what));
    let signature = |proto: &takya_dex::ProtoId| -> Result<(String, Vec<String>)> {
        let parameters = proto
            .parameters
            .iter()
            .map(|p| descriptor(u32::from(*p), "proto param"))
            .collect::<Result<Vec<_>>>()?;
        Ok((
            descriptor(proto.return_type_idx, "proto return")?,
            parameters,
        ))
    };
    let mut strings = vec![UNUSED; src.strings.len()];
    for index in &used.strings {
        let text = src.string_lossy(*index).ok_or_else(|| bad("string id"))?;
        strings[*index as usize] = dst.intern_string(&text);
    }
    let mut types = vec![UNUSED; src.types.len()];
    for index in &used.types {
        types[*index as usize] = dst.intern_type(&descriptor(*index, "type id")?);
    }
    let mut protos = vec![UNUSED; src.protos.len()];
    for index in &used.protos {
        let proto = src
            .protos
            .get(*index as usize)
            .ok_or_else(|| bad("proto id"))?;
        let (ret, parameters) = signature(proto)?;
        let parameters: Vec<&str> = parameters.iter().map(String::as_str).collect();
        protos[*index as usize] = u32::from(dst.intern_proto(&ret, &parameters));
    }
    let mut fields = vec![UNUSED; src.fields.len()];
    for index in &used.fields {
        let field = src
            .fields
            .get(*index as usize)
            .ok_or_else(|| bad("field id"))?;
        let class = descriptor(u32::from(field.class_idx), "field class")?;
        let ty = descriptor(u32::from(field.type_idx), "field type")?;
        let name = src
            .string_lossy(field.name_idx)
            .ok_or_else(|| bad("field name"))?;
        fields[*index as usize] = dst.intern_field(&class, &name, &ty);
    }
    let mut methods = vec![UNUSED; src.methods.len()];
    for index in &used.methods {
        let method = src
            .methods
            .get(*index as usize)
            .ok_or_else(|| bad("method id"))?;
        let class = descriptor(u32::from(method.class_idx), "method class")?;
        let name = src
            .string_lossy(method.name_idx)
            .ok_or_else(|| bad("method name"))?;
        let proto = src
            .protos
            .get(usize::from(method.proto_idx))
            .ok_or_else(|| bad("method proto"))?;
        let (ret, parameters) = signature(proto)?;
        let parameters: Vec<&str> = parameters.iter().map(String::as_str).collect();
        methods[*index as usize] = dst.intern_method(&class, &name, &ret, &parameters);
    }
    Ok(OwnedMaps {
        strings,
        types,
        fields,
        methods,
        protos,
        call_sites: (0..src.call_sites.len() as u32).collect(),
        method_handles: (0..src.method_handles.len() as u32).collect(),
    })
}

fn copy_class(dst: &mut DexFile, class: &ClassDef, maps: &OwnedMaps) -> Result<()> {
    let mut copied = class.clone();
    copied.class_idx = map_u32(&maps.types, class.class_idx)?;
    if class.superclass_idx != NO_INDEX {
        copied.superclass_idx = map_u32(&maps.types, class.superclass_idx)?;
    }
    copied.interfaces = class
        .interfaces
        .iter()
        .map(|i| map_u32(&maps.types, u32::from(*i)).map(|v| v as u16))
        .collect::<Result<Vec<_>>>()?;
    if class.source_file_idx != NO_INDEX {
        copied.source_file_idx = map_u32(&maps.strings, class.source_file_idx)?;
    }
    if let Some(dir) = &mut copied.annotations {
        remap_annotations_directory(
            dir,
            &maps.strings,
            &maps.types,
            &maps.fields,
            &maps.methods,
            &maps.protos,
            &maps.method_handles,
        )?;
    }
    if let Some(values) = &mut copied.static_values {
        for value in values {
            remap_encoded_value(
                value,
                &maps.strings,
                &maps.types,
                &maps.fields,
                &maps.methods,
                &maps.protos,
                &maps.method_handles,
            )?;
        }
    }
    if let Some(data) = &mut copied.class_data {
        remap_class_data(data, maps)?;
    }
    dst.classes.push(copied);
    Ok(())
}

fn remap_class_data(data: &mut ClassData, maps: &OwnedMaps) -> Result<()> {
    for field in data
        .static_fields
        .iter_mut()
        .chain(data.instance_fields.iter_mut())
    {
        field.field_idx = map_u32(&maps.fields, field.field_idx)?;
    }
    for method in data
        .direct_methods
        .iter_mut()
        .chain(data.virtual_methods.iter_mut())
    {
        method.method_idx = map_u32(&maps.methods, method.method_idx)?;
        if let Some(code) = &mut method.code {
            remap_code(code, maps)?;
        }
    }
    Ok(())
}

fn remap_code(code: &mut CodeItem, maps: &OwnedMaps) -> Result<()> {
    let index_maps = IndexMaps {
        strings: &maps.strings,
        types: &maps.types,
        fields: &maps.fields,
        methods: &maps.methods,
        protos: &maps.protos,
        call_sites: &maps.call_sites,
        method_handles: &maps.method_handles,
    };
    remap_instruction_indices(&mut code.insns, &index_maps)?;
    if let Some(debug) = &mut code.debug_info {
        remap_debug_info(debug, &maps.strings, &maps.types)?;
    }
    for handler in &mut code.handlers {
        for (ty, _) in &mut handler.typed {
            *ty = map_u32(&maps.types, *ty)?;
        }
    }
    Ok(())
}

fn map_u32(map: &[u32], idx: u32) -> Result<u32> {
    map.get(idx as usize)
        .copied()
        .filter(|new| *new != UNUSED)
        .ok_or_else(|| PassError::Message(format!("payload remap index {idx} has no place")))
}

fn stub_selected(dex: &mut DexFile, selected: &BTreeSet<String>) -> Result<()> {
    let exception = dex.intern_type("Ljava/lang/IllegalStateException;");
    let object = dex.intern_type("Ljava/lang/Object;");
    let message = dex.intern_string("Takya encrypted class; load via TakyaClasses");
    let ex_init = dex.intern_method(
        "Ljava/lang/IllegalStateException;",
        "<init>",
        "V",
        &["Ljava/lang/String;"],
    );
    if exception > 0xffff || ex_init > 0xffff || message > 0xffff {
        return Err(PassError::Message(
            "ids overflow while writing encrypted-class stubs".into(),
        ));
    }
    for class_i in 0..dex.classes.len() {
        let desc = dex
            .type_descriptor(dex.classes[class_i].class_idx)
            .unwrap_or_default();
        if !selected.contains(&desc) {
            continue;
        }
        let init_idx = dex.intern_method(&desc, "<init>", "V", &[]);
        if init_idx > 0xffff {
            return Err(PassError::Message(
                "ids overflow while writing encrypted-class stub constructor".into(),
            ));
        }
        let super_encrypted = dex
            .type_descriptor(dex.classes[class_i].superclass_idx)
            .is_some_and(|s| selected.contains(&s));
        let kept_ifaces: Vec<u16> = dex.classes[class_i]
            .interfaces
            .iter()
            .copied()
            .filter(|iface| {
                dex.type_descriptor(u32::from(*iface))
                    .is_none_or(|d| !selected.contains(&d))
            })
            .collect();
        let class = &mut dex.classes[class_i];
        if super_encrypted {
            class.superclass_idx = object;
        }
        class.interfaces = kept_ifaces;
        class.annotations = None;
        class.static_values = None;
        class.class_data = Some(ClassData {
            static_fields: vec![],
            instance_fields: vec![],
            direct_methods: vec![EncodedMethod {
                method_idx: init_idx,
                access_flags: ACC_PUBLIC | ACC_CONSTRUCTOR,
                code: Some(throwing_init(
                    message as u16,
                    exception as u16,
                    ex_init as u16,
                )),
            }],
            virtual_methods: vec![],
        });
    }
    Ok(())
}

fn throwing_init(message: u16, exception: u16, ex_init: u16) -> CodeItem {
    // registers: v0 = message, v1 = exception, v2 = this (ins)
    CodeItem {
        registers_size: 3,
        ins_size: 1,
        outs_size: 2,
        debug_info: None,
        insns: vec![
            0x001a, message, // const-string v0, message
            0x0122, exception, // new-instance v1, IllegalStateException
            0x2070, ex_init, 0x0001, // invoke-direct {v1, v0}, <init>(String)
            0x0127, // throw v1
        ],
        tries: vec![],
        handlers: vec![],
    }
}

fn vault_home(containers: &[Vec<DexFile>]) -> (usize, usize) {
    containers
        .iter()
        .enumerate()
        .find_map(|(fi, logical)| {
            logical.iter().enumerate().find_map(|(di, dex)| {
                dex.class_by_descriptor(CLASSES_CLASS)
                    .or_else(|| dex.class_by_descriptor(CLASS_VAULT_CLASS))
                    .map(|_| (fi, di))
            })
        })
        .unwrap_or((0, 0))
}

#[allow(clippy::too_many_arguments)]
fn install_class_vault(
    dex: &mut DexFile,
    payload: &[u8],
    key: &[u8],
    bind: &[u8],
    hash: &[u8],
    names: &[u8],
    asset: bool,
    bound: bool,
) -> Result<()> {
    let class_idx = dex.intern_type(CLASS_VAULT_CLASS);
    let object_idx = dex.intern_type("Ljava/lang/Object;");
    let payload_field = dex.intern_field(CLASS_VAULT_CLASS, "PAYLOAD", "[B");
    let key_field = dex.intern_field(CLASS_VAULT_CLASS, "KEY", "[B");
    let bind_field = dex.intern_field(CLASS_VAULT_CLASS, "BIND", "[B");
    let hash_field = dex.intern_field(CLASS_VAULT_CLASS, "HASH", "[B");
    let names_field = dex.intern_field(CLASS_VAULT_CLASS, "NAMES", "[B");
    let mode_field = dex.intern_field(CLASS_VAULT_CLASS, "MODE", "I");
    let clinit_idx = dex.intern_method(CLASS_VAULT_CLASS, "<clinit>", "V", &[]);
    let init_idx = dex.intern_method(CLASS_VAULT_CLASS, "<init>", "V", &[]);
    let object_init = dex.intern_method("Ljava/lang/Object;", "<init>", "V", &[]);
    let byte_array_type = dex.intern_type("[B");
    if [
        payload_field,
        key_field,
        bind_field,
        hash_field,
        names_field,
        mode_field,
        clinit_idx,
        init_idx,
        object_init,
        byte_array_type,
    ]
    .iter()
    .any(|idx| *idx > 0xffff)
    {
        return Err(PassError::Message(
            "ids overflow while injecting TakyaClassVault".into(),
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
    let mode = (if asset { 1u16 } else { 0 }) | (if bound { 2u16 } else { 0 });
    let clinit = build_vault_clinit(
        byte_array_type as u16,
        payload_field as u16,
        key_field as u16,
        bind_field as u16,
        hash_field as u16,
        names_field as u16,
        mode_field as u16,
        mode,
        payload,
        key,
        bind,
        hash,
        names,
    )?;
    let class_data = ClassData {
        static_fields: vec![
            EncodedField {
                field_idx: payload_field,
                access_flags: ACC_PUBLIC | ACC_STATIC,
            },
            EncodedField {
                field_idx: key_field,
                access_flags: ACC_PUBLIC | ACC_STATIC,
            },
            EncodedField {
                field_idx: bind_field,
                access_flags: ACC_PUBLIC | ACC_STATIC,
            },
            EncodedField {
                field_idx: hash_field,
                access_flags: ACC_PUBLIC | ACC_STATIC,
            },
            EncodedField {
                field_idx: names_field,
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
    if let Some(existing) = dex.class_by_descriptor(CLASS_VAULT_CLASS) {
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
fn build_vault_clinit(
    byte_array_type: u16,
    payload_field: u16,
    key_field: u16,
    bind_field: u16,
    hash_field: u16,
    names_field: u16,
    mode_field: u16,
    mode: u16,
    payload: &[u8],
    key: &[u8],
    bind: &[u8],
    hash: &[u8],
    names: &[u8],
) -> Result<CodeItem> {
    let mut prefix = Vec::new();
    let mut arrays = Vec::new();
    prefix.push(0x0012 | (mode << 12));
    prefix.push(0x0067);
    prefix.push(mode_field);
    emit_array_prefix(
        &mut prefix,
        byte_array_type,
        payload_field,
        payload,
        &mut arrays,
    )?;
    emit_array_prefix(&mut prefix, byte_array_type, key_field, key, &mut arrays)?;
    emit_array_prefix(&mut prefix, byte_array_type, bind_field, bind, &mut arrays)?;
    emit_array_prefix(&mut prefix, byte_array_type, hash_field, hash, &mut arrays)?;
    emit_array_prefix(
        &mut prefix,
        byte_array_type,
        names_field,
        names,
        &mut arrays,
    )?;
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

fn emit_array_prefix(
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
    if data.is_empty() {
        insns.push(0x0069);
        insns.push(field_idx);
        return Ok(());
    }
    let fill_pc = insns.len();
    insns.push(0x0026);
    insns.push(0);
    insns.push(0);
    insns.push(0x0069);
    insns.push(field_idx);
    arrays.push((fill_pc, data.to_vec()));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_roundtrip_and_rejects_tamper() {
        let master = [7u8; 32];
        let dex = b"dex\n035\0payload-bytes";
        let blob = encrypt_class_payload(&master, dex);
        let key = class_payload_key(&master);
        assert_eq!(decrypt_class_payload(&key, &blob).unwrap(), dex);
        let mut bad = blob.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0xff;
        assert!(decrypt_class_payload(&key, &bad).is_err());
    }
}
