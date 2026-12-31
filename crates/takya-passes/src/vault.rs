//! Inject or replace `TakyaStringVault` so the runtime can load the build key and payload.

use takya_dex::{ClassData, ClassDef, CodeItem, DexFile, EncodedField, EncodedMethod, NO_INDEX};

use crate::crypto::{PayloadEntry, VaultPayload, encode_payload, encrypt_string};
use crate::error::{PassError, Result};
use crate::native_vault::mask_native_key;
use crate::seed::{call_site_salt, mix_index};

pub const VAULT_CLASS: &str = "Lio/nubit/takya/runtime/TakyaStringVault;";
pub const STRINGS_CLASS: &str = "Lio/nubit/takya/runtime/TakyaStrings;";
pub const KEEP_DESC: &str = "Lio/nubit/takya/runtime/TakyaKeep;";
pub const FLATTEN_DESC: &str = "Lio/nubit/takya/runtime/TakyaFlatten;";
pub const ENCRYPT_DESC: &str = "Lio/nubit/takya/runtime/TakyaEncrypt;";
pub const NATIVE_BRIDGE_CLASS: &str = "Lio/nubit/takya/runtime/TakyaNativeBridge;";

const ACC_PUBLIC: u32 = 0x0001;
const ACC_PRIVATE: u32 = 0x0002;
const ACC_STATIC: u32 = 0x0008;
const ACC_FINAL: u32 = 0x0010;
const ACC_CONSTRUCTOR: u32 = 0x1_0000;

/// One encrypted call-site after the vault layout is finalized.
#[derive(Debug, Clone, Copy)]
pub struct CallSite {
    pub mixed_id: i32,
    pub salt: u32,
}

#[derive(Debug, Clone)]
struct Pending {
    text: String,
    salt: u32,
}

/// Strings encrypted across every DEX of the app.
///
/// The app has one `TakyaStringVault` class, so all its DEX files must share the key and the
/// numbering: with one vault per DEX, ART would load the first and decode the rest as garbage.
#[derive(Debug)]
pub struct StringVault {
    master: [u8; 32],
    pending: Vec<Pending>,
    sites: Vec<CallSite>,
    payload: Option<VaultPayload>,
    native_mode: bool,
    shard_count_cfg: u32,
    bind_certs: Vec<[u8; 32]>,
    finalized: bool,
}

impl StringVault {
    pub fn new(master: [u8; 32]) -> Self {
        Self::with_mode(master, false, 0)
    }

    pub fn with_mode(master: [u8; 32], native_mode: bool, shard_count: u32) -> Self {
        Self {
            master,
            pending: Vec::new(),
            sites: Vec::new(),
            payload: None,
            native_mode,
            shard_count_cfg: shard_count,
            bind_certs: Vec::new(),
            finalized: false,
        }
    }

    pub fn master(&self) -> &[u8; 32] {
        &self.master
    }

    /// Bind the vault key to one or more signing-certificate SHA-256 fingerprints
    /// (ADR-011). With an empty list the key stays stored as usual.
    pub fn bind_to_signatures(&mut self, certs: Vec<[u8; 32]>) {
        self.bind_certs = certs;
    }

    pub fn is_signature_bound(&self) -> bool {
        !self.bind_certs.is_empty()
    }

    /// Record a call-site. Returns the logical index used until [`Self::finalize_layout`].
    pub fn intern_site(&mut self, text: &str, salt: u32) -> u32 {
        let id = self.pending.len() as u32;
        self.pending.push(Pending {
            text: text.to_string(),
            salt,
        });
        id
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    pub fn shard_count(&self) -> u32 {
        self.payload
            .as_ref()
            .map(|p| p.shard_count)
            .unwrap_or_else(|| default_shard_count(self.pending.len(), self.shard_count_cfg))
    }

    /// Permute physical indices, assign shards, and encrypt every call-site.
    pub fn finalize_layout(&mut self) {
        if self.finalized {
            return;
        }
        let n = self.pending.len();
        let shard_count = default_shard_count(n, self.shard_count_cfg);
        let mix = {
            let digest = crate::seed::derive_key_bytes(&self.master, b"takya-index-mix-v2");
            u32::from_le_bytes(digest[..4].try_into().unwrap())
        };
        let mut order: Vec<usize> = (0..n).collect();
        shuffle(&mut order, &self.master);

        let mut physical_of = vec![0u32; n];
        for (physical, logical) in order.iter().enumerate() {
            physical_of[*logical] = physical as u32;
        }

        let mut shard_fill = vec![0u32; shard_count as usize];
        let mut entries = vec![
            PayloadEntry {
                shard: 0,
                local: 0,
                ciphertext: Vec::new(),
            };
            n
        ];
        self.sites = vec![
            CallSite {
                mixed_id: 0,
                salt: 0,
            };
            n
        ];

        for (logical, &physical) in physical_of.iter().enumerate() {
            let shard = physical % shard_count;
            let local = shard_fill[shard as usize];
            shard_fill[shard as usize] += 1;
            let pending = &self.pending[logical];
            let ciphertext =
                encrypt_string(&self.master, shard, local, pending.salt, &pending.text);
            entries[physical as usize] = PayloadEntry {
                shard,
                local,
                ciphertext,
            };
            self.sites[logical] = CallSite {
                mixed_id: mix_index(physical, pending.salt, mix),
                salt: pending.salt,
            };
        }

        self.payload = Some(VaultPayload {
            mix,
            shard_count,
            entries,
        });
        self.finalized = true;
    }

    pub fn site(&self, logical: u32) -> CallSite {
        self.sites[logical as usize]
    }

    /// Recover the logical slot for a previously interned `(text, salt)` pair.
    pub fn logical_for(&self, text: &str, salt: u32) -> Option<u32> {
        self.pending
            .iter()
            .position(|pending| pending.text == text && pending.salt == salt)
            .map(|idx| idx as u32)
    }

    /// Write the key and the strings into the vault class of `dex`.
    pub fn install(&self, dex: &mut DexFile) -> Result<()> {
        let payload = self
            .payload
            .as_ref()
            .ok_or_else(|| PassError::Message("vault layout was not finalized".into()))?;
        install_vault(
            dex,
            &self.master,
            &encode_payload(payload),
            self.native_mode,
            &self.bind_certs,
        )
    }
}

/// Default shard count: more than one when the vault is large enough.
pub fn default_shard_count(entries: usize, configured: u32) -> u32 {
    if configured > 0 {
        return configured.max(1);
    }
    if entries >= 8 {
        4
    } else if entries >= 2 {
        2
    } else {
        1
    }
}

fn shuffle(order: &mut [usize], master: &[u8; 32]) {
    // Fisher–Yates with a SHA-256 counter stream so a fixed seed stays reproducible.
    for i in (1..order.len()).rev() {
        let mut label = b"takya-vault-perm-v2".to_vec();
        label.extend_from_slice(&(i as u32).to_le_bytes());
        let digest = crate::seed::derive_key_bytes(master, &label);
        let j = (u32::from_le_bytes(digest[..4].try_into().unwrap()) as usize) % (i + 1);
        order.swap(i, j);
    }
}

/// Salt for a call-site identified by DEX coordinates.
pub fn site_salt(
    master: &[u8; 32],
    dex_name: &str,
    class_desc: &str,
    method: &str,
    pc: u32,
) -> u32 {
    call_site_salt(master, &format!("{dex_name}|{class_desc}|{method}|{pc}"))
}

/// Install vault bytecode that materializes `KEY`, `PAYLOAD` and `BIND` in `<clinit>`.
fn install_vault(
    dex: &mut DexFile,
    key: &[u8; 32],
    payload: &[u8],
    native_mode: bool,
    bind_certs: &[[u8; 32]],
) -> Result<()> {
    let class_idx = dex.intern_type(VAULT_CLASS);
    let object_idx = dex.intern_type("Ljava/lang/Object;");
    let init_idx = dex.intern_method(VAULT_CLASS, "<init>", "V", &[]);
    let clinit_idx = dex.intern_method(VAULT_CLASS, "<clinit>", "V", &[]);
    let object_init = dex.intern_method("Ljava/lang/Object;", "<init>", "V", &[]);
    let key_field = dex.intern_field(VAULT_CLASS, "KEY", "[B");
    let payload_field = dex.intern_field(VAULT_CLASS, "PAYLOAD", "[B");
    let nonce_field = dex.intern_field(VAULT_CLASS, "NONCE", "[B");
    let bind_field = dex.intern_field(VAULT_CLASS, "BIND", "[B");
    let mode_field = dex.intern_field(VAULT_CLASS, "MODE", "I");
    let byte_array_type = dex.intern_type("[B") as u16;

    if init_idx > 0xffff || clinit_idx > 0xffff || object_init > 0xffff {
        return Err(PassError::Message(
            "method_ids overflow while injecting TakyaStringVault".into(),
        ));
    }
    if key_field > 0xffff
        || payload_field > 0xffff
        || nonce_field > 0xffff
        || bind_field > 0xffff
        || mode_field > 0xffff
    {
        return Err(PassError::Message(
            "field_ids overflow while injecting TakyaStringVault".into(),
        ));
    }

    let (stored_key, nonce) = if native_mode {
        mask_native_key(key)
    } else {
        (*key, [0u8; 32])
    };

    // When bound, the stored key is not kept in KEY: the runtime recovers it
    // from BIND using the installed app's signing certificate (ADR-011).
    let bound = !bind_certs.is_empty();
    let bind_table = if bound {
        crate::sig_bind::build_bind_table(&stored_key, bind_certs)
    } else {
        Vec::new()
    };
    let key_bytes: &[u8] = if bound { &[] } else { &stored_key };

    let init_code = CodeItem {
        registers_size: 1,
        ins_size: 1,
        outs_size: 1,
        debug_info: None,
        insns: vec![0x1070, object_init as u16, 0x0000, 0x000e],
        tries: vec![],
        handlers: vec![],
    };
    let clinit_code = build_vault_clinit(
        byte_array_type,
        key_field as u16,
        payload_field as u16,
        nonce_field as u16,
        bind_field as u16,
        mode_field as u16,
        native_mode,
        bound,
        key_bytes,
        payload,
        &nonce,
        &bind_table,
    )?;

    let class_data = ClassData {
        static_fields: vec![
            EncodedField {
                field_idx: key_field,
                access_flags: ACC_PUBLIC | ACC_STATIC,
            },
            EncodedField {
                field_idx: payload_field,
                access_flags: ACC_PUBLIC | ACC_STATIC,
            },
            EncodedField {
                field_idx: nonce_field,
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
                code: Some(clinit_code),
            },
            EncodedMethod {
                method_idx: init_idx,
                access_flags: ACC_PRIVATE | ACC_CONSTRUCTOR,
                code: Some(init_code),
            },
        ],
        virtual_methods: vec![],
    };

    if let Some(existing) = dex.class_by_descriptor(VAULT_CLASS) {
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
    key_field: u16,
    payload_field: u16,
    nonce_field: u16,
    bind_field: u16,
    mode_field: u16,
    native_mode: bool,
    bound: bool,
    key: &[u8],
    payload: &[u8],
    nonce: &[u8],
    bind_table: &[u8],
) -> Result<CodeItem> {
    let mut prefix = Vec::new();
    let mut arrays = Vec::new();
    // MODE bit 0 = native cipher, bit 1 = signature-bound (ADR-011).
    let mode_nibble = (if native_mode { 1u16 } else { 0 }) | (if bound { 2u16 } else { 0 });
    prefix.push(0x0012 | (mode_nibble << 12));
    prefix.push(0x0067);
    prefix.push(mode_field);
    // KEY is empty when bound; the runtime recovers it from BIND.
    emit_array_prefix(&mut prefix, byte_array_type, key_field, key, &mut arrays)?;
    emit_array_prefix(
        &mut prefix,
        byte_array_type,
        payload_field,
        payload,
        &mut arrays,
    )?;
    if native_mode {
        emit_array_prefix(
            &mut prefix,
            byte_array_type,
            nonce_field,
            nonce,
            &mut arrays,
        )?;
    }
    // BIND is always materialized (empty when not bound) so the class shape is
    // stable and TakyaStrings can read the field unconditionally.
    emit_array_prefix(
        &mut prefix,
        byte_array_type,
        bind_field,
        bind_table,
        &mut arrays,
    )?;
    prefix.push(0x000e);
    if prefix.len() % 2 == 1 {
        prefix.push(0x0000);
    }
    let mut insns = prefix;
    for (fill_pc, data) in arrays {
        // Every fill-array-data payload must start on an even code-unit offset.
        // The prefix is padded once, but each payload can itself be an odd
        // number of units, so re-align before the next one.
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
    // An empty array needs no fill-array-data payload (a zero-length table is
    // the not-bound case, and a zero-size payload is an awkward construct).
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
    use takya_dex::walk_instructions;

    // Every fill-array-data payload must start on an even code-unit offset or
    // ART rejects the class with "unaligned table". A payload whose unit count
    // is odd used to leave the next one misaligned (regression: the native
    // vault <clinit> crashed with VerifyError at TakyaStringVault.<clinit>).
    #[test]
    fn vault_clinit_payloads_are_all_even_aligned() {
        // 31 and 17 bytes -> each payload has an odd number of data units,
        // so without re-alignment the following payload lands on an odd offset.
        let key = vec![0xabu8; 31];
        let payload = vec![0xcdu8; 17];
        let nonce = vec![0x5au8; 12];
        let bind = vec![0x3cu8; 95];
        let code = build_vault_clinit(7, 1, 2, 3, 4, 5, true, true, &key, &payload, &nonce, &bind)
            .unwrap();
        let decoded = walk_instructions(&code.insns).unwrap();
        let mut payloads = 0;
        for insn in &decoded {
            // fill-array-data (31t): points at a 0x0300 payload.
            if insn.opcode == 0x26 {
                let pc = insn.pc as usize;
                let rel = (code.insns[pc + 1] as i32) | ((code.insns[pc + 2] as i32) << 16);
                let target = pc as i32 + rel;
                assert!(target >= 0 && (target as usize) < code.insns.len());
                let target = target as usize;
                assert_eq!(target % 2, 0, "payload at odd offset {target}");
                assert_eq!(code.insns[target], 0x0300, "no payload ident at {target}");
                payloads += 1;
            }
        }
        assert_eq!(
            payloads, 4,
            "key, payload, nonce and bind payloads expected"
        );
    }

    // A not-bound vault must still verify: KEY carries the key, BIND is empty
    // (no fill-array-data payload), and only three payloads are emitted.
    #[test]
    fn unbound_vault_emits_an_empty_bind_without_payload() {
        let key = vec![0xabu8; 32];
        let payload = vec![0xcdu8; 20];
        let code =
            build_vault_clinit(7, 1, 2, 3, 4, 5, false, false, &key, &payload, &[], &[]).unwrap();
        let decoded = walk_instructions(&code.insns).unwrap();
        let payloads = decoded.iter().filter(|i| i.opcode == 0x26).count();
        assert_eq!(
            payloads, 2,
            "key and payload only; bind is empty, nonce absent"
        );
    }
}
