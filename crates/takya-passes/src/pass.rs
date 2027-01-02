use takya_dex::DexFile;
use takya_mapping::{MappingFile, TakyaReport};

use crate::error::Result;
use crate::vault::StringVault;

/// Where string decryption runs at runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VaultMode {
    #[default]
    Dex,
    Native,
}

impl VaultMode {
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "dex" | "" => Ok(Self::Dex),
            "native" => Ok(Self::Native),
            other => Err(crate::error::PassError::Message(format!(
                "unsupported strings.vaultMode '{other}'; expected dex or native"
            ))),
        }
    }

    pub fn is_native(self) -> bool {
        matches!(self, Self::Native)
    }
}

/// Shared configuration for hardening passes.
#[derive(Debug, Clone)]
pub struct PassConfig {
    pub string_encryption_enabled: bool,
    pub include_packages: Vec<String>,
    pub exclude_packages: Vec<String>,
    pub min_length: usize,
    pub seed: Option<Vec<u8>>,
    /// When set, protect uses this master instead of resolving `seed` again.
    pub resolved_master: Option<[u8; 32]>,
    pub seed_source_osrng: bool,
    pub vault_mode: VaultMode,
    /// `0` selects the automatic shard count (`> 1` when the vault is large enough).
    pub vault_shards: u32,
    /// Bind the vault key to the signing certificate (ADR-011). Off by default.
    pub signature_binding: bool,
    /// Accepted signing-certificate SHA-256 fingerprints (32 bytes each) when
    /// `signature_binding` is set. An app signed with any of these recovers the
    /// key; any other signature breaks string decryption.
    pub bind_certs: Vec<[u8; 32]>,
    /// Also encrypt the literals in the static initialiser of enum classes: constant names
    /// and constructor arguments. Off by default (ADR-004).
    pub enum_initializers: bool,
    pub flatten_enabled: bool,
    pub flatten_methods: Vec<String>,
    pub static_string_encryption: bool,
    pub static_string_fields: Vec<String>,
    pub strip_source_file: bool,
    pub strip_debug_info: bool,
    /// Inject polymorphic integrity probes (ADR-015). Off by default.
    pub distributed_integrity_enabled: bool,
    /// Percent of eligible methods that receive a probe (1–100).
    pub distributed_integrity_density: u8,
    /// Packages whose methods may get a probe. Empty: every package that is not excluded.
    pub distributed_integrity_include_packages: Vec<String>,
    pub distributed_integrity_exclude_packages: Vec<String>,
    pub distributed_integrity_exclude_methods: Vec<String>,
    pub distributed_integrity_hot_path_avoidance: bool,
    pub distributed_integrity_hot_paths: Vec<String>,
    /// First bytes of the pin this build installs (`TKI1 | policy | flags | cert`), when the
    /// integrity stage runs in the same invocation. With it, part of the probes carry the byte
    /// they expect instead of reading it from the pin at run time. `None`: no probe does.
    pub distributed_integrity_pin_head: Option<[u8; crate::PIN_HEAD_LEN]>,
    /// Encrypt matching `assets/` entries. Off by default.
    pub asset_encryption_enabled: bool,
    pub asset_encryption_globs: Vec<String>,
    /// Virtualize annotated / listed methods (ADR-017). Annotation selection
    /// still runs when this is false; the flag is reserved for a future
    /// global switch and currently unused as a hard gate.
    pub virtualize_enabled: bool,
    pub virtualize_methods: Vec<String>,
    /// `error` (default) or `warn` when a selected method is outside phase 1.
    pub virtualize_on_unsupported: String,
    pub virtualize_encrypt: bool,
    /// MBA / opaque-constant rewrite. Off by default; annotations still apply.
    pub arithmetic_enabled: bool,
    pub arithmetic_methods: Vec<String>,
    /// `low`, `medium` or `high`.
    pub arithmetic_intensity: String,
    /// Hide selected invokes behind trampolines. Off by default.
    pub call_hiding_enabled: bool,
    pub call_hiding_methods: Vec<String>,
    pub call_hiding_targets: Vec<String>,
    /// Encrypt selected classes into a TKC1 payload (ADR-022). Off by default.
    pub class_encryption_enabled: bool,
    pub class_encryption_classes: Vec<String>,
    pub class_encryption_packages: Vec<String>,
    pub class_encryption_entry_points: Vec<String>,
    /// `error` (default) or `warn` when a non-encrypted class names an encrypted type.
    pub class_encryption_on_direct_reference: String,
    /// When true, the ciphertext is written as an archive asset and the vault payload stays empty.
    pub class_encryption_payload_asset: bool,
    /// `refuse` (default): API < 26 cannot load the payload.
    pub class_encryption_min_sdk_policy: String,
}

impl Default for PassConfig {
    fn default() -> Self {
        Self {
            string_encryption_enabled: true,
            include_packages: Vec::new(),
            exclude_packages: Vec::new(),
            min_length: 1,
            seed: None,
            resolved_master: None,
            seed_source_osrng: false,
            vault_mode: VaultMode::Dex,
            vault_shards: 0,
            signature_binding: false,
            bind_certs: Vec::new(),
            enum_initializers: false,
            flatten_enabled: false,
            flatten_methods: Vec::new(),
            static_string_encryption: false,
            static_string_fields: Vec::new(),
            strip_source_file: false,
            strip_debug_info: false,
            distributed_integrity_enabled: false,
            distributed_integrity_density: 8,
            distributed_integrity_include_packages: Vec::new(),
            distributed_integrity_exclude_packages: Vec::new(),
            distributed_integrity_exclude_methods: Vec::new(),
            distributed_integrity_hot_path_avoidance: true,
            distributed_integrity_hot_paths: Vec::new(),
            distributed_integrity_pin_head: None,
            asset_encryption_enabled: false,
            asset_encryption_globs: Vec::new(),
            virtualize_enabled: false,
            virtualize_methods: Vec::new(),
            virtualize_on_unsupported: "error".into(),
            virtualize_encrypt: true,
            arithmetic_enabled: false,
            arithmetic_methods: Vec::new(),
            arithmetic_intensity: "medium".into(),
            call_hiding_enabled: false,
            call_hiding_methods: Vec::new(),
            call_hiding_targets: Vec::new(),
            class_encryption_enabled: false,
            class_encryption_classes: Vec::new(),
            class_encryption_packages: Vec::new(),
            class_encryption_entry_points: Vec::new(),
            class_encryption_on_direct_reference: "error".into(),
            class_encryption_payload_asset: false,
            class_encryption_min_sdk_policy: "refuse".into(),
        }
    }
}

/// Mutable pass state: one DEX plus optional R8 mapping and the audit report.
pub struct PassContext<'a> {
    pub dex: &'a mut DexFile,
    pub mapping: Option<&'a MappingFile>,
    pub config: &'a PassConfig,
    pub report: &'a mut TakyaReport,
    /// Encrypted strings of the whole app, not only of this DEX.
    pub vault: &'a mut StringVault,
    pub dex_name: String,
}

/// Outcome of a single pass.
#[derive(Debug, Clone, Default)]
pub struct PassReport {
    pub name: String,
    pub changed: bool,
    pub encrypted: u64,
    pub excluded: u64,
}

/// A modular DEX transformation.
pub trait Pass {
    fn name(&self) -> &'static str;
    fn run(&self, ctx: &mut PassContext<'_>) -> Result<PassReport>;
}
