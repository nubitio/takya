use takya_dex::DexFile;
use takya_mapping::{MappingFile, TakyaReport};

use crate::error::Result;
use crate::vault::StringVault;

/// Shared configuration for hardening passes.
#[derive(Debug, Clone)]
pub struct PassConfig {
    pub include_packages: Vec<String>,
    pub exclude_packages: Vec<String>,
    pub min_length: usize,
    pub seed: Option<Vec<u8>>,
}

impl Default for PassConfig {
    fn default() -> Self {
        Self {
            include_packages: Vec::new(),
            exclude_packages: Vec::new(),
            min_length: 1,
            seed: None,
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
