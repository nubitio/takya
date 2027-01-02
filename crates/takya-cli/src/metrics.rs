//! Reproducible protect-stage timings and artifact deltas.
//!
//! `profile.rs` keeps ART baseline profiles valid. This module records how long
//! each protect stage took, the APK/AAB size delta, and transform counters.

use std::fs;
use std::path::Path;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use takya_dex::build_stage1_ir;
use takya_dex::write_dex;
use takya_mapping::TakyaReport;
use takya_passes::{PinConfig, install_pin};
use takya_res::{ZipEntry, build_fixture_aab, build_fixture_apk, read_zip, write_zip};

use crate::exit::{CliError, CliResult};

/// One timed protect stage.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StageTiming {
    pub name: String,
    pub millis: u128,
}

/// Full benchmark / protect metrics document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtectMetrics {
    pub schema: String,
    pub input: String,
    pub output: String,
    pub input_bytes: u64,
    pub output_bytes: u64,
    pub size_delta_bytes: i64,
    pub stages: Vec<StageTiming>,
    pub strings_encrypted: u64,
    pub strings_excluded: u64,
    pub resources_obfuscated: u64,
    pub methods_flattened: u64,
    pub static_strings_encrypted: u64,
    pub integrity_probes_injected: u64,
    pub assets_encrypted: u64,
    pub methods_virtualized: u64,
    pub classes_encrypted: u64,
}

impl ProtectMetrics {
    pub fn from_report(
        input: &Path,
        output: &Path,
        stages: Vec<StageTiming>,
        report: &TakyaReport,
    ) -> CliResult<Self> {
        let input_bytes = file_len(input)?;
        let output_bytes = if output.exists() {
            file_len(output)?
        } else {
            0
        };
        Ok(Self {
            schema: "takya-metrics/v1".into(),
            input: input.display().to_string(),
            output: output.display().to_string(),
            input_bytes,
            output_bytes,
            size_delta_bytes: output_bytes as i64 - input_bytes as i64,
            stages,
            strings_encrypted: report.strings_encrypted,
            strings_excluded: report.strings_excluded,
            resources_obfuscated: report.resources.entries_obfuscated,
            methods_flattened: report.methods_flattened,
            static_strings_encrypted: report.static_strings_encrypted,
            integrity_probes_injected: report.integrity_probes_injected,
            assets_encrypted: report.assets_encrypted,
            methods_virtualized: report.methods_virtualized,
            classes_encrypted: report.classes_encrypted,
        })
    }

    pub fn to_markdown(&self) -> String {
        let mut md = String::from("## Takya protect metrics\n\n");
        md.push_str(&format!(
            "- input: `{}` ({} bytes)\n- output: `{}` ({} bytes)\n- size delta: {} bytes\n",
            self.input, self.input_bytes, self.output, self.output_bytes, self.size_delta_bytes
        ));
        md.push_str(&format!(
            "- strings encrypted/excluded: {}/{}\n- resources obfuscated: {}\n- methods flattened: {}\n- static strings encrypted: {}\n- integrity probes injected: {}\n- assets encrypted: {}\n- methods virtualized: {}\n- classes encrypted: {}\n\n",
            self.strings_encrypted,
            self.strings_excluded,
            self.resources_obfuscated,
            self.methods_flattened,
            self.static_strings_encrypted,
            self.integrity_probes_injected,
            self.assets_encrypted,
            self.methods_virtualized,
            self.classes_encrypted
        ));
        md.push_str("| stage | ms |\n|---|---:|\n");
        for stage in &self.stages {
            md.push_str(&format!("| {} | {} |\n", stage.name, stage.millis));
        }
        md
    }
}

/// Simple stage timer.
pub struct StageClock {
    start: Instant,
    stages: Vec<StageTiming>,
}

impl StageClock {
    pub fn start() -> Self {
        Self {
            start: Instant::now(),
            stages: Vec::new(),
        }
    }

    pub fn mark(&mut self, name: &str) {
        self.stages.push(StageTiming {
            name: name.into(),
            millis: self.start.elapsed().as_millis(),
        });
        self.start = Instant::now();
    }

    pub fn finish(self) -> Vec<StageTiming> {
        self.stages
    }
}

pub fn write_metrics(path: &Path, metrics: &ProtectMetrics) -> CliResult<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| CliError::io(format!("creating {}: {e}", parent.display())))?;
    }
    let json = serde_json::to_string_pretty(metrics)
        .map_err(|e| CliError::io(format!("serializing metrics: {e}")))?;
    fs::write(path, json).map_err(|e| CliError::io(format!("writing {}: {e}", path.display())))?;
    Ok(())
}

/// Build fixture APK/AAB inputs used by the CI benchmark job.
pub fn write_benchmark_fixtures(dir: &Path) -> CliResult<(std::path::PathBuf, std::path::PathBuf)> {
    fs::create_dir_all(dir)
        .map_err(|e| CliError::io(format!("creating {}: {e}", dir.display())))?;
    let apk = dir.join("fixture.apk");
    let aab = dir.join("fixture.aab");
    let mut ir = build_stage1_ir();
    install_pin(&mut ir, &PinConfig::default())
        .map_err(|e| CliError::protect(format!("fixture dex: {e}")))?;
    // The runtime methods the probes call: without them in the app the pass falls back to the
    // probes of an older runtime and the benchmark would not measure what an app gets.
    takya_dex::add_static_int_stubs(
        &mut ir,
        takya_passes::INTEGRITY_CLASS,
        &["probe", takya_passes::EXPECTED_PROBE],
    );
    let dex = write_dex(&ir).map_err(|e| CliError::protect(format!("fixture dex: {e}")))?;
    let apk_bytes = inject_dex(
        &build_fixture_apk(false).map_err(|e| CliError::protect(format!("fixture apk: {e}")))?,
        "classes.dex",
        &dex,
    )?;
    let aab_bytes = inject_dex(
        &build_fixture_aab(false).map_err(|e| CliError::protect(format!("fixture aab: {e}")))?,
        "base/dex/classes.dex",
        &dex,
    )?;
    fs::write(&apk, apk_bytes).map_err(|e| CliError::io(format!("writing fixture apk: {e}")))?;
    fs::write(&aab, aab_bytes).map_err(|e| CliError::io(format!("writing fixture aab: {e}")))?;
    Ok((apk, aab))
}

fn inject_dex(archive: &[u8], name: &str, dex: &[u8]) -> CliResult<Vec<u8>> {
    let mut zip = read_zip(archive).map_err(|e| CliError::protect(format!("fixture zip: {e}")))?;
    zip.entries.push(ZipEntry {
        name: name.into(),
        data: dex.to_vec(),
        compression: zip::CompressionMethod::Deflated,
    });
    write_zip(&zip).map_err(|e| CliError::protect(format!("rewrite fixture zip: {e}")))
}

fn file_len(path: &Path) -> CliResult<u64> {
    fs::metadata(path)
        .map(|m| m.len())
        .map_err(|e| CliError::io(format!("stat {}: {e}", path.display())))
}
