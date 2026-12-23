use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use takya_dex::{
    DexError, DexVersion, detect_version, inspect_dex, parse_dex, roundtrip, verify_dex,
};

#[derive(Parser, Debug)]
#[command(name = "takya", version, about = "Takya Android hardening CLI")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Inspect a .dex file or every classes*.dex inside an .apk
    Inspect { path: PathBuf },
    /// Run DexVerifier on a .dex file
    Verify { path: PathBuf },
    /// Read, rewrite and verify a DEX file
    Roundtrip {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Inspect { path } => inspect_path(&path),
        Commands::Verify { path } => verify_path(&path),
        Commands::Roundtrip { input, output } => roundtrip_path(&input, &output),
    }
}

fn inspect_path(path: &Path) -> Result<()> {
    if is_apk(path) {
        inspect_apk(path)
    } else {
        let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        inspect_dex_bytes(path.display().to_string(), &bytes)
    }
}

fn inspect_apk(path: &Path) -> Result<()> {
    let file = fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut archive = zip::ZipArchive::new(file).context("reading APK as ZIP")?;
    let mut names: Vec<String> = (0..archive.len())
        .filter_map(|i| archive.by_index(i).ok().map(|f| f.name().to_string()))
        .filter(|name| is_classes_dex(name))
        .collect();
    names.sort();
    if names.is_empty() {
        bail!("no classes*.dex entries found in {}", path.display());
    }
    println!("apk: {}", path.display());
    println!("dex_files: {}", names.len());
    for name in names {
        let mut entry = archive.by_name(&name)?;
        let mut bytes = Vec::new();
        entry.read_to_end(&mut bytes)?;
        inspect_dex_bytes(name, &bytes)?;
    }
    Ok(())
}

fn inspect_dex_bytes(label: String, bytes: &[u8]) -> Result<()> {
    match detect_version(bytes) {
        Ok(DexVersion::V041) => {
            println!("file: {label}");
            println!("dex_version: 041");
            println!("note: DEX 041 container detected; full IR parse is not supported in stage 1");
            return Ok(());
        }
        Ok(_) => {}
        Err(err) => bail!("{label}: {err}"),
    }
    let dex = parse_dex(bytes).map_err(|e| anyhow::anyhow!("{label}: {e}"))?;
    let report = inspect_dex(&dex);
    println!("file: {label}");
    println!("dex_version: {}", report.version);
    println!("file_size: {}", report.file_size);
    println!("string_ids: {}", report.strings);
    println!("type_ids: {}", report.types);
    println!("proto_ids: {}", report.protos);
    println!("field_ids: {}", report.fields);
    println!("method_ids: {}", report.methods);
    println!("class_defs: {}", report.classes);
    println!("native_methods: {}", report.native_methods.len());
    for method in &report.native_methods {
        println!("  native: {method}");
    }
    println!("kotlin_metadata: {}", report.has_kotlin_metadata);
    println!(
        "const_string_candidates: {}",
        report.const_string_candidates
    );
    if !report.compose_or_enum_markers.is_empty() {
        println!(
            "compose_or_enum_markers: {}",
            report.compose_or_enum_markers.len()
        );
    }
    Ok(())
}

fn verify_path(path: &Path) -> Result<()> {
    let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    match verify_dex(&bytes) {
        Ok(report) => {
            println!("OK {}", path.display());
            println!("dex_version: {}", report.version.as_str());
            println!("file_size: {}", report.file_size);
            println!(
                "ids: strings={} types={} protos={} fields={} methods={} classes={}",
                report.string_ids,
                report.type_ids,
                report.proto_ids,
                report.field_ids,
                report.method_ids,
                report.class_defs
            );
            Ok(())
        }
        Err(DexError::Dex041Detected) => {
            bail!("DEX 041 detected; verification of container DEX is not supported in stage 1")
        }
        Err(err) => bail!("VERIFY FAILED: {err}"),
    }
}

fn roundtrip_path(input: &Path, output: &Path) -> Result<()> {
    let bytes = fs::read(input).with_context(|| format!("reading {}", input.display()))?;
    let rewritten = roundtrip(&bytes).map_err(|e| anyhow::anyhow!("roundtrip failed: {e}"))?;
    verify_dex(&rewritten)
        .map_err(|e| anyhow::anyhow!("rewritten DEX failed verification: {e}"))?;
    fs::write(output, rewritten).with_context(|| format!("writing {}", output.display()))?;
    println!("OK wrote {}", output.display());
    Ok(())
}

fn is_apk(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("apk"))
}

fn is_classes_dex(name: &str) -> bool {
    let file = name.rsplit('/').next().unwrap_or(name);
    file == "classes.dex"
        || (file.starts_with("classes")
            && file.ends_with(".dex")
            && file.len() > "classes.dex".len())
}
