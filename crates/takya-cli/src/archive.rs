//! ZIP helpers for APK and AAB artifacts.
//!
//! APK DEX files live at the archive root (`classes*.dex`). AAB DEX files live
//! under a module directory (`base/dex/classes*.dex`, `feature/dex/classes*.dex`).
//! Untouched entries keep their original compression so later `zipalign` /
//! signing steps see a conventional archive layout.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io::{Read, Write};
use std::path::Path;

use takya_dex::{parse_container, string_literals};
use zip::write::SimpleFileOptions;

use crate::exit::{CliError, CliResult};

/// Kind of Android archive Takya can inspect or protect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveKind {
    Apk,
    Aab,
}

impl ArchiveKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Apk => "apk",
            Self::Aab => "aab",
        }
    }
}

/// Detect `.apk` / `.aab` from the path extension.
pub fn archive_kind(path: &Path) -> Option<ArchiveKind> {
    let ext = path.extension().and_then(|e| e.to_str())?;
    if ext.eq_ignore_ascii_case("apk") {
        Some(ArchiveKind::Apk)
    } else if ext.eq_ignore_ascii_case("aab") {
        Some(ArchiveKind::Aab)
    } else {
        None
    }
}

/// `classes.dex`, `classes2.dex`, `classes3.dex`, …
pub fn is_classes_dex_filename(name: &str) -> bool {
    let file = name.rsplit('/').next().unwrap_or(name);
    file == "classes.dex"
        || (file.starts_with("classes")
            && file.ends_with(".dex")
            && file.len() > "classes.dex".len()
            && file["classes".len()..file.len() - 4]
                .chars()
                .all(|c| c.is_ascii_digit()))
}

/// DEX entries Takya rewrites for the given archive kind.
pub fn is_archive_dex(kind: ArchiveKind, name: &str) -> bool {
    match kind {
        ArchiveKind::Apk => is_classes_dex_filename(name) && !name.contains('/'),
        ArchiveKind::Aab => {
            let mut parts = name.split('/');
            let module = parts.next();
            let dex_dir = parts.next();
            let file = parts.next();
            parts.next().is_none()
                && module.is_some_and(|m| !m.is_empty())
                && dex_dir == Some("dex")
                && file.is_some_and(is_classes_dex_filename)
        }
    }
}

/// List matching DEX entry names in stable order. An archive without DEX is an error.
pub fn list_dex_entries(path: &Path, kind: ArchiveKind) -> CliResult<Vec<String>> {
    let names = find_dex_entries(path, kind)?;
    if names.is_empty() {
        return Err(CliError::input(format!(
            "no {} DEX entries found in {}",
            kind.label(),
            path.display()
        )));
    }
    Ok(names)
}

/// Same as [`list_dex_entries`]; an archive without code gives an empty list.
pub fn find_dex_entries(path: &Path, kind: ArchiveKind) -> CliResult<Vec<String>> {
    let file = fs::File::open(path)
        .map_err(|e| CliError::input(format!("opening {}: {e}", path.display())))?;
    let mut archive = zip::ZipArchive::new(file)
        .map_err(|e| CliError::input(format!("reading {} as ZIP: {e}", path.display())))?;
    let mut names: Vec<String> = (0..archive.len())
        .filter_map(|i| {
            archive
                .by_index(i)
                .ok()
                .and_then(|f| f.name().ok().map(|n| n.into_owned()))
        })
        .filter(|name| is_archive_dex(kind, name))
        .collect();
    names.sort();
    Ok(names)
}

/// Every file entry name in the archive, in stable order.
pub fn list_zip_names(path: &Path) -> CliResult<Vec<String>> {
    let file = fs::File::open(path)
        .map_err(|e| CliError::input(format!("opening {}: {e}", path.display())))?;
    let mut archive = zip::ZipArchive::new(file)
        .map_err(|e| CliError::input(format!("reading {} as ZIP: {e}", path.display())))?;
    let mut names: Vec<String> = (0..archive.len())
        .filter_map(|i| {
            archive.by_index(i).ok().and_then(|f| {
                if f.is_dir() {
                    None
                } else {
                    f.name().ok().map(|n| n.into_owned())
                }
            })
        })
        .collect();
    names.sort();
    Ok(names)
}

/// Read one ZIP entry fully.
pub fn read_zip_entry(path: &Path, name: &str) -> CliResult<Vec<u8>> {
    let file = fs::File::open(path)
        .map_err(|e| CliError::io(format!("opening {}: {e}", path.display())))?;
    let mut archive = zip::ZipArchive::new(file)
        .map_err(|e| CliError::input(format!("reading {} as ZIP: {e}", path.display())))?;
    let mut entry = archive
        .by_name(name)
        .map_err(|e| CliError::input(format!("missing ZIP entry {name}: {e}")))?;
    let mut bytes = Vec::new();
    entry
        .read_to_end(&mut bytes)
        .map_err(|e| CliError::io(format!("reading ZIP entry {name}: {e}")))?;
    Ok(bytes)
}

/// String literals of every DEX in the archive.
pub fn archive_string_literals(path: &Path, kind: ArchiveKind) -> CliResult<BTreeSet<String>> {
    let mut literals = BTreeSet::new();
    for name in find_dex_entries(path, kind)? {
        let bytes = read_zip_entry(path, &name)?;
        let fail = |e| CliError::input(format!("reading string literals of {name}: {e}"));
        for dex in parse_container(&bytes).map_err(fail)? {
            literals.extend(string_literals(&dex).map_err(fail)?);
        }
    }
    Ok(literals)
}

/// Replace (`Some`) or drop (`None`) entries of an archive; every other entry is copied as is.
pub fn replace_entries(path: &Path, changes: &HashMap<String, Option<Vec<u8>>>) -> CliResult<()> {
    let fail =
        |e: &dyn std::fmt::Display| CliError::io(format!("updating {}: {e}", path.display()));
    let file = fs::File::open(path).map_err(|e| fail(&e))?;
    let mut archive = zip::ZipArchive::new(file).map_err(|e| fail(&e))?;
    let tmp = path.with_extension("takya-zip.tmp");
    let mut writer = zip::ZipWriter::new(fs::File::create(&tmp).map_err(|e| fail(&e))?);
    for i in 0..archive.len() {
        let entry = archive.by_index_raw(i).map_err(|e| fail(&e))?;
        // Take the decoded name before raw_copy_file consumes the entry.
        let name = entry.name().map_err(|e| fail(&e))?.into_owned();
        match changes.get(&name) {
            None => writer.raw_copy_file(entry).map_err(|e| fail(&e))?,
            Some(None) => {}
            Some(Some(data)) => {
                let options = SimpleFileOptions::default().compression_method(entry.compression());
                writer.start_file(&name, options).map_err(|e| fail(&e))?;
                writer.write_all(data).map_err(|e| fail(&e))?;
            }
        }
    }
    let mut written = std::collections::HashSet::new();
    {
        let file = fs::File::open(path).map_err(|e| fail(&e))?;
        let mut original = zip::ZipArchive::new(file).map_err(|e| fail(&e))?;
        for i in 0..original.len() {
            let entry = original.by_index_raw(i).map_err(|e| fail(&e))?;
            written.insert(entry.name().map_err(|e| fail(&e))?.into_owned());
        }
    }
    for (name, data) in changes {
        if written.contains(name) {
            continue;
        }
        if let Some(bytes) = data {
            let options =
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
            writer.start_file(name, options).map_err(|e| fail(&e))?;
            writer.write_all(bytes).map_err(|e| fail(&e))?;
        }
    }
    writer.finish().map_err(|e| fail(&e))?;
    fs::rename(&tmp, path).map_err(|e| fail(&e))
}

/// Rewrite an APK/AAB. `transform` gets every DEX of the app at once, as `(name, bytes)`.
pub fn rewrite_archive<F>(
    input: &Path,
    output: &Path,
    kind: ArchiveKind,
    transform: F,
) -> CliResult<()>
where
    F: FnOnce(&[(String, Vec<u8>)]) -> CliResult<Vec<Vec<u8>>>,
{
    let mut dex_files = Vec::new();
    for name in list_dex_entries(input, kind)? {
        let bytes = read_zip_entry(input, &name)?;
        dex_files.push((name, bytes));
    }
    let transformed = transform(&dex_files)?;
    let mut replacements: HashMap<String, Vec<u8>> = dex_files
        .into_iter()
        .map(|(name, _)| name)
        .zip(transformed)
        .collect();
    let file = fs::File::open(input)
        .map_err(|e| CliError::input(format!("opening {}: {e}", input.display())))?;
    let mut archive = zip::ZipArchive::new(file)
        .map_err(|e| CliError::input(format!("reading {} as ZIP: {e}", input.display())))?;
    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| CliError::io(format!("creating {}: {e}", parent.display())))?;
    }
    let out_file = fs::File::create(output)
        .map_err(|e| CliError::io(format!("creating {}: {e}", output.display())))?;
    let mut writer = zip::ZipWriter::new(out_file);

    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| CliError::input(format!("reading ZIP index {i}: {e}")))?;
        let name = entry
            .name()
            .map_err(|e| CliError::input(format!("reading ZIP name at index {i}: {e}")))?
            .into_owned();
        let compression = entry.compression();
        if entry.is_dir() {
            let options = SimpleFileOptions::default().compression_method(compression);
            writer
                .add_directory(&name, options)
                .map_err(|e| CliError::io(format!("writing directory {name}: {e}")))?;
            continue;
        }
        let mut bytes = Vec::new();
        entry
            .read_to_end(&mut bytes)
            .map_err(|e| CliError::io(format!("reading ZIP entry {name}: {e}")))?;
        // DEX keeps its compression too: with minSdk 28+ AGP stores it uncompressed so ART can map
        // it from the APK, and `android:useEmbeddedDex` requires it.
        let data = replacements.remove(&name).unwrap_or(bytes);
        let options = SimpleFileOptions::default().compression_method(compression);
        writer
            .start_file(&name, options)
            .map_err(|e| CliError::io(format!("writing ZIP entry {name}: {e}")))?;
        writer
            .write_all(&data)
            .map_err(|e| CliError::io(format!("writing ZIP entry {name}: {e}")))?;
    }
    writer
        .finish()
        .map_err(|e| CliError::io(format!("finishing {}: {e}", output.display())))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apk_matches_root_classes_dex_only() {
        assert!(is_archive_dex(ArchiveKind::Apk, "classes.dex"));
        assert!(is_archive_dex(ArchiveKind::Apk, "classes2.dex"));
        assert!(!is_archive_dex(ArchiveKind::Apk, "base/dex/classes.dex"));
        assert!(!is_archive_dex(ArchiveKind::Apk, "assets/classes.dex"));
    }

    #[test]
    fn aab_matches_module_dex_directories() {
        assert!(is_archive_dex(ArchiveKind::Aab, "base/dex/classes.dex"));
        assert!(is_archive_dex(ArchiveKind::Aab, "base/dex/classes2.dex"));
        assert!(is_archive_dex(ArchiveKind::Aab, "feature/dex/classes.dex"));
        assert!(!is_archive_dex(ArchiveKind::Aab, "classes.dex"));
        assert!(!is_archive_dex(ArchiveKind::Aab, "base/classes.dex"));
        assert!(!is_archive_dex(ArchiveKind::Aab, "base/dex/foo.dex"));
        assert!(!is_archive_dex(
            ArchiveKind::Aab,
            "base/dex/nested/classes.dex"
        ));
    }
}
