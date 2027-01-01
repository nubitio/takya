//! ZIP helpers used to embed and read the integrity manifest.

use std::io::{Cursor, Read, Write};

use zip::CompressionMethod;
use zip::write::SimpleFileOptions;

use crate::error::Result;

/// One ZIP file.
#[derive(Debug, Clone)]
pub struct ZipEntry {
    pub name: String,
    pub data: Vec<u8>,
    pub compression: CompressionMethod,
}

/// Read every file entry from a ZIP buffer.
pub fn read_zip(bytes: &[u8]) -> Result<Vec<ZipEntry>> {
    let cursor = Cursor::new(bytes);
    let mut archive = zip::ZipArchive::new(cursor)?;
    let mut entries = Vec::new();
    for i in 0..archive.len() {
        let mut file = archive.by_index(i)?;
        if file.is_dir() {
            continue;
        }
        let name = file.name()?.into_owned();
        let compression = file.compression();
        let mut data = Vec::new();
        file.read_to_end(&mut data)?;
        entries.push(ZipEntry {
            name,
            data,
            compression,
        });
    }
    Ok(entries)
}

/// Write a ZIP buffer, replacing or inserting `replace`.
pub fn write_zip_with_entry(
    entries: &[ZipEntry],
    replace_name: &str,
    replace_data: &[u8],
) -> Result<Vec<u8>> {
    write_zip_with_entries(entries, &[(replace_name, replace_data)])
}

/// Write a ZIP buffer, replacing or inserting every `(name, data)` pair.
pub fn write_zip_with_entries(
    entries: &[ZipEntry],
    replacements: &[(&str, &[u8])],
) -> Result<Vec<u8>> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = zip::ZipWriter::new(&mut cursor);
        let mut replaced = vec![false; replacements.len()];
        for entry in entries {
            let mut data = entry.data.as_slice();
            let mut method = entry.compression;
            for (index, (name, bytes)) in replacements.iter().enumerate() {
                if entry.name == *name {
                    replaced[index] = true;
                    data = bytes;
                    method = CompressionMethod::Deflated;
                    break;
                }
            }
            let options = SimpleFileOptions::default().compression_method(method);
            writer.start_file(&entry.name, options)?;
            writer.write_all(data)?;
        }
        for (index, (name, bytes)) in replacements.iter().enumerate() {
            if !replaced[index] {
                let options =
                    SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
                writer.start_file(*name, options)?;
                writer.write_all(bytes)?;
            }
        }
        writer.finish()?;
    }
    Ok(cursor.into_inner())
}

/// Find one entry by exact name.
pub fn find_entry<'a>(entries: &'a [ZipEntry], name: &str) -> Option<&'a ZipEntry> {
    entries.iter().find(|e| e.name == name)
}
