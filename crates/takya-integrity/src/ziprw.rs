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
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = zip::ZipWriter::new(&mut cursor);
        let mut replaced = false;
        for entry in entries {
            let (data, method) = if entry.name == replace_name {
                replaced = true;
                (replace_data, CompressionMethod::Deflated)
            } else {
                (entry.data.as_slice(), entry.compression)
            };
            let options = SimpleFileOptions::default().compression_method(method);
            writer.start_file(&entry.name, options)?;
            writer.write_all(data)?;
        }
        if !replaced {
            let options =
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            writer.start_file(replace_name, options)?;
            writer.write_all(replace_data)?;
        }
        writer.finish()?;
    }
    Ok(cursor.into_inner())
}

/// Find one entry by exact name.
pub fn find_entry<'a>(entries: &'a [ZipEntry], name: &str) -> Option<&'a ZipEntry> {
    entries.iter().find(|e| e.name == name)
}
