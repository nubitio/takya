//! ZIP rewrite that can rename `res/` entries while preserving compression.

use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};

use zip::CompressionMethod;
use zip::write::SimpleFileOptions;

use crate::error::{ResError, Result};

/// In-memory ZIP archive.
#[derive(Debug, Clone)]
pub struct ZipContents {
    pub entries: Vec<ZipEntry>,
}

/// One ZIP file.
#[derive(Debug, Clone)]
pub struct ZipEntry {
    pub name: String,
    pub data: Vec<u8>,
    pub compression: CompressionMethod,
}

/// Read every file entry from a ZIP buffer.
pub fn read_zip(bytes: &[u8]) -> Result<ZipContents> {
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
    Ok(ZipContents { entries })
}

/// Write a ZIP buffer.
pub fn write_zip(contents: &ZipContents) -> Result<Vec<u8>> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = zip::ZipWriter::new(&mut cursor);
        for entry in &contents.entries {
            let options = SimpleFileOptions::default().compression_method(entry.compression);
            writer.start_file(&entry.name, options)?;
            writer.write_all(&entry.data)?;
        }
        writer.finish()?;
    }
    Ok(cursor.into_inner())
}

/// Rename ZIP entries using a map of archive paths.
pub fn rename_entries(contents: &mut ZipContents, rename: &BTreeMap<String, String>) -> Result<()> {
    let mut seen = BTreeMap::new();
    for entry in &mut contents.entries {
        if let Some(new_name) = rename.get(&entry.name) {
            entry.name = new_name.clone();
        }
        if seen.insert(entry.name.clone(), ()).is_some() {
            return Err(ResError::msg(format!(
                "ZIP rename collision at {}",
                entry.name
            )));
        }
    }
    Ok(())
}

impl ZipContents {
    pub fn get(&self, name: &str) -> Option<&[u8]> {
        self.entries
            .iter()
            .find(|e| e.name == name)
            .map(|e| e.data.as_slice())
    }

    pub fn get_mut(&mut self, name: &str) -> Option<&mut Vec<u8>> {
        self.entries
            .iter_mut()
            .find(|e| e.name == name)
            .map(|e| &mut e.data)
    }
}
