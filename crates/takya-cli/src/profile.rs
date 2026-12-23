//! Keeps the ART baseline profile valid after the DEX files change.
//!
//! `baseline.prof` identifies each DEX by its CRC-32, and ART silently ignores a profile whose CRC
//! does not match, which costs the app its ahead-of-time compiled startup. The rest of the profile
//! refers to classes and methods by index, so it stays valid while those tables do not change.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::Path;

use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use takya_dex::{DexFile, parse_container};

use crate::archive::{ArchiveKind, find_dex_entries, read_zip_entry, replace_entries};
use crate::exit::{CliError, CliResult};

/// `pro\0` + version `010\0`, the format AGP packages.
const MAGIC_V010: &[u8] = b"pro\x00010\x00";
/// Magic, DEX count (u8), uncompressed size (u32) and compressed size (u32).
const FILE_HEADER: usize = 17;
/// Key size and class count (u16), hot region size, CRC-32 and method count (u32).
const DEX_HEADER: usize = 16;

/// Update the baseline profile of `output`, produced from `input`. Returns a note for the report.
pub fn refresh_baseline_profile(
    input: &Path,
    output: &Path,
    kind: ArchiveKind,
) -> CliResult<Option<String>> {
    let directory = match kind {
        ArchiveKind::Apk => "assets/dexopt",
        ArchiveKind::Aab => "BUNDLE-METADATA/com.android.tools.build.profiles",
    };
    let name = format!("{directory}/baseline.prof");
    let Ok(profile) = read_zip_entry(output, &name) else {
        return Ok(None);
    };
    let mut crcs = HashMap::new();
    let mut same_indices = true;
    for dex_name in find_dex_entries(input, kind)? {
        let before = read_zip_entry(input, &dex_name)?;
        let after = read_zip_entry(output, &dex_name)?;
        if before != after {
            let parse = |bytes: &[u8]| {
                parse_container(bytes).map_err(|e| CliError::protect(format!("{dex_name}: {e}")))
            };
            let (old, new) = (parse(&before)?, parse(&after)?);
            same_indices &= old.len() == new.len()
                && old
                    .iter()
                    .zip(&new)
                    .all(|(a, b)| profile_indices_match(a, b));
            crcs.insert(crc32fast::hash(&before), crc32fast::hash(&after));
        }
    }
    let updated = if same_indices {
        retarget_profile(&profile, &crcs)
    } else {
        None
    };
    let (entries, note) = match updated {
        Some(bytes) => (
            HashMap::from([(name, Some(bytes))]),
            "Baseline profile updated for the rewritten DEX.",
        ),
        None => (
            HashMap::from([(name, None), (format!("{directory}/baseline.profm"), None)]),
            "Baseline profile removed: it does not describe the rewritten DEX and ART would ignore it.",
        ),
    };
    replace_entries(output, &entries)?;
    Ok(Some(note.into()))
}

/// Profiles refer to `type_ids` and `method_ids` by position.
fn profile_indices_match(a: &DexFile, b: &DexFile) -> bool {
    let types = |dex: &DexFile| -> Vec<_> {
        (0..dex.types.len() as u32)
            .map(|i| dex.type_descriptor(i))
            .collect()
    };
    a.methods.len() == b.methods.len()
        && types(a) == types(b)
        && a.methods.iter().zip(&b.methods).all(|(x, y)| {
            let signature = |dex: &DexFile, proto: u16| {
                dex.protos
                    .get(usize::from(proto))
                    .map(|p| (p.return_type_idx, p.parameters.clone()))
            };
            x.class_idx == y.class_idx
                && a.string_lossy(x.name_idx) == b.string_lossy(y.name_idx)
                && signature(a, x.proto_idx) == signature(b, y.proto_idx)
        })
}

/// Replace DEX checksums. `None` when the profile has another format or is malformed.
fn retarget_profile(profile: &[u8], crcs: &HashMap<u32, u32>) -> Option<Vec<u8>> {
    if !profile.starts_with(MAGIC_V010) {
        return None;
    }
    let dex_count = *profile.get(MAGIC_V010.len())?;
    let expected = u32::from_le_bytes(profile.get(9..13)?.try_into().ok()?);
    let mut body = Vec::new();
    ZlibDecoder::new(profile.get(FILE_HEADER..)?)
        .take(u64::from(expected) + 1)
        .read_to_end(&mut body)
        .ok()?;
    if body.len() != expected as usize {
        return None;
    }
    let mut at = 0;
    for _ in 0..dex_count {
        let header = body.get_mut(at..at + DEX_HEADER)?;
        let key_size = u16::from_le_bytes([header[0], header[1]]);
        let crc = u32::from_le_bytes(header[8..12].try_into().ok()?);
        if let Some(new) = crcs.get(&crc) {
            header[8..12].copy_from_slice(&new.to_le_bytes());
        }
        at += DEX_HEADER + usize::from(key_size);
    }
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(&body).ok()?;
    let compressed = encoder.finish().ok()?;
    let mut out = profile[..13].to_vec();
    out.extend(u32::try_from(compressed.len()).ok()?.to_le_bytes());
    out.extend(compressed);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(crcs: &[u32]) -> Vec<u8> {
        let mut body = Vec::new();
        for crc in crcs {
            body.extend(11u16.to_le_bytes());
            body.extend([0; 6]);
            body.extend(crc.to_le_bytes());
            body.extend([0; 4]);
            body.extend(b"classes.dex");
        }
        body.extend(b"method and class data");
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(&body).unwrap();
        let compressed = encoder.finish().unwrap();
        let mut out = MAGIC_V010.to_vec();
        out.push(crcs.len() as u8);
        out.extend((body.len() as u32).to_le_bytes());
        out.extend((compressed.len() as u32).to_le_bytes());
        out.extend(compressed);
        out
    }

    fn body(profile: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        ZlibDecoder::new(&profile[FILE_HEADER..])
            .read_to_end(&mut out)
            .unwrap();
        out
    }

    #[test]
    fn only_the_checksum_of_changed_dex_files_moves() {
        let before = profile(&[1, 2]);
        let after = retarget_profile(&before, &HashMap::from([(2, 9)])).unwrap();
        assert_eq!(body(&after), body(&profile(&[1, 9])));
    }

    #[test]
    fn unknown_or_truncated_profiles_are_refused() {
        let mut other = profile(&[1]);
        other[5] = b'5';
        assert!(retarget_profile(&other, &HashMap::new()).is_none());
        let good = profile(&[1]);
        for len in 0..good.len() {
            assert!(retarget_profile(&good[..len], &HashMap::new()).is_none());
        }
    }
}
