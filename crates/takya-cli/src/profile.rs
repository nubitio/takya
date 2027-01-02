//! Keeps the ART baseline profile valid after the DEX files change.
//!
//! `baseline.prof` names each DEX by its CRC-32 and by the number of its method ids, lists the hot
//! methods by method index and the classes by type index. `baseline.profm` repeats the classes by
//! their position in `class_defs` and carries the number of type ids. ART silently ignores a
//! profile whose numbers are not those of the DEX, which costs the app its ahead-of-time compiled
//! startup.
//!
//! Takya adds strings, types, methods and classes, so the indices move. The profile is rewritten
//! with the indices the same classes and methods have in the new DEX. What is no longer in the DEX
//! (an encrypted class, a renamed runtime class) is dropped from it.

use std::collections::{BTreeMap, BTreeSet, HashMap};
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
/// `prm\0` + version `002\0`, the metadata AGP packages next to it.
const METADATA_MAGIC_V002: &[u8] = b"prm\x00002\x00";

const HOT: u8 = 1;
const STARTUP: u8 = 2;
const POST_STARTUP: u8 = 4;

/// Update the baseline profile of `output`, produced from `input`. Returns a note for the report.
///
/// Call it after the last step that writes a DEX: the profile names the DEX by its checksum.
pub fn refresh_baseline_profile(
    input: &Path,
    output: &Path,
    kind: ArchiveKind,
) -> CliResult<Option<String>> {
    let directory = match kind {
        ArchiveKind::Apk => "assets/dexopt",
        ArchiveKind::Aab => "BUNDLE-METADATA/com.android.tools.build.profiles",
    };
    let profile_name = format!("{directory}/baseline.prof");
    let metadata_name = format!("{directory}/baseline.profm");
    let Ok(profile) = read_zip_entry(output, &profile_name) else {
        return Ok(None);
    };
    let mut changes = HashMap::new();
    for dex_name in find_dex_entries(input, kind)? {
        let before = read_zip_entry(input, &dex_name)?;
        let after = read_zip_entry(output, &dex_name)?;
        if before != after {
            let parse = |bytes: &[u8]| {
                parse_container(bytes).map_err(|e| CliError::protect(format!("{dex_name}: {e}")))
            };
            let change = DexChange {
                checksum: crc32fast::hash(&after),
                indices: Indices::between(&parse(&before)?, &parse(&after)?),
            };
            changes.insert(crc32fast::hash(&before), change);
        }
    }
    if changes.is_empty() {
        return Ok(None);
    }
    let metadata = read_zip_entry(output, &metadata_name).ok();
    let (entries, note) = match rewrite(&profile, metadata.as_deref(), &changes) {
        Some(rewritten) => {
            let note = rewritten.note();
            let mut entries = HashMap::from([(profile_name, Some(rewritten.profile))]);
            match rewritten.metadata {
                Metadata::Unchanged => {}
                Metadata::Rewritten(bytes) => {
                    entries.insert(metadata_name, Some(bytes));
                }
                Metadata::Removed => {
                    entries.insert(metadata_name, None);
                }
            }
            (entries, note)
        }
        None => (
            HashMap::from([(profile_name, None), (metadata_name, None)]),
            "Baseline profile removed: it does not describe the rewritten DEX and ART would ignore it."
                .to_string(),
        ),
    };
    replace_entries(output, &entries)?;
    Ok(Some(note))
}

/// What happened to one DEX file of the archive.
struct DexChange {
    checksum: u32,
    indices: Indices,
}

enum Indices {
    /// Types, methods and classes kept their positions.
    Same,
    Moved(Box<IndexMap>),
    /// A container with several DEX files whose indices moved: the profile cannot say which one
    /// a line describes.
    Unknown,
}

impl Indices {
    fn between(old: &[DexFile], new: &[DexFile]) -> Self {
        if old.len() == new.len() && old.iter().zip(new).all(|(a, b)| same_indices(a, b)) {
            return Self::Same;
        }
        match (old, new) {
            ([a], [b]) => Self::Moved(Box::new(IndexMap::between(a, b))),
            _ => Self::Unknown,
        }
    }
}

/// Where each type, method and class of the old DEX is in the new one.
struct IndexMap {
    types: Vec<Option<u32>>,
    methods: Vec<Option<u32>>,
    class_defs: Vec<Option<u32>>,
    type_count: u32,
    method_count: u32,
}

impl IndexMap {
    fn between(old: &DexFile, new: &DexFile) -> Self {
        fn moved<K: std::hash::Hash + Eq>(
            old: impl Iterator<Item = Option<K>>,
            new: impl Iterator<Item = Option<K>>,
        ) -> Vec<Option<u32>> {
            let at: HashMap<K, u32> = new
                .enumerate()
                .filter_map(|(index, key)| Some((key?, index as u32)))
                .collect();
            old.map(|key| at.get(&key?).copied()).collect()
        }
        let type_keys = |dex: &DexFile| {
            (0..dex.types.len() as u32)
                .map(|index| dex.type_descriptor(index))
                .collect::<Vec<_>>()
        };
        let method_keys = |dex: &DexFile| {
            (0..dex.methods.len())
                .map(|index| method_key(dex, index))
                .collect::<Vec<_>>()
        };
        let class_keys = |dex: &DexFile| {
            dex.classes
                .iter()
                .map(|class| dex.type_descriptor(class.class_idx))
                .collect::<Vec<_>>()
        };
        Self {
            types: moved(type_keys(old).into_iter(), type_keys(new).into_iter()),
            methods: moved(method_keys(old).into_iter(), method_keys(new).into_iter()),
            class_defs: moved(class_keys(old).into_iter(), class_keys(new).into_iter()),
            type_count: new.types.len() as u32,
            method_count: new.methods.len() as u32,
        }
    }
}

/// Class, name and signature: what a method id says, without its indices.
fn method_key(dex: &DexFile, index: usize) -> Option<(String, String, Vec<String>)> {
    let method = dex.methods.get(index)?;
    let proto = dex.protos.get(usize::from(method.proto_idx))?;
    let mut signature = vec![dex.type_descriptor(proto.return_type_idx)?];
    for parameter in &proto.parameters {
        signature.push(dex.type_descriptor(u32::from(*parameter))?);
    }
    Some((
        dex.type_descriptor(u32::from(method.class_idx))?,
        dex.string_lossy(method.name_idx)?,
        signature,
    ))
}

/// Profiles refer to `type_ids`, `method_ids` and `class_defs` by position.
fn same_indices(a: &DexFile, b: &DexFile) -> bool {
    let types = |dex: &DexFile| -> Vec<_> {
        (0..dex.types.len() as u32)
            .map(|i| dex.type_descriptor(i))
            .collect()
    };
    let classes = |dex: &DexFile| -> Vec<_> { dex.classes.iter().map(|c| c.class_idx).collect() };
    a.methods.len() == b.methods.len()
        && types(a) == types(b)
        && classes(a) == classes(b)
        && (0..a.methods.len()).all(|i| method_key(a, i) == method_key(b, i))
}

struct Rewritten {
    profile: Vec<u8>,
    metadata: Metadata,
    kept: usize,
    dropped: usize,
    moved: bool,
}

enum Metadata {
    Unchanged,
    Rewritten(Vec<u8>),
    /// Its class positions are stale and its format is not one this code writes.
    Removed,
}

impl Rewritten {
    fn note(&self) -> String {
        if !self.moved {
            return "Baseline profile updated for the rewritten DEX.".into();
        }
        let mut note = format!(
            "Baseline profile rewritten for the new DEX indices: {} methods and classes kept, {} dropped.",
            self.kept, self.dropped
        );
        if matches!(self.metadata, Metadata::Removed) {
            note.push_str(
                " Its metadata (baseline.profm) was removed: Android 12 and later need it to use the profile.",
            );
        }
        note
    }
}

/// The profile and its metadata for the DEX files of `changes`, keyed by their old checksum.
/// `None` when the profile cannot be made to describe them.
fn rewrite(
    profile: &[u8],
    metadata: Option<&[u8]>,
    changes: &HashMap<u32, DexChange>,
) -> Option<Rewritten> {
    let mut lines = parse_profile(profile)?;
    let old_checksums: Vec<u32> = lines.iter().map(|line| line.checksum).collect();
    let (mut kept, mut dropped, mut moved) = (0, 0, false);
    for line in &mut lines {
        let Some(change) = changes.get(&line.checksum) else {
            continue;
        };
        line.checksum = change.checksum;
        match &change.indices {
            Indices::Same => {}
            Indices::Unknown => return None,
            Indices::Moved(map) => {
                moved = true;
                let before = line.methods.len() + line.classes.len();
                let mut methods = BTreeMap::new();
                for (index, flags) in &line.methods {
                    if let Some(Some(new)) = map.methods.get(*index as usize) {
                        *methods.entry(*new).or_insert(0) |= flags;
                    }
                }
                line.methods = methods;
                line.classes = remap(&line.classes, &map.types);
                line.method_ids = map.method_count;
                kept += line.methods.len() + line.classes.len();
                dropped += before - (line.methods.len() + line.classes.len());
            }
        }
    }
    let metadata = match metadata {
        Some(bytes) if moved => match parse_metadata(bytes) {
            Some(mut dexes) => {
                for dex in &mut dexes {
                    let change = old_checksums
                        .get(usize::from(dex.profile_index))
                        .and_then(|checksum| changes.get(checksum));
                    if let Some(DexChange {
                        indices: Indices::Moved(map),
                        ..
                    }) = change
                    {
                        dex.classes = remap(&dex.classes, &map.class_defs);
                        dex.type_ids = map.type_count;
                    }
                }
                Metadata::Rewritten(write_metadata(&dexes)?)
            }
            None => Metadata::Removed,
        },
        _ => Metadata::Unchanged,
    };
    Some(Rewritten {
        profile: write_profile(&lines)?,
        metadata,
        kept,
        dropped,
        moved,
    })
}

fn remap(indices: &BTreeSet<u32>, map: &[Option<u32>]) -> BTreeSet<u32> {
    indices
        .iter()
        .filter_map(|index| map.get(*index as usize).copied().flatten())
        .collect()
}

/// One DEX of `baseline.prof`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ProfileDex {
    key: Vec<u8>,
    checksum: u32,
    method_ids: u32,
    /// Method index to `HOT | STARTUP | POST_STARTUP`.
    methods: BTreeMap<u32, u8>,
    /// Type indices.
    classes: BTreeSet<u32>,
}

/// One DEX of `baseline.profm`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MetadataDex {
    profile_index: u16,
    key: Vec<u8>,
    type_ids: u32,
    /// Positions in `class_defs`.
    classes: BTreeSet<u32>,
}

struct Cursor<'a> {
    data: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.data.split_at_checked(len)?;
        self.data = tail;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    /// Indices stored as the difference with the one before.
    fn deltas(&mut self, count: usize) -> Option<BTreeSet<u32>> {
        let mut last = 0u32;
        (0..count)
            .map(|_| {
                last = last.checked_add(u32::from(self.u16()?))?;
                Some(last)
            })
            .collect()
    }
}

/// The zlib stream after a header that ends with its uncompressed and compressed sizes.
fn inflate(sizes_and_stream: &[u8]) -> Option<Vec<u8>> {
    let expected = u32::from_le_bytes(sizes_and_stream.get(..4)?.try_into().ok()?);
    let mut body = Vec::new();
    ZlibDecoder::new(sizes_and_stream.get(8..)?)
        .take(u64::from(expected) + 1)
        .read_to_end(&mut body)
        .ok()?;
    (body.len() == expected as usize).then_some(body)
}

fn deflate(header: &[u8], body: &[u8]) -> Option<Vec<u8>> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(body).ok()?;
    let compressed = encoder.finish().ok()?;
    let mut out = header.to_vec();
    out.extend(u32::try_from(body.len()).ok()?.to_le_bytes());
    out.extend(u32::try_from(compressed.len()).ok()?.to_le_bytes());
    out.extend(compressed);
    Some(out)
}

fn write_deltas(out: &mut Vec<u8>, indices: impl Iterator<Item = u32>) -> Option<()> {
    let mut last = 0;
    for index in indices {
        out.extend(u16::try_from(index - last).ok()?.to_le_bytes());
        last = index;
    }
    Some(())
}

/// `None` when the profile has another format or is malformed.
fn parse_profile(profile: &[u8]) -> Option<Vec<ProfileDex>> {
    let rest = profile.strip_prefix(MAGIC_V010)?;
    let (dex_count, rest) = rest.split_first()?;
    let body = inflate(rest)?;
    let mut cursor = Cursor { data: &body };
    let mut headers = Vec::new();
    for _ in 0..*dex_count {
        let key_size = cursor.u16()?;
        let class_count = cursor.u16()?;
        let hot_size = cursor.u32()?;
        let checksum = cursor.u32()?;
        let method_ids = cursor.u32()?;
        let key = cursor.take(usize::from(key_size))?.to_vec();
        headers.push((key, class_count, hot_size, checksum, method_ids));
    }
    let mut lines = Vec::new();
    for (key, class_count, hot_size, checksum, method_ids) in headers {
        let mut methods = BTreeMap::new();
        let mut hot = Cursor {
            data: cursor.take(usize::try_from(hot_size).ok()?)?,
        };
        let mut last = 0u32;
        while !hot.data.is_empty() {
            last = last.checked_add(u32::from(hot.u16()?))?;
            methods.insert(last, HOT);
            // Inline caches: AGP writes none, and they are not written back.
            for _ in 0..hot.u16()? {
                hot.u16()?;
                for _ in 0..hot.u8()? {
                    hot.u8()?;
                    let classes = hot.u8()?;
                    hot.take(2 * usize::from(classes))?;
                }
            }
        }
        let classes = cursor.deltas(usize::from(class_count))?;
        // Two bits per method id: started at startup, started after it.
        let bits = u64::from(method_ids) * 2;
        let bitmap = cursor.take(usize::try_from(bits.div_ceil(8)).ok()?)?;
        let bit = |at: u64| bitmap[(at / 8) as usize] >> (at % 8) & 1 == 1;
        for index in 0..method_ids {
            let startup = if bit(u64::from(index)) { STARTUP } else { 0 };
            let post = if bit(u64::from(index) + u64::from(method_ids)) {
                POST_STARTUP
            } else {
                0
            };
            if startup | post != 0 {
                *methods.entry(index).or_insert(0) |= startup | post;
            }
        }
        lines.push(ProfileDex {
            key,
            checksum,
            method_ids,
            methods,
            classes,
        });
    }
    cursor.data.is_empty().then_some(lines)
}

fn write_profile(lines: &[ProfileDex]) -> Option<Vec<u8>> {
    let hot = |line: &ProfileDex| -> Vec<u32> {
        line.methods
            .iter()
            .filter(|(_, flags)| *flags & HOT != 0)
            .map(|(index, _)| *index)
            .collect()
    };
    let mut body = Vec::new();
    for line in lines {
        body.extend(u16::try_from(line.key.len()).ok()?.to_le_bytes());
        body.extend(u16::try_from(line.classes.len()).ok()?.to_le_bytes());
        body.extend(u32::try_from(hot(line).len() * 4).ok()?.to_le_bytes());
        body.extend(line.checksum.to_le_bytes());
        body.extend(line.method_ids.to_le_bytes());
        body.extend(&line.key);
    }
    for line in lines {
        let mut last = 0;
        for index in hot(line) {
            body.extend(u16::try_from(index - last).ok()?.to_le_bytes());
            body.extend(0u16.to_le_bytes());
            last = index;
        }
        write_deltas(&mut body, line.classes.iter().copied())?;
        let ids = u64::from(line.method_ids);
        let mut bitmap = vec![0u8; usize::try_from((ids * 2).div_ceil(8)).ok()?];
        for (index, flags) in &line.methods {
            let index = u64::from(*index);
            if index >= ids {
                return None;
            }
            for (flag, at) in [(STARTUP, index), (POST_STARTUP, index + ids)] {
                if flags & flag != 0 {
                    bitmap[(at / 8) as usize] |= 1 << (at % 8);
                }
            }
        }
        body.extend(bitmap);
    }
    let mut header = MAGIC_V010.to_vec();
    header.push(u8::try_from(lines.len()).ok()?);
    deflate(&header, &body)
}

/// `None` when the metadata has another format or is malformed.
fn parse_metadata(metadata: &[u8]) -> Option<Vec<MetadataDex>> {
    let rest = metadata.strip_prefix(METADATA_MAGIC_V002)?;
    let (dex_count, rest) = rest.split_at_checked(2)?;
    let body = inflate(rest)?;
    let mut cursor = Cursor { data: &body };
    let mut dexes = Vec::new();
    for _ in 0..u16::from_le_bytes(dex_count.try_into().ok()?) {
        let profile_index = cursor.u16()?;
        let key_size = cursor.u16()?;
        let key = cursor.take(usize::from(key_size))?.to_vec();
        let type_ids = cursor.u32()?;
        let class_count = cursor.u16()?;
        dexes.push(MetadataDex {
            profile_index,
            key,
            type_ids,
            classes: cursor.deltas(usize::from(class_count))?,
        });
    }
    cursor.data.is_empty().then_some(dexes)
}

fn write_metadata(dexes: &[MetadataDex]) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    for dex in dexes {
        body.extend(dex.profile_index.to_le_bytes());
        body.extend(u16::try_from(dex.key.len()).ok()?.to_le_bytes());
        body.extend(&dex.key);
        body.extend(dex.type_ids.to_le_bytes());
        body.extend(u16::try_from(dex.classes.len()).ok()?.to_le_bytes());
        write_deltas(&mut body, dex.classes.iter().copied())?;
    }
    let mut header = METADATA_MAGIC_V002.to_vec();
    header.extend(u16::try_from(dexes.len()).ok()?.to_le_bytes());
    deflate(&header, &body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use takya_dex::{build_stage1_ir, parse_dex, write_dex};

    fn line(checksum: u32) -> ProfileDex {
        ProfileDex {
            key: b"classes.dex".to_vec(),
            checksum,
            method_ids: 20,
            methods: BTreeMap::from([
                (2, HOT | STARTUP),
                (3, POST_STARTUP),
                (7, HOT | STARTUP | POST_STARTUP),
                (19, STARTUP),
            ]),
            classes: BTreeSet::from([1, 4, 9]),
        }
    }

    fn metadata(classes: &[u32]) -> Vec<u8> {
        write_metadata(&[MetadataDex {
            profile_index: 0,
            key: b"classes.dex".to_vec(),
            type_ids: 12,
            classes: classes.iter().copied().collect(),
        }])
        .unwrap()
    }

    /// Every index moves up by `shift`, except the ones in `gone`.
    fn shifted(len: u32, shift: u32, gone: &[u32]) -> Vec<Option<u32>> {
        (0..len)
            .map(|i| (!gone.contains(&i)).then_some(i + shift))
            .collect()
    }

    fn moved(checksum: u32) -> DexChange {
        DexChange {
            checksum,
            indices: Indices::Moved(Box::new(IndexMap {
                types: shifted(12, 1, &[4]),
                methods: shifted(20, 2, &[3]),
                class_defs: shifted(6, 0, &[5]),
                type_count: 13,
                method_count: 22,
            })),
        }
    }

    #[test]
    fn a_profile_reads_back_as_it_was_written() {
        let lines = vec![line(1), line(2)];
        assert_eq!(parse_profile(&write_profile(&lines).unwrap()), Some(lines));
        let dexes = parse_metadata(&metadata(&[0, 3, 5])).unwrap();
        assert_eq!(dexes[0].classes, BTreeSet::from([0, 3, 5]));
        assert_eq!(dexes[0].type_ids, 12);
    }

    #[test]
    fn only_the_checksum_of_changed_dex_files_moves() {
        let before = write_profile(&[line(1), line(2)]).unwrap();
        let change = DexChange {
            checksum: 9,
            indices: Indices::Same,
        };
        let rewritten = rewrite(
            &before,
            Some(&metadata(&[0])),
            &HashMap::from([(2, change)]),
        )
        .unwrap();
        assert_eq!(
            parse_profile(&rewritten.profile),
            Some(vec![line(1), line(9)])
        );
        assert!(matches!(rewritten.metadata, Metadata::Unchanged));
        assert_eq!(
            rewritten.note(),
            "Baseline profile updated for the rewritten DEX."
        );
    }

    #[test]
    fn methods_and_classes_follow_their_new_indices() {
        let before = write_profile(&[line(1), line(2)]).unwrap();
        let rewritten = rewrite(
            &before,
            Some(&metadata(&[0, 3, 5])),
            &HashMap::from([(1, moved(9))]),
        )
        .unwrap();
        let lines = parse_profile(&rewritten.profile).unwrap();
        assert_eq!(
            lines[0],
            ProfileDex {
                key: b"classes.dex".to_vec(),
                checksum: 9,
                method_ids: 22,
                // Method 3 and type 4 are not in the new DEX.
                methods: BTreeMap::from([
                    (4, HOT | STARTUP),
                    (9, HOT | STARTUP | POST_STARTUP),
                    (21, STARTUP),
                ]),
                classes: BTreeSet::from([2, 10]),
            }
        );
        assert_eq!(lines[1], line(2), "the other DEX did not change");
        let Metadata::Rewritten(bytes) = &rewritten.metadata else {
            panic!("the metadata lists classes by position and must follow");
        };
        let dexes = parse_metadata(bytes).unwrap();
        assert_eq!(dexes[0].classes, BTreeSet::from([0, 3]));
        assert_eq!(dexes[0].type_ids, 13);
        assert_eq!(
            rewritten.note(),
            "Baseline profile rewritten for the new DEX indices: 5 methods and classes kept, 2 dropped."
        );
    }

    #[test]
    fn metadata_of_another_format_is_removed_when_the_indices_move() {
        let before = write_profile(&[line(1)]).unwrap();
        let mut other = metadata(&[0]);
        other[6] = b'1';
        let rewritten = rewrite(&before, Some(&other), &HashMap::from([(1, moved(9))])).unwrap();
        assert!(matches!(rewritten.metadata, Metadata::Removed));
        assert!(rewritten.note().contains("baseline.profm"));
    }

    #[test]
    fn a_profile_that_cannot_follow_the_dex_is_given_up() {
        let before = write_profile(&[line(1)]).unwrap();
        let change = DexChange {
            checksum: 9,
            indices: Indices::Unknown,
        };
        assert!(rewrite(&before, None, &HashMap::from([(1, change)])).is_none());
    }

    #[test]
    fn unknown_or_truncated_profiles_are_refused() {
        let good = write_profile(&[line(1)]).unwrap();
        let mut other = good.clone();
        other[5] = b'5';
        assert!(parse_profile(&other).is_none());
        for len in 0..good.len() {
            assert!(parse_profile(&good[..len]).is_none(), "{len} bytes");
        }
        let good = metadata(&[0, 3]);
        for len in 0..good.len() {
            assert!(parse_metadata(&good[..len]).is_none(), "{len} bytes");
        }
    }

    #[test]
    fn inline_caches_are_read_and_left_out() {
        let mut body = Vec::new();
        body.extend(1u16.to_le_bytes()); // key size
        body.extend(0u16.to_le_bytes()); // classes
        body.extend(13u32.to_le_bytes()); // hot region
        body.extend(7u32.to_le_bytes()); // checksum
        body.extend(4u32.to_le_bytes()); // method ids
        body.push(b'k');
        body.extend(3u16.to_le_bytes()); // method 3
        body.extend(1u16.to_le_bytes()); // one inline cache
        body.extend(0u16.to_le_bytes()); // dex pc
        body.push(1); // one dex in its map
        body.push(0); // profile index
        body.push(2); // two classes
        body.extend([0; 4]);
        body.push(0); // bitmap: 8 bits
        let profile = deflate(&[MAGIC_V010, &[1]].concat(), &body).unwrap();
        let lines = parse_profile(&profile).unwrap();
        assert_eq!(lines[0].methods, BTreeMap::from([(3, HOT)]));
        let again = parse_profile(&write_profile(&lines).unwrap()).unwrap();
        assert_eq!(again, lines);
    }

    #[test]
    fn a_dex_with_more_types_and_methods_keeps_what_it_had() {
        let old = build_stage1_ir();
        let old = parse_dex(&write_dex(&old).unwrap()).unwrap();
        let mut grown = old.clone();
        // Sorts before everything the fixture has, so every index moves.
        grown.intern_method("LAAA/First;", "aaa", "V", &["I"]);
        grown.intern_type("LAAA/Other;");
        let new = parse_dex(&write_dex(&grown).unwrap()).unwrap();
        assert!(!same_indices(&old, &new));
        let Indices::Moved(map) =
            Indices::between(std::slice::from_ref(&old), std::slice::from_ref(&new))
        else {
            panic!("one DEX on each side can be followed");
        };
        assert_eq!(map.method_count as usize, new.methods.len());
        assert_eq!(map.type_count as usize, new.types.len());
        assert!(
            map.methods
                .iter()
                .enumerate()
                .any(|(i, m)| *m != Some(i as u32))
        );
        for (index, moved) in map.methods.iter().enumerate() {
            let moved = moved.expect("no method was removed") as usize;
            assert_eq!(method_key(&old, index), method_key(&new, moved));
        }
        for (index, moved) in map.types.iter().enumerate() {
            let moved = moved.expect("no type was removed");
            assert_eq!(
                old.type_descriptor(index as u32),
                new.type_descriptor(moved)
            );
        }
        for (index, moved) in map.class_defs.iter().enumerate() {
            let moved = moved.expect("no class was removed") as usize;
            assert_eq!(
                old.type_descriptor(old.classes[index].class_idx),
                new.type_descriptor(new.classes[moved].class_idx)
            );
        }
        assert!(matches!(
            Indices::between(std::slice::from_ref(&old), std::slice::from_ref(&old)),
            Indices::Same
        ));
        assert!(matches!(
            Indices::between(&[old.clone(), old.clone()], &[new.clone(), new]),
            Indices::Unknown
        ));
    }
}
