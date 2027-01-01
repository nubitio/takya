//! SHA-256 hashing of final `classes*.dex` entries.

use crate::cert::sha256_hex;
use crate::error::{IntegrityError, Result};

/// One hashed DEX file covered by the integrity manifest.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DexDigest {
    pub name: String,
    pub sha256: String,
    pub size: u64,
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

/// APK: root `classes*.dex`. AAB: `<module>/dex/classes*.dex`.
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

/// Kind of Android archive whose DEX layout we hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveKind {
    Apk,
    Aab,
}

impl ArchiveKind {
    pub fn from_path(path: &std::path::Path) -> Option<Self> {
        let ext = path.extension().and_then(|e| e.to_str())?;
        if ext.eq_ignore_ascii_case("apk") {
            Some(Self::Apk)
        } else if ext.eq_ignore_ascii_case("aab") {
            Some(Self::Aab)
        } else {
            None
        }
    }

    pub fn manifest_entry(self) -> &'static str {
        match self {
            Self::Apk => "assets/takya-integrity.json",
            Self::Aab => "base/assets/takya-integrity.json",
        }
    }

    /// Embedded malware / risky-package list written when `checkMalware` is on.
    pub fn malware_list_entry(self) -> &'static str {
        match self {
            Self::Apk => "assets/takya-malware-list.json",
            Self::Aab => "base/assets/takya-malware-list.json",
        }
    }
}

/// Hash every matching DEX entry. Names are sorted for a deterministic manifest.
pub fn hash_dex_entries(
    kind: ArchiveKind,
    entries: &[(String, Vec<u8>)],
) -> Result<Vec<DexDigest>> {
    let mut digests = Vec::new();
    for (name, bytes) in entries {
        if is_archive_dex(kind, name) {
            digests.push(DexDigest {
                name: name.clone(),
                sha256: sha256_hex(bytes),
                size: bytes.len() as u64,
            });
        }
    }
    digests.sort_by(|a, b| a.name.cmp(&b.name));
    if digests.is_empty() {
        return Err(IntegrityError::msg(
            "no classes*.dex entries found to hash for the integrity manifest",
        ));
    }
    Ok(digests)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_apk_and_aab_dex_in_stable_order() {
        let apk = hash_dex_entries(
            ArchiveKind::Apk,
            &[
                ("classes2.dex".into(), b"two".to_vec()),
                ("classes.dex".into(), b"one".to_vec()),
                ("assets/classes.dex".into(), b"ignored".to_vec()),
            ],
        )
        .unwrap();
        assert_eq!(apk.len(), 2);
        assert_eq!(apk[0].name, "classes.dex");
        assert_eq!(apk[1].name, "classes2.dex");

        let aab = hash_dex_entries(
            ArchiveKind::Aab,
            &[
                ("feature/dex/classes.dex".into(), b"feat".to_vec()),
                ("base/dex/classes.dex".into(), b"base".to_vec()),
                ("classes.dex".into(), b"ignored".to_vec()),
            ],
        )
        .unwrap();
        assert_eq!(aab[0].name, "base/dex/classes.dex");
        assert_eq!(aab[1].name, "feature/dex/classes.dex");
    }
}
