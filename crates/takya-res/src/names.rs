//! Deterministic short names and resource paths derived from a seed.

use sha2::{Digest, Sha256};

const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz";

/// Preserve compound extensions such as `.9.png`.
pub fn file_extension(path: &str) -> &str {
    let name = path.rsplit('/').next().unwrap_or(path);
    if name.ends_with(".9.png") {
        return ".9.png";
    }
    if let Some(dot) = name.rfind('.') {
        return &name[dot..];
    }
    ""
}

/// True when AGP `optimizeResources` already collapsed the path (`res/a.xml`).
pub fn is_already_short_path(path: &str) -> bool {
    let normalized = path.trim_start_matches('/');
    let Some(rest) = normalized.strip_prefix("res/") else {
        return false;
    };
    if rest.contains('/') {
        // Takya-style `res/a/b.xml` or original `res/drawable/foo.xml`.
        let mut parts = rest.split('/');
        let first = parts.next().unwrap_or("");
        let second = parts.next().unwrap_or("");
        let extra = parts.next();
        extra.is_none()
            && first.len() <= 2
            && first.chars().all(|c| c.is_ascii_lowercase())
            && !second.is_empty()
            && second.split('.').next().is_some_and(|stem| {
                stem.len() <= 3 && stem.chars().all(|c| c.is_ascii_alphanumeric())
            })
    } else {
        let stem = rest.split('.').next().unwrap_or(rest);
        stem.len() <= 3 && stem.chars().all(|c| c.is_ascii_alphanumeric())
    }
}

/// Short identifier: `a`, `b`, … `z`, `aa`, …
pub fn short_ident(index: usize) -> String {
    let mut n = index;
    let mut chars = Vec::new();
    loop {
        chars.push(ALPHABET[n % ALPHABET.len()] as char);
        n /= ALPHABET.len();
        if n == 0 {
            break;
        }
        n -= 1;
    }
    chars.iter().rev().collect()
}

/// Mix a seed with a label to obtain a stable starting index.
pub fn seeded_index(seed: &[u8], label: &str) -> usize {
    let mut hasher = Sha256::new();
    hasher.update(b"takya-res-v1");
    hasher.update(seed);
    hasher.update(label.as_bytes());
    let digest = hasher.finalize();
    u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]) as usize
}

/// Deterministic obfuscated entry name unique within `used`.
pub fn obfuscated_entry_name(
    seed: &[u8],
    type_name: &str,
    original: &str,
    used: &mut Vec<String>,
) -> String {
    let mut index = seeded_index(seed, &format!("{type_name}/{original}")) % 10_000;
    loop {
        let candidate = short_ident(index % 12_000);
        if !used.iter().any(|n| n == &candidate) {
            used.push(candidate.clone());
            return candidate;
        }
        index = index.wrapping_add(1);
    }
}

/// Deterministic shortened file path that keeps the original extension.
pub fn obfuscated_file_path(seed: &[u8], original: &str, used: &mut Vec<String>) -> String {
    let ext = file_extension(original);
    let mut index = seeded_index(seed, original) % 10_000;
    loop {
        let dir = short_ident(index % 26);
        let file = short_ident((index / 26) % 12_000);
        let candidate = format!("res/{dir}/{file}{ext}");
        if !used.iter().any(|n| n == &candidate) {
            used.push(candidate.clone());
            return candidate;
        }
        index = index.wrapping_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_nine_patch_and_common_extensions() {
        assert_eq!(file_extension("res/drawable/foo.9.png"), ".9.png");
        assert_eq!(file_extension("res/drawable/foo.png"), ".png");
        assert_eq!(file_extension("res/drawable/foo.webp"), ".webp");
        assert_eq!(file_extension("base/res/layout/a.xml"), ".xml");
    }

    #[test]
    fn detects_agp_collapsed_paths() {
        assert!(is_already_short_path("res/a.xml"));
        assert!(is_already_short_path("res/Kx.png"));
        assert!(is_already_short_path("res/a/b.xml"));
        assert!(!is_already_short_path("res/drawable/ic_launcher.png"));
        assert!(!is_already_short_path("res/layout/activity_main.xml"));
    }
}
