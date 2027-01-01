//! Minimal Mach-O walker for `LC_CODE_SIGNATURE`.

const MH_MAGIC_64: u32 = 0xfeed_facf;
const MH_CIGAM_64: u32 = 0xcffa_edfe;
const FAT_MAGIC: u32 = 0xcafe_babe;
const FAT_CIGAM: u32 = 0xbeba_feca;
const LC_CODE_SIGNATURE: u32 = 0x1d;
const HEADER_64: usize = 32;
const FAT_HEADER: usize = 8;
const FAT_ARCH: usize = 20;

/// `true` when `bytes` is a Mach-O (thin or fat) that contains `LC_CODE_SIGNATURE`.
#[must_use]
pub fn macho_has_code_signature(bytes: &[u8]) -> bool {
    if bytes.len() < 4 {
        return false;
    }
    let magic_be = u32::from_be_bytes(bytes[0..4].try_into().unwrap_or([0; 4]));
    if magic_be == FAT_MAGIC || magic_be == FAT_CIGAM {
        return fat_has_code_signature(bytes, magic_be == FAT_CIGAM);
    }
    thin_has_code_signature(bytes)
}

fn fat_has_code_signature(bytes: &[u8], swapped: bool) -> bool {
    if bytes.len() < FAT_HEADER {
        return false;
    }
    let nfat = read_u32_be(bytes, 4, swapped).unwrap_or(0) as usize;
    if nfat == 0 || nfat > 16 {
        return false;
    }
    for i in 0..nfat {
        let base = FAT_HEADER + i * FAT_ARCH;
        let Some(offset) = read_u32_be(bytes, base + 8, swapped) else {
            return false;
        };
        let Some(size) = read_u32_be(bytes, base + 12, swapped) else {
            return false;
        };
        let start = offset as usize;
        let end = start.saturating_add(size as usize);
        if end > bytes.len() || start >= bytes.len() {
            continue;
        }
        if thin_has_code_signature(&bytes[start..end]) {
            return true;
        }
    }
    false
}

fn thin_has_code_signature(bytes: &[u8]) -> bool {
    if bytes.len() < HEADER_64 {
        return false;
    }
    let magic_le = u32::from_le_bytes(bytes[0..4].try_into().unwrap_or([0; 4]));
    let swapped = if magic_le == MH_MAGIC_64 {
        false
    } else if magic_le == MH_CIGAM_64 {
        true
    } else {
        return false;
    };
    let Some(ncmds) = read_u32(bytes, 16, swapped) else {
        return false;
    };
    let Some(sizeofcmds) = read_u32(bytes, 20, swapped) else {
        return false;
    };
    if ncmds > 1024 {
        return false;
    }
    let cmds_end = HEADER_64.saturating_add(sizeofcmds as usize);
    if cmds_end > bytes.len() {
        return false;
    }
    let mut cursor = HEADER_64;
    for _ in 0..ncmds {
        if cursor + 8 > cmds_end {
            return false;
        }
        let Some(cmd) = read_u32(bytes, cursor, swapped) else {
            return false;
        };
        let Some(cmdsize) = read_u32(bytes, cursor + 4, swapped) else {
            return false;
        };
        if cmdsize < 8 {
            return false;
        }
        if cmd == LC_CODE_SIGNATURE {
            return true;
        }
        cursor = cursor.saturating_add(cmdsize as usize);
    }
    false
}

fn read_u32(bytes: &[u8], offset: usize, swapped: bool) -> Option<u32> {
    let slice = bytes.get(offset..offset + 4)?;
    let raw = u32::from_le_bytes(slice.try_into().ok()?);
    Some(if swapped { raw.swap_bytes() } else { raw })
}

fn read_u32_be(bytes: &[u8], offset: usize, swapped: bool) -> Option<u32> {
    let slice = bytes.get(offset..offset + 4)?;
    let raw = u32::from_be_bytes(slice.try_into().ok()?);
    Some(if swapped { raw.swap_bytes() } else { raw })
}

/// Read `path` and report whether `LC_CODE_SIGNATURE` is present.
/// Missing or unreadable files are treated as unsigned.
#[must_use]
pub fn has_code_signature(path: &str) -> bool {
    std::fs::read(path)
        .ok()
        .is_some_and(|bytes| macho_has_code_signature(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn thin_macho(with_signature: bool) -> Vec<u8> {
        let mut buf = vec![0u8; 48];
        buf[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        buf[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes()); // CPU_TYPE_ARM64
        buf[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
        let ncmds = 1u32;
        let cmdsize = 16u32;
        buf[16..20].copy_from_slice(&ncmds.to_le_bytes());
        buf[20..24].copy_from_slice(&cmdsize.to_le_bytes());
        let cmd = if with_signature {
            LC_CODE_SIGNATURE
        } else {
            0x1b // LC_UUID
        };
        buf[32..36].copy_from_slice(&cmd.to_le_bytes());
        buf[36..40].copy_from_slice(&cmdsize.to_le_bytes());
        buf
    }

    #[test]
    fn detects_lc_code_signature() {
        assert!(macho_has_code_signature(&thin_macho(true)));
        assert!(!macho_has_code_signature(&thin_macho(false)));
        assert!(!macho_has_code_signature(b"not-macho"));
    }

    #[test]
    fn walks_fat_header() {
        let thin = thin_macho(true);
        let mut fat = vec![0u8; FAT_HEADER + FAT_ARCH + thin.len()];
        fat[0..4].copy_from_slice(&FAT_MAGIC.to_be_bytes());
        fat[4..8].copy_from_slice(&1u32.to_be_bytes());
        let offset = (FAT_HEADER + FAT_ARCH) as u32;
        fat[16..20].copy_from_slice(&offset.to_be_bytes());
        fat[20..24].copy_from_slice(&(thin.len() as u32).to_be_bytes());
        fat[FAT_HEADER + FAT_ARCH..].copy_from_slice(&thin);
        assert!(macho_has_code_signature(&fat));
    }
}
