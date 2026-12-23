use crate::error::{DexError, Result};

/// A DEX string stored as Modified UTF-8 plus the UTF-16 code-unit length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DexString {
    pub utf16_size: u32,
    pub mutf8: Vec<u8>,
}

impl DexString {
    pub fn from_utf8(s: &str) -> Self {
        encode_mutf8_from_str(s)
    }

    pub fn as_utf16(&self) -> Result<Vec<u16>> {
        decode_mutf8_to_utf16(&self.mutf8, 0)
    }

    pub fn to_string_lossy(&self) -> String {
        match self.as_utf16() {
            Ok(units) => String::from_utf16_lossy(&units),
            Err(_) => String::from_utf8_lossy(&self.mutf8).into_owned(),
        }
    }

    /// DEX string ordering uses UTF-16 code unit values.
    pub fn cmp_utf16(&self, other: &Self) -> std::cmp::Ordering {
        let a = self.as_utf16().unwrap_or_default();
        let b = other.as_utf16().unwrap_or_default();
        a.cmp(&b)
    }
}

impl PartialOrd for DexString {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for DexString {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.cmp_utf16(other)
    }
}

/// Decode MUTF-8 bytes (without trailing NUL) into UTF-16 code units.
pub fn decode_mutf8_to_utf16(data: &[u8], origin: usize) -> Result<Vec<u16>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < data.len() {
        let b0 = data[i];
        if b0 == 0 {
            return Err(DexError::InvalidMutf8 {
                offset: origin + i,
                reason: "embedded NUL before terminator".into(),
            });
        }
        if b0 < 0x80 {
            out.push(u16::from(b0));
            i += 1;
            continue;
        }
        if b0 & 0xe0 == 0xc0 {
            if i + 1 >= data.len() {
                return Err(DexError::InvalidMutf8 {
                    offset: origin + i,
                    reason: "truncated 2-byte sequence".into(),
                });
            }
            let b1 = data[i + 1];
            if b1 & 0xc0 != 0x80 {
                return Err(DexError::InvalidMutf8 {
                    offset: origin + i,
                    reason: "invalid continuation".into(),
                });
            }
            let unit = (u16::from(b0 & 0x1f) << 6) | u16::from(b1 & 0x3f);
            out.push(unit);
            i += 2;
            continue;
        }
        if b0 & 0xf0 == 0xe0 {
            if i + 2 >= data.len() {
                return Err(DexError::InvalidMutf8 {
                    offset: origin + i,
                    reason: "truncated 3-byte sequence".into(),
                });
            }
            let b1 = data[i + 1];
            let b2 = data[i + 2];
            if b1 & 0xc0 != 0x80 || b2 & 0xc0 != 0x80 {
                return Err(DexError::InvalidMutf8 {
                    offset: origin + i,
                    reason: "invalid continuation".into(),
                });
            }
            let unit =
                (u16::from(b0 & 0x0f) << 12) | (u16::from(b1 & 0x3f) << 6) | u16::from(b2 & 0x3f);
            out.push(unit);
            i += 3;
            continue;
        }
        return Err(DexError::InvalidMutf8 {
            offset: origin + i,
            reason: format!("unexpected leading byte {b0:#04x}"),
        });
    }
    Ok(out)
}

pub fn encode_utf16_to_mutf8(units: &[u16]) -> Vec<u8> {
    let mut out = Vec::new();
    for &unit in units {
        if unit == 0 {
            out.push(0xc0);
            out.push(0x80);
        } else if unit < 0x80 {
            out.push(unit as u8);
        } else if unit < 0x800 {
            out.push(0xc0 | ((unit >> 6) as u8));
            out.push(0x80 | ((unit & 0x3f) as u8));
        } else {
            out.push(0xe0 | ((unit >> 12) as u8));
            out.push(0x80 | (((unit >> 6) & 0x3f) as u8));
            out.push(0x80 | ((unit & 0x3f) as u8));
        }
    }
    out
}

pub fn encode_mutf8_from_str(s: &str) -> DexString {
    let units: Vec<u16> = s.encode_utf16().collect();
    let mutf8 = encode_utf16_to_mutf8(&units);
    DexString {
        utf16_size: units.len() as u32,
        mutf8,
    }
}

/// Read a `string_data_item` at `offset`. Returns the string and the offset after the item.
pub fn read_string_data_item(data: &[u8], offset: usize) -> Result<(DexString, usize)> {
    let (utf16_size, n) = crate::leb128::read_uleb128(data, offset)?;
    let mut cursor = offset + n;
    let start = cursor;
    while cursor < data.len() && data[cursor] != 0 {
        cursor += 1;
    }
    if cursor >= data.len() {
        return Err(DexError::Truncated {
            offset: cursor,
            needed: 1,
            available: 0,
        });
    }
    let mutf8 = data[start..cursor].to_vec();
    let decoded = decode_mutf8_to_utf16(&mutf8, start)?;
    if decoded.len() as u32 != utf16_size {
        return Err(DexError::InvalidMutf8 {
            offset: start,
            reason: format!(
                "utf16_size {utf16_size} does not match decoded length {}",
                decoded.len()
            ),
        });
    }
    Ok((DexString { utf16_size, mutf8 }, cursor + 1))
}

pub fn write_string_data_item(out: &mut Vec<u8>, s: &DexString) {
    crate::leb128::write_uleb128(out, s.utf16_size);
    out.extend_from_slice(&s.mutf8);
    out.push(0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_roundtrip() {
        let s = DexString::from_utf8("hello");
        assert_eq!(s.utf16_size, 5);
        assert_eq!(s.mutf8, b"hello");
        assert_eq!(s.to_string_lossy(), "hello");
    }

    #[test]
    fn nul_is_encoded_as_c080() {
        let units = [0u16, b'A' as u16];
        let encoded = encode_utf16_to_mutf8(&units);
        assert_eq!(encoded, vec![0xc0, 0x80, b'A']);
        let decoded = decode_mutf8_to_utf16(&encoded, 0).unwrap();
        assert_eq!(decoded, units);
    }

    #[test]
    fn supplementary_uses_surrogate_pair() {
        let s = DexString::from_utf8("𝄞"); // U+1D11E MUSICAL SYMBOL G CLEF
        assert_eq!(s.utf16_size, 2);
        let units = s.as_utf16().unwrap();
        assert_eq!(units.len(), 2);
        assert!(units[0] >= 0xd800 && units[0] <= 0xdbff);
        assert!(units[1] >= 0xdc00 && units[1] <= 0xdfff);
        // Each surrogate is a 3-byte MUTF-8 sequence, not a 4-byte UTF-8 sequence.
        assert_eq!(s.mutf8.len(), 6);
        assert_eq!(s.to_string_lossy(), "𝄞");
    }

    #[test]
    fn bmp_latin_and_cjk() {
        for text in ["áéí", "日本語", "Takya"] {
            let s = DexString::from_utf8(text);
            assert_eq!(s.to_string_lossy(), text);
        }
    }
}
