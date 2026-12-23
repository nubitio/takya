use crate::error::{DexError, Result};

/// Decode an unsigned LEB128 value. Returns `(value, bytes_consumed)`.
pub fn read_uleb128(data: &[u8], offset: usize) -> Result<(u32, usize)> {
    let mut result = 0u32;
    let mut shift = 0;
    let mut consumed = 0usize;
    loop {
        if offset + consumed >= data.len() {
            return Err(DexError::Truncated {
                offset: offset + consumed,
                needed: 1,
                available: 0,
            });
        }
        let byte = data[offset + consumed];
        consumed += 1;
        if shift >= 32 && (byte & 0x7f) != 0 {
            return Err(DexError::InvalidUleb128(offset));
        }
        result |= u32::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            if consumed > 5 {
                return Err(DexError::InvalidUleb128(offset));
            }
            return Ok((result, consumed));
        }
        shift += 7;
        if consumed > 5 {
            return Err(DexError::InvalidUleb128(offset));
        }
    }
}

/// Decode ULEB128p1 (`value + 1`, where 0 encodes -1 / NO_INDEX).
pub fn read_uleb128p1(data: &[u8], offset: usize) -> Result<(i32, usize)> {
    let (value, n) = read_uleb128(data, offset)?;
    Ok((value as i32 - 1, n))
}

/// Decode a signed LEB128 value. Returns `(value, bytes_consumed)`.
pub fn read_sleb128(data: &[u8], offset: usize) -> Result<(i32, usize)> {
    let mut result = 0i32;
    let mut shift = 0;
    let mut consumed = 0usize;
    loop {
        if offset + consumed >= data.len() {
            return Err(DexError::Truncated {
                offset: offset + consumed,
                needed: 1,
                available: 0,
            });
        }
        let byte = data[offset + consumed];
        consumed += 1;
        if consumed > 5 {
            return Err(DexError::InvalidSleb128(offset));
        }
        result |= i32::from(byte & 0x7f) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            if shift < 32 && (byte & 0x40) != 0 {
                result |= !0 << shift;
            }
            return Ok((result, consumed));
        }
    }
}

pub fn write_uleb128(out: &mut Vec<u8>, mut value: u32) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

pub fn write_uleb128p1(out: &mut Vec<u8>, value: i32) {
    write_uleb128(out, (value + 1) as u32);
}

pub fn write_sleb128(out: &mut Vec<u8>, mut value: i32) {
    loop {
        let mut byte = (value as u8) & 0x7f;
        value >>= 7;
        let done = (value == 0 && byte & 0x40 == 0) || (value == -1 && byte & 0x40 != 0);
        if !done {
            byte |= 0x80;
        }
        out.push(byte);
        if done {
            break;
        }
    }
}

pub fn uleb128_len(mut value: u32) -> usize {
    let mut len = 1;
    while value >= 0x80 {
        value >>= 7;
        len += 1;
    }
    len
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uleb128_roundtrip_vectors() {
        let cases = [0u32, 1, 127, 128, 255, 16384, 624485, u32::MAX];
        for value in cases {
            let mut buf = Vec::new();
            write_uleb128(&mut buf, value);
            let (decoded, n) = read_uleb128(&buf, 0).unwrap();
            assert_eq!(decoded, value);
            assert_eq!(n, buf.len());
            assert_eq!(uleb128_len(value), buf.len());
        }
    }

    #[test]
    fn sleb128_roundtrip_vectors() {
        let cases = [0i32, 1, -1, 63, 64, -64, -65, 8192, i32::MAX, i32::MIN];
        for value in cases {
            let mut buf = Vec::new();
            write_sleb128(&mut buf, value);
            let (decoded, n) = read_sleb128(&buf, 0).unwrap();
            assert_eq!(decoded, value, "encoded {buf:?}");
            assert_eq!(n, buf.len());
        }
    }

    #[test]
    fn rejects_truncated_uleb() {
        assert!(read_uleb128(&[0x80], 0).is_err());
    }
}
