//! Minimal DER reader and writer used by the Key Attestation extension parser
//! and by dynamically generated test certificates.

use crate::error::{AttestationError, Result};

/// ASN.1 tag class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    Universal = 0,
    Application = 1,
    ContextSpecific = 2,
    Private = 3,
}

/// Parsed DER tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tag {
    pub class: Class,
    pub constructed: bool,
    pub number: u32,
}

impl Tag {
    pub const fn universal(number: u32, constructed: bool) -> Self {
        Self {
            class: Class::Universal,
            constructed,
            number,
        }
    }

    pub const fn context(number: u32) -> Self {
        Self {
            class: Class::ContextSpecific,
            constructed: true,
            number,
        }
    }
}

pub const TAG_BOOLEAN: Tag = Tag::universal(1, false);
pub const TAG_INTEGER: Tag = Tag::universal(2, false);
pub const TAG_BIT_STRING: Tag = Tag::universal(3, false);
pub const TAG_OCTET_STRING: Tag = Tag::universal(4, false);
pub const TAG_OID: Tag = Tag::universal(6, false);
pub const TAG_ENUMERATED: Tag = Tag::universal(10, false);
pub const TAG_PRINTABLE_STRING: Tag = Tag::universal(19, false);
pub const TAG_UTCTIME: Tag = Tag::universal(23, false);
pub const TAG_SEQUENCE: Tag = Tag::universal(16, true);
pub const TAG_SET: Tag = Tag::universal(17, true);

/// Cursor over a DER buffer.
#[derive(Clone, Debug)]
pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    pub fn read_tag(&mut self) -> Result<Tag> {
        let first = self.read_u8()?;
        let class = match first >> 6 {
            0 => Class::Universal,
            1 => Class::Application,
            2 => Class::ContextSpecific,
            _ => Class::Private,
        };
        let constructed = first & 0x20 != 0;
        let mut number = u32::from(first & 0x1f);
        if number == 0x1f {
            number = 0;
            loop {
                let b = self.read_u8()?;
                number = number
                    .checked_shl(7)
                    .ok_or_else(|| AttestationError::msg("DER tag number overflow"))?
                    | u32::from(b & 0x7f);
                if b & 0x80 == 0 {
                    break;
                }
                if number > 0x00ff_ffff {
                    return Err(AttestationError::msg("DER tag number too large"));
                }
            }
        }
        Ok(Tag {
            class,
            constructed,
            number,
        })
    }

    pub fn read_len(&mut self) -> Result<usize> {
        let first = self.read_u8()?;
        if first & 0x80 == 0 {
            return Ok(usize::from(first));
        }
        let count = usize::from(first & 0x7f);
        if count == 0 {
            return Err(AttestationError::msg(
                "indefinite DER length is not allowed",
            ));
        }
        if count > 4 {
            return Err(AttestationError::msg("DER length is too large"));
        }
        let mut len = 0usize;
        for _ in 0..count {
            len = (len << 8) | usize::from(self.read_u8()?);
        }
        Ok(len)
    }

    pub fn read_tlv(&mut self) -> Result<(Tag, &'a [u8])> {
        let tag = self.read_tag()?;
        let len = self.read_len()?;
        let bytes = self.read_exact(len)?;
        Ok((tag, bytes))
    }

    pub fn expect(&mut self, expected: Tag) -> Result<&'a [u8]> {
        let (tag, bytes) = self.read_tlv()?;
        if tag != expected {
            return Err(AttestationError::msg(format!(
                "expected DER tag {expected:?}, found {tag:?}"
            )));
        }
        Ok(bytes)
    }

    pub fn read_sequence(&mut self) -> Result<Reader<'a>> {
        Ok(Reader::new(self.expect(TAG_SEQUENCE)?))
    }

    pub fn read_integer_bytes(&mut self) -> Result<&'a [u8]> {
        self.expect(TAG_INTEGER)
    }

    pub fn read_u64(&mut self) -> Result<u64> {
        integer_to_u64(self.read_integer_bytes()?)
    }

    pub fn read_enumerated(&mut self) -> Result<u64> {
        integer_to_u64(self.expect(TAG_ENUMERATED)?)
    }

    pub fn read_octet_string(&mut self) -> Result<&'a [u8]> {
        self.expect(TAG_OCTET_STRING)
    }

    pub fn read_bool(&mut self) -> Result<bool> {
        let bytes = self.expect(TAG_BOOLEAN)?;
        if bytes.len() != 1 {
            return Err(AttestationError::msg("BOOLEAN must be one byte"));
        }
        // DER requires TRUE to be 0xff. Real devices emit that; a published
        // invalid fixture uses 0x01. Accept any non-zero value so a BER
        // encoding cannot flip `deviceLocked` from true to a parse error that
        // hides the rest of the chain, matching Google's verifier.
        Ok(bytes[0] != 0)
    }

    fn read_u8(&mut self) -> Result<u8> {
        let b = *self
            .data
            .get(self.pos)
            .ok_or_else(|| AttestationError::msg("truncated DER"))?;
        self.pos += 1;
        Ok(b)
    }

    fn read_exact(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| AttestationError::msg("DER length overflow"))?;
        if end > self.data.len() {
            return Err(AttestationError::msg("truncated DER value"));
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }
}

/// Decode a non-negative INTEGER / ENUMERATED as `u64`.
pub fn integer_to_u64(bytes: &[u8]) -> Result<u64> {
    if bytes.is_empty() {
        return Err(AttestationError::msg("empty INTEGER"));
    }
    let mut start = 0;
    if bytes.len() > 1 && bytes[0] == 0 {
        start = 1;
    }
    let digits = &bytes[start..];
    if digits.len() > 8 {
        return Err(AttestationError::msg("INTEGER does not fit in u64"));
    }
    let mut value = 0u64;
    for b in digits {
        value = (value << 8) | u64::from(*b);
    }
    Ok(value)
}

/// Encode a DER tag + length + value.
pub fn encode_tlv(tag: Tag, value: &[u8]) -> Vec<u8> {
    let mut out = encode_tag(tag);
    encode_len(value.len(), &mut out);
    out.extend_from_slice(value);
    out
}

pub fn encode_tag(tag: Tag) -> Vec<u8> {
    let class_bits = (tag.class as u8) << 6;
    let constructed = if tag.constructed { 0x20 } else { 0 };
    if tag.number < 0x1f {
        vec![class_bits | constructed | (tag.number as u8)]
    } else {
        let mut out = vec![class_bits | constructed | 0x1f];
        let mut stack = Vec::new();
        let mut n = tag.number;
        stack.push((n & 0x7f) as u8);
        n >>= 7;
        while n > 0 {
            stack.push(((n & 0x7f) as u8) | 0x80);
            n >>= 7;
        }
        stack.reverse();
        out.extend(stack);
        out
    }
}

pub fn encode_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
        return;
    }
    let mut buf = [0u8; 8];
    let mut n = len;
    let mut i = 8;
    while n > 0 {
        i -= 1;
        buf[i] = (n & 0xff) as u8;
        n >>= 8;
    }
    let count = 8 - i;
    out.push(0x80 | count as u8);
    out.extend_from_slice(&buf[i..]);
}

pub fn encode_sequence(contents: &[u8]) -> Vec<u8> {
    encode_tlv(TAG_SEQUENCE, contents)
}

pub fn encode_set(contents: &[u8]) -> Vec<u8> {
    encode_tlv(TAG_SET, contents)
}

pub fn encode_integer_u64(value: u64) -> Vec<u8> {
    encode_tlv(TAG_INTEGER, &unsigned_integer_bytes(value))
}

pub fn encode_enumerated(value: u64) -> Vec<u8> {
    encode_tlv(TAG_ENUMERATED, &unsigned_integer_bytes(value))
}

pub fn encode_octet_string(value: &[u8]) -> Vec<u8> {
    encode_tlv(TAG_OCTET_STRING, value)
}

pub fn encode_bool(value: bool) -> Vec<u8> {
    encode_tlv(TAG_BOOLEAN, &[if value { 0xff } else { 0x00 }])
}

pub fn encode_oid(oid: &[u8]) -> Vec<u8> {
    encode_tlv(TAG_OID, oid)
}

pub fn encode_explicit(tag_number: u32, inner: &[u8]) -> Vec<u8> {
    encode_tlv(Tag::context(tag_number), inner)
}

pub fn encode_bit_string(unused_bits: u8, value: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + value.len());
    body.push(unused_bits);
    body.extend_from_slice(value);
    encode_tlv(TAG_BIT_STRING, &body)
}

fn unsigned_integer_bytes(value: u64) -> Vec<u8> {
    if value == 0 {
        return vec![0];
    }
    let mut bytes = value.to_be_bytes().to_vec();
    while bytes.len() > 1 && bytes[0] == 0 {
        bytes.remove(0);
    }
    if bytes[0] & 0x80 != 0 {
        bytes.insert(0, 0);
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_high_tag_and_integer() {
        let encoded = encode_explicit(704, &encode_integer_u64(42));
        let mut reader = Reader::new(&encoded);
        let (tag, body) = reader.read_tlv().unwrap();
        assert_eq!(tag, Tag::context(704));
        let mut inner = Reader::new(body);
        assert_eq!(inner.read_u64().unwrap(), 42);
        assert!(reader.is_empty());
    }
}
