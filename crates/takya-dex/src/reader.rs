use crate::error::{DexError, Result};

/// Vector for `count` items. The count comes from the file, so it is only a hint: a damaged one must
/// end in a read error, not in a huge allocation.
pub(crate) fn vec_for<T>(count: u32) -> Vec<T> {
    Vec::with_capacity((count as usize).min(1 << 16))
}

/// Bounds-checked little-endian reader over a DEX buffer.
#[derive(Clone, Copy)]
pub struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn data(&self) -> &'a [u8] {
        self.data
    }

    pub fn slice(&self, offset: usize, len: usize) -> Result<&'a [u8]> {
        let end = offset.checked_add(len).ok_or(DexError::OffsetOutOfBounds {
            offset: offset as u32,
            file_size: self.data.len() as u32,
        })?;
        if end > self.data.len() {
            return Err(DexError::Truncated {
                offset,
                needed: len,
                available: self.data.len().saturating_sub(offset),
            });
        }
        Ok(&self.data[offset..end])
    }

    pub fn u8(&self, offset: usize) -> Result<u8> {
        Ok(self.slice(offset, 1)?[0])
    }

    pub fn u16(&self, offset: usize) -> Result<u16> {
        let b = self.slice(offset, 2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    pub fn u32(&self, offset: usize) -> Result<u32> {
        let b = self.slice(offset, 4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn bytes<const N: usize>(&self, offset: usize) -> Result<[u8; N]> {
        let s = self.slice(offset, N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(s);
        Ok(out)
    }

    pub fn check_offset(&self, offset: u32) -> Result<usize> {
        if offset as usize > self.data.len() {
            return Err(DexError::OffsetOutOfBounds {
                offset,
                file_size: self.data.len() as u32,
            });
        }
        Ok(offset as usize)
    }

    pub fn require_align4(&self, offset: u32) -> Result<()> {
        if offset & 3 != 0 {
            return Err(DexError::Alignment { offset, align: 4 });
        }
        Ok(())
    }
}

pub const NO_INDEX: u32 = 0xffff_ffff;
pub const ENDIAN_CONSTANT: u32 = 0x1234_5678;
pub const HEADER_SIZE_V035: u32 = 0x70;
pub const HEADER_SIZE_V041: u32 = 0x78;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DexVersion {
    V035,
    V037,
    V038,
    V039,
    V040,
    V041,
}

impl DexVersion {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::V035 => "035",
            Self::V037 => "037",
            Self::V038 => "038",
            Self::V039 => "039",
            Self::V040 => "040",
            Self::V041 => "041",
        }
    }

    pub fn parse_magic(magic: [u8; 8]) -> Result<Self> {
        if &magic[0..4] != b"dex\n" || magic[7] != 0 {
            return Err(DexError::InvalidMagic(magic));
        }
        match &magic[4..7] {
            b"035" => Ok(Self::V035),
            b"036" => Ok(Self::V035), // historical alias; treat as 035 family
            b"037" => Ok(Self::V037),
            b"038" => Ok(Self::V038),
            b"039" => Ok(Self::V039),
            b"040" => Ok(Self::V040),
            b"041" => Ok(Self::V041),
            _ => Err(DexError::InvalidMagic(magic)),
        }
    }

    pub fn magic_bytes(self) -> [u8; 8] {
        let ver = self.as_str().as_bytes();
        [b'd', b'e', b'x', b'\n', ver[0], ver[1], ver[2], 0]
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub magic: [u8; 8],
    pub checksum: u32,
    pub signature: [u8; 20],
    pub file_size: u32,
    pub header_size: u32,
    pub endian_tag: u32,
    pub link_size: u32,
    pub link_off: u32,
    pub map_off: u32,
    pub string_ids_size: u32,
    pub string_ids_off: u32,
    pub type_ids_size: u32,
    pub type_ids_off: u32,
    pub proto_ids_size: u32,
    pub proto_ids_off: u32,
    pub field_ids_size: u32,
    pub field_ids_off: u32,
    pub method_ids_size: u32,
    pub method_ids_off: u32,
    pub class_defs_size: u32,
    pub class_defs_off: u32,
    pub data_size: u32,
    pub data_off: u32,
    pub container_size: Option<u32>,
    pub header_offset: Option<u32>,
}

impl Header {
    /// Parse the header at the start of the file.
    pub fn parse(reader: &Reader<'_>) -> Result<(DexVersion, Self)> {
        Self::parse_at(reader, 0)
    }

    /// Parse the header of the logical DEX file that starts at `base` (0 before version 041).
    pub fn parse_at(reader: &Reader<'_>, base: usize) -> Result<(DexVersion, Self)> {
        let magic = reader.bytes::<8>(base)?;
        let version = DexVersion::parse_magic(magic)?;
        let min_header = if version == DexVersion::V041 {
            HEADER_SIZE_V041
        } else {
            HEADER_SIZE_V035
        };
        let available = reader.len() - base;
        if available < min_header as usize {
            return Err(DexError::Truncated {
                offset: base,
                needed: min_header as usize,
                available,
            });
        }
        let header_size = reader.u32(base + 36)?;
        let expected = min_header;
        if header_size != expected {
            return Err(DexError::InvalidHeaderSize {
                actual: header_size,
                expected,
            });
        }
        let endian_tag = reader.u32(base + 40)?;
        if endian_tag != ENDIAN_CONSTANT {
            return Err(DexError::UnsupportedEndian(endian_tag));
        }
        let mut header = Self {
            magic,
            checksum: reader.u32(base + 8)?,
            signature: reader.bytes::<20>(base + 12)?,
            file_size: reader.u32(base + 32)?,
            header_size,
            endian_tag,
            link_size: reader.u32(base + 44)?,
            link_off: reader.u32(base + 48)?,
            map_off: reader.u32(base + 52)?,
            string_ids_size: reader.u32(base + 56)?,
            string_ids_off: reader.u32(base + 60)?,
            type_ids_size: reader.u32(base + 64)?,
            type_ids_off: reader.u32(base + 68)?,
            proto_ids_size: reader.u32(base + 72)?,
            proto_ids_off: reader.u32(base + 76)?,
            field_ids_size: reader.u32(base + 80)?,
            field_ids_off: reader.u32(base + 84)?,
            method_ids_size: reader.u32(base + 88)?,
            method_ids_off: reader.u32(base + 92)?,
            class_defs_size: reader.u32(base + 96)?,
            class_defs_off: reader.u32(base + 100)?,
            data_size: reader.u32(base + 104)?,
            data_off: reader.u32(base + 108)?,
            container_size: None,
            header_offset: None,
        };
        if version == DexVersion::V041 {
            header.container_size = Some(reader.u32(base + 112)?);
            header.header_offset = Some(reader.u32(base + 116)?);
        }
        Ok((version, header))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum MapItemType {
    HeaderItem = 0x0000,
    StringIdItem = 0x0001,
    TypeIdItem = 0x0002,
    ProtoIdItem = 0x0003,
    FieldIdItem = 0x0004,
    MethodIdItem = 0x0005,
    ClassDefItem = 0x0006,
    CallSiteIdItem = 0x0007,
    MethodHandleItem = 0x0008,
    MapList = 0x1000,
    TypeList = 0x1001,
    AnnotationSetRefList = 0x1002,
    AnnotationSetItem = 0x1003,
    ClassDataItem = 0x2000,
    CodeItem = 0x2001,
    StringDataItem = 0x2002,
    DebugInfoItem = 0x2003,
    AnnotationItem = 0x2004,
    EncodedArrayItem = 0x2005,
    AnnotationsDirectoryItem = 0x2006,
    HiddenApiClassDataItem = 0xf000,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapItem {
    pub item_type: u16,
    pub size: u32,
    pub offset: u32,
}

pub fn parse_map_list(reader: &Reader<'_>, map_off: u32) -> Result<Vec<MapItem>> {
    reader.require_align4(map_off)?;
    let off = reader.check_offset(map_off)?;
    let size = reader.u32(off)?;
    let mut items = vec_for(size);
    for i in 0..size {
        let base = off + 4 + (i as usize) * 12;
        items.push(MapItem {
            item_type: reader.u16(base)?,
            size: reader.u32(base + 4)?,
            offset: reader.u32(base + 8)?,
        });
    }
    Ok(items)
}

pub fn find_map_item(map: &[MapItem], item_type: MapItemType) -> Option<&MapItem> {
    map.iter().find(|item| item.item_type == item_type as u16)
}
