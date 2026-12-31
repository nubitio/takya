//! Pin the integrity settings inside the DEX, in `TakyaIntegrityPin.CONFIG`.
//!
//! The runtime reads the policy, the checks and the expected certificate from here and never from
//! the JSON asset, which anyone repackaging the app can rewrite without touching any code.
//!
//! Legacy blob (38 bytes): `TKI1 | policy:u8 | flags:u8 | cert_sha256:[u8; 32]`.
//! Overlay uses the next free bit of that flags byte (bit 7). Remaining on-screen checks live in
//! an optional extension: `flags2:u8 | reserved:u8 | allowlist_len:u16le | allowlist_utf8`, padded
//! to an even length. A 38-byte pin from 1.0.x still decodes; the new checks stay off.
//!
//! The pin class keeps its canonical name after R8 and after the per-build synthetic rename of
//! the string decoder/vault, so `takya protect --integrity` can still find and patch it.

use takya_dex::{ClassData, ClassDef, CodeItem, DexFile, EncodedField, EncodedMethod, NO_INDEX};

use crate::error::{PassError, Result};

pub const PIN_CLASS: &str = "Lio/nubit/takya/runtime/TakyaIntegrityPin;";

const MAGIC: &[u8; 4] = b"TKI1";
const LEGACY_LEN: usize = 38;
const EXT_HEADER: usize = 42;
const MAX_ALLOWLIST_BYTES: usize = 1024;
/// `const/16`, `new-array`, `fill-array-data`, `sput-object`, `return-void`; the payload follows.
const PAYLOAD_AT: usize = 10;

const ACC_PUBLIC: u32 = 0x0001;
const ACC_PRIVATE: u32 = 0x0002;
const ACC_STATIC: u32 = 0x0008;
const ACC_FINAL: u32 = 0x0010;
const ACC_CONSTRUCTOR: u32 = 0x1_0000;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PinConfig {
    /// `0` report only, `1` callback, `2` fail fast.
    pub policy: u8,
    pub check_signature: bool,
    pub check_dex: bool,
    pub check_debug: bool,
    pub enable_jni: bool,
    pub check_root: bool,
    pub check_hooking: bool,
    pub check_emulator: bool,
    /// Bit 7 of the original flags byte. Default off.
    pub check_overlay: bool,
    pub check_accessibility: bool,
    pub check_screen_capture: bool,
    pub check_app_clone: bool,
    pub check_developer_options: bool,
    pub check_vpn: bool,
    /// Extra accessibility packages pinned with the flags. Empty by default.
    pub accessibility_allowlist: Vec<String>,
    pub cert_sha256: Option<[u8; 32]>,
}

impl PinConfig {
    fn needs_extension(&self) -> bool {
        self.check_accessibility
            || self.check_screen_capture
            || self.check_app_clone
            || self.check_developer_options
            || self.check_vpn
            || !self.accessibility_allowlist.is_empty()
    }

    pub fn encode(&self) -> Vec<u8> {
        let flags = u8::from(self.check_signature)
            | u8::from(self.check_dex) << 1
            | u8::from(self.check_debug) << 2
            | u8::from(self.enable_jni) << 3
            | u8::from(self.check_root) << 4
            | u8::from(self.check_hooking) << 5
            | u8::from(self.check_emulator) << 6
            | u8::from(self.check_overlay) << 7;
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&[self.policy, flags]);
        out.extend_from_slice(&self.cert_sha256.unwrap_or_default());
        if !self.needs_extension() {
            return out;
        }
        let flags2 = u8::from(self.check_accessibility)
            | u8::from(self.check_screen_capture) << 1
            | u8::from(self.check_app_clone) << 2
            | u8::from(self.check_developer_options) << 3
            | u8::from(self.check_vpn) << 4;
        out.push(flags2);
        out.push(0);
        let allow = self.accessibility_allowlist.join(",");
        let bytes = allow.as_bytes();
        let len = u16::try_from(bytes.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&bytes[..usize::from(len)]);
        if out.len() % 2 == 1 {
            out.push(0);
        }
        out
    }

    pub fn decode(blob: &[u8]) -> Option<Self> {
        if blob.len() < LEGACY_LEN || &blob[..4] != MAGIC || blob[4] > 2 {
            return None;
        }
        let flags = blob[5];
        let cert: [u8; 32] = blob[6..LEGACY_LEN].try_into().ok()?;
        let mut config = Self {
            policy: blob[4],
            check_signature: flags & 1 != 0,
            check_dex: flags & 2 != 0,
            check_debug: flags & 4 != 0,
            enable_jni: flags & 8 != 0,
            check_root: flags & 16 != 0,
            check_hooking: flags & 32 != 0,
            check_emulator: flags & 64 != 0,
            check_overlay: flags & 128 != 0,
            cert_sha256: (cert != [0u8; 32]).then_some(cert),
            ..Self::default()
        };
        if blob.len() == LEGACY_LEN {
            return Some(config);
        }
        if blob.len() < EXT_HEADER || blob.len() % 2 == 1 {
            return None;
        }
        let flags2 = blob[38];
        config.check_accessibility = flags2 & 1 != 0;
        config.check_screen_capture = flags2 & 2 != 0;
        config.check_app_clone = flags2 & 4 != 0;
        config.check_developer_options = flags2 & 8 != 0;
        config.check_vpn = flags2 & 16 != 0;
        let allow_len = u16::from_le_bytes([blob[40], blob[41]]) as usize;
        if allow_len > MAX_ALLOWLIST_BYTES || EXT_HEADER - 2 + 2 + allow_len > blob.len() {
            return None;
        }
        let start = EXT_HEADER;
        let end = start + allow_len;
        if end > blob.len() {
            return None;
        }
        if allow_len > 0 {
            let text = std::str::from_utf8(&blob[start..end]).ok()?;
            config.accessibility_allowlist = text
                .split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(ToOwned::to_owned)
                .collect();
        }
        Some(config)
    }
}

/// Write `config` into the pin class of `dex`, creating the class if it is not there.
pub fn install_pin(dex: &mut DexFile, config: &PinConfig) -> Result<()> {
    let class_idx = dex.intern_type(PIN_CLASS);
    let object_idx = dex.intern_type("Ljava/lang/Object;");
    let init_idx = dex.intern_method(PIN_CLASS, "<init>", "V", &[]);
    let clinit_idx = dex.intern_method(PIN_CLASS, "<clinit>", "V", &[]);
    let object_init = dex.intern_method("Ljava/lang/Object;", "<init>", "V", &[]);
    let field = dex.intern_field(PIN_CLASS, "CONFIG", "[B");
    let array_type = dex.intern_type("[B");
    let (Ok(object_init), Ok(field), Ok(array_type)) = (
        u16::try_from(object_init),
        u16::try_from(field),
        u16::try_from(array_type),
    ) else {
        return Err(PassError::Message(
            "DEX id overflow while injecting TakyaIntegrityPin".into(),
        ));
    };

    let blob = config.encode();
    let len = u16::try_from(blob.len()).map_err(|_| {
        PassError::Message("TakyaIntegrityPin.CONFIG blob exceeds const/16 range".into())
    })?;
    let mut insns = vec![
        0x0013,
        len,
        0x0023,
        array_type,
        0x0026,
        (PAYLOAD_AT - 4) as u16,
        0x0000,
        0x0069,
        field,
        0x000e,
        0x0300,
        1,
        len,
        0,
    ];
    insns.extend(blob.chunks(2).map(|pair| {
        let hi = pair.get(1).copied().unwrap_or(0);
        u16::from_le_bytes([pair[0], hi])
    }));

    let code = |registers_size, ins_size, outs_size, insns| CodeItem {
        registers_size,
        ins_size,
        outs_size,
        debug_info: None,
        insns,
        tries: vec![],
        handlers: vec![],
    };
    let class_data = ClassData {
        static_fields: vec![EncodedField {
            field_idx: u32::from(field),
            access_flags: ACC_PUBLIC | ACC_STATIC,
        }],
        instance_fields: vec![],
        direct_methods: vec![
            EncodedMethod {
                method_idx: clinit_idx,
                access_flags: ACC_STATIC | ACC_CONSTRUCTOR,
                code: Some(code(1, 0, 0, insns)),
            },
            EncodedMethod {
                method_idx: init_idx,
                access_flags: ACC_PRIVATE | ACC_CONSTRUCTOR,
                code: Some(code(1, 1, 1, vec![0x1070, object_init, 0x0000, 0x000e])),
            },
        ],
        virtual_methods: vec![],
    };

    if let Some(existing) = dex.class_by_descriptor(PIN_CLASS) {
        let class = &mut dex.classes[existing];
        class.access_flags = ACC_PUBLIC | ACC_FINAL;
        class.superclass_idx = object_idx;
        class.class_data = Some(class_data);
        class.static_values = None;
        return Ok(());
    }
    dex.classes.push(ClassDef {
        class_idx,
        access_flags: ACC_PUBLIC | ACC_FINAL,
        superclass_idx: object_idx,
        interfaces: vec![],
        source_file_idx: NO_INDEX,
        annotations: None,
        class_data: Some(class_data),
        static_values: None,
    });
    Ok(())
}

/// The settings pinned in `dex`; `None` for a missing class or a class not yet pinned.
pub fn read_pin(dex: &DexFile) -> Option<PinConfig> {
    let class = &dex.classes[dex.class_by_descriptor(PIN_CLASS)?];
    class
        .class_data
        .as_ref()?
        .direct_methods
        .iter()
        .filter_map(|method| method.code.as_ref())
        .find_map(|code| {
            let payload = code.insns.get(PAYLOAD_AT..)?;
            if payload.first().copied()? != 0x0300 || payload.get(1).copied()? != 1 {
                return None;
            }
            let size = usize::from(*payload.get(2)?) | (usize::from(*payload.get(3)?) << 16);
            if size < LEGACY_LEN {
                return None;
            }
            let units = size.div_ceil(2);
            let raw: Vec<u8> = payload
                .get(4..4 + units)?
                .iter()
                .flat_map(|unit| unit.to_le_bytes())
                .collect();
            PinConfig::decode(raw.get(..size)?)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use takya_dex::{build_stage1_ir, parse_container, verify_container, write_container};

    fn config() -> PinConfig {
        PinConfig {
            policy: 2,
            check_signature: true,
            check_dex: true,
            check_debug: false,
            enable_jni: true,
            check_root: false,
            check_hooking: false,
            check_emulator: false,
            cert_sha256: Some([0xab; 32]),
            ..PinConfig::default()
        }
    }

    #[test]
    fn encoding_matches_the_java_decoder_vector() {
        // Same bytes as TakyaIntegrityConfigCheck.java.
        let mut expected = b"TKI1".to_vec();
        expected.extend_from_slice(&[2, 0b1011]);
        expected.extend_from_slice(&[0xab; 32]);
        assert_eq!(config().encode(), expected);
        assert_eq!(PinConfig::decode(&expected), Some(config()));
        // Bits 4–6 stay clear on the historical vector so older pins remain valid.
        assert_eq!(expected[5] & 0b0111_0000, 0);
        assert_eq!(expected.len(), LEGACY_LEN);
    }

    #[test]
    fn encoding_pins_opt_in_environment_checks() {
        let mut pinned = config();
        pinned.check_root = true;
        pinned.check_hooking = true;
        pinned.check_emulator = true;
        let blob = pinned.encode();
        assert_eq!(blob[5], 0b0111_1011);
        assert_eq!(blob.len(), LEGACY_LEN);
        assert_eq!(PinConfig::decode(&blob), Some(pinned));
        // A pre-extension pin (only bits 0–3) decodes the new checks as off.
        let mut legacy = b"TKI1".to_vec();
        legacy.extend_from_slice(&[2, 0b1011]);
        legacy.extend_from_slice(&[0xab; 32]);
        let decoded = PinConfig::decode(&legacy).unwrap();
        assert!(!decoded.check_root && !decoded.check_hooking && !decoded.check_emulator);
        assert!(!decoded.check_overlay && !decoded.check_accessibility);
        assert!(decoded.check_signature && decoded.check_dex && decoded.enable_jni);
    }

    #[test]
    fn encoding_pins_on_screen_checks_and_allowlist() {
        let mut pinned = config();
        pinned.check_overlay = true;
        pinned.check_accessibility = true;
        pinned.check_screen_capture = true;
        pinned.check_app_clone = true;
        pinned.check_developer_options = true;
        pinned.check_vpn = true;
        pinned.accessibility_allowlist = vec!["com.example.reader".into()];
        let blob = pinned.encode();
        assert_eq!(blob[5] & 0b1000_0000, 0b1000_0000);
        assert!(blob.len() > LEGACY_LEN);
        assert_eq!(blob.len() % 2, 0);
        assert_eq!(PinConfig::decode(&blob), Some(pinned.clone()));

        let mut overlay_only = config();
        overlay_only.check_overlay = true;
        let overlay_blob = overlay_only.encode();
        assert_eq!(overlay_blob.len(), LEGACY_LEN);
        assert_eq!(overlay_blob[5] & 0b1000_0000, 0b1000_0000);
        assert_eq!(PinConfig::decode(&overlay_blob), Some(overlay_only));
    }

    #[test]
    fn pin_survives_a_dex_roundtrip_and_can_be_replaced() {
        let mut dex = build_stage1_ir();
        assert_eq!(read_pin(&dex), None);
        install_pin(&mut dex, &config()).unwrap();
        let other = PinConfig {
            policy: 0,
            cert_sha256: None,
            check_overlay: true,
            check_vpn: true,
            accessibility_allowlist: vec!["com.android.talkback".into()],
            ..config()
        };
        for expected in [config(), other] {
            install_pin(&mut dex, &expected).unwrap();
            let written = write_container(std::slice::from_ref(&dex)).unwrap();
            verify_container(&written).unwrap();
            dex = parse_container(&written).unwrap().remove(0);
            assert_eq!(read_pin(&dex), Some(expected));
        }
    }
}
