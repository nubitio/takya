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
//! Opt-in telemetry appends `TKT1 | flags:u8 | sampling:u8 | batch:u8 | reserved:u8 |
//! max_queue:u16le | endpoint_len:u16le | endpoint_utf8` after that extension (the on-screen
//! header is emitted even when those checks are off). Older runtimes ignore the trailing bytes.
//!
//! Hidden-root and malware checks use flags2 bits 5–6. Extra settings append
//! `TKH1 | flags:u8 | threshold:u8 | reserved:u16 | list_sha256:[u8; 32] | url_len:u16le | url`.
//! A pin without `TKH1` leaves those checks off.
//!
//! The pin class keeps its canonical name after R8 and after the per-build synthetic rename of
//! the string decoder/vault, so `takya protect --integrity` can still find and patch it.

use takya_dex::{ClassData, ClassDef, CodeItem, DexFile, EncodedField, EncodedMethod, NO_INDEX};

use crate::error::{PassError, Result};

pub const PIN_CLASS: &str = "Lio/nubit/takya/runtime/TakyaIntegrityPin;";

const MAGIC: &[u8; 4] = b"TKI1";
const TELEMETRY_MAGIC: &[u8; 4] = b"TKT1";
const HIDING_MAGIC: &[u8; 4] = b"TKH1";
const LEGACY_LEN: usize = 38;
const EXT_HEADER: usize = 42;
const TELEMETRY_HEADER: usize = 12;
const HIDING_HEADER: usize = 42;
const MAX_ALLOWLIST_BYTES: usize = 1024;
const MAX_ENDPOINT_BYTES: usize = 512;
const MAX_MALWARE_URL_BYTES: usize = 512;
/// Default score that raises a hidden-root finding.
pub const DEFAULT_ROOT_HIDING_THRESHOLD: u8 = 40;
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
    /// Bit 5 of flags2. Default off.
    pub check_root_hiding: bool,
    /// Bit 6 of flags2. Default off.
    pub check_malware: bool,
    /// Extra accessibility packages pinned with the flags. Empty by default.
    pub accessibility_allowlist: Vec<String>,
    pub cert_sha256: Option<[u8; 32]>,
    /// Opt-in threat telemetry. Off unless the developer configures an endpoint they own.
    pub telemetry: TelemetryPin,
    /// Score threshold for `checkRootHiding`. Default 40.
    pub root_hiding_threshold: u8,
    /// SHA-256 of the pinned malware list. Zero when `check_malware` is off.
    pub malware_list_sha256: [u8; 32],
    /// Optional HTTPS URL of a host-provided malware list.
    pub malware_list_url: String,
    /// Packages that never raise a malware finding.
    pub malware_allowlist: Vec<String>,
}

/// Settings for self-hosted threat telemetry, pinned with the integrity blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelemetryPin {
    pub enabled: bool,
    pub include_device_model: bool,
    pub attest_signing_key: bool,
    /// Percent of events kept, 1–100. `0` is treated as 100 when encoding is skipped.
    pub sampling_percent: u8,
    pub batch_size: u8,
    pub max_queue: u16,
    pub endpoint: String,
}

impl Default for TelemetryPin {
    fn default() -> Self {
        Self {
            enabled: false,
            include_device_model: false,
            attest_signing_key: false,
            sampling_percent: 100,
            batch_size: 8,
            max_queue: 64,
            endpoint: String::new(),
        }
    }
}

impl TelemetryPin {
    fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(TELEMETRY_MAGIC);
        let flags = u8::from(self.enabled)
            | u8::from(self.include_device_model) << 1
            | u8::from(self.attest_signing_key) << 2;
        out.push(flags);
        out.push(self.sampling_percent.clamp(1, 100));
        out.push(self.batch_size.clamp(1, 32));
        out.push(0);
        out.extend_from_slice(&self.max_queue.clamp(8, 256).to_le_bytes());
        let bytes = self.endpoint.as_bytes();
        let len = u16::try_from(bytes.len().min(MAX_ENDPOINT_BYTES)).unwrap_or(u16::MAX);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&bytes[..usize::from(len)]);
    }

    fn decode(blob: &[u8]) -> Option<(Self, usize)> {
        if blob.len() < TELEMETRY_HEADER || &blob[..4] != TELEMETRY_MAGIC {
            return None;
        }
        let flags = blob[4];
        let sampling = blob[5];
        let batch = blob[6];
        let max_queue = u16::from_le_bytes([blob[8], blob[9]]);
        let endpoint_len = u16::from_le_bytes([blob[10], blob[11]]) as usize;
        if endpoint_len > MAX_ENDPOINT_BYTES || TELEMETRY_HEADER + endpoint_len > blob.len() {
            return None;
        }
        let endpoint =
            std::str::from_utf8(&blob[TELEMETRY_HEADER..TELEMETRY_HEADER + endpoint_len]).ok()?;
        Some((
            Self {
                enabled: flags & 1 != 0,
                include_device_model: flags & 2 != 0,
                attest_signing_key: flags & 4 != 0,
                sampling_percent: sampling.clamp(1, 100),
                batch_size: batch.clamp(1, 32),
                max_queue: max_queue.clamp(8, 256),
                endpoint: endpoint.to_owned(),
            },
            TELEMETRY_HEADER + endpoint_len,
        ))
    }
}

impl PinConfig {
    fn needs_extension(&self) -> bool {
        self.check_accessibility
            || self.check_screen_capture
            || self.check_app_clone
            || self.check_developer_options
            || self.check_vpn
            || self.check_root_hiding
            || self.check_malware
            || !self.accessibility_allowlist.is_empty()
            || self.telemetry.enabled
    }

    fn needs_hiding_ext(&self) -> bool {
        self.check_root_hiding || self.check_malware
    }

    fn encode_hiding_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(HIDING_MAGIC);
        let flags = u8::from(!self.malware_list_url.is_empty());
        out.push(flags);
        let threshold = if self.root_hiding_threshold == 0 {
            DEFAULT_ROOT_HIDING_THRESHOLD
        } else {
            self.root_hiding_threshold
        };
        out.push(threshold);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&self.malware_list_sha256);
        let bytes = self.malware_list_url.as_bytes();
        let len = u16::try_from(bytes.len().min(MAX_MALWARE_URL_BYTES)).unwrap_or(u16::MAX);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&bytes[..usize::from(len)]);
        let allow = self.malware_allowlist.join(",");
        let allow_bytes = allow.as_bytes();
        let allow_len =
            u16::try_from(allow_bytes.len().min(MAX_ALLOWLIST_BYTES)).unwrap_or(u16::MAX);
        out.extend_from_slice(&allow_len.to_le_bytes());
        out.extend_from_slice(&allow_bytes[..usize::from(allow_len)]);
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
            | u8::from(self.check_vpn) << 4
            | u8::from(self.check_root_hiding) << 5
            | u8::from(self.check_malware) << 6;
        out.push(flags2);
        out.push(0);
        let allow = self.accessibility_allowlist.join(",");
        let bytes = allow.as_bytes();
        let len = u16::try_from(bytes.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&bytes[..usize::from(len)]);
        if self.telemetry.enabled {
            self.telemetry.encode_into(&mut out);
        }
        if self.needs_hiding_ext() {
            self.encode_hiding_into(&mut out);
        }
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
        config.check_root_hiding = flags2 & 32 != 0;
        config.check_malware = flags2 & 64 != 0;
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
        let rest = blob.get(end..).unwrap_or(&[]);
        let rest = if rest.first() == Some(&0) && rest.len() == 1 {
            &[]
        } else {
            rest
        };
        let mut rest = rest;
        if rest.len() >= 4 && &rest[..4] == TELEMETRY_MAGIC {
            let (telemetry, consumed) = TelemetryPin::decode(rest)?;
            config.telemetry = telemetry;
            rest = rest.get(consumed..).unwrap_or(&[]);
        }
        if rest.first() == Some(&0) && rest.len() == 1 {
            rest = &[];
        }
        if rest.len() >= 4 && &rest[..4] == HIDING_MAGIC {
            decode_hiding(rest, &mut config)?;
        }
        Some(config)
    }
}

fn decode_hiding(blob: &[u8], config: &mut PinConfig) -> Option<()> {
    if blob.len() < HIDING_HEADER || &blob[..4] != HIDING_MAGIC {
        return None;
    }
    let threshold = blob[5];
    config.root_hiding_threshold = if threshold == 0 {
        DEFAULT_ROOT_HIDING_THRESHOLD
    } else {
        threshold
    };
    config.malware_list_sha256 = blob[8..40].try_into().ok()?;
    let url_len = u16::from_le_bytes([blob[40], blob[41]]) as usize;
    if url_len > MAX_MALWARE_URL_BYTES || HIDING_HEADER + url_len > blob.len() {
        return None;
    }
    if url_len > 0 {
        config.malware_list_url =
            std::str::from_utf8(&blob[HIDING_HEADER..HIDING_HEADER + url_len])
                .ok()?
                .to_owned();
    }
    let allow_at = HIDING_HEADER + url_len;
    if allow_at + 2 > blob.len() {
        return Some(());
    }
    let allow_len = u16::from_le_bytes([blob[allow_at], blob[allow_at + 1]]) as usize;
    if allow_len > MAX_ALLOWLIST_BYTES || allow_at + 2 + allow_len > blob.len() {
        return None;
    }
    if allow_len > 0 {
        let text = std::str::from_utf8(&blob[allow_at + 2..allow_at + 2 + allow_len]).ok()?;
        config.malware_allowlist = text
            .split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .map(ToOwned::to_owned)
            .collect();
    }
    Some(())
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
    fn encoding_pins_opt_in_telemetry_and_keeps_legacy_pins() {
        let mut pinned = config();
        pinned.telemetry = TelemetryPin {
            enabled: true,
            include_device_model: true,
            attest_signing_key: false,
            sampling_percent: 50,
            batch_size: 4,
            max_queue: 32,
            endpoint: "https://telemetry.example/v1/events".into(),
        };
        let blob = pinned.encode();
        assert!(blob.len() > LEGACY_LEN);
        assert_eq!(blob.len() % 2, 0);
        assert_eq!(PinConfig::decode(&blob), Some(pinned.clone()));

        let mut legacy = b"TKI1".to_vec();
        legacy.extend_from_slice(&[2, 0b1011]);
        legacy.extend_from_slice(&[0xab; 32]);
        let decoded = PinConfig::decode(&legacy).unwrap();
        assert!(!decoded.telemetry.enabled);
        assert!(decoded.telemetry.endpoint.is_empty());

        let mut screen = config();
        screen.check_vpn = true;
        let screen_blob = screen.encode();
        let screen_decoded = PinConfig::decode(&screen_blob).unwrap();
        assert!(screen_decoded.check_vpn);
        assert!(!screen_decoded.telemetry.enabled);
    }

    #[test]
    fn encoding_pins_root_hiding_and_malware_and_keeps_legacy_pins() {
        let mut pinned = config();
        pinned.check_root_hiding = true;
        pinned.check_malware = true;
        pinned.root_hiding_threshold = 40;
        pinned.malware_list_sha256 = [0xcd; 32];
        pinned.malware_list_url = "https://lists.example/malware.json".into();
        pinned.malware_allowlist = vec!["com.example.bank".into()];
        let blob = pinned.encode();
        assert!(blob.len() > LEGACY_LEN);
        assert_eq!(blob.len() % 2, 0);
        assert_eq!(blob[38] & 0b0110_0000, 0b0110_0000);
        let decoded = PinConfig::decode(&blob).unwrap();
        assert!(decoded.check_root_hiding && decoded.check_malware);
        assert_eq!(decoded.root_hiding_threshold, 40);
        assert_eq!(decoded.malware_list_sha256, [0xcd; 32]);
        assert_eq!(decoded.malware_list_url, pinned.malware_list_url);
        assert_eq!(decoded.malware_allowlist, pinned.malware_allowlist);

        let mut legacy = b"TKI1".to_vec();
        legacy.extend_from_slice(&[2, 0b1011]);
        legacy.extend_from_slice(&[0xab; 32]);
        let decoded = PinConfig::decode(&legacy).unwrap();
        assert!(!decoded.check_root_hiding && !decoded.check_malware);
        assert!(decoded.malware_list_url.is_empty());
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
