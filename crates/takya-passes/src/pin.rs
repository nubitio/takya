//! Pin the integrity settings inside the DEX, in `TakyaIntegrityPin.CONFIG`.
//!
//! The runtime reads the policy, the checks and the expected certificate from here and never from
//! the JSON asset, which anyone repackaging the app can rewrite without touching any code.
//!
//! Blob (38 bytes): `TKI1 | policy:u8 | flags:u8 | cert_sha256:[u8; 32]`.
//!
//! The pin class keeps its canonical name after R8 and after the per-build synthetic rename of
//! the string decoder/vault, so `takya protect --integrity` can still find and patch it.

use takya_dex::{ClassData, ClassDef, CodeItem, DexFile, EncodedField, EncodedMethod, NO_INDEX};

use crate::error::{PassError, Result};

pub const PIN_CLASS: &str = "Lio/nubit/takya/runtime/TakyaIntegrityPin;";

const MAGIC: &[u8; 4] = b"TKI1";
const LEN: usize = 38;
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
    pub cert_sha256: Option<[u8; 32]>,
}

impl PinConfig {
    pub fn encode(&self) -> Vec<u8> {
        let flags = u8::from(self.check_signature)
            | u8::from(self.check_dex) << 1
            | u8::from(self.check_debug) << 2
            | u8::from(self.enable_jni) << 3;
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&[self.policy, flags]);
        out.extend_from_slice(&self.cert_sha256.unwrap_or_default());
        out
    }

    pub fn decode(blob: &[u8]) -> Option<Self> {
        if blob.len() != LEN || &blob[..4] != MAGIC || blob[4] > 2 {
            return None;
        }
        let flags = blob[5];
        let cert: [u8; 32] = blob[6..].try_into().ok()?;
        Some(Self {
            policy: blob[4],
            check_signature: flags & 1 != 0,
            check_dex: flags & 2 != 0,
            check_debug: flags & 4 != 0,
            enable_jni: flags & 8 != 0,
            cert_sha256: (cert != [0u8; 32]).then_some(cert),
        })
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
    let mut insns = vec![
        0x0013,
        LEN as u16,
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
        LEN as u16,
        0,
    ];
    insns.extend(
        blob.chunks(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]])),
    );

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
            if payload.get(..4)? != [0x0300, 1, LEN as u16, 0] {
                return None;
            }
            let blob: Vec<u8> = payload
                .get(4..4 + LEN / 2)?
                .iter()
                .flat_map(|unit| unit.to_le_bytes())
                .collect();
            PinConfig::decode(&blob)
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
            cert_sha256: Some([0xab; 32]),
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
    }

    #[test]
    fn pin_survives_a_dex_roundtrip_and_can_be_replaced() {
        let mut dex = build_stage1_ir();
        assert_eq!(read_pin(&dex), None);
        install_pin(&mut dex, &config()).unwrap();
        let other = PinConfig {
            policy: 0,
            cert_sha256: None,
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
