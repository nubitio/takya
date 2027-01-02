//! Deterministic in-memory DEX used by unit and integration tests.

use crate::Result;
use crate::encoded::{
    AnnotationItem, AnnotationsDirectory, DebugInfo, DebugOp, EncodedAnnotation, EncodedValue,
};
use crate::ir::{
    ACC_NATIVE, CatchHandler, ClassData, ClassDef, CodeItem, DexFile, EncodedField, EncodedMethod,
    FieldId, MethodId, ProtoId, TryItem,
};
use crate::mutf8::DexString;
use crate::reader::{DexVersion, Header};
use crate::write::write_dex;

const ACC_PUBLIC: u32 = 0x0001;
const ACC_STATIC: u32 = 0x0008;

/// Build a realistic multi-class DEX covering const-string, try/catch, native methods,
/// annotations, static values, packed-switch payload and debug info.
pub fn build_stage1_dex() -> Result<Vec<u8>> {
    write_dex(&build_stage1_ir())
}

pub fn build_stage1_ir() -> DexFile {
    let strings_raw = [
        "",
        "Stage1.java",
        "<init>",
        "Ltakya/fixtures/Helper;",
        "Ltakya/fixtures/Marker;",
        "Ltakya/fixtures/Stage1;",
        "Ljava/lang/Object;",
        "Ljava/lang/RuntimeException;",
        "Ljava/lang/String;",
        "Lkotlin/Metadata;",
        "V",
        "Z",
        "I",
        "II",
        "LI",
        "hello-takya",
        "boom",
        "greet",
        "nativeHook",
        "choose",
        "counter",
        "GREETING",
        "value",
        "kotlin-like",
        "d1",
        "k",
    ];
    let strings: Vec<DexString> = strings_raw
        .iter()
        .map(|s| DexString::from_utf8(s))
        .collect();
    let s = |name: &str| -> u32 {
        strings_raw
            .iter()
            .position(|x| *x == name)
            .unwrap_or_else(|| panic!("missing string {name}")) as u32
    };

    // type_ids must be sorted by descriptor string index AFTER canonicalization.
    // We store unsorted; writer sorts.
    let type_desc = [
        s("Ltakya/fixtures/Helper;"),
        s("Ltakya/fixtures/Marker;"),
        s("Ltakya/fixtures/Stage1;"),
        s("Ljava/lang/Object;"),
        s("Ljava/lang/RuntimeException;"),
        s("Ljava/lang/String;"),
        s("Lkotlin/Metadata;"),
        s("V"),
        s("I"),
    ];
    let t = |desc: &str| -> u32 {
        let idx = s(desc);
        type_desc.iter().position(|&d| d == idx).unwrap() as u32
    };

    let proto_init = 0u16;
    let proto_greet = 1u16;
    let proto_choose = 2u16;
    let protos = vec![
        ProtoId {
            shorty_idx: s("V"),
            return_type_idx: t("V"),
            parameters: vec![],
        },
        ProtoId {
            shorty_idx: s("LI"),
            return_type_idx: t("Ljava/lang/String;"),
            parameters: vec![t("I") as u16],
        },
        ProtoId {
            shorty_idx: s("II"),
            return_type_idx: t("I"),
            parameters: vec![t("I") as u16],
        },
    ];

    let fields = vec![
        FieldId {
            class_idx: t("Ltakya/fixtures/Stage1;") as u16,
            type_idx: t("I") as u16,
            name_idx: s("counter"),
        },
        FieldId {
            class_idx: t("Ltakya/fixtures/Stage1;") as u16,
            type_idx: t("Ljava/lang/String;") as u16,
            name_idx: s("GREETING"),
        },
    ];

    let methods = vec![
        MethodId {
            class_idx: t("Ljava/lang/Object;") as u16,
            proto_idx: proto_init,
            name_idx: s("<init>"),
        },
        MethodId {
            class_idx: t("Ltakya/fixtures/Helper;") as u16,
            proto_idx: proto_init,
            name_idx: s("<init>"),
        },
        MethodId {
            class_idx: t("Ltakya/fixtures/Stage1;") as u16,
            proto_idx: proto_init,
            name_idx: s("<init>"),
        },
        MethodId {
            class_idx: t("Ltakya/fixtures/Stage1;") as u16,
            proto_idx: proto_greet,
            name_idx: s("greet"),
        },
        MethodId {
            class_idx: t("Ltakya/fixtures/Stage1;") as u16,
            proto_idx: proto_init,
            name_idx: s("nativeHook"),
        },
        MethodId {
            class_idx: t("Ltakya/fixtures/Stage1;") as u16,
            proto_idx: proto_choose,
            name_idx: s("choose"),
        },
    ];

    let object_init = CodeItem {
        registers_size: 1,
        ins_size: 1,
        outs_size: 1,
        debug_info: Some(DebugInfo {
            line_start: 1,
            parameter_names: vec![],
            ops: vec![DebugOp::SetPrologueEnd, DebugOp::EndSequence],
        }),
        // invoke-direct {v0}, Object.<init>; return-void
        insns: vec![0x1070, 0x0000, 0x0000, 0x000e],
        tries: vec![],
        handlers: vec![],
    };

    let greet_code = CodeItem {
        registers_size: 3,
        ins_size: 2,
        outs_size: 0,
        debug_info: Some(DebugInfo {
            line_start: 10,
            parameter_names: vec![Some(s("k"))],
            ops: vec![DebugOp::AdvanceLine(1), DebugOp::EndSequence],
        }),
        // const-string v0, "hello-takya"
        // const-string v1, "boom"
        // return-object v0
        // handler: const-string v0, "hello-takya"; return-object v0
        insns: vec![
            0x001a,
            s("hello-takya") as u16,
            0x011a,
            s("boom") as u16,
            0x0011,
            0x001a,
            s("hello-takya") as u16,
            0x0011,
        ],
        tries: vec![TryItem {
            start_addr: 0,
            insn_count: 5,
            handler_idx: 0,
        }],
        handlers: vec![CatchHandler {
            typed: vec![(t("Ljava/lang/RuntimeException;"), 5)],
            catch_all: None,
        }],
    };

    let choose_code = CodeItem {
        registers_size: 2,
        ins_size: 1,
        outs_size: 0,
        debug_info: None,
        // packed-switch v1, +5
        // const/4 v0, #1
        // return v0
        // packed-switch payload at pc 5
        insns: vec![
            0x012b, 0x0005, 0x0000, 0x1012, 0x000f, 0x0100, 0x0001, 0x0001, 0x0000, 0x0003, 0x0000,
        ],
        tries: vec![],
        handlers: vec![],
    };

    let helper = ClassDef {
        class_idx: t("Ltakya/fixtures/Helper;"),
        access_flags: ACC_PUBLIC,
        superclass_idx: t("Ljava/lang/Object;"),
        interfaces: vec![],
        source_file_idx: s("Stage1.java"),
        annotations: None,
        class_data: Some(ClassData {
            static_fields: vec![],
            instance_fields: vec![],
            direct_methods: vec![EncodedMethod {
                method_idx: 1,
                access_flags: ACC_PUBLIC,
                code: Some(object_init.clone()),
            }],
            virtual_methods: vec![],
        }),
        static_values: None,
    };

    let stage1 = ClassDef {
        class_idx: t("Ltakya/fixtures/Stage1;"),
        access_flags: ACC_PUBLIC,
        superclass_idx: t("Ljava/lang/Object;"),
        interfaces: vec![],
        source_file_idx: s("Stage1.java"),
        annotations: Some(AnnotationsDirectory {
            class_annotations: vec![
                AnnotationItem {
                    visibility: 1,
                    annotation: EncodedAnnotation {
                        type_idx: t("Ltakya/fixtures/Marker;"),
                        elements: vec![(s("value"), EncodedValue::String(s("kotlin-like")))],
                    },
                },
                AnnotationItem {
                    visibility: 0,
                    annotation: EncodedAnnotation {
                        type_idx: t("Lkotlin/Metadata;"),
                        elements: vec![(s("d1"), EncodedValue::String(s("kotlin-like")))],
                    },
                },
            ],
            fields: vec![],
            methods: vec![],
            parameters: vec![],
        }),
        class_data: Some(ClassData {
            static_fields: vec![EncodedField {
                field_idx: 1,
                access_flags: ACC_PUBLIC | ACC_STATIC,
            }],
            instance_fields: vec![EncodedField {
                field_idx: 0,
                access_flags: ACC_PUBLIC,
            }],
            direct_methods: vec![
                EncodedMethod {
                    method_idx: 2,
                    access_flags: ACC_PUBLIC,
                    code: Some(object_init),
                },
                EncodedMethod {
                    method_idx: 5,
                    access_flags: ACC_PUBLIC | ACC_STATIC,
                    code: Some(choose_code),
                },
            ],
            virtual_methods: vec![
                EncodedMethod {
                    method_idx: 3,
                    access_flags: ACC_PUBLIC,
                    code: Some(greet_code),
                },
                EncodedMethod {
                    method_idx: 4,
                    access_flags: ACC_PUBLIC | ACC_NATIVE,
                    code: None,
                },
            ],
        }),
        static_values: Some(vec![EncodedValue::String(s("hello-takya"))]),
    };

    DexFile {
        version: DexVersion::V035,
        header: Header {
            magic: *b"dex\n035\0",
            checksum: 0,
            signature: [0; 20],
            file_size: 0,
            header_size: 0x70,
            endian_tag: 0x1234_5678,
            link_size: 0,
            link_off: 0,
            map_off: 0,
            string_ids_size: strings.len() as u32,
            string_ids_off: 0,
            type_ids_size: type_desc.len() as u32,
            type_ids_off: 0,
            proto_ids_size: 3,
            proto_ids_off: 0,
            field_ids_size: 2,
            field_ids_off: 0,
            method_ids_size: methods.len() as u32,
            method_ids_off: 0,
            class_defs_size: 2,
            class_defs_off: 0,
            data_size: 0,
            data_off: 0,
            container_size: None,
            header_offset: None,
        },
        strings,
        types: type_desc.to_vec(),
        protos,
        fields,
        methods,
        classes: vec![helper, stage1],
        call_sites: vec![],
        method_handles: vec![],
        map: vec![],
        link_data: vec![],
        hiddenapi: None,
    }
}

/// Add a public final class with `public static void name(int)` methods that only return: a
/// stand-in for a runtime class that a pass looks for or calls. Give the names in ascending
/// order.
pub fn add_static_int_stubs(dex: &mut DexFile, class_desc: &str, names: &[&str]) {
    let class_idx = dex.intern_type(class_desc);
    let superclass_idx = dex.intern_type("Ljava/lang/Object;");
    let direct_methods = names
        .iter()
        .map(|name| EncodedMethod {
            method_idx: dex.intern_method(class_desc, name, "V", &["I"]),
            access_flags: ACC_PUBLIC | ACC_STATIC,
            code: Some(CodeItem {
                registers_size: 1,
                ins_size: 1,
                outs_size: 0,
                debug_info: None,
                insns: vec![0x000e],
                tries: vec![],
                handlers: vec![],
            }),
        })
        .collect();
    dex.classes.push(ClassDef {
        class_idx,
        access_flags: ACC_PUBLIC | 0x0010,
        superclass_idx,
        interfaces: vec![],
        source_file_idx: crate::reader::NO_INDEX,
        annotations: None,
        class_data: Some(ClassData {
            static_fields: vec![],
            instance_fields: vec![],
            direct_methods,
            virtual_methods: vec![],
        }),
        static_values: None,
    });
}
