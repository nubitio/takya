//! Synthetic APK/AAB fixtures used by unit tests (no Android SDK required).

use zip::CompressionMethod;

use crate::arsc::{FixtureEntry, build_fixture_arsc};
use crate::error::Result;
use crate::proto::{
    Entry, EntryId, FileReference, Item, Package, PackageId, ResourceTable, Type, TypeId, Value,
    XmlAttribute, XmlElement, XmlNode, encode_resource_table, encode_xml_node, file_reference,
    item, value, xml_node,
};
use crate::ziprw::{ZipContents, ZipEntry, write_zip};

/// Build a proto manifest that references `@string/app_name` and `@mipmap/ic_launcher`.
pub fn proto_manifest() -> Result<Vec<u8>> {
    let node = XmlNode {
        node: Some(xml_node::Node::Element(XmlElement {
            namespace_declaration: Vec::new(),
            namespace_uri: String::new(),
            name: "manifest".into(),
            attribute: Vec::new(),
            child: vec![XmlNode {
                node: Some(xml_node::Node::Element(XmlElement {
                    namespace_declaration: Vec::new(),
                    namespace_uri: String::new(),
                    name: "application".into(),
                    attribute: vec![
                        XmlAttribute {
                            namespace_uri: "http://schemas.android.com/apk/res/android".into(),
                            name: "label".into(),
                            value: "@string/app_name".into(),
                            source: None,
                            resource_id: 0x0101_0001,
                            compiled_item: Some(Item {
                                value: Some(item::Value::Ref(crate::proto::Reference {
                                    r#type: 0,
                                    id: 0x7f01_0000,
                                    name: "@string/app_name".into(),
                                    private: false,
                                    is_dynamic: None,
                                    type_flags: 0,
                                    allow_raw: false,
                                })),
                                flag_status: 0,
                                flag_negated: false,
                                flag_name: String::new(),
                            }),
                        },
                        XmlAttribute {
                            namespace_uri: "http://schemas.android.com/apk/res/android".into(),
                            name: "icon".into(),
                            value: "@mipmap/ic_launcher".into(),
                            source: None,
                            resource_id: 0x0101_0002,
                            compiled_item: Some(Item {
                                value: Some(item::Value::Ref(crate::proto::Reference {
                                    r#type: 0,
                                    id: 0x7f02_0000,
                                    name: "@mipmap/ic_launcher".into(),
                                    private: false,
                                    is_dynamic: None,
                                    type_flags: 0,
                                    allow_raw: false,
                                })),
                                flag_status: 0,
                                flag_negated: false,
                                flag_name: String::new(),
                            }),
                        },
                    ],
                    child: Vec::new(),
                })),
                source: None,
            }],
        })),
        source: None,
    };
    encode_xml_node(&node)
}

/// Build a small `resources.pb` plus matching files.
pub fn fixture_resource_table(short_paths: bool) -> ResourceTable {
    let secret_path = if short_paths {
        "res/a.xml"
    } else {
        "res/drawable/secret_badge.xml"
    };
    let nine_path = if short_paths {
        "res/b.9.png"
    } else {
        "res/drawable/panel_bg.9.png"
    };
    ResourceTable {
        source_pool: None,
        package: vec![Package {
            package_id: Some(PackageId { id: 0x7f }),
            package_name: "io.nubit.takya.fixture".into(),
            r#type: vec![
                Type {
                    type_id: Some(TypeId { id: 1 }),
                    name: "string".into(),
                    entry: vec![
                        string_entry(0, "app_name"),
                        string_entry(1, "internal_secret_label"),
                        string_entry(2, "google_app_id"),
                    ],
                },
                Type {
                    type_id: Some(TypeId { id: 2 }),
                    name: "mipmap".into(),
                    entry: vec![file_entry(0, "ic_launcher", "res/mipmap/ic_launcher.png")],
                },
                Type {
                    type_id: Some(TypeId { id: 3 }),
                    name: "drawable".into(),
                    entry: vec![
                        file_entry(0, "secret_badge", secret_path),
                        file_entry(1, "panel_bg", nine_path),
                    ],
                },
            ],
        }],
        overlayable: Vec::new(),
        tool_fingerprint: Vec::new(),
        dynamic_ref_table: Vec::new(),
    }
}

fn string_entry(id: u32, name: &str) -> Entry {
    Entry {
        entry_id: Some(EntryId { id }),
        name: name.into(),
        visibility: None,
        allow_new: None,
        overlayable_item: None,
        config_value: vec![crate::proto::ConfigValue {
            config: None,
            value: Some(Value {
                source: None,
                comment: String::new(),
                weak: false,
                value: Some(value::Value::Item(Item {
                    value: Some(item::Value::Str(crate::proto::StringValue {
                        value: name.into(),
                    })),
                    flag_status: 0,
                    flag_negated: false,
                    flag_name: String::new(),
                })),
            }),
        }],
        staged_id: None,
        flag_disabled_config_value: Vec::new(),
    }
}

fn file_entry(id: u32, name: &str, path: &str) -> Entry {
    Entry {
        entry_id: Some(EntryId { id }),
        name: name.into(),
        visibility: None,
        allow_new: None,
        overlayable_item: None,
        config_value: vec![crate::proto::ConfigValue {
            config: None,
            value: Some(Value {
                source: None,
                comment: String::new(),
                weak: false,
                value: Some(value::Value::Item(Item {
                    value: Some(item::Value::File(FileReference {
                        path: path.into(),
                        r#type: file_reference::Type::ProtoXml as i32,
                    })),
                    flag_status: 0,
                    flag_negated: false,
                    flag_name: String::new(),
                })),
            }),
        }],
        staged_id: None,
        flag_disabled_config_value: Vec::new(),
    }
}

/// Build a synthetic AAB ZIP.
pub fn build_fixture_aab(short_paths: bool) -> Result<Vec<u8>> {
    let table = fixture_resource_table(short_paths);
    let pb = encode_resource_table(&table)?;
    let manifest = proto_manifest()?;
    let secret = table.package[0].r#type[2].entry[0].config_value[0]
        .value
        .as_ref()
        .and_then(|v| match &v.value {
            Some(value::Value::Item(item)) => match &item.value {
                Some(item::Value::File(file)) => Some(file.path.clone()),
                _ => None,
            },
            _ => None,
        })
        .unwrap();
    let nine = table.package[0].r#type[2].entry[1].config_value[0]
        .value
        .as_ref()
        .and_then(|v| match &v.value {
            Some(value::Value::Item(item)) => match &item.value {
                Some(item::Value::File(file)) => Some(file.path.clone()),
                _ => None,
            },
            _ => None,
        })
        .unwrap();
    let zip = ZipContents {
        entries: vec![
            stored("BundleConfig.pb", b"bundle-config"),
            deflated("base/manifest/AndroidManifest.xml", &manifest),
            deflated("base/resources.pb", &pb),
            deflated(&format!("base/{secret}"), b"<shape/>"),
            deflated(&format!("base/{nine}"), b"nine-patch"),
            deflated("base/res/mipmap/ic_launcher.png", b"png-bytes"),
        ],
    };
    write_zip(&zip)
}

/// Build a synthetic APK ZIP with a fixture ARSC table.
pub fn build_fixture_apk(short_paths: bool) -> Result<Vec<u8>> {
    let secret = if short_paths {
        "res/a.xml"
    } else {
        "res/drawable/secret_badge.xml"
    };
    let nine = if short_paths {
        "res/b.9.png"
    } else {
        "res/drawable/panel_bg.9.png"
    };
    let arsc = build_fixture_arsc(
        "io.nubit.takya.fixture",
        &[
            FixtureEntry {
                type_name: "string".into(),
                name: "app_name".into(),
                path: None,
                string_value: Some("Takya".into()),
            },
            FixtureEntry {
                type_name: "string".into(),
                name: "internal_secret_label".into(),
                path: None,
                string_value: Some("secret".into()),
            },
            FixtureEntry {
                type_name: "string".into(),
                name: "google_app_id".into(),
                path: None,
                string_value: Some("1:2:android:3".into()),
            },
            FixtureEntry {
                type_name: "mipmap".into(),
                name: "ic_launcher".into(),
                path: Some("res/mipmap/ic_launcher.png".into()),
                string_value: None,
            },
            FixtureEntry {
                type_name: "drawable".into(),
                name: "secret_badge".into(),
                path: Some(secret.into()),
                string_value: None,
            },
            FixtureEntry {
                type_name: "drawable".into(),
                name: "panel_bg".into(),
                path: Some(nine.into()),
                string_value: None,
            },
        ],
    )?;
    let manifest = binary_manifest_stub();
    let zip = ZipContents {
        entries: vec![
            stored("AndroidManifest.xml", &manifest),
            stored("resources.arsc", &arsc),
            deflated(secret, b"<shape/>"),
            deflated(nine, b"nine-patch"),
            deflated("res/mipmap/ic_launcher.png", b"png-bytes"),
        ],
    };
    write_zip(&zip)
}

/// Minimal binary XML whose string pool contains manifest resource refs.
pub fn binary_manifest_stub() -> Vec<u8> {
    // A complete AXML writer is unnecessary for keep tests: encode a tiny
    // document with a UTF-8 string pool and one start-element holding
    // TYPE_STRING attributes `@string/app_name` and `@mipmap/ic_launcher`.
    let strings = [
        "manifest",
        "application",
        "label",
        "icon",
        "@string/app_name",
        "@mipmap/ic_launcher",
        "http://schemas.android.com/apk/res/android",
    ];
    let pool = crate::arsc::write_string_pool(
        &strings.iter().map(|s| (*s).to_string()).collect::<Vec<_>>(),
        true,
    )
    .expect("pool");

    let mut start = Vec::new();
    // chunk header filled later
    start.extend_from_slice(&0x0102u16.to_le_bytes());
    start.extend_from_slice(&16u16.to_le_bytes());
    start.extend_from_slice(&0u32.to_le_bytes());
    start.extend_from_slice(&1u32.to_le_bytes()); // line
    start.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // comment
    // attrExt
    start.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // ns
    start.extend_from_slice(&1u32.to_le_bytes()); // name = application
    start.extend_from_slice(&20u16.to_le_bytes()); // attributeStart
    start.extend_from_slice(&20u16.to_le_bytes()); // attributeSize
    start.extend_from_slice(&2u16.to_le_bytes()); // attributeCount
    start.extend_from_slice(&0u16.to_le_bytes());
    start.extend_from_slice(&0u16.to_le_bytes());
    start.extend_from_slice(&0u16.to_le_bytes());
    // attr label
    write_attr(&mut start, 6, 2, 4);
    write_attr(&mut start, 6, 3, 5);
    let size = start.len() as u32;
    start[4..8].copy_from_slice(&size.to_le_bytes());

    let mut xml = Vec::new();
    xml.extend_from_slice(&0x0003u16.to_le_bytes());
    xml.extend_from_slice(&8u16.to_le_bytes());
    xml.extend_from_slice(&0u32.to_le_bytes());
    xml.extend_from_slice(&pool);
    xml.extend_from_slice(&start);
    let total = xml.len() as u32;
    xml[4..8].copy_from_slice(&total.to_le_bytes());
    xml
}

fn write_attr(out: &mut Vec<u8>, ns: u32, name: u32, raw: u32) {
    out.extend_from_slice(&ns.to_le_bytes());
    out.extend_from_slice(&name.to_le_bytes());
    out.extend_from_slice(&raw.to_le_bytes());
    out.extend_from_slice(&8u16.to_le_bytes());
    out.push(0);
    out.push(0x03); // TYPE_STRING
    out.extend_from_slice(&raw.to_le_bytes());
}

fn stored(name: &str, data: &[u8]) -> ZipEntry {
    ZipEntry {
        name: name.into(),
        data: data.to_vec(),
        compression: CompressionMethod::Stored,
    }
}

fn deflated(name: &str, data: &[u8]) -> ZipEntry {
    ZipEntry {
        name: name.into(),
        data: data.to_vec(),
        compression: CompressionMethod::Deflated,
    }
}
