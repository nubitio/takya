//! Android resource protection for APK (`resources.arsc`) and AAB (`resources.pb`).
//!
//! AAB tables are modeled with `prost::Message` structs that follow the AOSP
//! `aapt.pb` schema, so the crate builds without `protoc`. APK tables use a
//! dedicated binary reader/writer for the global path pool and package
//! `keyStrings`.

#![forbid(unsafe_code)]

mod aab;
mod arsc;
mod axml;
mod error;
pub mod fixture;
mod names;
mod plan;
mod protect;
pub mod proto;
mod whitelist;
mod ziprw;

pub use aab::{collect_proto_manifest_keeps, inventory_pb, roundtrip_pb};
pub use arsc::{FixtureEntry, build_fixture_arsc, overlayable_ids, parse_arsc, write_arsc};
pub use axml::collect_axml_keeps;
pub use error::{ResError, Result};
pub use fixture::{build_fixture_aab, build_fixture_apk};
pub use names::{file_extension, is_already_short_path};
pub use plan::{ManifestKeeps, ObfuscationPlan, ResourceEntry, ResourceOptions};
pub use protect::{
    ResourceReport, inspect_resources_bytes, protect_resources_bytes, protect_resources_file,
};
pub use ziprw::{ZipContents, ZipEntry, read_zip, write_zip};

/// Round-trip `resources.arsc` bytes.
pub fn roundtrip_arsc(bytes: &[u8]) -> Result<Vec<u8>> {
    let table = parse_arsc(bytes)?;
    write_arsc(&table)
}
