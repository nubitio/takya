//! Build-time integrity manifest generation and tamper verification.
//!
//! After string encryption and resource obfuscation, Takya hashes every final
//! `classes*.dex`, embeds `takya-integrity.json`, and records an auditable
//! report. Runtime checks live in `takya-runtime-android` / `takya-runtime-jni`.

#![forbid(unsafe_code)]

mod apk_sig;
mod cert;
mod error;
mod hash;
mod malware_list;
mod manifest;
mod pin;
mod policy;
mod protect;
mod verify;
mod ziprw;

pub use apk_sig::apk_signing_cert_sha256;
pub use cert::{
    constant_time_eq, constant_time_eq_hex, decode_sha256_hex, normalize_cert_sha256, sha256_hex,
};
pub use error::{IntegrityError, Result};
pub use hash::{ArchiveKind, DexDigest, hash_dex_entries, is_archive_dex, is_classes_dex_filename};
pub use malware_list::{
    BUNDLED_MALWARE_LIST, bundled_malware_entry_count, bundled_malware_list_sha256,
    bundled_malware_list_sha256_hex,
};
pub use manifest::{IntegrityManifest, MANIFEST_SCHEMA_V1};
pub use policy::{IntegrityChecks, IntegrityPolicy, TelemetryManifest};
pub use protect::{
    IntegrityOptions, IntegrityReport, pinned_head, protect_integrity_bytes, protect_integrity_file,
};
pub use verify::{
    IntegrityVerification, verify_archive_bytes, verify_archive_file, verify_split_apks,
};
