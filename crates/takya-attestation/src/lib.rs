//! Android Key Attestation verification for Takya.
//!
//! The crate is I/O-free: callers supply the certificate chain, the expected
//! challenge and an optional parsed Google revocation list. Verification belongs
//! on a trusted backend, never only on the device that produced the chain.

#![forbid(unsafe_code)]

mod chain;
mod crypto;
mod der;
mod error;
mod key_description;
mod pem;
mod policy;
mod revocation;
mod roots;

pub mod fixtures;

pub use chain::{ChainVerifyOptions, ProvisioningMethod, VerifiedChain, verify_certificate_chain};
pub use crypto::verify_attested_signature;
pub use error::{AttestationError, Result};
pub use key_description::{
    AttestationApplicationId, AttestationPackageInfo, AuthorizationList, KEY_ATTESTATION_OID,
    KeyDescription, RootOfTrust, SecurityLevel, VerifiedBootState, parse_key_description,
};
pub use pem::{
    decode_certificate_chain, decode_json_certificate_array, decode_pem_certificates,
    encode_pem_certificate,
};
pub use policy::{
    AttestationPolicy, AttestationReport, VerificationMode, boot_state_cross_check,
    constant_time_eq, verify_attestation, verify_attestation_strict,
};
pub use revocation::{
    RevocationCacheMeta, RevocationEntry, RevocationFailureMode, RevocationList, RevocationStatus,
    cache_control_max_age, serial_bytes_to_hex,
};
pub use roots::{
    GOOGLE_FACTORY_RSA_SERIAL, google_hardware_attestation_roots, google_software_attestation_roots,
};
