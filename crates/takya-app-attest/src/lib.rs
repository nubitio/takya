//! Apple App Attest verification for Takya.
//!
//! The crate is I/O-free: callers supply the attestation or assertion object,
//! the one-time challenge, the expected App ID and the key identifier.
//! Verification belongs on a trusted backend, never only on the device.

#![forbid(unsafe_code)]

mod auth_data;
mod cbor;
mod chain;
mod crypto;
mod error;
mod pem;
mod roots;
mod verify;

pub use auth_data::{
    AAGUID_DEVELOPMENT, AAGUID_PRODUCTION, AttestedCredential, AuthenticatorData,
    parse_authenticator_data,
};
pub use cbor::{decode_assertion_object, decode_attestation_object};
pub use chain::{APPLE_NONCE_OID, parse_nonce_extension, verify_x5c_chain};
pub use crypto::{constant_time_eq, sha256};
pub use error::{AppAttestError, Result};
pub use pem::decode_pem_certificates;
pub use roots::{apple_app_attestation_root, default_trust_anchors};
pub use verify::{
    AssertionPolicy, AttestationPolicy, AttestedKey, Environment, VerifiedAssertion, app_id,
    verify_assertion, verify_attestation,
};
