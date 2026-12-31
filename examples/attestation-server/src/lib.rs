//! Reference backend: single-use nonce, Key Attestation, optional Play Integrity.

#![forbid(unsafe_code)]

pub mod play_integrity;
pub mod policy;
pub mod revocation;
pub mod server;

pub use play_integrity::{
    FakePlayIntegrityClient, GooglePlayIntegrityClient, IntegrityVerdict, PlayIntegrityClient,
    parse_integrity_payload,
};
pub use policy::{CombinedDecision, CombinedPolicy, Decision};
pub use revocation::{RevocationFetch, RevocationStore};
pub use server::{AppState, router};
