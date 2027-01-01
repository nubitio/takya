//! Apple App Attestation Root CA.
//!
//! Source: <https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem>
//! listed on Apple Private PKI (<https://www.apple.com/certificateauthority/private/>).
//! SHA-256 fingerprint:
//! `1C:B9:82:3B:A2:8B:A6:AD:2D:33:A0:06:94:1D:E2:AE:4F:51:3E:F1:D4:E8:31:B9:F7:E0:FA:7B:62:42:C9:32`.

use crate::error::{AppAttestError, Result};
use crate::pem::decode_pem_certificates;

const APPLE_APP_ATTESTATION_ROOT_CA: &str =
    include_str!("../certs/Apple_App_Attestation_Root_CA.pem");

/// DER encoding of the embedded Apple App Attestation Root CA.
pub fn apple_app_attestation_root() -> Result<Vec<u8>> {
    let mut certs = decode_pem_certificates(APPLE_APP_ATTESTATION_ROOT_CA)?;
    if certs.len() != 1 {
        return Err(AppAttestError::msg(
            "embedded Apple App Attestation Root CA PEM must contain one certificate",
        ));
    }
    Ok(certs.remove(0))
}

/// Trust anchors used when the caller does not supply custom roots.
pub fn default_trust_anchors() -> Result<Vec<Vec<u8>>> {
    Ok(vec![apple_app_attestation_root()?])
}
