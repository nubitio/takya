//! Official Google Hardware Attestation root certificates (RSA and ECDSA).
//!
//! As of 2026-12-31, <https://android.googleapis.com/attestation/root> publishes:
//! 1. the factory RSA-4096 root (`SERIALNUMBER=f92009e853b6b045`, 2022);
//! 2. `CN=Key Attestation CA1` (ECDSA P-384), which RKP devices have used
//!    exclusively since 2026-04-10;
//! 3. `CN=PQC Key Attestation CA1` (ML-DSA-87).
//!
//! This crate embeds (1) and (2), plus the earlier factory RSA roots that still
//! terminate historical chains. The PQC root is omitted: classical RSA/ECDSA
//! verification does not consume ML-DSA signatures. Software attestation roots
//! are available separately and are **not** trusted by default.

use crate::error::{AttestationError, Result};
use crate::pem::decode_pem_certificates;

const GOOGLE_RSA_ROOT: &str = include_str!("../certs/google-rsa-root.pem");
const GOOGLE_ECDSA_ROOT: &str = include_str!("../certs/google-ecdsa-root.pem");
const GOOGLE_RSA_ROOT_2016: &str = include_str!("../certs/google-rsa-root-2016.pem");
const GOOGLE_RSA_ROOT_2019: &str = include_str!("../certs/google-rsa-root-2019.pem");
const GOOGLE_RSA_ROOT_2021: &str = include_str!("../certs/google-rsa-root-2021.pem");
const GOOGLE_SOFTWARE_EC_ROOT: &str = include_str!("../certs/google-software-ec-root.pem");
const GOOGLE_SOFTWARE_RSA_ROOT: &str = include_str!("../certs/google-software-rsa-root.pem");

/// Subject `SERIALNUMBER` of the factory Google attestation RSA roots.
pub const GOOGLE_FACTORY_RSA_SERIAL: &str = "f92009e853b6b045";

/// DER encodings of the embedded Google Hardware Attestation roots.
pub fn google_hardware_attestation_roots() -> Result<Vec<Vec<u8>>> {
    let mut roots = Vec::new();
    for pem in [
        GOOGLE_RSA_ROOT,
        GOOGLE_ECDSA_ROOT,
        GOOGLE_RSA_ROOT_2016,
        GOOGLE_RSA_ROOT_2019,
        GOOGLE_RSA_ROOT_2021,
    ] {
        let mut parsed = decode_pem_certificates(pem)?;
        if parsed.len() != 1 {
            return Err(AttestationError::msg(
                "embedded Google attestation root PEM must contain one certificate",
            ));
        }
        roots.push(parsed.remove(0));
    }
    Ok(roots)
}

/// AOSP software attestation roots. Useful for tests; never a production trust anchor.
pub fn google_software_attestation_roots() -> Result<Vec<Vec<u8>>> {
    let mut roots = Vec::new();
    for pem in [GOOGLE_SOFTWARE_EC_ROOT, GOOGLE_SOFTWARE_RSA_ROOT] {
        let mut parsed = decode_pem_certificates(pem)?;
        if parsed.len() != 1 {
            return Err(AttestationError::msg(
                "embedded Google software attestation root PEM must contain one certificate",
            ));
        }
        roots.push(parsed.remove(0));
    }
    Ok(roots)
}

#[cfg(test)]
mod tests {
    use super::*;
    use x509_parser::prelude::*;

    #[test]
    fn embedded_google_roots_parse() {
        let roots = google_hardware_attestation_roots().unwrap();
        assert_eq!(roots.len(), 5);
        for der in &roots {
            let (_, cert) = X509Certificate::from_der(der).unwrap();
            assert!(cert.validity().not_after.timestamp() > 0);
        }
        let (_, rsa) = X509Certificate::from_der(&roots[0]).unwrap();
        assert!(rsa.public_key().parsed().is_ok());
        let (_, ec) = X509Certificate::from_der(&roots[1]).unwrap();
        assert!(ec.public_key().parsed().is_ok());
        assert!(ec.subject().to_string().contains("Key Attestation CA1"));
    }

    #[test]
    fn software_roots_parse_and_are_not_hardware_anchors() {
        let software = google_software_attestation_roots().unwrap();
        assert_eq!(software.len(), 2);
        let hardware = google_hardware_attestation_roots().unwrap();
        for root in &software {
            assert!(!hardware.iter().any(|hw| hw == root));
        }
    }
}
