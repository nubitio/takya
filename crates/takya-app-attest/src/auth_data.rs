//! WebAuthn authenticator data as used by App Attest.

use crate::cbor::cose_p256_uncompressed;
use crate::error::{AppAttestError, Result};

const FLAG_AT: u8 = 0x40;
const FLAG_ED: u8 = 0x80;

/// Parsed authenticator data.
#[derive(Clone, Debug)]
pub struct AuthenticatorData {
    pub rp_id_hash: [u8; 32],
    pub flags: u8,
    pub counter: u32,
    pub attested: Option<AttestedCredential>,
    pub extensions: Option<Vec<u8>>,
}

impl AuthenticatorData {
    /// Raw flag byte (`AT`, `ED`, …).
    pub fn flags(&self) -> u8 {
        self.flags
    }

    /// Optional CBOR extensions that follow the attested credential data.
    pub fn extensions(&self) -> Option<&[u8]> {
        self.extensions.as_deref()
    }
}

/// Attested credential data present in an attestation object.
#[derive(Clone, Debug)]
pub struct AttestedCredential {
    pub aaguid: [u8; 16],
    pub credential_id: Vec<u8>,
    pub cose_key: Vec<u8>,
    pub uncompressed_public_key: [u8; 65],
}

impl AttestedCredential {
    /// COSE_Key bytes of the attested public key.
    pub fn cose_key(&self) -> &[u8] {
        &self.cose_key
    }
}

/// Parse authenticator data. Attestation objects include attested credential data.
pub fn parse_authenticator_data(bytes: &[u8], require_attested: bool) -> Result<AuthenticatorData> {
    if bytes.len() < 37 {
        return Err(AppAttestError::msg(
            "authenticator data shorter than 37 bytes",
        ));
    }
    let mut rp_id_hash = [0u8; 32];
    rp_id_hash.copy_from_slice(&bytes[..32]);
    let flags = bytes[32];
    let counter = u32::from_be_bytes(bytes[33..37].try_into().expect("4 bytes"));
    let mut offset = 37;
    // Assertion authenticator data is the 37-byte header. Some iOS builds set
    // the AT flag without appending credential data; ignore AT unless the
    // caller requires attested credential data (attestation objects).
    let attested = if require_attested {
        if flags & FLAG_AT == 0 {
            return Err(AppAttestError::msg(
                "attestation authenticator data missing attested credential flag",
            ));
        }
        Some(parse_attested(bytes, &mut offset)?)
    } else if flags & FLAG_AT != 0 && bytes.len() > 37 {
        Some(parse_attested(bytes, &mut offset)?)
    } else {
        None
    };
    let extensions = if flags & FLAG_ED != 0 {
        if offset >= bytes.len() {
            return Err(AppAttestError::msg(
                "authenticator data extensions flag set but no extension bytes",
            ));
        }
        Some(bytes[offset..].to_vec())
    } else if offset != bytes.len() {
        return Err(AppAttestError::msg(
            "trailing bytes after authenticator data",
        ));
    } else {
        None
    };
    Ok(AuthenticatorData {
        rp_id_hash,
        flags,
        counter,
        attested,
        extensions,
    })
}

fn parse_attested(bytes: &[u8], offset: &mut usize) -> Result<AttestedCredential> {
    if bytes.len() < *offset + 18 {
        return Err(AppAttestError::msg("truncated attested credential data"));
    }
    let mut aaguid = [0u8; 16];
    aaguid.copy_from_slice(&bytes[*offset..*offset + 16]);
    *offset += 16;
    let cred_len = u16::from_be_bytes(bytes[*offset..*offset + 2].try_into().expect("2 bytes"));
    *offset += 2;
    let cred_len = usize::from(cred_len);
    if bytes.len() < *offset + cred_len {
        return Err(AppAttestError::msg("truncated credentialId"));
    }
    let credential_id = bytes[*offset..*offset + cred_len].to_vec();
    *offset += cred_len;
    if *offset >= bytes.len() {
        return Err(AppAttestError::msg("missing COSE public key"));
    }
    let cose_key = bytes[*offset..].to_vec();
    // COSE key may be followed by extensions; decode just the first CBOR item.
    let (consumed, uncompressed) = cose_item_and_point(&cose_key)?;
    *offset += consumed;
    let cose_key = cose_key[..consumed].to_vec();
    Ok(AttestedCredential {
        aaguid,
        credential_id,
        cose_key,
        uncompressed_public_key: uncompressed,
    })
}

fn cose_item_and_point(bytes: &[u8]) -> Result<(usize, [u8; 65])> {
    let mut cursor = std::io::Cursor::new(bytes);
    let _: ciborium::Value = ciborium::from_reader(&mut cursor)
        .map_err(|e| AppAttestError::msg(format!("invalid COSE key CBOR: {e}")))?;
    let consumed = cursor.position() as usize;
    let point = cose_p256_uncompressed(&bytes[..consumed])?;
    Ok((consumed, point))
}

/// Development AAGUID: ASCII `appattestdevelop`.
pub const AAGUID_DEVELOPMENT: &[u8; 16] = b"appattestdevelop";

/// Production AAGUID: ASCII `appattest` followed by seven zero bytes.
pub const AAGUID_PRODUCTION: &[u8; 16] = b"appattest\0\0\0\0\0\0\0";
