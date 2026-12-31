//! ASN.1 parser for the Android Key Attestation extension (`1.3.6.1.4.1.11129.2.1.17`).

use serde::Serialize;

use crate::der::{
    Class, Reader, TAG_ENUMERATED, TAG_INTEGER, TAG_OCTET_STRING, TAG_SEQUENCE, integer_to_u64,
};
use crate::error::{AttestationError, Result};

/// OID `1.3.6.1.4.1.11129.2.1.17`.
pub const KEY_ATTESTATION_OID: &str = "1.3.6.1.4.1.11129.2.1.17";
/// DER encoding of [`KEY_ATTESTATION_OID`].
pub const KEY_ATTESTATION_OID_DER: &[u8] =
    &[0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x01, 0x11];

/// KeyMint / Keymaster security level.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityLevel {
    Software = 0,
    TrustedEnvironment = 1,
    StrongBox = 2,
}

impl SecurityLevel {
    pub fn from_u64(value: u64) -> Result<Self> {
        match value {
            0 => Ok(Self::Software),
            1 => Ok(Self::TrustedEnvironment),
            2 => Ok(Self::StrongBox),
            other => Err(AttestationError::msg(format!(
                "unknown attestation SecurityLevel {other}"
            ))),
        }
    }

    pub fn parse_name(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "software" => Ok(Self::Software),
            "tee" | "trustedenvironment" | "trusted_environment" => Ok(Self::TrustedEnvironment),
            "strongbox" | "strong_box" => Ok(Self::StrongBox),
            other => Err(AttestationError::msg(format!(
                "unknown security level '{other}'; use strongbox, tee or software"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Software => "software",
            Self::TrustedEnvironment => "tee",
            Self::StrongBox => "strongbox",
        }
    }
}

/// Verified Boot state from `RootOfTrust`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifiedBootState {
    Verified = 0,
    SelfSigned = 1,
    Unverified = 2,
    Failed = 3,
}

impl VerifiedBootState {
    pub fn from_u64(value: u64) -> Result<Self> {
        match value {
            0 => Ok(Self::Verified),
            1 => Ok(Self::SelfSigned),
            2 => Ok(Self::Unverified),
            3 => Ok(Self::Failed),
            other => Err(AttestationError::msg(format!(
                "unknown VerifiedBootState {other}"
            ))),
        }
    }

    pub fn parse_name(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "verified" => Ok(Self::Verified),
            "self_signed" | "selfsigned" => Ok(Self::SelfSigned),
            "unverified" => Ok(Self::Unverified),
            "failed" => Ok(Self::Failed),
            other => Err(AttestationError::msg(format!(
                "unknown boot state '{other}'; use verified, self_signed, unverified or failed"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::SelfSigned => "self_signed",
            Self::Unverified => "unverified",
            Self::Failed => "failed",
        }
    }
}

/// `RootOfTrust` (authorization tag 704).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RootOfTrust {
    #[serde(serialize_with = "serialize_hex")]
    pub verified_boot_key: Vec<u8>,
    pub device_locked: bool,
    pub verified_boot_state: VerifiedBootState,
    #[serde(serialize_with = "serialize_hex_opt")]
    pub verified_boot_hash: Option<Vec<u8>>,
}

/// One package entry inside `AttestationApplicationId`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AttestationPackageInfo {
    pub package_name: String,
    pub version: u64,
}

/// Parsed `AttestationApplicationId` (authorization tag 709).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AttestationApplicationId {
    pub package_infos: Vec<AttestationPackageInfo>,
    pub signature_digests: Vec<String>,
}

/// Subset of `AuthorizationList` extracted for policy checks.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct AuthorizationList {
    pub purposes: Vec<u64>,
    pub algorithm: Option<u64>,
    pub key_size: Option<u64>,
    pub ec_curve: Option<u64>,
    pub origin: Option<u64>,
    pub no_auth_required: bool,
    pub root_of_trust: Option<RootOfTrust>,
    pub os_version: Option<u64>,
    pub os_patch_level: Option<u64>,
    pub vendor_patch_level: Option<u64>,
    pub boot_patch_level: Option<u64>,
    pub attestation_application_id: Option<AttestationApplicationId>,
}

/// Parsed `KeyDescription` covering Keymaster 2/3/4 and KeyMint 1/2/3+.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct KeyDescription {
    pub attestation_version: u64,
    pub attestation_security_level: SecurityLevel,
    pub keymaster_version: u64,
    pub keymaster_security_level: SecurityLevel,
    #[serde(serialize_with = "serialize_hex")]
    pub attestation_challenge: Vec<u8>,
    #[serde(serialize_with = "serialize_hex")]
    pub unique_id: Vec<u8>,
    pub software_enforced: AuthorizationList,
    pub tee_enforced: AuthorizationList,
}

impl KeyDescription {
    /// Prefer TEE/StrongBox `rootOfTrust`, then software.
    pub fn root_of_trust(&self) -> Option<&RootOfTrust> {
        self.tee_enforced
            .root_of_trust
            .as_ref()
            .or(self.software_enforced.root_of_trust.as_ref())
    }

    /// Prefer software `attestationApplicationId` (platform-enforced), then TEE.
    pub fn application_id(&self) -> Option<&AttestationApplicationId> {
        self.software_enforced
            .attestation_application_id
            .as_ref()
            .or(self.tee_enforced.attestation_application_id.as_ref())
    }

    pub fn os_patch_level(&self) -> Option<u64> {
        self.tee_enforced
            .os_patch_level
            .or(self.software_enforced.os_patch_level)
    }

    /// Keymaster `KM_PURPOSE_SIGN` (2) from TEE/StrongBox, then software.
    pub fn can_sign(&self) -> bool {
        self.tee_enforced.purposes.contains(&2) || self.software_enforced.purposes.contains(&2)
    }
}

/// Parse a DER `KeyDescription` SEQUENCE.
pub fn parse_key_description(der: &[u8]) -> Result<KeyDescription> {
    let mut reader = Reader::new(der);
    let mut seq = reader.read_sequence()?;
    if !reader.is_empty() {
        return Err(AttestationError::msg(
            "trailing bytes after KeyDescription SEQUENCE",
        ));
    }
    let attestation_version = seq.read_u64()?;
    let attestation_security_level = SecurityLevel::from_u64(seq.read_enumerated()?)?;
    let keymaster_version = seq.read_u64()?;
    let keymaster_security_level = SecurityLevel::from_u64(seq.read_enumerated()?)?;
    let attestation_challenge = seq.read_octet_string()?.to_vec();
    let unique_id = seq.read_octet_string()?.to_vec();
    let software_enforced = parse_authorization_list(seq.expect(TAG_SEQUENCE)?)?;
    let tee_enforced = parse_authorization_list(seq.expect(TAG_SEQUENCE)?)?;
    if !seq.is_empty() {
        return Err(AttestationError::msg(
            "unexpected trailing fields in KeyDescription",
        ));
    }
    Ok(KeyDescription {
        attestation_version,
        attestation_security_level,
        keymaster_version,
        keymaster_security_level,
        attestation_challenge,
        unique_id,
        software_enforced,
        tee_enforced,
    })
}

fn parse_authorization_list(der: &[u8]) -> Result<AuthorizationList> {
    let mut reader = Reader::new(der);
    let mut list = AuthorizationList::default();
    while !reader.is_empty() {
        let (tag, body) = reader.read_tlv()?;
        if tag.class != Class::ContextSpecific {
            return Err(AttestationError::msg(format!(
                "AuthorizationList entry is not context-specific: {tag:?}"
            )));
        }
        match tag.number {
            1 => list.purposes = parse_explicit_u64_set(body)?,
            2 => list.algorithm = Some(parse_explicit_u64(body)?),
            3 => list.key_size = Some(parse_explicit_u64(body)?),
            10 => list.ec_curve = Some(parse_explicit_u64(body)?),
            503 => list.no_auth_required = true,
            702 => list.origin = Some(parse_explicit_u64(body)?),
            704 => list.root_of_trust = Some(parse_root_of_trust(body)?),
            705 => list.os_version = Some(parse_explicit_u64(body)?),
            706 => list.os_patch_level = Some(parse_explicit_u64(body)?),
            709 => {
                let octets = parse_explicit_octets(body)?;
                list.attestation_application_id = Some(parse_application_id(octets)?);
            }
            718 => list.vendor_patch_level = Some(parse_explicit_u64(body)?),
            719 => list.boot_patch_level = Some(parse_explicit_u64(body)?),
            _ => {}
        }
    }
    Ok(list)
}

fn parse_explicit_u64(body: &[u8]) -> Result<u64> {
    let mut reader = Reader::new(body);
    let (tag, bytes) = reader.read_tlv()?;
    if tag != TAG_INTEGER && tag != TAG_ENUMERATED {
        return Err(AttestationError::msg(
            "expected INTEGER inside EXPLICIT authorization tag",
        ));
    }
    if !reader.is_empty() {
        return Err(AttestationError::msg(
            "trailing bytes in EXPLICIT INTEGER authorization tag",
        ));
    }
    integer_to_u64(bytes)
}

fn parse_explicit_u64_set(body: &[u8]) -> Result<Vec<u64>> {
    let mut reader = Reader::new(body);
    let set = reader.expect(crate::der::TAG_SET)?;
    if !reader.is_empty() {
        return Err(AttestationError::msg(
            "trailing bytes in EXPLICIT SET authorization tag",
        ));
    }
    let mut values = Vec::new();
    let mut items = Reader::new(set);
    while !items.is_empty() {
        values.push(items.read_u64()?);
    }
    Ok(values)
}

fn parse_explicit_octets(body: &[u8]) -> Result<&[u8]> {
    let mut reader = Reader::new(body);
    let bytes = reader.expect(TAG_OCTET_STRING)?;
    if !reader.is_empty() {
        return Err(AttestationError::msg(
            "trailing bytes in EXPLICIT OCTET STRING authorization tag",
        ));
    }
    Ok(bytes)
}

fn parse_root_of_trust(body: &[u8]) -> Result<RootOfTrust> {
    let mut outer = Reader::new(body);
    let seq_bytes = outer.expect(TAG_SEQUENCE)?;
    if !outer.is_empty() {
        return Err(AttestationError::msg("trailing bytes after RootOfTrust"));
    }
    let mut seq = Reader::new(seq_bytes);
    let verified_boot_key = seq.read_octet_string()?.to_vec();
    let device_locked = seq.read_bool()?;
    let verified_boot_state = VerifiedBootState::from_u64(seq.read_enumerated()?)?;
    let verified_boot_hash = if seq.is_empty() {
        None
    } else {
        Some(seq.read_octet_string()?.to_vec())
    };
    if !seq.is_empty() {
        return Err(AttestationError::msg("trailing bytes in RootOfTrust"));
    }
    Ok(RootOfTrust {
        verified_boot_key,
        device_locked,
        verified_boot_state,
        verified_boot_hash,
    })
}

fn parse_application_id(der: &[u8]) -> Result<AttestationApplicationId> {
    let mut reader = Reader::new(der);
    let mut seq = reader.read_sequence()?;
    if !reader.is_empty() {
        return Err(AttestationError::msg(
            "trailing bytes after AttestationApplicationId",
        ));
    }
    let package_set = seq.expect(crate::der::TAG_SET)?;
    let digest_set = seq.expect(crate::der::TAG_SET)?;
    if !seq.is_empty() {
        return Err(AttestationError::msg(
            "unexpected trailing fields in AttestationApplicationId",
        ));
    }
    let mut packages = Vec::new();
    let mut pkg_reader = Reader::new(package_set);
    while !pkg_reader.is_empty() {
        let mut info = pkg_reader.read_sequence()?;
        let name_bytes = info.read_octet_string()?;
        let package_name = String::from_utf8(name_bytes.to_vec())
            .map_err(|_| AttestationError::msg("attestation package name is not valid UTF-8"))?;
        let version = info.read_u64()?;
        packages.push(AttestationPackageInfo {
            package_name,
            version,
        });
    }
    let mut signature_digests = Vec::new();
    let mut digest_reader = Reader::new(digest_set);
    while !digest_reader.is_empty() {
        let digest = digest_reader.read_octet_string()?;
        signature_digests.push(hex::encode(digest));
    }
    Ok(AttestationApplicationId {
        package_infos: packages,
        signature_digests,
    })
}

fn serialize_hex<S: serde::Serializer>(
    bytes: &Vec<u8>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    serializer.serialize_str(&hex::encode(bytes))
}

fn serialize_hex_opt<S: serde::Serializer>(
    bytes: &Option<Vec<u8>>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    match bytes {
        Some(value) => serializer.serialize_some(&hex::encode(value)),
        None => serializer.serialize_none(),
    }
}
