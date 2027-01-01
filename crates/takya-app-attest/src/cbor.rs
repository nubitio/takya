//! CBOR decoding for App Attest attestation and assertion objects.

use std::collections::BTreeMap;

use ciborium::Value;

use crate::error::{AppAttestError, Result};

/// Decoded `apple-appattest` attestation object.
#[derive(Clone, Debug)]
pub struct AttestationObject {
    pub auth_data: Vec<u8>,
    pub x5c: Vec<Vec<u8>>,
    pub receipt: Vec<u8>,
}

/// Decoded assertion object.
#[derive(Clone, Debug)]
pub struct AssertionObject {
    pub signature: Vec<u8>,
    pub authenticator_data: Vec<u8>,
}

/// Decode an attestation object (`fmt`, `attStmt`, `authData`).
pub fn decode_attestation_object(bytes: &[u8]) -> Result<AttestationObject> {
    let value = parse_cbor(bytes)?;
    let map = as_map(&value, "attestation object")?;
    let fmt = map_text(map, "fmt")?;
    if fmt != "apple-appattest" {
        return Err(AppAttestError::msg(format!(
            "attestation fmt must be apple-appattest, got {fmt}"
        )));
    }
    let auth_data = map_bytes(map, "authData")?;
    let att_stmt = map_value(map, "attStmt")?;
    let stmt = as_map(att_stmt, "attStmt")?;
    let x5c_val = map_value(stmt, "x5c")?;
    let x5c_arr = x5c_val
        .as_array()
        .ok_or_else(|| AppAttestError::msg("attStmt.x5c must be an array"))?;
    if x5c_arr.is_empty() {
        return Err(AppAttestError::msg("attStmt.x5c is empty"));
    }
    let mut x5c = Vec::with_capacity(x5c_arr.len());
    for (i, item) in x5c_arr.iter().enumerate() {
        let der = item
            .as_bytes()
            .ok_or_else(|| AppAttestError::msg(format!("attStmt.x5c[{i}] must be bytes")))?;
        x5c.push(der.to_vec());
    }
    let receipt = match map_get(stmt, "receipt") {
        Some(v) => v
            .as_bytes()
            .ok_or_else(|| AppAttestError::msg("attStmt.receipt must be bytes"))?
            .to_vec(),
        None => Vec::new(),
    };
    Ok(AttestationObject {
        auth_data,
        x5c,
        receipt,
    })
}

/// Decode an assertion object (`signature`, `authenticatorData`).
pub fn decode_assertion_object(bytes: &[u8]) -> Result<AssertionObject> {
    let value = parse_cbor(bytes)?;
    let map = as_map(&value, "assertion object")?;
    Ok(AssertionObject {
        signature: map_bytes(map, "signature")?,
        authenticator_data: map_bytes(map, "authenticatorData")?,
    })
}

fn parse_cbor(bytes: &[u8]) -> Result<Value> {
    ciborium::from_reader(bytes).map_err(|e| AppAttestError::msg(format!("invalid CBOR: {e}")))
}

fn as_map<'a>(value: &'a Value, what: &str) -> Result<&'a Vec<(Value, Value)>> {
    value
        .as_map()
        .ok_or_else(|| AppAttestError::msg(format!("{what} must be a CBOR map")))
}

fn map_get<'a>(map: &'a [(Value, Value)], key: &str) -> Option<&'a Value> {
    map.iter().find_map(|(k, v)| match k {
        Value::Text(text) if text == key => Some(v),
        _ => None,
    })
}

fn map_value<'a>(map: &'a [(Value, Value)], key: &str) -> Result<&'a Value> {
    map_get(map, key).ok_or_else(|| AppAttestError::msg(format!("missing CBOR key {key}")))
}

fn map_text(map: &[(Value, Value)], key: &str) -> Result<String> {
    map_value(map, key)?
        .as_text()
        .map(str::to_string)
        .ok_or_else(|| AppAttestError::msg(format!("CBOR key {key} must be text")))
}

fn map_bytes(map: &[(Value, Value)], key: &str) -> Result<Vec<u8>> {
    map_value(map, key)?
        .as_bytes()
        .map(|b| b.to_vec())
        .ok_or_else(|| AppAttestError::msg(format!("CBOR key {key} must be bytes")))
}

/// Parse a COSE_Key EC2 P-256 public key and return the uncompressed X9.62 point.
pub fn cose_p256_uncompressed(cose: &[u8]) -> Result<[u8; 65]> {
    let value = parse_cbor(cose)?;
    let map = value
        .as_map()
        .ok_or_else(|| AppAttestError::msg("COSE key must be a CBOR map"))?;
    let mut ints: BTreeMap<i128, &Value> = BTreeMap::new();
    for (k, v) in map {
        let key =
            cbor_int(k).ok_or_else(|| AppAttestError::msg("COSE key labels must be integers"))?;
        ints.insert(key, v);
    }
    let kty = ints
        .get(&1)
        .and_then(|v| cbor_int(v))
        .ok_or_else(|| AppAttestError::msg("COSE key missing kty"))?;
    if kty != 2 {
        return Err(AppAttestError::msg(format!(
            "COSE kty must be EC2 (2), got {kty}"
        )));
    }
    let crv = ints
        .get(&-1)
        .and_then(|v| cbor_int(v))
        .ok_or_else(|| AppAttestError::msg("COSE key missing crv"))?;
    if crv != 1 {
        return Err(AppAttestError::msg(format!(
            "COSE crv must be P-256 (1), got {crv}"
        )));
    }
    let x = ints
        .get(&-2)
        .and_then(|v| v.as_bytes())
        .ok_or_else(|| AppAttestError::msg("COSE key missing x"))?;
    let y = ints
        .get(&-3)
        .and_then(|v| v.as_bytes())
        .ok_or_else(|| AppAttestError::msg("COSE key missing y"))?;
    if x.len() != 32 || y.len() != 32 {
        return Err(AppAttestError::msg(
            "COSE P-256 coordinates must be 32 bytes",
        ));
    }
    let mut point = [0u8; 65];
    point[0] = 0x04;
    point[1..33].copy_from_slice(x);
    point[33..].copy_from_slice(y);
    Ok(point)
}

fn cbor_int(value: &Value) -> Option<i128> {
    match value {
        Value::Integer(i) => Some(i128::from(*i)),
        _ => None,
    }
}
