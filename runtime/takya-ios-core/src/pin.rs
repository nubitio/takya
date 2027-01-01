//! TKT1 telemetry pin, same layout as Android `TakyaIntegrityPin` / ADR-014.
//!
//! `TKT1 | flags:u8 | sampling:u8 | batch:u8 | reserved:u8 | max_queue:u16le |
//! endpoint_len:u16le | endpoint_utf8`.

const TELEMETRY_MAGIC: &[u8; 4] = b"TKT1";
const TELEMETRY_HEADER: usize = 12;
const MAX_ENDPOINT_BYTES: usize = 512;

/// Settings decoded from a TKT1 blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelemetryPin {
    pub enabled: bool,
    pub include_device_model: bool,
    pub attest_signing_key: bool,
    pub sampling_percent: u8,
    pub batch_size: u8,
    pub max_queue: u16,
    pub endpoint: String,
}

impl Default for TelemetryPin {
    fn default() -> Self {
        Self {
            enabled: false,
            include_device_model: false,
            attest_signing_key: false,
            sampling_percent: 100,
            batch_size: 8,
            max_queue: 64,
            endpoint: String::new(),
        }
    }
}

/// Decode a standalone TKT1 blob.
#[must_use]
pub fn parse_tkt1(blob: &[u8]) -> Option<TelemetryPin> {
    decode_at(blob, 0).map(|(pin, _)| pin)
}

/// Find TKT1 inside a longer integrity blob (TKI1 prefix optional on iOS).
#[must_use]
pub fn parse_tkt1_from_integrity_blob(blob: &[u8]) -> Option<TelemetryPin> {
    if blob.len() >= 4 && &blob[..4] == TELEMETRY_MAGIC {
        return parse_tkt1(blob);
    }
    blob.windows(4)
        .position(|window| window == TELEMETRY_MAGIC)
        .and_then(|offset| decode_at(blob, offset).map(|(pin, _)| pin))
}

fn decode_at(blob: &[u8], offset: usize) -> Option<(TelemetryPin, usize)> {
    let rest = blob.get(offset..)?;
    if rest.len() < TELEMETRY_HEADER || &rest[..4] != TELEMETRY_MAGIC {
        return None;
    }
    let flags = rest[4];
    let sampling = rest[5];
    let batch = rest[6];
    let max_queue = u16::from_le_bytes([rest[8], rest[9]]);
    let endpoint_len = u16::from_le_bytes([rest[10], rest[11]]) as usize;
    if endpoint_len > MAX_ENDPOINT_BYTES || TELEMETRY_HEADER + endpoint_len > rest.len() {
        return None;
    }
    let endpoint =
        std::str::from_utf8(&rest[TELEMETRY_HEADER..TELEMETRY_HEADER + endpoint_len]).ok()?;
    Some((
        TelemetryPin {
            enabled: flags & 1 != 0,
            include_device_model: flags & 2 != 0,
            attest_signing_key: flags & 4 != 0,
            sampling_percent: sampling.clamp(1, 100),
            batch_size: batch.clamp(1, 32),
            max_queue: max_queue.clamp(8, 256),
            endpoint: endpoint.to_owned(),
        },
        TELEMETRY_HEADER + endpoint_len,
    ))
}

/// Encode a TKT1 blob. Used by tests and by hosts that pin telemetry themselves.
#[must_use]
pub fn encode_tkt1(pin: &TelemetryPin) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(TELEMETRY_MAGIC);
    let flags = u8::from(pin.enabled)
        | u8::from(pin.include_device_model) << 1
        | u8::from(pin.attest_signing_key) << 2;
    out.push(flags);
    out.push(pin.sampling_percent.clamp(1, 100));
    out.push(pin.batch_size.clamp(1, 32));
    out.push(0);
    out.extend_from_slice(&pin.max_queue.clamp(8, 256).to_le_bytes());
    let bytes = pin.endpoint.as_bytes();
    let len = u16::try_from(bytes.len().min(MAX_ENDPOINT_BYTES)).unwrap_or(u16::MAX);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&bytes[..usize::from(len)]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_tkt1_https_endpoint() {
        let pin = TelemetryPin {
            enabled: true,
            include_device_model: true,
            attest_signing_key: false,
            sampling_percent: 50,
            batch_size: 4,
            max_queue: 32,
            endpoint: "https://collector.example/v1/events".into(),
        };
        let blob = encode_tkt1(&pin);
        let decoded = parse_tkt1(&blob).expect("decode");
        assert_eq!(decoded, pin);
    }

    #[test]
    fn finds_tkt1_after_tki1_prefix() {
        let pin = TelemetryPin {
            enabled: true,
            endpoint: "https://example.test/v1".into(),
            ..TelemetryPin::default()
        };
        let mut blob = b"TKI1".to_vec();
        blob.extend_from_slice(&[0u8; 34]);
        blob.extend_from_slice(&encode_tkt1(&pin));
        let decoded = parse_tkt1_from_integrity_blob(&blob).expect("nested");
        assert!(decoded.enabled);
        assert_eq!(decoded.endpoint, pin.endpoint);
    }

    #[test]
    fn rejects_truncated_endpoint() {
        let mut blob = encode_tkt1(&TelemetryPin {
            enabled: true,
            endpoint: "https://example.test/v1".into(),
            ..TelemetryPin::default()
        });
        blob.truncate(blob.len() - 3);
        assert!(parse_tkt1(&blob).is_none());
    }
}
