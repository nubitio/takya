//! Canonical telemetry encoding compatible with `examples/telemetry-server`.

/// Schema accepted by the reference collector.
pub const TELEMETRY_SCHEMA: &str = "takya-telemetry/v1";
/// Runtime version reported in batches.
pub const TAKYA_VERSION: &str = "1.1.0";

/// One integrity event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelemetryEvent {
    pub event_type: String,
    pub detail: String,
    pub bits: i64,
    pub timestamp: i64,
}

/// Signed batch fields except the signature itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelemetryBatch {
    pub install_id: String,
    pub seq: i64,
    pub nonce: String,
    pub timestamp: i64,
    pub app_version: String,
    pub app_build: String,
    pub takya_version: String,
    pub policy: String,
    pub sdk_int: i64,
    pub manufacturer: String,
    pub model: String,
    pub user_id: String,
    pub events: Vec<TelemetryEvent>,
    pub public_key: String,
}

/// HTTPS endpoints only, matching the Android runtime.
#[must_use]
pub fn https_endpoint(endpoint: &str) -> bool {
    endpoint.starts_with("https://") && endpoint.len() > 8
}

/// Canonical bytes signed with ECDSA P-256.
#[must_use]
pub fn canonical_bytes(batch: &TelemetryBatch) -> Vec<u8> {
    let mut out = String::new();
    out.push_str(TELEMETRY_SCHEMA);
    out.push('\n');
    out.push_str(&batch.install_id);
    out.push('\n');
    out.push_str(&batch.seq.to_string());
    out.push('\n');
    out.push_str(&batch.nonce);
    out.push('\n');
    out.push_str(&batch.timestamp.to_string());
    out.push('\n');
    out.push_str(&batch.app_version);
    out.push('\n');
    out.push_str(&batch.app_build);
    out.push('\n');
    out.push_str(&batch.takya_version);
    out.push('\n');
    out.push_str(&batch.policy);
    out.push('\n');
    out.push_str(&batch.sdk_int.to_string());
    out.push('\n');
    out.push_str(&batch.manufacturer);
    out.push('\n');
    out.push_str(&batch.model);
    out.push('\n');
    out.push_str(&batch.user_id);
    out.push('\n');
    out.push_str(&batch.events.len().to_string());
    out.push('\n');
    for event in &batch.events {
        out.push_str(&event.event_type);
        out.push('\t');
        out.push_str(&event.detail);
        out.push('\t');
        out.push_str(&event.bits.to_string());
        out.push('\t');
        out.push_str(&event.timestamp.to_string());
        out.push('\n');
    }
    out.push_str(&batch.public_key);
    out.push('\n');
    out.into_bytes()
}

fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out
}

/// Compact JSON body posted to `/v1/events`.
#[must_use]
pub fn to_json(batch: &TelemetryBatch, signature: &str, attestation_challenge: &str) -> String {
    let mut sb = String::from("{");
    sb.push_str(&format!("\"schema\":\"{}\"", TELEMETRY_SCHEMA));
    sb.push_str(&format!(",\"installId\":\"{}\"", escape(&batch.install_id)));
    sb.push_str(&format!(",\"seq\":{}", batch.seq));
    sb.push_str(&format!(",\"nonce\":\"{}\"", escape(&batch.nonce)));
    sb.push_str(&format!(",\"timestamp\":{}", batch.timestamp));
    sb.push_str(&format!(
        ",\"appVersion\":\"{}\"",
        escape(&batch.app_version)
    ));
    sb.push_str(&format!(",\"appBuild\":\"{}\"", escape(&batch.app_build)));
    sb.push_str(&format!(
        ",\"takyaVersion\":\"{}\"",
        escape(&batch.takya_version)
    ));
    sb.push_str(&format!(",\"policy\":\"{}\"", escape(&batch.policy)));
    sb.push_str(&format!(",\"sdkInt\":{}", batch.sdk_int));
    sb.push_str(&format!(
        ",\"manufacturer\":\"{}\"",
        escape(&batch.manufacturer)
    ));
    sb.push_str(&format!(",\"model\":\"{}\"", escape(&batch.model)));
    sb.push_str(&format!(",\"userId\":\"{}\"", escape(&batch.user_id)));
    sb.push_str(",\"events\":[");
    for (i, event) in batch.events.iter().enumerate() {
        if i > 0 {
            sb.push(',');
        }
        sb.push_str(&format!(
            "{{\"type\":\"{}\",\"detail\":\"{}\",\"bits\":{},\"timestamp\":{}}}",
            escape(&event.event_type),
            escape(&event.detail),
            event.bits,
            event.timestamp
        ));
    }
    sb.push(']');
    sb.push_str(&format!(",\"publicKey\":\"{}\"", escape(&batch.public_key)));
    sb.push_str(&format!(",\"signature\":\"{}\"", escape(signature)));
    sb.push_str(",\"attestationChain\":[]");
    sb.push_str(&format!(
        ",\"attestationChallenge\":\"{}\"",
        escape(attestation_challenge)
    ));
    sb.push('}');
    sb
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_batch() -> TelemetryBatch {
        TelemetryBatch {
            install_id: "install-b".into(),
            seq: 1,
            nonce: "nonce".into(),
            timestamp: 100,
            app_version: "1.0".into(),
            app_build: "2".into(),
            takya_version: TAKYA_VERSION.into(),
            policy: "report_only".into(),
            sdk_int: 15,
            manufacturer: String::new(),
            model: String::new(),
            user_id: String::new(),
            events: vec![TelemetryEvent {
                event_type: "JAILBREAK_DETECTED".into(),
                detail: "path:/Applications/Cydia.app".into(),
                bits: 1,
                timestamp: 99,
            }],
            public_key: "cHVibGlj".into(),
        }
    }

    #[test]
    fn canonical_matches_android_layout() {
        let bytes = canonical_bytes(&sample_batch());
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.starts_with("takya-telemetry/v1\ninstall-b\n1\nnonce\n"));
        assert!(text.contains("JAILBREAK_DETECTED\tpath:/Applications/Cydia.app\t1\t99\n"));
        assert!(text.ends_with("cHVibGlj\n"));
    }

    #[test]
    fn json_uses_camel_case_schema() {
        let json = to_json(&sample_batch(), "c2ln", "");
        assert!(json.contains("\"schema\":\"takya-telemetry/v1\""));
        assert!(json.contains("\"type\":\"JAILBREAK_DETECTED\""));
        assert!(!json.contains("imei"));
    }

    #[test]
    fn rejects_http_endpoint() {
        assert!(!https_endpoint("http://example/v1"));
        assert!(https_endpoint("https://collector.example/v1/events"));
    }
}
