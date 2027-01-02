//! Play Integrity decode via Google's API, plus a fake client for tests.

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct IntegrityVerdict {
    pub request_package_name: Option<String>,
    pub nonce: Option<String>,
    pub request_hash: Option<String>,
    pub app_recognition_verdict: Option<String>,
    pub device_recognition_verdict: Vec<String>,
    pub app_licensing_verdict: Option<String>,
    pub raw: serde_json::Value,
}

pub trait PlayIntegrityClient: Send + Sync {
    fn decode(&self, package_name: &str, integrity_token: &str)
    -> Result<IntegrityVerdict, String>;
}

pub struct FakePlayIntegrityClient {
    pub response: Result<IntegrityVerdict, String>,
}

impl FakePlayIntegrityClient {
    pub fn allowing(package: &str, nonce: &str) -> Self {
        Self {
            response: Ok(IntegrityVerdict {
                request_package_name: Some(package.into()),
                nonce: Some(nonce.into()),
                request_hash: Some(nonce.into()),
                app_recognition_verdict: Some("PLAY_RECOGNIZED".into()),
                device_recognition_verdict: vec![
                    "MEETS_DEVICE_INTEGRITY".into(),
                    "MEETS_BASIC_INTEGRITY".into(),
                ],
                app_licensing_verdict: Some("LICENSED".into()),
                raw: serde_json::json!({ "fake": true }),
            }),
        }
    }
}

impl PlayIntegrityClient for FakePlayIntegrityClient {
    fn decode(
        &self,
        _package_name: &str,
        _integrity_token: &str,
    ) -> Result<IntegrityVerdict, String> {
        self.response.clone()
    }
}

/// Calls `playintegrity.googleapis.com` with a service-account JSON file.
///
/// Credentials come from `GOOGLE_APPLICATION_CREDENTIALS`. Nothing is committed.
pub struct GooglePlayIntegrityClient {
    credentials_path: String,
    http: reqwest::Client,
}

impl GooglePlayIntegrityClient {
    pub fn from_env() -> Result<Self, String> {
        let credentials_path = std::env::var("GOOGLE_APPLICATION_CREDENTIALS")
            .map_err(|_| "GOOGLE_APPLICATION_CREDENTIALS is not set".to_string())?;
        Ok(Self {
            credentials_path,
            http: reqwest::Client::builder()
                .user_agent("takya-attestation-server")
                .build()
                .map_err(|e| e.to_string())?,
        })
    }
}

impl GooglePlayIntegrityClient {
    pub async fn decode_async(
        &self,
        package_name: &str,
        integrity_token: &str,
    ) -> Result<IntegrityVerdict, String> {
        let token = service_account_access_token(&self.http, &self.credentials_path).await?;
        let url =
            format!("https://playintegrity.googleapis.com/v1/{package_name}:decodeIntegrityToken");
        let response = self
            .http
            .post(url)
            .bearer_auth(token)
            .json(&serde_json::json!({ "integrity_token": integrity_token }))
            .send()
            .await
            .map_err(|e| format!("decodeIntegrityToken: {e}"))?;
        if !response.status().is_success() {
            return Err(format!(
                "decodeIntegrityToken HTTP {}: {}",
                response.status(),
                response.text().await.unwrap_or_default()
            ));
        }
        let raw: serde_json::Value = response.json().await.map_err(|e| e.to_string())?;
        Ok(parse_integrity_payload(&raw))
    }
}

impl PlayIntegrityClient for GooglePlayIntegrityClient {
    fn decode(
        &self,
        package_name: &str,
        integrity_token: &str,
    ) -> Result<IntegrityVerdict, String> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        runtime.block_on(self.decode_async(package_name, integrity_token))
    }
}

pub fn parse_integrity_payload(raw: &serde_json::Value) -> IntegrityVerdict {
    let payload = raw
        .get("tokenPayloadExternal")
        .cloned()
        .unwrap_or_else(|| raw.clone());
    let request = payload.get("requestDetails").cloned().unwrap_or_default();
    let app = payload.get("appIntegrity").cloned().unwrap_or_default();
    let device = payload.get("deviceIntegrity").cloned().unwrap_or_default();
    let account = payload.get("accountDetails").cloned().unwrap_or_default();
    IntegrityVerdict {
        request_package_name: request
            .get("requestPackageName")
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned),
        nonce: request
            .get("nonce")
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned),
        request_hash: request
            .get("requestHash")
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned),
        app_recognition_verdict: app
            .get("appRecognitionVerdict")
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned),
        device_recognition_verdict: device
            .get("deviceRecognitionVerdict")
            .and_then(|v| v.as_array())
            .map(|items| {
                items
                    .iter()
                    .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                    .collect()
            })
            .unwrap_or_default(),
        app_licensing_verdict: account
            .get("appLicensingVerdict")
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned),
        raw: payload,
    }
}

/// The assertion a service account trades for an access token (RFC 7523): a JWT signed with
/// `RS256`, which is RSASSA-PKCS1-v1_5 over SHA-256. It is the only JWT this server writes, so
/// it is built here with the `rsa` crate the attestation checks already use, not with a JWT
/// library.
fn service_account_assertion(
    client_email: &str,
    private_key_pem: &str,
    now: u64,
) -> Result<String, String> {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use rsa::pkcs1::DecodeRsaPrivateKey as _;
    use rsa::pkcs8::DecodePrivateKey as _;
    use sha2::Digest as _;

    // Google writes the key as PKCS#8; a key converted by hand may be PKCS#1.
    let key = if private_key_pem.contains("BEGIN RSA PRIVATE KEY") {
        rsa::PrivateKey::from_pkcs1_pem(private_key_pem).map_err(|e| e.to_string())
    } else {
        rsa::PrivateKey::from_pkcs8_pem(private_key_pem).map_err(|e| e.to_string())
    }
    .map_err(|e| format!("service account private key: {e}"))?;
    let claims = serde_json::json!({
        "iss": client_email,
        "scope": "https://www.googleapis.com/auth/playintegrity",
        "aud": "https://oauth2.googleapis.com/token",
        "iat": now,
        "exp": now + 3600,
    });
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","typ":"JWT"}"#),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let digest = sha2::Sha256::digest(signing_input.as_bytes());
    let signature = key
        .sign(
            rsa::Pkcs1v15Sign::new::<rsa::sha2::Sha256>(),
            digest.as_slice(),
        )
        .map_err(|e| format!("signing the service account assertion: {e}"))?;
    Ok(format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(signature)
    ))
}

async fn service_account_access_token(
    http: &reqwest::Client,
    credentials_path: &str,
) -> Result<String, String> {
    let text = std::fs::read_to_string(credentials_path)
        .map_err(|e| format!("reading service account: {e}"))?;
    let creds: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("service account JSON: {e}"))?;
    let client_email = creds["client_email"]
        .as_str()
        .ok_or("service account missing client_email")?;
    let private_key = creds["private_key"]
        .as_str()
        .ok_or("service account missing private_key")?;
    let assertion =
        service_account_assertion(client_email, private_key, crate::revocation::unix_now())?;
    let response = http
        .post("https://oauth2.googleapis.com/token")
        .form(&[
            ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
            ("assertion", assertion.as_str()),
        ])
        .send()
        .await
        .map_err(|e| format!("oauth token: {e}"))?;
    if !response.status().is_success() {
        return Err(format!("oauth token HTTP {}", response.status()));
    }
    let body: serde_json::Value = response.json().await.map_err(|e| e.to_string())?;
    body["access_token"]
        .as_str()
        .map(ToOwned::to_owned)
        .ok_or_else(|| "oauth token response missing access_token".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use rsa::pkcs1::EncodeRsaPrivateKey as _;
    use rsa::pkcs8::EncodePrivateKey as _;
    use sha2::Digest as _;

    fn json_part(part: &str) -> serde_json::Value {
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).expect("base64url")).expect("JSON")
    }

    fn assert_signed_by(key: &rsa::PrivateKey, assertion: &str) {
        let (signing_input, signature) = assertion.rsplit_once('.').expect("three parts");
        let signature = URL_SAFE_NO_PAD.decode(signature).expect("base64url");
        key.to_public_key()
            .verify(
                rsa::Pkcs1v15Sign::new::<rsa::sha2::Sha256>(),
                sha2::Sha256::digest(signing_input.as_bytes()).as_slice(),
                &signature,
            )
            .expect("the signature covers header.claims");
    }

    #[test]
    fn the_assertion_is_an_rs256_jwt_the_public_key_verifies() {
        let key = <rsa::PrivateKey as rsa::Generate>::generate();
        let pkcs8 = key.to_pkcs8_pem(Default::default()).expect("PKCS#8");

        let assertion = service_account_assertion(
            "robot@example.iam.gserviceaccount.com",
            &pkcs8,
            1_800_000_000,
        )
        .expect("assertion");

        let parts: Vec<&str> = assertion.split('.').collect();
        assert_eq!(parts.len(), 3);
        assert_eq!(
            json_part(parts[0]),
            serde_json::json!({"alg": "RS256", "typ": "JWT"})
        );
        assert_eq!(
            json_part(parts[1]),
            serde_json::json!({
                "iss": "robot@example.iam.gserviceaccount.com",
                "scope": "https://www.googleapis.com/auth/playintegrity",
                "aud": "https://oauth2.googleapis.com/token",
                "iat": 1_800_000_000_u64,
                "exp": 1_800_003_600_u64,
            })
        );
        assert_signed_by(&key, &assertion);

        // The same key written as PKCS#1 signs the same assertion: RS256 has no randomness.
        let pkcs1 = key.to_pkcs1_pem(Default::default()).expect("PKCS#1");
        assert_eq!(
            service_account_assertion(
                "robot@example.iam.gserviceaccount.com",
                &pkcs1,
                1_800_000_000
            )
            .expect("assertion"),
            assertion
        );
    }

    #[test]
    fn a_key_that_is_not_one_is_refused_without_quoting_it() {
        let err = service_account_assertion("robot@example.com", "not-a-key-material", 1)
            .expect_err("no key");
        assert!(err.starts_with("service account private key:"), "{err}");
        assert!(!err.contains("not-a-key-material"), "{err}");
    }
}
