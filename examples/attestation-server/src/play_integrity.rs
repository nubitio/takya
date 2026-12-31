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
    let now = crate::revocation::unix_now();
    let claims = serde_json::json!({
        "iss": client_email,
        "scope": "https://www.googleapis.com/auth/playintegrity",
        "aud": "https://oauth2.googleapis.com/token",
        "iat": now,
        "exp": now + 3600,
    });
    let header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
    let key = jsonwebtoken::EncodingKey::from_rsa_pem(private_key.as_bytes())
        .map_err(|e| format!("service account private key: {e}"))?;
    let assertion =
        jsonwebtoken::encode(&header, &claims, &key).map_err(|e| format!("jwt: {e}"))?;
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
