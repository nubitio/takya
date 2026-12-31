//! Fetch Google's attestation status list with ETag / Cache-Control and an offline snapshot.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use takya_attestation::{
    RevocationCacheMeta, RevocationFailureMode, RevocationList, cache_control_max_age,
};

pub const GOOGLE_STATUS_URL: &str = "https://android.googleapis.com/attestation/status";

#[derive(Clone, Debug)]
pub struct RevocationFetch {
    pub list: RevocationList,
    pub meta: RevocationCacheMeta,
    pub source: RevocationSource,
    pub warning: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevocationSource {
    Network,
    Cache,
    Snapshot,
    Unavailable,
}

pub struct RevocationStore {
    cache_path: Option<PathBuf>,
    snapshot_path: Option<PathBuf>,
    failure_mode: RevocationFailureMode,
    inner: Mutex<Option<(RevocationList, RevocationCacheMeta)>>,
    client: reqwest::Client,
    status_url: String,
}

impl RevocationStore {
    pub fn new(
        cache_path: Option<PathBuf>,
        snapshot_path: Option<PathBuf>,
        failure_mode: RevocationFailureMode,
    ) -> Self {
        Self {
            cache_path,
            snapshot_path,
            failure_mode,
            inner: Mutex::new(None),
            client: reqwest::Client::builder()
                .user_agent("takya-attestation-server")
                .build()
                .expect("reqwest client"),
            status_url: GOOGLE_STATUS_URL.into(),
        }
    }

    pub fn with_status_url(mut self, url: impl Into<String>) -> Self {
        self.status_url = url.into();
        self
    }

    pub fn failure_mode(&self) -> RevocationFailureMode {
        self.failure_mode
    }

    pub async fn load(&self, now: u64) -> Result<RevocationFetch, String> {
        if let Some((list, meta)) = self.inner.lock().expect("revocation lock").clone() {
            if meta.is_fresh(now) {
                return Ok(RevocationFetch {
                    list,
                    meta,
                    source: RevocationSource::Cache,
                    warning: None,
                });
            }
        }
        match self.refresh(now).await {
            Ok(fetch) => Ok(fetch),
            Err(err) => self.fallback(now, err),
        }
    }

    async fn refresh(&self, now: u64) -> Result<RevocationFetch, String> {
        let previous = self.inner.lock().expect("revocation lock").clone();
        let mut request = self.client.get(&self.status_url);
        if let Some((_, meta)) = &previous {
            if let Some(etag) = &meta.etag {
                request = request.header("If-None-Match", etag);
            }
            if let Some(last_modified) = &meta.last_modified {
                request = request.header("If-Modified-Since", last_modified);
            }
        }
        let response = request
            .send()
            .await
            .map_err(|e| format!("revocation fetch: {e}"))?;
        if response.status() == reqwest::StatusCode::NOT_MODIFIED {
            if let Some((list, mut meta)) = previous {
                meta.fetched_at = now;
                self.store(list.clone(), meta.clone())?;
                return Ok(RevocationFetch {
                    list,
                    meta,
                    source: RevocationSource::Cache,
                    warning: None,
                });
            }
        }
        if !response.status().is_success() {
            return Err(format!("revocation HTTP {}", response.status()));
        }
        let etag = header_string(response.headers(), "etag");
        let last_modified = header_string(response.headers(), "last-modified");
        let max_age = response
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok())
            .and_then(cache_control_max_age)
            .unwrap_or(RevocationCacheMeta::DEFAULT_MAX_AGE_SECS);
        let body = response
            .text()
            .await
            .map_err(|e| format!("revocation body: {e}"))?;
        let list = RevocationList::parse_json(&body).map_err(|e| e.to_string())?;
        let meta = RevocationCacheMeta {
            etag,
            last_modified,
            fetched_at: now,
            max_age_secs: max_age,
        };
        self.store(list.clone(), meta.clone())?;
        Ok(RevocationFetch {
            list,
            meta,
            source: RevocationSource::Network,
            warning: None,
        })
    }

    fn fallback(&self, now: u64, err: String) -> Result<RevocationFetch, String> {
        if let Some((list, meta)) = self.inner.lock().expect("revocation lock").clone() {
            return self.use_offline(list, meta, RevocationSource::Cache, err);
        }
        if let Some(path) = &self.cache_path {
            if let Ok(fetch) = load_snapshot(path, now) {
                *self.inner.lock().expect("revocation lock") =
                    Some((fetch.list.clone(), fetch.meta.clone()));
                return self.use_offline(fetch.list, fetch.meta, RevocationSource::Cache, err);
            }
        }
        if let Some(path) = &self.snapshot_path {
            if let Ok(fetch) = load_snapshot(path, now) {
                return self.use_offline(fetch.list, fetch.meta, RevocationSource::Snapshot, err);
            }
        }
        match self.failure_mode {
            RevocationFailureMode::FailClosed => Err(err),
            RevocationFailureMode::FailOpen => Ok(RevocationFetch {
                list: RevocationList::empty(),
                meta: RevocationCacheMeta {
                    etag: None,
                    last_modified: None,
                    fetched_at: now,
                    max_age_secs: 0,
                },
                source: RevocationSource::Unavailable,
                warning: Some(format!(
                    "revocation list unavailable ({err}); fail-open accepted the chain without CRL"
                )),
            }),
        }
    }

    fn use_offline(
        &self,
        list: RevocationList,
        meta: RevocationCacheMeta,
        source: RevocationSource,
        err: String,
    ) -> Result<RevocationFetch, String> {
        Ok(RevocationFetch {
            list,
            meta,
            source,
            warning: Some(format!(
                "using offline revocation data after refresh failure: {err}"
            )),
        })
    }

    fn store(&self, list: RevocationList, meta: RevocationCacheMeta) -> Result<(), String> {
        *self.inner.lock().expect("revocation lock") = Some((list.clone(), meta.clone()));
        if let Some(path) = &self.cache_path {
            persist_cache(path, &list, &meta)?;
        }
        Ok(())
    }
}

fn header_string(headers: &reqwest::header::HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned)
}

fn persist_cache(
    path: &Path,
    list: &RevocationList,
    meta: &RevocationCacheMeta,
) -> Result<(), String> {
    let entries: serde_json::Map<String, serde_json::Value> = list
        .entries
        .iter()
        .map(|(serial, entry)| {
            (
                serial.clone(),
                serde_json::json!({
                    "status": match entry.status {
                        takya_attestation::RevocationStatus::Revoked => "REVOKED",
                        takya_attestation::RevocationStatus::Suspended => "SUSPENDED",
                    },
                    "reason": entry.reason,
                    "expires": entry.expires,
                    "comment": entry.comment,
                }),
            )
        })
        .collect();
    let body = serde_json::json!({
        "entries": entries,
        "_takya_cache": {
            "etag": meta.etag,
            "last_modified": meta.last_modified,
            "fetched_at": meta.fetched_at,
            "max_age_secs": meta.max_age_secs,
        }
    });
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(
        path,
        serde_json::to_vec_pretty(&body).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())
}

fn load_snapshot(path: &Path, now: u64) -> Result<RevocationFetch, String> {
    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let value: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let list = RevocationList::parse_json(&text).or_else(|_| {
        let entries = value
            .get("entries")
            .cloned()
            .ok_or_else(|| "snapshot missing entries".to_string())?;
        RevocationList::parse_json(&serde_json::json!({ "entries": entries }).to_string())
            .map_err(|e| e.to_string())
    })?;
    let cache = value.get("_takya_cache");
    let meta = RevocationCacheMeta {
        etag: cache
            .and_then(|c| c.get("etag"))
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned),
        last_modified: cache
            .and_then(|c| c.get("last_modified"))
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned),
        fetched_at: cache
            .and_then(|c| c.get("fetched_at"))
            .and_then(|v| v.as_u64())
            .unwrap_or(now),
        max_age_secs: cache
            .and_then(|c| c.get("max_age_secs"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
    };
    Ok(RevocationFetch {
        list,
        meta,
        source: RevocationSource::Snapshot,
        warning: None,
    })
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
