//! HTTP routes: ingest signed batches, JSON API and HTML dashboard.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use crate::html::dashboard;
use crate::store::Store;
use crate::verify::{TelemetryBatch, maybe_verify_attestation, verify_batch_signature};

#[derive(Clone)]
pub struct AppState {
    pub inner: Arc<AppStateInner>,
}

pub struct AppStateInner {
    pub store: Store,
    pub dashboard_token: String,
    pub expected_package: Option<String>,
    pub expected_cert: Option<String>,
    pub require_attestation: bool,
    pub now: fn() -> i64,
}

impl AppState {
    pub fn new(store: Store, dashboard_token: String) -> Self {
        Self {
            inner: Arc::new(AppStateInner {
                store,
                dashboard_token,
                expected_package: None,
                expected_cert: None,
                require_attestation: false,
                now: unix_now,
            }),
        }
    }
}

pub fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/v1/events", post(ingest))
        .route("/api/stats", get(api_stats))
        .route("/api/events", get(api_events))
        .route("/", get(index))
        .with_state(state)
}

#[derive(Serialize)]
struct IngestResponse {
    accepted: usize,
}

async fn ingest(
    State(state): State<AppState>,
    Json(batch): Json<TelemetryBatch>,
) -> Result<Json<IngestResponse>, (StatusCode, String)> {
    verify_batch_signature(&batch).map_err(|e| (StatusCode::UNAUTHORIZED, e))?;
    if state.inner.require_attestation && batch.attestation_chain.is_empty() {
        return Err((
            StatusCode::UNAUTHORIZED,
            "attestation chain required".into(),
        ));
    }
    maybe_verify_attestation(
        &batch,
        state.inner.expected_package.as_deref(),
        state.inner.expected_cert.as_deref(),
    )
    .map_err(|e| (StatusCode::UNAUTHORIZED, e))?;
    let accepted = state
        .inner
        .store
        .ingest(&batch, (state.inner.now)())
        .map_err(|e| (StatusCode::CONFLICT, e))?;
    Ok(Json(IngestResponse { accepted }))
}

#[derive(Deserialize)]
struct TokenQuery {
    token: Option<String>,
}

async fn api_stats(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<TokenQuery>,
) -> Result<impl IntoResponse, StatusCode> {
    authorize(&state, &headers, query.token.as_deref())?;
    let stats = state
        .inner
        .store
        .stats()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(serde_json::json!({
        "total": stats.total,
        "byType": stats.by_type,
        "byAppVersion": stats.by_app_version,
        "byDay": stats.by_day,
        "topInstalls": stats.top_installs,
    })))
}

async fn api_events(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<TokenQuery>,
) -> Result<impl IntoResponse, StatusCode> {
    authorize(&state, &headers, query.token.as_deref())?;
    let events = state
        .inner
        .store
        .recent(50)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let body: Vec<_> = events
        .into_iter()
        .map(|event| {
            serde_json::json!({
                "id": event.id,
                "receivedAt": event.received_at,
                "installId": event.install_id,
                "type": event.event_type,
                "detail": event.detail,
                "appVersion": event.app_version,
                "sdkInt": event.sdk_int,
            })
        })
        .collect();
    Ok(Json(body))
}

async fn index(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<TokenQuery>,
) -> Result<Html<String>, StatusCode> {
    authorize(&state, &headers, query.token.as_deref())?;
    let stats = state
        .inner
        .store
        .stats()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let recent = state
        .inner
        .store
        .recent(50)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Html(dashboard(&stats, &recent)))
}

fn authorize(
    state: &AppState,
    headers: &HeaderMap,
    query_token: Option<&str>,
) -> Result<(), StatusCode> {
    let expected = state.inner.dashboard_token.as_str();
    if expected.is_empty() {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if query_token == Some(expected) {
        return Ok(());
    }
    if let Some(value) = headers.get(axum::http::header::AUTHORIZATION)
        && let Ok(text) = value.to_str()
        && text.strip_prefix("Bearer ") == Some(expected)
    {
        return Ok(());
    }
    Err(StatusCode::UNAUTHORIZED)
}
