use std::net::SocketAddr;
use std::path::PathBuf;

use takya_telemetry_server::{AppState, Store, router};

#[tokio::main]
async fn main() {
    let token = std::env::var("TAKYA_TELEMETRY_TOKEN").unwrap_or_default();
    if token.is_empty() {
        eprintln!("TAKYA_TELEMETRY_TOKEN is required for the dashboard and JSON API");
        std::process::exit(2);
    }
    let db =
        std::env::var("TAKYA_TELEMETRY_DB").unwrap_or_else(|_| "takya-telemetry.sqlite".into());
    let retention = std::env::var("TAKYA_TELEMETRY_RETENTION_DAYS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(90);
    let store = Store::open(&PathBuf::from(db), retention).expect("sqlite");
    let mut state = AppState::new(store, token);
    if let Some(inner) = std::sync::Arc::get_mut(&mut state.inner) {
        inner.expected_package = std::env::var("TAKYA_PACKAGE").ok();
        inner.expected_cert = std::env::var("TAKYA_CERT_SHA256").ok();
        inner.require_attestation = std::env::var("TAKYA_TELEMETRY_REQUIRE_ATTESTATION")
            .ok()
            .as_deref()
            == Some("1");
    }
    let addr: SocketAddr = std::env::var("TAKYA_TELEMETRY_BIND")
        .unwrap_or_else(|_| "127.0.0.1:8090".into())
        .parse()
        .expect("TAKYA_TELEMETRY_BIND");
    let listener = tokio::net::TcpListener::bind(addr).await.expect("bind");
    println!("takya-telemetry-server listening on http://{addr}");
    axum::serve(listener, router(state)).await.expect("serve");
}
