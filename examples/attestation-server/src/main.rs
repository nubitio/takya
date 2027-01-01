use std::net::SocketAddr;
use std::path::PathBuf;

use takya_attestation::RevocationFailureMode;
use takya_attestation_server::{
    AppState, FakePlayIntegrityClient, GooglePlayIntegrityClient, PlayIntegrityClient,
    RevocationStore, router,
};

#[tokio::main]
async fn main() {
    let package = std::env::var("TAKYA_PACKAGE").unwrap_or_else(|_| "com.example.app".into());
    let cert = std::env::var("TAKYA_CERT_SHA256").unwrap_or_else(|_| "00".repeat(32));
    let fail_open = std::env::var("TAKYA_REVOCATION_FAIL_OPEN").ok().as_deref() == Some("1");
    let snapshot = std::env::var("TAKYA_REVOCATION_SNAPSHOT")
        .ok()
        .map(PathBuf::from);
    let cache = std::env::var("TAKYA_REVOCATION_CACHE")
        .ok()
        .map(PathBuf::from)
        .or_else(|| Some(PathBuf::from("target/attestation-status-cache.json")));
    let revocation = RevocationStore::new(
        cache,
        snapshot,
        if fail_open {
            RevocationFailureMode::FailOpen
        } else {
            RevocationFailureMode::FailClosed
        },
    );
    let google = GooglePlayIntegrityClient::from_env().ok();
    let integrity: Box<dyn PlayIntegrityClient> = Box::new(FakePlayIntegrityClient {
        response: Err(
            "Play Integrity is not configured; set GOOGLE_APPLICATION_CREDENTIALS".into(),
        ),
    });
    let mut state = AppState::new(package, cert, revocation, integrity);
    if let Some(client) = google {
        state = state.with_google_integrity(client);
    }
    let team = std::env::var("TAKYA_IOS_TEAM_ID").unwrap_or_else(|_| "TEAMID1234".into());
    let bundle = std::env::var("TAKYA_IOS_BUNDLE_ID").unwrap_or_else(|_| "com.example.app".into());
    let environment = takya_app_attest::Environment::parse(
        &std::env::var("TAKYA_IOS_APP_ATTEST_ENV").unwrap_or_else(|_| "production".into()),
    )
    .unwrap_or(takya_app_attest::Environment::Production);
    state = state.with_ios(
        team,
        bundle,
        environment,
        Box::new(takya_attestation_server::UnconfiguredDeviceCheckClient),
    );
    let addr: SocketAddr = std::env::var("TAKYA_ATTEST_BIND")
        .unwrap_or_else(|_| "127.0.0.1:8080".into())
        .parse()
        .expect("TAKYA_ATTEST_BIND");
    let listener = tokio::net::TcpListener::bind(addr).await.expect("bind");
    println!("takya-attestation-server listening on http://{addr}");
    axum::serve(listener, router(state)).await.expect("serve");
}
