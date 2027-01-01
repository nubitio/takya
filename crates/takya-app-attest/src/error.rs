use thiserror::Error;

/// Errors produced while parsing or verifying Apple App Attest material.
#[derive(Debug, Error)]
pub enum AppAttestError {
    #[error("{0}")]
    Message(String),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Result alias for `takya-app-attest`.
pub type Result<T> = std::result::Result<T, AppAttestError>;

impl AppAttestError {
    pub fn msg(message: impl Into<String>) -> Self {
        Self::Message(message.into())
    }
}
