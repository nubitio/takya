use thiserror::Error;

/// Errors produced while parsing or verifying Android Key Attestation material.
#[derive(Debug, Error)]
pub enum AttestationError {
    #[error("{0}")]
    Message(String),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Result alias for `takya-attestation`.
pub type Result<T> = std::result::Result<T, AttestationError>;

impl AttestationError {
    pub fn msg(message: impl Into<String>) -> Self {
        Self::Message(message.into())
    }
}
