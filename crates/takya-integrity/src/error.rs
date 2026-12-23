use thiserror::Error;

/// Errors produced while generating or verifying an integrity manifest.
#[derive(Debug, Error)]
pub enum IntegrityError {
    #[error("{0}")]
    Message(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("ZIP error: {0}")]
    Zip(#[from] zip::result::ZipError),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Result alias for `takya-integrity`.
pub type Result<T> = std::result::Result<T, IntegrityError>;

impl IntegrityError {
    pub fn msg(message: impl Into<String>) -> Self {
        Self::Message(message.into())
    }
}
