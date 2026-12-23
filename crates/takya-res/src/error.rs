use thiserror::Error;

/// Errors produced while reading or rewriting Android resources.
#[derive(Debug, Error)]
pub enum ResError {
    #[error("{0}")]
    Message(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("ZIP error: {0}")]
    Zip(#[from] zip::result::ZipError),
    #[error("protobuf decode error: {0}")]
    ProstDecode(#[from] prost::DecodeError),
    #[error("protobuf encode error: {0}")]
    ProstEncode(#[from] prost::EncodeError),
}

/// Result alias for `takya-res`.
pub type Result<T> = std::result::Result<T, ResError>;

impl ResError {
    pub fn msg(message: impl Into<String>) -> Self {
        Self::Message(message.into())
    }
}
