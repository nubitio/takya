use thiserror::Error;

/// Errors produced by Takya transformation passes.
#[derive(Debug, Error)]
pub enum PassError {
    #[error(transparent)]
    Dex(#[from] takya_dex::DexError),
    #[error(transparent)]
    Mapping(#[from] takya_mapping::MappingError),
    #[error("{0}")]
    Message(String),
}

pub type Result<T> = std::result::Result<T, PassError>;
