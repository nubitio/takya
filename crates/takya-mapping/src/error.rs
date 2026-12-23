use thiserror::Error;

/// Errors produced while parsing mapping files or writing reports.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MappingError {
    #[error("invalid mapping.txt at line {line}: {reason}")]
    Parse { line: usize, reason: String },
    #[error("report serialization error: {0}")]
    Report(String),
}

pub type Result<T> = std::result::Result<T, MappingError>;
