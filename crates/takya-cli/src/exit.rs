//! Deterministic process exit codes for Gradle and CI integration.
//!
//! | Code | Meaning |
//! |---|---|
//! | 0 | Success |
//! | 1 | Internal / unclassified error |
//! | 2 | CLI usage error (invalid flags or arguments) |
//! | 3 | Invalid or unsupported `takya-config.json` |
//! | 4 | Input artifact missing, unreadable or unsupported |
//! | 5 | Protect or verify failed |
//! | 6 | I/O error while reading or writing artifacts |

/// Successful completion.
pub const SUCCESS: i32 = 0;
/// Invalid command-line usage.
pub const USAGE: i32 = 2;
/// Invalid configuration file or schema.
pub const CONFIG: i32 = 3;
/// Input path or artifact problem.
pub const INPUT: i32 = 4;
/// DEX protect / verify failure.
pub const PROTECT: i32 = 5;
/// Filesystem I/O failure.
pub const IO: i32 = 6;

/// Error carrying a stable exit code.
#[derive(Debug)]
pub struct CliError {
    pub code: i32,
    pub message: String,
}

impl CliError {
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn config(message: impl Into<String>) -> Self {
        Self::new(CONFIG, message)
    }

    pub fn input(message: impl Into<String>) -> Self {
        Self::new(INPUT, message)
    }

    pub fn protect(message: impl Into<String>) -> Self {
        Self::new(PROTECT, message)
    }

    pub fn io(message: impl Into<String>) -> Self {
        Self::new(IO, message)
    }
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CliError {}

/// Convenient result alias for CLI operations.
pub type CliResult<T> = std::result::Result<T, CliError>;
