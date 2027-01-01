use thiserror::Error;

/// Errors from translation, blob decoding or interpretation.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum VmError {
    #[error("{0}")]
    Message(String),
    #[error("unsupported: {0}")]
    Unsupported(String),
    #[error("truncated bytecode at {0}")]
    Truncated(usize),
    #[error("invalid opcode {opcode:#04x} at {pc}")]
    InvalidOpcode { pc: usize, opcode: u8 },
    #[error("register v{0} is out of range")]
    BadRegister(u16),
    #[error("pc {0} is out of range")]
    BadPc(i32),
    #[error("division by zero")]
    DivByZero,
    #[error("method {0} is missing from the VM vault")]
    MissingMethod(u32),
    #[error("bytecode authentication failed")]
    Decrypt,
    #[error("step limit exceeded")]
    StepLimit,
}

pub type Result<T> = std::result::Result<T, VmError>;
