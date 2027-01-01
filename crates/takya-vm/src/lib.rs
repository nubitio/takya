//! Per-build randomized bytecode VM used by Takya code virtualization.
//!
//! The translator (`translate` feature) lowers a Dalvik method in the phase-1
//! subset to this ISA. The interpreter is shared with `takya-runtime-jni`.

#![forbid(unsafe_code)]

mod blob;
mod crypto;
mod error;
mod interp;
mod isa;
mod rand_isa;

#[cfg(feature = "translate")]
mod dalvik;
#[cfg(feature = "translate")]
mod translate;

pub use blob::{MethodBlob, VAULT_MAGIC, VmVault};
pub use crypto::chacha20_xor;
pub use error::{Result, VmError};
pub use interp::{VmValue, execute, execute_method};
pub use isa::{OPCODE_COUNT, Op, Prim};
pub use rand_isa::{IsaKeys, vm_key};

#[cfg(feature = "translate")]
pub use dalvik::execute_dalvik;
#[cfg(feature = "translate")]
pub use translate::{Reject, translate_method, translate_or_reject};
