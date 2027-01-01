//! Per-build randomized bytecode VM used by Takya code virtualization.
//!
//! The translator (`translate` feature) lowers a Dalvik method in the phase-1
//! subset to this ISA. The interpreter is shared with `takya-runtime-jni`.

#![forbid(unsafe_code)]

mod blob;
mod crypto;
mod error;
mod host;
mod interp;
mod isa;
mod rand_isa;

#[cfg(feature = "translate")]
mod dalvik;
#[cfg(feature = "translate")]
mod translate;

pub use blob::{CatchTarget, FieldRef, MethodBlob, MethodRef, TryRange, VAULT_MAGIC, VmVault};
pub use crypto::chacha20_xor;
pub use error::{Result, VmError};
pub use host::{ArrayKind, FieldKind, HostValue, InvokeKind, NullHost, VmHost};
pub use interp::{VmValue, execute, execute_method, execute_with_host};
pub use isa::{OPCODE_COUNT, Op, Prim};
pub use rand_isa::{IsaKeys, isa_seed, vm_key};

#[cfg(feature = "translate")]
pub use dalvik::execute_dalvik;
#[cfg(feature = "translate")]
pub use translate::{Reject, translate_method, translate_or_reject};
