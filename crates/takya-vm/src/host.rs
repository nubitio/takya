//! Host callbacks for object, array, field and invoke operations.

use crate::blob::{FieldRef, MethodRef};
use crate::error::{Result, VmError};
use crate::isa::Prim;

/// Array element kinds used by `aget*` / `aput*`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArrayKind {
    Int,
    Wide,
    Object,
    Boolean,
    Byte,
    Char,
    Short,
}

/// Field access kinds used by `iget*` / `sget*`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldKind {
    Int,
    Wide,
    Object,
    Boolean,
    Byte,
    Char,
    Short,
}

/// Invoke kinds matching Dalvik.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum InvokeKind {
    Static = 0,
    Virtual = 1,
    Direct = 2,
    Interface = 3,
    Super = 4,
}

impl InvokeKind {
    pub fn from_u8(value: u8) -> Option<Self> {
        Some(match value {
            0 => Self::Static,
            1 => Self::Virtual,
            2 => Self::Direct,
            3 => Self::Interface,
            4 => Self::Super,
            _ => return None,
        })
    }
}

/// Result of a host call. Object results use handle `0` for null.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HostValue {
    pub kind: Prim,
    pub bits: u64,
}

/// Runtime services the interpreter cannot implement itself.
pub trait VmHost {
    fn const_string(&mut self, units: &[u16]) -> Result<u64>;
    fn const_class(&mut self, desc: &str) -> Result<u64>;
    fn new_instance(&mut self, desc: &str) -> Result<u64>;
    fn new_array(&mut self, desc: &str, size: i32) -> Result<u64>;
    fn array_length(&mut self, array: u64) -> Result<i32>;
    fn aget(&mut self, array: u64, index: i32, kind: ArrayKind) -> Result<u64>;
    fn aput(&mut self, array: u64, index: i32, kind: ArrayKind, value: u64) -> Result<()>;
    fn fill_array(&mut self, array: u64, width: u16, data: &[u8]) -> Result<()>;
    fn iget(&mut self, obj: u64, field: &FieldRef, kind: FieldKind) -> Result<u64>;
    fn iput(&mut self, obj: u64, field: &FieldRef, kind: FieldKind, value: u64) -> Result<()>;
    fn sget(&mut self, field: &FieldRef, kind: FieldKind) -> Result<u64>;
    fn sput(&mut self, field: &FieldRef, kind: FieldKind, value: u64) -> Result<()>;
    fn invoke(&mut self, kind: InvokeKind, method: &MethodRef, args: &[u64]) -> Result<HostValue>;
    fn check_cast(&mut self, obj: u64, desc: &str) -> Result<()>;
    fn instance_of(&mut self, obj: u64, desc: &str) -> Result<bool>;
    fn throw_object(&mut self, obj: u64) -> Result<()>;
    fn monitor_enter(&mut self, obj: u64) -> Result<()>;
    fn monitor_exit(&mut self, obj: u64) -> Result<()>;
    /// Materialize a VM error as a host exception object.
    fn exception_for(&mut self, err: &VmError) -> Result<u64>;
    /// True when `obj` is an instance of `desc`.
    fn is_instance(&mut self, obj: u64, desc: &str) -> Result<bool>;
    /// Drop a register local when it is overwritten. Default: no-op.
    fn release(&mut self, _handle: u64) {}
}

/// Host used by primitive-only execution. Any object opcode traps.
pub struct NullHost;

impl VmHost for NullHost {
    fn const_string(&mut self, _units: &[u16]) -> Result<u64> {
        Err(VmError::Unsupported("object host is not available".into()))
    }
    fn const_class(&mut self, _desc: &str) -> Result<u64> {
        Err(VmError::Unsupported("object host is not available".into()))
    }
    fn new_instance(&mut self, _desc: &str) -> Result<u64> {
        Err(VmError::Unsupported("object host is not available".into()))
    }
    fn new_array(&mut self, _desc: &str, _size: i32) -> Result<u64> {
        Err(VmError::Unsupported("object host is not available".into()))
    }
    fn array_length(&mut self, _array: u64) -> Result<i32> {
        Err(VmError::Unsupported("object host is not available".into()))
    }
    fn aget(&mut self, _array: u64, _index: i32, _kind: ArrayKind) -> Result<u64> {
        Err(VmError::Unsupported("object host is not available".into()))
    }
    fn aput(&mut self, _array: u64, _index: i32, _kind: ArrayKind, _value: u64) -> Result<()> {
        Err(VmError::Unsupported("object host is not available".into()))
    }
    fn fill_array(&mut self, _array: u64, _width: u16, _data: &[u8]) -> Result<()> {
        Err(VmError::Unsupported("object host is not available".into()))
    }
    fn iget(&mut self, _obj: u64, _field: &FieldRef, _kind: FieldKind) -> Result<u64> {
        Err(VmError::Unsupported("object host is not available".into()))
    }
    fn iput(&mut self, _obj: u64, _field: &FieldRef, _kind: FieldKind, _value: u64) -> Result<()> {
        Err(VmError::Unsupported("object host is not available".into()))
    }
    fn sget(&mut self, _field: &FieldRef, _kind: FieldKind) -> Result<u64> {
        Err(VmError::Unsupported("object host is not available".into()))
    }
    fn sput(&mut self, _field: &FieldRef, _kind: FieldKind, _value: u64) -> Result<()> {
        Err(VmError::Unsupported("object host is not available".into()))
    }
    fn invoke(
        &mut self,
        _kind: InvokeKind,
        _method: &MethodRef,
        _args: &[u64],
    ) -> Result<HostValue> {
        Err(VmError::Unsupported("object host is not available".into()))
    }
    fn check_cast(&mut self, _obj: u64, _desc: &str) -> Result<()> {
        Err(VmError::Unsupported("object host is not available".into()))
    }
    fn instance_of(&mut self, _obj: u64, _desc: &str) -> Result<bool> {
        Err(VmError::Unsupported("object host is not available".into()))
    }
    fn throw_object(&mut self, _obj: u64) -> Result<()> {
        Err(VmError::Unsupported("object host is not available".into()))
    }
    fn monitor_enter(&mut self, _obj: u64) -> Result<()> {
        Err(VmError::Unsupported("object host is not available".into()))
    }
    fn monitor_exit(&mut self, _obj: u64) -> Result<()> {
        Err(VmError::Unsupported("object host is not available".into()))
    }
    fn exception_for(&mut self, err: &VmError) -> Result<u64> {
        Err(err.clone())
    }
    fn is_instance(&mut self, _obj: u64, _desc: &str) -> Result<bool> {
        Err(VmError::Unsupported("object host is not available".into()))
    }
}
