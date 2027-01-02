//! Native Takya VM entry: decrypt the vault once and interpret a method.

use std::sync::{Arc, Mutex};

use takya_vm::{Prim, VmError, VmHost, VmVault, execute, execute_with_host};

use crate::apk_cert::own_apk_cert_sha256;
use crate::guard::no_panic;
use crate::sig_bind::recover_stored_key;

/// The decoded vault. It does not change once installed, so a method that runs holds a
/// reference to it and not the lock: virtualized code calls other virtualized code, directly
/// or through the framework, and re-enters here on the same thread. Holding the lock for the
/// length of a call made that thread wait for itself.
static VAULT: Mutex<Option<Arc<VmVault>>> = Mutex::new(None);

fn current() -> Result<Arc<VmVault>, ExecError> {
    VAULT
        .lock()
        .map_err(|_| ExecError::State("VM vault lock poisoned".into()))?
        .clone()
        .ok_or_else(|| ExecError::State("Takya VM is not initialized".into()))
}

pub fn init_vault(
    blobs: &[u8],
    key: &[u8],
    _isa: &[u8],
    bind: &[u8],
    mode: i32,
) -> Result<(), String> {
    let resolved = if mode & 1 != 0 {
        let cert = own_apk_cert_sha256().ok_or_else(|| {
            "signature-bound VM key requires the APK signing certificate".to_string()
        })?;
        recover_stored_key(bind, &cert)
            .ok_or_else(|| "signature-bound VM key could not be recovered".to_string())?
    } else if key.len() == 32 {
        let mut out = [0u8; 32];
        out.copy_from_slice(key);
        out
    } else {
        return Err("Takya VM key is missing".into());
    };
    let vault = no_panic("the VM vault", || {
        VmVault::decode(blobs, &resolved).map_err(|e| e.to_string())
    })?;
    *VAULT
        .lock()
        .map_err(|_| "VM vault lock poisoned".to_string())? = Some(Arc::new(vault));
    Ok(())
}

pub fn exec(id: i32, args: &[i64]) -> Result<u64, ExecError> {
    let vault = current()?;
    let packed: Vec<u64> = args.iter().map(|v| *v as u64).collect();
    no_panic("a virtualized method", || {
        match execute(&vault, id as u32, &packed) {
            Ok(value) => Ok(value.bits),
            Err(VmError::DivByZero) => Err(ExecError::DivByZero),
            Err(err) => Err(ExecError::State(err.to_string())),
        }
    })
}

/// Execute a phase-2 method. `objs` are handles already imported into `host`.
pub fn exec_with_host(
    id: i32,
    prims: &[i64],
    objs: &[u64],
    host: &mut dyn VmHost,
) -> Result<(u64, Prim), ExecError> {
    let vault = current()?;
    let method = vault
        .method(id as u32)
        .map_err(|e| ExecError::State(e.to_string()))?;
    let mut args = Vec::with_capacity(method.args.len());
    let mut pi = 0usize;
    let mut oi = 0usize;
    for arg in &method.args {
        if *arg == Prim::Object {
            let handle = *objs.get(oi).unwrap_or(&0);
            oi += 1;
            args.push(handle);
        } else {
            let bits = *prims.get(pi).unwrap_or(&0) as u64;
            pi += 1;
            args.push(bits);
        }
    }
    no_panic("a virtualized method", || {
        match execute_with_host(&vault, id as u32, &args, host) {
            Ok(value) => Ok((value.bits, value.kind)),
            Err(VmError::DivByZero) => Err(ExecError::DivByZero),
            Err(VmError::Thrown) => Err(ExecError::Thrown),
            Err(err) => Err(ExecError::State(err.to_string())),
        }
    })
}

#[derive(Debug)]
pub enum ExecError {
    DivByZero,
    Thrown,
    State(String),
}

impl From<String> for ExecError {
    fn from(message: String) -> Self {
        Self::State(message)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::time::Duration;

    use takya_dex::CodeItem;
    use takya_vm::{
        ArrayKind, FieldKind, FieldRef, HostValue, InvokeKind, IsaKeys, MethodRef, NullHost,
        translate_method, vm_key,
    };

    use super::*;

    /// A host whose only service is the call: it re-enters the VM for the callee, as the JNI
    /// round trip through the callee's stub does on a device.
    struct CallsBack;

    impl VmHost for CallsBack {
        fn invoke(
            &mut self,
            _kind: InvokeKind,
            _method: &MethodRef,
            args: &[u64],
        ) -> takya_vm::Result<HostValue> {
            let bits = exec(2, &[args[0] as i64])
                .map_err(|e| VmError::Message(format!("nested call: {e:?}")))?;
            Ok(HostValue {
                kind: Prim::Int,
                bits,
            })
        }
        fn const_string(&mut self, units: &[u16]) -> takya_vm::Result<u64> {
            NullHost.const_string(units)
        }
        fn const_class(&mut self, desc: &str) -> takya_vm::Result<u64> {
            NullHost.const_class(desc)
        }
        fn new_instance(&mut self, desc: &str) -> takya_vm::Result<u64> {
            NullHost.new_instance(desc)
        }
        fn new_array(&mut self, desc: &str, size: i32) -> takya_vm::Result<u64> {
            NullHost.new_array(desc, size)
        }
        fn array_length(&mut self, array: u64) -> takya_vm::Result<i32> {
            NullHost.array_length(array)
        }
        fn aget(&mut self, array: u64, index: i32, kind: ArrayKind) -> takya_vm::Result<u64> {
            NullHost.aget(array, index, kind)
        }
        fn aput(&mut self, a: u64, i: i32, kind: ArrayKind, v: u64) -> takya_vm::Result<()> {
            NullHost.aput(a, i, kind, v)
        }
        fn fill_array(&mut self, array: u64, width: u16, data: &[u8]) -> takya_vm::Result<()> {
            NullHost.fill_array(array, width, data)
        }
        fn iget(&mut self, obj: u64, field: &FieldRef, kind: FieldKind) -> takya_vm::Result<u64> {
            NullHost.iget(obj, field, kind)
        }
        fn iput(&mut self, o: u64, f: &FieldRef, k: FieldKind, v: u64) -> takya_vm::Result<()> {
            NullHost.iput(o, f, k, v)
        }
        fn sget(&mut self, field: &FieldRef, kind: FieldKind) -> takya_vm::Result<u64> {
            NullHost.sget(field, kind)
        }
        fn sput(&mut self, field: &FieldRef, kind: FieldKind, value: u64) -> takya_vm::Result<()> {
            NullHost.sput(field, kind, value)
        }
        fn check_cast(&mut self, obj: u64, desc: &str) -> takya_vm::Result<()> {
            NullHost.check_cast(obj, desc)
        }
        fn instance_of(&mut self, obj: u64, desc: &str) -> takya_vm::Result<bool> {
            NullHost.instance_of(obj, desc)
        }
        fn throw_object(&mut self, obj: u64) -> takya_vm::Result<()> {
            NullHost.throw_object(obj)
        }
        fn monitor_enter(&mut self, obj: u64) -> takya_vm::Result<()> {
            NullHost.monitor_enter(obj)
        }
        fn monitor_exit(&mut self, obj: u64) -> takya_vm::Result<()> {
            NullHost.monitor_exit(obj)
        }
        fn exception_for(&mut self, err: &VmError) -> takya_vm::Result<u64> {
            NullHost.exception_for(err)
        }
        fn is_instance(&mut self, obj: u64, desc: &str) -> takya_vm::Result<bool> {
            NullHost.is_instance(obj, desc)
        }
    }

    fn code(outs: u16, insns: Vec<u16>) -> CodeItem {
        CodeItem {
            registers_size: 1,
            ins_size: 1,
            outs_size: outs,
            debug_info: None,
            insns,
            tries: vec![],
            handlers: vec![],
        }
    }

    #[test]
    fn a_virtualized_method_can_call_another_one() {
        let master = [0x3c; 32];
        let isa = IsaKeys::from_master(&master);
        let mut dex = takya_dex::build_stage1_ir();
        let inner_ref = dex.intern_method("Ltakya/fixtures/Stage1;", "inner", "I", &["I"]) as u16;
        // static int outer(int x) { return inner(x); }
        let outer = code(1, vec![0x1071, inner_ref, 0x0000, 0x000a, 0x000f]);
        // static int inner(int x) { return x + 1; }
        let inner = code(0, vec![0x00d8, 0x0100, 0x000f]);
        let vault = VmVault {
            methods: vec![
                translate_method(1, &dex, &outer, "II", true, &isa).unwrap(),
                translate_method(2, &dex, &inner, "II", true, &isa).unwrap(),
            ],
            isa,
            encrypted: true,
        };
        let key = vm_key(&master);
        init_vault(&vault.encode(&key), &key, &[], &[], 0).unwrap();

        // On its own thread: the failure this guards against is a thread waiting for itself.
        let (done, result) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = done
                .send(exec_with_host(1, &[41], &[], &mut CallsBack).map_err(|e| format!("{e:?}")));
        });
        let result = result
            .recv_timeout(Duration::from_secs(10))
            .expect("the nested call never returned: the outer call still holds the vault lock");
        assert_eq!(result, Ok((42, Prim::Int)));
    }
}
