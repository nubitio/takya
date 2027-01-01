//! Native Takya VM entry: decrypt the vault once and interpret a method.

use std::sync::Mutex;

use takya_vm::{Prim, VmError, VmHost, VmVault, execute, execute_with_host};

use crate::apk_cert::own_apk_cert_sha256;
use crate::sig_bind::recover_stored_key;

static VAULT: Mutex<Option<VmVault>> = Mutex::new(None);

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
    let vault = VmVault::decode(blobs, &resolved).map_err(|e| e.to_string())?;
    *VAULT
        .lock()
        .map_err(|_| "VM vault lock poisoned".to_string())? = Some(vault);
    Ok(())
}

pub fn exec(id: i32, args: &[i64]) -> Result<u64, ExecError> {
    let guard = VAULT
        .lock()
        .map_err(|_| ExecError::State("VM vault lock poisoned".into()))?;
    let vault = guard
        .as_ref()
        .ok_or_else(|| ExecError::State("Takya VM is not initialized".into()))?;
    let packed: Vec<u64> = args.iter().map(|v| *v as u64).collect();
    match execute(vault, id as u32, &packed) {
        Ok(value) => Ok(value.bits),
        Err(VmError::DivByZero) => Err(ExecError::DivByZero),
        Err(err) => Err(ExecError::State(err.to_string())),
    }
}

/// Execute a phase-2 method. `objs` are handles already imported into `host`.
pub fn exec_with_host(
    id: i32,
    prims: &[i64],
    objs: &[u64],
    host: &mut dyn VmHost,
) -> Result<(u64, Prim), ExecError> {
    let guard = VAULT
        .lock()
        .map_err(|_| ExecError::State("VM vault lock poisoned".into()))?;
    let vault = guard
        .as_ref()
        .ok_or_else(|| ExecError::State("Takya VM is not initialized".into()))?;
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
    match execute_with_host(vault, id as u32, &args, host) {
        Ok(value) => Ok((value.bits, value.kind)),
        Err(VmError::DivByZero) => Err(ExecError::DivByZero),
        Err(VmError::Thrown) => Err(ExecError::Thrown),
        Err(err) => Err(ExecError::State(err.to_string())),
    }
}

#[derive(Debug)]
pub enum ExecError {
    DivByZero,
    Thrown,
    State(String),
}
