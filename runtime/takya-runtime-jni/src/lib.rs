//! JNI entry points for `io.nubit.takya.runtime.TakyaNativeBridge`.
//!
//! Methods are registered from `JNI_OnLoad` with `RegisterNatives` so the
//! `Java_io_nubit_takya_*` symbols are not exported from `.dynsym`.

mod apk_cert;
mod assets;
mod classes;
mod ct;
mod detect;
mod guard;
mod integrity;
mod maps;
mod root_hiding;
mod sig_bind;
mod strings;
mod tracer;
mod vault;
mod vm;
mod vm_host;
mod wipe;

pub use apk_cert::{cert_sha256_from_apk_bytes, cert_sha256_from_apk_path, own_apk_cert_sha256};
pub use assets::{decrypt_asset, looks_encrypted};
pub use classes::decrypt_class_payload;
pub use ct::constant_time_equals_hex;
pub use detect::{
    DetectReport, EMU_DEVICES, EMU_PROPS, EnvProbe, HOOK_MAPS, HOOK_THREADS, HOOK_TRACER,
    LiveProbe, MockProbe, ROOT_MAGISK_KSU, ROOT_MOUNTS, ROOT_PROPS, ROOT_SU_PATH, detect_emulator,
    detect_emulator_with, detect_hooking, detect_hooking_with, detect_root, detect_root_with,
    find_hook_map_marker, mounts_root_signals, thread_name_looks_hooked,
};
pub use integrity::{detect_self_library_tamper, maps_library_tampered, prologue_looks_hooked};
pub use maps::{detect_self_suspicious_maps, find_suspicious_marker, maps_look_suspicious};
pub use root_hiding::{
    DEFAULT_HIDE_THRESHOLD, HideReport, detect_root_hiding, detect_root_hiding_with,
    overlay_system_hits, parse_mountinfo_line,
};
pub use sig_bind::recover_stored_key;
pub use strings::{
    decrypt_bound_vault_entry, decrypt_masked_vault_entry, decrypt_vault_entry, recover_master_key,
};
pub use tracer::{is_being_traced, parse_tracer_pid, read_self_tracer_pid};
pub use vault::unmask_vault_key;

use jni::objects::{JByteArray, JClass, JLongArray, JObject, JObjectArray, JString};
use jni::sys::{JNI_VERSION_1_6, jboolean, jbyteArray, jdouble, jfloat, jint, jlong, jstring};
use jni::{JNIEnv, JavaVM, NativeMethod};

/// Register natives when the JVM / ART loads `libtakya_runtime_jni`.
#[unsafe(no_mangle)]
pub extern "system" fn JNI_OnLoad(vm: JavaVM, _reserved: *mut std::ffi::c_void) -> jint {
    let Ok(mut env) = vm.get_env() else {
        return 0;
    };
    let methods = [
        NativeMethod {
            name: "nativeReadTracerPid".into(),
            sig: "()I".into(),
            fn_ptr: native_read_tracer_pid as *mut _,
        },
        NativeMethod {
            name: "nativeIsBeingTraced".into(),
            sig: "()Z".into(),
            fn_ptr: native_is_being_traced as *mut _,
        },
        NativeMethod {
            name: "nativeDetectSuspiciousMaps".into(),
            sig: "()Z".into(),
            fn_ptr: native_detect_suspicious_maps as *mut _,
        },
        NativeMethod {
            name: "nativeDetectLibraryTamper".into(),
            sig: "()Z".into(),
            fn_ptr: native_detect_library_tamper as *mut _,
        },
        NativeMethod {
            name: "nativeDetectRoot".into(),
            sig: "()I".into(),
            fn_ptr: native_detect_root as *mut _,
        },
        NativeMethod {
            name: "nativeDetectRootDetail".into(),
            sig: "()Ljava/lang/String;".into(),
            fn_ptr: native_detect_root_detail as *mut _,
        },
        NativeMethod {
            name: "nativeDetectHooking".into(),
            sig: "()I".into(),
            fn_ptr: native_detect_hooking as *mut _,
        },
        NativeMethod {
            name: "nativeDetectHookingDetail".into(),
            sig: "()Ljava/lang/String;".into(),
            fn_ptr: native_detect_hooking_detail as *mut _,
        },
        NativeMethod {
            name: "nativeDetectEmulator".into(),
            sig: "()I".into(),
            fn_ptr: native_detect_emulator as *mut _,
        },
        NativeMethod {
            name: "nativeDetectEmulatorDetail".into(),
            sig: "()Ljava/lang/String;".into(),
            fn_ptr: native_detect_emulator_detail as *mut _,
        },
        NativeMethod {
            name: "nativeDetectRootHiding".into(),
            sig: "()I".into(),
            fn_ptr: native_detect_root_hiding as *mut _,
        },
        NativeMethod {
            name: "nativeDetectRootHidingScore".into(),
            sig: "()I".into(),
            fn_ptr: native_detect_root_hiding_score as *mut _,
        },
        NativeMethod {
            name: "nativeDetectRootHidingDetail".into(),
            sig: "()Ljava/lang/String;".into(),
            fn_ptr: native_detect_root_hiding_detail as *mut _,
        },
        NativeMethod {
            name: "nativeConstantTimeEqualsHex".into(),
            sig: "(Ljava/lang/String;Ljava/lang/String;)Z".into(),
            fn_ptr: native_constant_time_equals_hex as *mut _,
        },
        NativeMethod {
            name: "nativeDecryptString".into(),
            sig: "([B[B[BII)Ljava/lang/String;".into(),
            fn_ptr: native_decrypt_string as *mut _,
        },
        NativeMethod {
            name: "nativeDecryptBoundString".into(),
            sig: "([B[B[BIIZ)Ljava/lang/String;".into(),
            fn_ptr: native_decrypt_bound_string as *mut _,
        },
        NativeMethod {
            name: "nativeRecoverBoundKey".into(),
            sig: "([B)[B".into(),
            fn_ptr: native_recover_bound_key as *mut _,
        },
        NativeMethod {
            name: "nativeCertSha256".into(),
            sig: "()[B".into(),
            fn_ptr: native_cert_sha256 as *mut _,
        },
        NativeMethod {
            name: "nativeDecryptAsset".into(),
            sig: "([BLjava/lang/String;[B[B[BZZ)[B".into(),
            fn_ptr: native_decrypt_asset as *mut _,
        },
        NativeMethod {
            name: "nativeVmInit".into(),
            sig: "([B[B[B[BI)V".into(),
            fn_ptr: native_vm_init as *mut _,
        },
        NativeMethod {
            name: "nativeVmExecI".into(),
            sig: "(I[J)I".into(),
            fn_ptr: native_vm_exec_i as *mut _,
        },
        NativeMethod {
            name: "nativeVmExecJ".into(),
            sig: "(I[J)J".into(),
            fn_ptr: native_vm_exec_j as *mut _,
        },
        NativeMethod {
            name: "nativeVmExecF".into(),
            sig: "(I[J)F".into(),
            fn_ptr: native_vm_exec_f as *mut _,
        },
        NativeMethod {
            name: "nativeVmExecD".into(),
            sig: "(I[J)D".into(),
            fn_ptr: native_vm_exec_d as *mut _,
        },
        NativeMethod {
            name: "nativeVmExecV2".into(),
            sig: "(I[J[Ljava/lang/Object;)V".into(),
            fn_ptr: native_vm_exec_v2 as *mut _,
        },
        NativeMethod {
            name: "nativeVmExecI2".into(),
            sig: "(I[J[Ljava/lang/Object;)I".into(),
            fn_ptr: native_vm_exec_i2 as *mut _,
        },
        NativeMethod {
            name: "nativeVmExecJ2".into(),
            sig: "(I[J[Ljava/lang/Object;)J".into(),
            fn_ptr: native_vm_exec_j2 as *mut _,
        },
        NativeMethod {
            name: "nativeVmExecF2".into(),
            sig: "(I[J[Ljava/lang/Object;)F".into(),
            fn_ptr: native_vm_exec_f2 as *mut _,
        },
        NativeMethod {
            name: "nativeVmExecD2".into(),
            sig: "(I[J[Ljava/lang/Object;)D".into(),
            fn_ptr: native_vm_exec_d2 as *mut _,
        },
        NativeMethod {
            name: "nativeVmExecO2".into(),
            sig: "(I[J[Ljava/lang/Object;)Ljava/lang/Object;".into(),
            fn_ptr: native_vm_exec_o2 as *mut _,
        },
        NativeMethod {
            name: "nativeDecryptClassPayload".into(),
            sig: "([B[B[BZ)[B".into(),
            fn_ptr: native_decrypt_class_payload as *mut _,
        },
    ];
    if env
        .register_native_methods("io/nubit/takya/runtime/TakyaNativeBridge", &methods)
        .is_err()
    {
        return 0;
    }
    JNI_VERSION_1_6
}

extern "system" fn native_read_tracer_pid(_env: JNIEnv, _class: JClass) -> jint {
    read_self_tracer_pid()
}

extern "system" fn native_is_being_traced(_env: JNIEnv, _class: JClass) -> jboolean {
    jboolean::from(is_being_traced())
}

extern "system" fn native_detect_suspicious_maps(_env: JNIEnv, _class: JClass) -> jboolean {
    jboolean::from(detect_self_suspicious_maps())
}

extern "system" fn native_detect_library_tamper(_env: JNIEnv, _class: JClass) -> jboolean {
    jboolean::from(detect_self_library_tamper())
}

extern "system" fn native_detect_root(_env: JNIEnv, _class: JClass) -> jint {
    detect_root().bits as jint
}

extern "system" fn native_detect_root_detail(env: JNIEnv, _class: JClass) -> jstring {
    new_detail_string(env, &detect_root().detail_line())
}

extern "system" fn native_detect_hooking(_env: JNIEnv, _class: JClass) -> jint {
    detect_hooking().bits as jint
}

extern "system" fn native_detect_hooking_detail(env: JNIEnv, _class: JClass) -> jstring {
    new_detail_string(env, &detect_hooking().detail_line())
}

extern "system" fn native_detect_emulator(_env: JNIEnv, _class: JClass) -> jint {
    detect_emulator().bits as jint
}

extern "system" fn native_detect_emulator_detail(env: JNIEnv, _class: JClass) -> jstring {
    new_detail_string(env, &detect_emulator().detail_line())
}

extern "system" fn native_detect_root_hiding(_env: JNIEnv, _class: JClass) -> jint {
    detect_root_hiding().bits as jint
}

extern "system" fn native_detect_root_hiding_score(_env: JNIEnv, _class: JClass) -> jint {
    detect_root_hiding().score as jint
}

extern "system" fn native_detect_root_hiding_detail(env: JNIEnv, _class: JClass) -> jstring {
    new_detail_string(env, &detect_root_hiding().detail_line())
}

fn new_detail_string(env: JNIEnv, detail: &str) -> jstring {
    env.new_string(detail)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

extern "system" fn native_constant_time_equals_hex(
    mut env: JNIEnv,
    _class: JClass,
    left: JString,
    right: JString,
) -> jboolean {
    let left = jstring_to_string(&mut env, &left);
    let right = jstring_to_string(&mut env, &right);
    match (left, right) {
        (Some(a), Some(b)) => jboolean::from(constant_time_equals_hex(&a, &b)),
        _ => 0,
    }
}

extern "system" fn native_decrypt_string(
    mut env: JNIEnv,
    _class: JClass,
    masked_key: JByteArray,
    nonce: JByteArray,
    payload: JByteArray,
    id: jint,
    salt: jint,
) -> jstring {
    let mut masked_key = env.convert_byte_array(&masked_key).unwrap_or_default();
    let mut nonce = env.convert_byte_array(&nonce).unwrap_or_default();
    let payload = env.convert_byte_array(&payload).unwrap_or_default();
    let result = guard::no_panic("a string", || {
        decrypt_masked_vault_entry(&masked_key, &nonce, &payload, id, salt)
    });
    crate::wipe::wipe_bytes(&mut masked_key);
    crate::wipe::wipe_bytes(&mut nonce);
    match result {
        Ok(text) => env
            .new_string(text)
            .map(|s| s.into_raw())
            .unwrap_or(std::ptr::null_mut()),
        Err(message) => {
            let _ = env.throw_new("java/lang/IllegalStateException", message);
            std::ptr::null_mut()
        }
    }
}

extern "system" fn native_decrypt_bound_string(
    mut env: JNIEnv,
    _class: JClass,
    bind_table: JByteArray,
    nonce: JByteArray,
    payload: JByteArray,
    id: jint,
    salt: jint,
    native_mode: jboolean,
) -> jstring {
    let bind_table = env.convert_byte_array(&bind_table).unwrap_or_default();
    let mut nonce = env.convert_byte_array(&nonce).unwrap_or_default();
    let payload = env.convert_byte_array(&payload).unwrap_or_default();
    let result = guard::no_panic("a string", || {
        decrypt_bound_vault_entry(&bind_table, &nonce, &payload, id, salt, native_mode != 0)
    });
    crate::wipe::wipe_bytes(&mut nonce);
    match result {
        Ok(text) => env
            .new_string(text)
            .map(|s| s.into_raw())
            .unwrap_or(std::ptr::null_mut()),
        Err(message) => {
            let _ = env.throw_new("java/lang/IllegalStateException", message);
            std::ptr::null_mut()
        }
    }
}

extern "system" fn native_recover_bound_key(
    env: JNIEnv,
    _class: JClass,
    bind_table: JByteArray,
) -> jbyteArray {
    let bind_table = env.convert_byte_array(&bind_table).unwrap_or_default();
    let Some(cert) = own_apk_cert_sha256() else {
        return std::ptr::null_mut();
    };
    match recover_stored_key(&bind_table, &cert) {
        Some(mut key) => {
            let array = env
                .byte_array_from_slice(&key)
                .map(|a| a.into_raw())
                .unwrap_or(std::ptr::null_mut());
            crate::wipe::wipe_key(&mut key);
            array
        }
        None => std::ptr::null_mut(),
    }
}

extern "system" fn native_cert_sha256(env: JNIEnv, _class: JClass) -> jbyteArray {
    match own_apk_cert_sha256() {
        Some(digest) => env
            .byte_array_from_slice(&digest)
            .map(|a| a.into_raw())
            .unwrap_or(std::ptr::null_mut()),
        None => std::ptr::null_mut(),
    }
}

#[allow(clippy::too_many_arguments)]
extern "system" fn native_decrypt_asset(
    mut env: JNIEnv,
    _class: JClass,
    blob: JByteArray,
    path: JString,
    bind_table: JByteArray,
    vault_key: JByteArray,
    vault_nonce: JByteArray,
    native_mode: jboolean,
    signature_bound: jboolean,
) -> jbyteArray {
    let blob = env.convert_byte_array(&blob).unwrap_or_default();
    let path = jstring_to_string(&mut env, &path).unwrap_or_default();
    let bind_table = env.convert_byte_array(&bind_table).unwrap_or_default();
    let mut vault_key = env.convert_byte_array(&vault_key).unwrap_or_default();
    let mut vault_nonce = env.convert_byte_array(&vault_nonce).unwrap_or_default();
    let result = guard::no_panic("an asset", || {
        decrypt_asset(
            &blob,
            &path,
            &bind_table,
            &vault_key,
            &vault_nonce,
            native_mode != 0,
            signature_bound != 0,
        )
    });
    crate::wipe::wipe_bytes(&mut vault_key);
    crate::wipe::wipe_bytes(&mut vault_nonce);
    match result {
        Ok(mut plain) => {
            let array = env
                .byte_array_from_slice(&plain)
                .map(|a| a.into_raw())
                .unwrap_or(std::ptr::null_mut());
            crate::wipe::wipe_bytes(&mut plain);
            array
        }
        Err(message) => {
            let _ = env.throw_new("java/lang/IllegalStateException", message);
            std::ptr::null_mut()
        }
    }
}

extern "system" fn native_decrypt_class_payload(
    mut env: JNIEnv,
    _class: JClass,
    blob: JByteArray,
    key: JByteArray,
    bind_table: JByteArray,
    signature_bound: jboolean,
) -> jbyteArray {
    let blob = env.convert_byte_array(&blob).unwrap_or_default();
    let mut key = env.convert_byte_array(&key).unwrap_or_default();
    let bind_table = env.convert_byte_array(&bind_table).unwrap_or_default();
    let result = guard::no_panic("the class payload", || {
        decrypt_class_payload(&blob, &key, &bind_table, signature_bound != 0)
    });
    crate::wipe::wipe_bytes(&mut key);
    match result {
        Ok(mut plain) => {
            let array = env
                .byte_array_from_slice(&plain)
                .map(|a| a.into_raw())
                .unwrap_or(std::ptr::null_mut());
            crate::wipe::wipe_bytes(&mut plain);
            array
        }
        Err(message) => {
            let _ = env.throw_new("java/lang/IllegalStateException", message);
            std::ptr::null_mut()
        }
    }
}

extern "system" fn native_vm_init(
    mut env: JNIEnv,
    _class: JClass,
    blobs: JByteArray,
    key: JByteArray,
    isa: JByteArray,
    bind: JByteArray,
    mode: jint,
) {
    let blobs = env.convert_byte_array(&blobs).unwrap_or_default();
    let key = env.convert_byte_array(&key).unwrap_or_default();
    let isa = env.convert_byte_array(&isa).unwrap_or_default();
    let bind = env.convert_byte_array(&bind).unwrap_or_default();
    if let Err(message) = vm::init_vault(&blobs, &key, &isa, &bind, mode) {
        let _ = env.throw_new("java/lang/IllegalStateException", message);
    }
}

fn vm_args(env: &mut JNIEnv, args: &JLongArray) -> Vec<i64> {
    let len = env.get_array_length(args).unwrap_or(0);
    if len <= 0 {
        return Vec::new();
    }
    let mut buf = vec![0i64; len as usize];
    let _ = env.get_long_array_region(args, 0, &mut buf);
    buf
}

fn vm_fail(env: &mut JNIEnv, err: vm::ExecError) {
    match err {
        vm::ExecError::DivByZero => {
            let _ = env.throw_new("java/lang/ArithmeticException", "/ by zero");
        }
        vm::ExecError::Thrown => {}
        vm::ExecError::State(message) => {
            // An exception left pending by the call that failed would make this throw abort
            // the process: the state error replaces it.
            if env.exception_check().unwrap_or(false) {
                let _ = env.exception_clear();
            }
            let _ = env.throw_new("java/lang/IllegalStateException", message);
        }
    }
}

fn vm_exec2(
    env: &mut JNIEnv,
    id: jint,
    prims: &JLongArray,
    objs: &JObjectArray,
) -> std::result::Result<(u64, takya_vm::Prim, jni::sys::jobject), vm::ExecError> {
    let packed = vm_args(env, prims);
    let _ = env.ensure_local_capacity(64);
    let _ = env.push_local_frame(128);
    let len = env.get_array_length(objs).unwrap_or(0);
    let mut imported = Vec::new();
    for i in 0..len {
        imported.push(
            env.get_object_array_element(objs, i)
                .unwrap_or(JObject::null()),
        );
    }
    let mut host = crate::vm_host::JniHost::new(env);
    let mut handles = Vec::new();
    for obj in &imported {
        handles.push(host.import_object(obj).unwrap_or(0));
    }
    let result = vm::exec_with_host(id, &packed, &handles, &mut host);
    let exported = match &result {
        Ok((bits, takya_vm::Prim::Object)) => host.export_object(*bits).as_raw(),
        _ => std::ptr::null_mut(),
    };
    let pending = if matches!(result, Err(vm::ExecError::Thrown)) {
        host.take_pending()
    } else {
        None
    };
    drop(host);
    if let Some(thrown) = pending {
        let thrown = jni::objects::JThrowable::from(thrown);
        let _ = env.throw(thrown);
    }
    // Leave the local frame in place until the native method returns; ART
    // releases it with the native frame. Popping here would invalidate the
    // returned object.
    result.map(|(bits, kind)| (bits, kind, exported))
}

fn finish_exec2(
    env: &mut JNIEnv,
    result: std::result::Result<(u64, takya_vm::Prim, jni::sys::jobject), vm::ExecError>,
) -> u64 {
    match result {
        Ok((bits, _, _)) => bits,
        Err(err) => {
            vm_fail(env, err);
            0
        }
    }
}

extern "system" fn native_vm_exec_v2(
    mut env: JNIEnv,
    _class: JClass,
    id: jint,
    prims: JLongArray,
    objs: JObjectArray,
) {
    let result = vm_exec2(&mut env, id, &prims, &objs);
    let _ = finish_exec2(&mut env, result);
}

extern "system" fn native_vm_exec_i2(
    mut env: JNIEnv,
    _class: JClass,
    id: jint,
    prims: JLongArray,
    objs: JObjectArray,
) -> jint {
    let result = vm_exec2(&mut env, id, &prims, &objs);
    finish_exec2(&mut env, result) as i32
}

extern "system" fn native_vm_exec_j2(
    mut env: JNIEnv,
    _class: JClass,
    id: jint,
    prims: JLongArray,
    objs: JObjectArray,
) -> jlong {
    let result = vm_exec2(&mut env, id, &prims, &objs);
    finish_exec2(&mut env, result) as i64
}

extern "system" fn native_vm_exec_f2(
    mut env: JNIEnv,
    _class: JClass,
    id: jint,
    prims: JLongArray,
    objs: JObjectArray,
) -> jfloat {
    let result = vm_exec2(&mut env, id, &prims, &objs);
    f32::from_bits(finish_exec2(&mut env, result) as u32)
}

extern "system" fn native_vm_exec_d2(
    mut env: JNIEnv,
    _class: JClass,
    id: jint,
    prims: JLongArray,
    objs: JObjectArray,
) -> jdouble {
    let result = vm_exec2(&mut env, id, &prims, &objs);
    f64::from_bits(finish_exec2(&mut env, result))
}

extern "system" fn native_vm_exec_o2(
    mut env: JNIEnv,
    _class: JClass,
    id: jint,
    prims: JLongArray,
    objs: JObjectArray,
) -> jni::sys::jobject {
    match vm_exec2(&mut env, id, &prims, &objs) {
        Ok((_, _, obj)) => obj,
        Err(_) => std::ptr::null_mut(),
    }
}

extern "system" fn native_vm_exec_i(
    mut env: JNIEnv,
    _class: JClass,
    id: jint,
    args: JLongArray,
) -> jint {
    let packed = vm_args(&mut env, &args);
    match vm::exec(id, &packed) {
        Ok(bits) => bits as i32,
        Err(err) => {
            vm_fail(&mut env, err);
            0
        }
    }
}

extern "system" fn native_vm_exec_j(
    mut env: JNIEnv,
    _class: JClass,
    id: jint,
    args: JLongArray,
) -> jlong {
    let packed = vm_args(&mut env, &args);
    match vm::exec(id, &packed) {
        Ok(bits) => bits as i64,
        Err(err) => {
            vm_fail(&mut env, err);
            0
        }
    }
}

extern "system" fn native_vm_exec_f(
    mut env: JNIEnv,
    _class: JClass,
    id: jint,
    args: JLongArray,
) -> jfloat {
    let packed = vm_args(&mut env, &args);
    match vm::exec(id, &packed) {
        Ok(bits) => f32::from_bits(bits as u32),
        Err(err) => {
            vm_fail(&mut env, err);
            0.0
        }
    }
}

extern "system" fn native_vm_exec_d(
    mut env: JNIEnv,
    _class: JClass,
    id: jint,
    args: JLongArray,
) -> jdouble {
    let packed = vm_args(&mut env, &args);
    match vm::exec(id, &packed) {
        Ok(bits) => f64::from_bits(bits),
        Err(err) => {
            vm_fail(&mut env, err);
            0.0
        }
    }
}

fn jstring_to_string(env: &mut JNIEnv, value: &JString) -> Option<String> {
    env.get_string(value).ok().map(|s| s.into())
}
