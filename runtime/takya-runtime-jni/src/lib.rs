//! JNI entry points for `io.nubit.takya.runtime.TakyaNativeBridge`.
//!
//! Methods are registered from `JNI_OnLoad` with `RegisterNatives` so the
//! `Java_io_nubit_takya_*` symbols are not exported from `.dynsym`.

mod ct;
mod detect;
mod integrity;
mod maps;
mod strings;
mod tracer;
mod vault;
mod wipe;

pub use ct::constant_time_equals_hex;
pub use detect::{
    DetectReport, EMU_DEVICES, EMU_PROPS, EnvProbe, HOOK_MAPS, HOOK_THREADS, HOOK_TRACER,
    LiveProbe, MockProbe, ROOT_MAGISK_KSU, ROOT_MOUNTS, ROOT_PROPS, ROOT_SU_PATH, detect_emulator,
    detect_emulator_with, detect_hooking, detect_hooking_with, detect_root, detect_root_with,
    find_hook_map_marker, mounts_root_signals, thread_name_looks_hooked,
};
pub use integrity::{detect_self_library_tamper, maps_library_tampered, prologue_looks_hooked};
pub use maps::{detect_self_suspicious_maps, find_suspicious_marker, maps_look_suspicious};
pub use strings::{decrypt_masked_vault_entry, decrypt_vault_entry};
pub use tracer::{is_being_traced, parse_tracer_pid, read_self_tracer_pid};
pub use vault::unmask_vault_key;

use jni::objects::{JByteArray, JClass, JString};
use jni::sys::{JNI_VERSION_1_6, jboolean, jint, jstring};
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
            name: "nativeConstantTimeEqualsHex".into(),
            sig: "(Ljava/lang/String;Ljava/lang/String;)Z".into(),
            fn_ptr: native_constant_time_equals_hex as *mut _,
        },
        NativeMethod {
            name: "nativeDecryptString".into(),
            sig: "([B[B[BII)Ljava/lang/String;".into(),
            fn_ptr: native_decrypt_string as *mut _,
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
    let result = decrypt_masked_vault_entry(&masked_key, &nonce, &payload, id, salt);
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

fn jstring_to_string(env: &mut JNIEnv, value: &JString) -> Option<String> {
    env.get_string(value).ok().map(|s| s.into())
}
