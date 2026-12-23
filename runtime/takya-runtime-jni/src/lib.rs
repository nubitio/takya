//! JNI entry points for `io.nubit.takya.runtime.TakyaNativeBridge`.
//!
//! The Java class names and method signatures are part of the ABI. R8 keep
//! rules must preserve `TakyaNativeBridge` and every `native` method.

mod ct;
mod integrity;
mod maps;
mod strings;
mod tracer;
mod vault;
mod wipe;

pub use ct::constant_time_equals_hex;
pub use integrity::{detect_self_library_tamper, maps_library_tampered, prologue_looks_hooked};
pub use maps::{detect_self_suspicious_maps, find_suspicious_marker, maps_look_suspicious};
pub use strings::{decrypt_masked_vault_entry, decrypt_vault_entry};
pub use tracer::{is_being_traced, parse_tracer_pid, read_self_tracer_pid};
pub use vault::unmask_vault_key;

use jni::JNIEnv;
use jni::objects::{JByteArray, JClass, JString};
use jni::sys::{jboolean, jint, jstring};

/// `TakyaNativeBridge.nativeReadTracerPid()`
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_nubit_takya_runtime_TakyaNativeBridge_nativeReadTracerPid(
    _env: JNIEnv,
    _class: JClass,
) -> jint {
    read_self_tracer_pid()
}

/// `TakyaNativeBridge.nativeIsBeingTraced()`
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_nubit_takya_runtime_TakyaNativeBridge_nativeIsBeingTraced(
    _env: JNIEnv,
    _class: JClass,
) -> jboolean {
    jboolean::from(is_being_traced())
}

/// `TakyaNativeBridge.nativeDetectSuspiciousMaps()`
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_nubit_takya_runtime_TakyaNativeBridge_nativeDetectSuspiciousMaps(
    _env: JNIEnv,
    _class: JClass,
) -> jboolean {
    jboolean::from(detect_self_suspicious_maps())
}

/// `TakyaNativeBridge.nativeDetectLibraryTamper()`
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_nubit_takya_runtime_TakyaNativeBridge_nativeDetectLibraryTamper(
    _env: JNIEnv,
    _class: JClass,
) -> jboolean {
    jboolean::from(detect_self_library_tamper())
}

/// `TakyaNativeBridge.nativeConstantTimeEqualsHex(String, String)`
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_nubit_takya_runtime_TakyaNativeBridge_nativeConstantTimeEqualsHex(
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

/// `TakyaNativeBridge.nativeDecryptString(byte[], byte[], byte[], int)`
#[unsafe(no_mangle)]
pub extern "system" fn Java_io_nubit_takya_runtime_TakyaNativeBridge_nativeDecryptString(
    mut env: JNIEnv,
    _class: JClass,
    masked_key: JByteArray,
    nonce: JByteArray,
    payload: JByteArray,
    id: jint,
) -> jstring {
    let mut masked_key = env.convert_byte_array(&masked_key).unwrap_or_default();
    let mut nonce = env.convert_byte_array(&nonce).unwrap_or_default();
    let payload = env.convert_byte_array(&payload).unwrap_or_default();
    let result = decrypt_masked_vault_entry(&masked_key, &nonce, &payload, id);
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
