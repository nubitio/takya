//! JNI entry points for `io.nubit.takya.runtime.TakyaNativeBridge`.
//!
//! The Java class names and method signatures are part of the ABI. R8 keep
//! rules must preserve `TakyaNativeBridge` and every `native` method.

mod ct;
mod maps;
mod tracer;

pub use ct::constant_time_equals_hex;
pub use maps::{detect_self_suspicious_maps, find_suspicious_marker, maps_look_suspicious};
pub use tracer::{is_being_traced, parse_tracer_pid, read_self_tracer_pid};

use jni::JNIEnv;
use jni::objects::{JClass, JString};
use jni::sys::{jboolean, jint};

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

fn jstring_to_string(env: &mut JNIEnv, value: &JString) -> Option<String> {
    env.get_string(value).ok().map(|s| s.into())
}
