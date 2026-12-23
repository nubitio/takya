# takya-runtime-jni

Native integrity checks for Takya, loaded by `io.nubit.takya.runtime.TakyaNativeBridge`.

## Host Linux build (CI)

```bash
cargo build -p takya-runtime-jni
# produces target/debug/libtakya_runtime_jni.so
```

Unit tests cover the `TracerPid` parser, `/proc/self/status`, `/proc/self/maps` and constant-time hex comparison:

```bash
cargo test -p takya-runtime-jni
```

## Android multi-ABI build (`cargo-ndk`)

Install the Android NDK and [`cargo-ndk`](https://github.com/bbqsrc/cargo-ndk):

```bash
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
cargo install cargo-ndk
export ANDROID_NDK_HOME=/path/to/ndk
cargo ndk \
  -t arm64-v8a \
  -t armeabi-v7a \
  -t x86_64 \
  -o runtime/takya-runtime-android/src/main/jniLibs \
  build -p takya-runtime-jni --release
```

Copy the resulting `libtakya_runtime_jni.so` files into the app `jniLibs` so AGP packages:

```text
lib/arm64-v8a/libtakya_runtime_jni.so
lib/armeabi-v7a/libtakya_runtime_jni.so
lib/x86_64/libtakya_runtime_jni.so
```

If the `.so` is missing for the device ABI, `TakyaNativeBridge` records `nativeAvailable=false` and the Java runtime continues with the remaining checks.

## JNI methods

| Java method | Native symbol | Purpose |
|---|---|---|
| `nativeReadTracerPid` | `Java_io_nubit_takya_runtime_TakyaNativeBridge_nativeReadTracerPid` | Parse `TracerPid` from `/proc/self/status` |
| `nativeIsBeingTraced` | `Java_io_nubit_takya_runtime_TakyaNativeBridge_nativeIsBeingTraced` | `true` when `TracerPid > 0` |
| `nativeDetectSuspiciousMaps` | `Java_io_nubit_takya_runtime_TakyaNativeBridge_nativeDetectSuspiciousMaps` | Scan `/proc/self/maps` for `frida-agent`, `frida-gadget`, `libxposed`, `lsposed`, `substrate` |
| `nativeConstantTimeEqualsHex` | `Java_io_nubit_takya_runtime_TakyaNativeBridge_nativeConstantTimeEqualsHex` | Constant-time SHA-256 hex comparison |
