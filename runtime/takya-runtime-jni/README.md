# takya-runtime-jni

Native integrity checks and the phase-1 VM interpreter for Takya, loaded by `io.nubit.takya.runtime.TakyaNativeBridge`.

## Host Linux build (CI)

```bash
cargo build -p takya-runtime-jni
# produces target/debug/libtakya_runtime_jni.so
```

Unit tests cover the `TracerPid` parser, `/proc/self/status`, `/proc/self/maps`, constant-time hex comparison, and the injectable root / hooking / emulator probes:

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
| `nativeDetectLibraryTamper` | `Java_io_nubit_takya_runtime_TakyaNativeBridge_nativeDetectLibraryTamper` | Conservative check that `libtakya_runtime_jni` is not mapped `rwx` / non-executable, plus a trampoline probe on a native prologue |
| `nativeDetectRoot` / `nativeDetectRootDetail` | registered via `JNI_OnLoad` | Bitmask + detail of `su`/Magisk/KernelSU paths, mounts and root-related properties |
| `nativeDetectHooking` / `nativeDetectHookingDetail` | registered via `JNI_OnLoad` | Bitmask + detail of Frida/Zygisk/LSPosed/Xposed/Substrate maps, thread names and `TracerPid` |
| `nativeDetectEmulator` / `nativeDetectEmulatorDetail` | registered via `JNI_OnLoad` | Bitmask + detail of emulator properties and `/dev/qemu_pipe` / `/dev/goldfish_pipe` |
| `nativeDetectRootHiding` / `Score` / `Detail` | registered via `JNI_OnLoad` | Hidden-root bitmask, score and detail (Zygisk / Shamiko / mount namespace / syscall `su`) |
| `nativeConstantTimeEqualsHex` | `Java_io_nubit_takya_runtime_TakyaNativeBridge_nativeConstantTimeEqualsHex` | Constant-time SHA-256 hex comparison |
| `nativeDecryptString` | registered via `JNI_OnLoad` | Unmask the per-build vault key and decrypt one vault entry; recovered key bytes are wiped afterwards |
| `nativeDecryptBoundString` | registered via `JNI_OnLoad` | Recover a signature-bound key using the APK Signing Block digest, then decrypt |
| `nativeRecoverBoundKey` / `nativeCertSha256` | registered via `JNI_OnLoad` | Unwrap `BIND` or return the native certificate SHA-256 |
| `nativeDecryptAsset` | registered via `JNI_OnLoad` | Decrypt a `TKA1` asset blob; the master stays in the `.so` when `vaultMode=native` |

## Native vault (`vaultMode = "native"`)

The protector stores `TakyaStringVault.KEY` XOR-masked and a per-build `NONCE`. The mask is
`SHA-256(pepper || nonce || "takya-native-vault-mask-v1")`, where the nonce is derived from the
build key so a fixed seed stays reproducible. Dumping the DEX alone does not yield the raw
ChaCha20 key. This raises the cost of casual extraction; it is not a hardware-backed secret.

When `signatureBinding` is also on, `KEY` is empty and `BIND` holds wrapped copies of the
masked key. Unwrapping uses the SHA-256 of the signing certificate read from the APK
Signing Block, not from `PackageManager`. A re-signed APK does not recover a usable key.

## Library integrity signal

`nativeDetectLibraryTamper` looks at `/proc/self/maps` for `libtakya_runtime_jni` and flags
writable+executable mappings or a library that is present but not executable. It also inspects
one probe prologue for classic inline-hook trampolines. If the library is absent from `maps`,
the check stays clean to avoid false positives on host JVMs and unusual loaders. It does not
detect a carefully relocated clone, pages kept `r-xp`, or hooks that preserve the original
prologue, and it is not a substitute for Play Integrity.
