# sample-jni

Android sample that calls `TakyaNativeBridge` (`nativeReadTracerPid`, `nativeIsBeingTraced`, `nativeDetectSuspiciousMaps`, `nativeConstantTimeEqualsHex`) and `TakyaIntegrity.check`.

```bash
cargo build -p takya-cli -p takya-runtime-jni
# Optional: package Android ABIs when the NDK is installed
# cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 \
#   -o samples/sample-jni/app/src/main/jniLibs \
#   build -p takya-runtime-jni --release

export ANDROID_HOME=/path/to/android-sdk
cd samples/sample-jni
./gradlew :app:assembleRelease --configuration-cache
```

If `libtakya_runtime_jni.so` is not packaged, the activity still runs and reports `nativeAvailable=false`. Java fallbacks remain for constant-time hex comparison.
