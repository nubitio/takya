# Validación Etapa 5 — integridad runtime y `takya-runtime-jni`

Fecha: 2026-12-23  
Alcance: `takya-integrity`, runtime Android (`TakyaIntegrity`, `TakyaNativeBridge`), crate JNI `runtime/takya-runtime-jni`, CLI `takya protect` / `takya verify-integrity`, plugin Gradle, samples `sample-kotlin-compose` y `sample-jni`.

## Modelo de amenazas (honesto)

Takya mitiga reempaquetado casual, re-firma no autorizada y depuración trivial en builds de producción. Un atacante con dispositivo rooteado, Frida/Xposed y tiempo suficiente puede parchear cualquier chequeo que corra solo en el cliente. La integridad runtime **no reemplaza** Play Integrity API ni validación en servidor.

Con **Google Play App Signing**, `expectedCertSha256` debe ser la huella de la *App Signing Key*, no la *Upload Key* del keystore de CI.

En AAB, Play reempaqueta splits. El runtime hashea los `classes*.dex` del APK base instalado (`sourceDir`).

## Comandos de calidad

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Resultado en este entorno: los tres comandos terminaron en verde.

`cargo test --workspace` incluye:

| Crate / test | Resultado |
|---|---|
| `takya-integrity` normaliza SHA-256 con `:` o hex de 64 chars | OK |
| Manifiesto compacto `takya-integrity/v1` determinista | OK |
| Hash de `classes*.dex` en APK y `base/dex` + módulos dinámicos AAB | OK |
| Tamper de DEX detectado | OK |
| `takya-runtime-jni` parser `TracerPid` + lectura real de `/proc/self/status` | OK (`TracerPid` ≥ 0) |
| `/proc/self/maps` real en Linux; detecta `frida-agent`, `frida-gadget`, `libxposed`, `lsposed`, `substrate` | OK |
| Comparación hex en tiempo constante (match y mismatch) | OK |
| CLI `takya protect --integrity` fija `TakyaIntegrityPin.CONFIG`, embebe `assets/takya-integrity.json` y `verify-integrity` falla al alterar un DEX, reescribir el JSON o pasar `--expected-cert-sha256` distinto | OK |

## JNI real en vivo (Rust `cdylib` ↔ JVM)

```bash
cargo build -p takya-runtime-jni
mkdir -p /tmp/takya-jni-classes
javac -d /tmp/takya-jni-classes \
  runtime/takya-runtime-android/src/main/java/io/nubit/takya/runtime/TakyaNativeBridge.java \
  runtime/takya-runtime-android/src/main/java/io/nubit/takya/runtime/TakyaIntegrityPolicy.java \
  runtime/takya-runtime-android/src/main/java/io/nubit/takya/runtime/TakyaIntegrityManifest.java \
  runtime/takya-runtime-android/src/test/java/io/nubit/takya/runtime/TakyaNativeBridgeCheck.java \
  runtime/takya-runtime-android/src/test/java/io/nubit/takya/runtime/TakyaIntegrityManifestCheck.java \
  runtime/takya-runtime-android/src/main/java/io/nubit/takya/runtime/TakyaIntegrityConfig.java \
  runtime/takya-runtime-android/src/main/java/io/nubit/takya/runtime/TakyaIntegrityPin.java \
  runtime/takya-runtime-android/src/test/java/io/nubit/takya/runtime/TakyaIntegrityConfigCheck.java
java -Djava.library.path=target/debug -cp /tmp/takya-jni-classes \
  io.nubit.takya.runtime.TakyaNativeBridgeCheck
java -cp /tmp/takya-jni-classes \
  io.nubit.takya.runtime.TakyaIntegrityManifestCheck
java -cp /tmp/takya-jni-classes \
  io.nubit.takya.runtime.TakyaIntegrityConfigCheck
```

Salida real:

```text
OK jni tracerPid=0 traced=false suspiciousMaps=false constantTimeEqualsHex=match+mismatch
OK parsed integrity manifest with 2 dex entries
```

`libtakya_runtime_jni.so` de host: `target/debug/libtakya_runtime_jni.so`.

Sin `-Djava.library.path`, el harness falla con `libtakya_runtime_jni.so did not load`. En Android, `TakyaNativeBridge` captura `UnsatisfiedLinkError` y deja `nativeAvailable=false`.

## Compilación Android (`cargo-ndk`)

NDK 26.3.11579264 presente en `/tmp/android-sdk/ndk/26.3.11579264`.

```bash
export ANDROID_NDK_HOME=/tmp/android-sdk/ndk/26.3.11579264
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 \
  -o /tmp/takya-jniLibs \
  build -p takya-runtime-jni --release
file /tmp/takya-jniLibs/arm64-v8a/libtakya_runtime_jni.so
```

| ABI | Artefacto | Resultado |
|---|---|---|
| `arm64-v8a` | `libtakya_runtime_jni.so` (507896 bytes) | ELF 64-bit LSB shared object, ARM aarch64 |
| `armeabi-v7a` | `libtakya_runtime_jni.so` (347796 bytes) | OK |
| `x86_64` | `libtakya_runtime_jni.so` (483480 bytes) | OK |

## Plugin Gradle

```bash
cargo build -p takya-cli
cd gradle-plugin
./gradlew test functionalTest --no-configuration-cache -PtakyaCliBinary=../target/debug/takya
```

Resultado: `BUILD SUCCESSFUL`. El DSL serializa `integrity.{enabled,expectedCertSha256,policy,checkSignature,checkDex,checkDebug,enableJni}`. Las reglas `-keep` preservan `TakyaNativeBridge` y `native <methods>`.

## Sample Android

Android SDK en `/tmp/android-sdk` (platforms 34/35, build-tools 34.0.0/35.0.0). Keystore de sample: `samples/sample-kotlin-compose/keystore/takya-sample.jks` (alias `takya`, SHA-256 `7faf26e1f2cd013827574da951bd77ebc800727caa64999b8b9f978e04535f91`).

```bash
export ANDROID_HOME=/tmp/android-sdk
cargo build -p takya-cli
cd samples/sample-kotlin-compose
./gradlew :app:assembleRelease :app:bundleRelease --configuration-cache
```

| Validación | Resultado |
|---|---|
| `assembleRelease` + `bundleRelease` | BUILD SUCCESSFUL |
| Configuration Cache | primera pasada `Configuration cache entry stored.`; pasada posterior `Configuration cache entry reused.` |
| APK `takya protect` | `encrypted 5`, `resources obfuscated 261`, `integrity: policy=report_only dex=1 manifest=assets/takya-integrity.json` |
| AAB `takya protect` | `encrypted 5`, `resources obfuscated 267`, manifiesto en `base/assets/takya-integrity.json` |
| Re-firma | `Takya: re-signed APK app-release.apk with apksigner`; AAB `jar signed.` |
| `apksigner verify --print-certs` | SHA-256 `7faf26e1f2cd013827574da951bd77ebc800727caa64999b8b9f978e04535f91` |
| `takya verify-integrity` APK | `manifest_present: true`, `dex_matches: true`, `signature_matches: true` |
| `takya verify-integrity` AAB | `dex_matches: true`, `signature_matches: skipped` (la comparación de certificado AAB queda para los APK instalables) |
| R8 | `TakyaIntegrity` / `TakyaNativeBridge` conservan el nombre; el DEX contiene `nativeReadTracerPid` y `nativeConstantTimeEqualsHex` |
| String cifrado | `https://api.takya.example/v1/sample-secret` ausente del DEX |

### Detección real de tamper / re-firma

Sobre el APK release firmado del sample:

```bash
takya verify-integrity app-release.apk
# OK, signature_matches: true

# 1) alterar el último byte de classes.dex
takya verify-integrity /tmp/takya-tamper/tampered.apk
# dex_matches: false
# finding: DEX tamper detected for classes.dex: expected 1c4416c4… size 1058256, found 26fb8b38…
# exit 5

# 2) comparar contra otro certificado
takya verify-integrity app-release.apk \
  --expected-cert-sha256 cb693090fd452ec54d504dc4f9df3256e439926223ce3c3da940ea074754d822
# signature_matches: false
# finding: APK signing certificate SHA-256 7faf26e1… does not match expected cb693090…
# exit 5
```

`sample-jni` `assembleRelease` también terminó en `BUILD SUCCESSFUL`. El APK empaquetó `lib/{arm64-v8a,armeabi-v7a,x86_64}/libtakya_runtime_jni.so` y `assets/takya-integrity.json`; `verify-integrity` reportó `signature_matches: true`.

## Estado del MVP

Las Etapas 0–5 quedan implementadas: motor DEX, cifrado de strings, plugin Gradle, ofuscación de recursos e integridad runtime con JNI nativo opt-in. No se publica nada en crates.io ni Maven Central.

## Limitaciones técnicas conocidas

- Los chequeos de cliente se pueden parchear en un dispositivo comprometido.
- Play App Signing exige configurar la huella de la App Signing Key.
- El hash de DEX cubre el APK base instalado; no enumera todos los splits que Play genera a partir de un AAB.
- Si `libtakya_runtime_jni.so` no está empaquetado para la ABI del dispositivo, `nativeAvailable=false` y se omiten `TracerPid` / maps. La comparación de certificado sigue en Java/Kotlin en tiempo constante.
- `sample-kotlin-compose` no empaqueta el `.so` por defecto; `sample-jni` sí lo hace cuando las `.so` están en `jniLibs` (artefactos de build, no versionados).
- No se ejecutaron tests instrumentados en dispositivo/emulador. El harness JNI sí corrió contra la JVM de host y `/proc` real de Linux.
- Un APK/AAB modificado sigue necesitando `zipalign` + `apksigner` o `jarsigner`.
