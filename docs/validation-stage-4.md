# Validación Etapa 4 — protección de recursos AAB y APK

Fecha: 2026-12-23  
Alcance: `takya-res` (`resources.pb` / `resources.arsc`), CLI `takya protect`, `takya-report.json`, plugin Gradle `resourceObfuscation`, sample `samples/sample-kotlin-compose`.

## Comandos de calidad

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build -p takya-cli
cd gradle-plugin
./gradlew test functionalTest --no-configuration-cache -PtakyaCliBinary=../target/debug/takya
```

Resultado en este entorno: los cinco comandos terminaron en verde.

`takya-res` modela `aapt.pb` con `#[derive(prost::Message)]`. `cargo build` / `cargo test` no requieren `protoc`.

## Tests de `takya-res`

| Validación | Resultado |
|---|---|
| Round-trip `resources.pb` (fixture AAB) | OK |
| Round-trip `resources.arsc` (fixture APK) | OK |
| Ofuscación AAB: nombres + rutas `base/res/`, preserva `@string/app_name`, `@mipmap/ic_launcher`, `google_app_id` | OK |
| Extensión `.9.png` conservada | OK |
| Ofuscación APK: `keyStrings` + string pool global + ZIP `res/*` | OK |
| `dry-run` no altera el artefacto y reporta el plan | OK |
| Rutas ya acortadas (`res/a.xml`, `res/b.9.png`) sin colisiones ZIP | OK |

## CLI

```bash
takya protect --input app.apk --output protected.apk \
  --obfuscate-resources \
  --resource-whitelist mipmap/ic_launcher* \
  --resource-whitelist string/app_name \
  --seed 74616b79612d726573 \
  --report takya-report.json
```

Flags equivalentes: `--resource-dry-run`. El JSON `takya-config/v1` acepta `resourceObfuscation.{enabled,whitelist,dryRun}`.

## Sample Android

Android SDK en `/tmp/android-sdk` (platforms 34/35, build-tools 34.0.0/35.0.0). `bundletool` 1.17.2 en `/tmp/bundletool.jar`.

```bash
export ANDROID_HOME=/tmp/android-sdk
cargo build -p takya-cli
cd samples/sample-kotlin-compose
./gradlew :app:assembleRelease :app:bundleRelease --configuration-cache
```

| Validación | Resultado |
|---|---|
| `assembleRelease` + `bundleRelease` | BUILD SUCCESSFUL |
| Configuration Cache | `Configuration cache entry stored.` / segunda pasada `Configuration cache entry reused.` |
| APK `takya protect` | `encrypted 1`, `resources obfuscated 261` |
| AAB `takya protect` | `encrypted 1`, `resources obfuscated 267` |
| APK `takya-report.json` | analyzed 269, obfuscated 261, paths renamed 10, excluded 8 (`manifest` 2, `user_whitelist` 2, `builtin_sdk` 4) |
| AAB `takya-report.json` | analyzed 275, obfuscated 267, paths renamed 75, excluded 8 |
| `aapt2 dump badging` APK | `application-label:'Takya Sample'` |
| `aapt2 dump resources` APK | conserva `string/app_name` y `mipmap/ic_launcher`; no aparecen `secret_badge` ni `internal_secret_label` |
| `takya inspect` / `takya verify` APK | 269 entradas legibles; DEX 038 OK |
| `takya inspect` / `takya verify` AAB | 275 entradas; `base/resources.pb` decodificado |
| `bundletool validate --bundle app-release.aab` | OK (exit 0) |
| `bundletool build-apks --mode=universal` | generó `/tmp/takya-sample.apks` |
| APK universal extraído | `aapt2 dump badging` label `Takya Sample`; `app_name` e `ic_launcher` presentes |
| `bundletool dump manifest` | `@string/app_name`, `@mipmap/ic_launcher` |

En el APK, AGP `optimizeReleaseResources` ya había colapsado rutas (`res/D5.xml`, `res/2K.9.png`, …). Takya las detectó, no las volvió a acortar y ofuscó los nombres de entrada. En el AAB las rutas `base/res/<tipo>/…` se reescribieron a formas cortas (`base/res/q/gj.xml`, `base/res/i/ba.9.png`).

## Limitaciones técnicas conocidas

- Librerías que resuelven recursos con `Resources.getIdentifier(name, type, pkg)` fallarán si el nombre no está en la whitelist. La lista base cubre `google_app_id`, `firebase_*`, `gcm_defaultSenderId`, `default_web_client_id`, `com.crashlytics.*`, `androidx_*`, `abc_*`, `m3_*`, `material_*` y `composeResources`. Recursos AndroidX/Material con otros nombres se ofuscan salvo referencia de manifiesto o whitelist de usuario.
- El parser `resources.arsc` reescribe el string pool global y `keyStrings`. Chunks de tipo/spec se conservan; no se reindexan keys compartidos entre tipos distintos.
- El round-trip protobuf re-encoda `resources.pb` con `prost`. El bundle validó con `bundletool`, pero el encoding no es necesariamente bit-idéntico al de AAPT2.
- Un APK/AAB modificado sigue necesitando `zipalign` + `apksigner` o `jarsigner`.
- No se ejecutaron tests instrumentados en dispositivo/emulador.
- No se publica nada en crates.io ni Maven Central.
