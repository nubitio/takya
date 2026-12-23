# Validación Etapa 3 — plugin Gradle AGP 8/9, puente CLI y Configuration Cache

Fecha: 2026-12-23  
Alcance: `takya-cli` (`--config`, `.aab`, códigos de salida), `gradle-plugin/` (`io.nubit.takya`), sample `samples/sample-kotlin-compose`.

## Comandos de calidad

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Resultado en este entorno: los tres comandos terminaron en verde.

## CLI

| Validación | Resultado |
|---|---|
| `takya protect --config takya-config.json` con esquema `takya-config/v1` | OK |
| Flags CLI (`--seed`, `--include-package`, `--mapping`, `--report`) sobreescriben el JSON | OK |
| Esquema desconocido → código de salida `3` | OK |
| Uso inválido → código `2`; input ausente → código `4` | OK |
| `takya inspect` / `protect` sobre `.aab` (`base/dex/classes*.dex` y `feature/dex/classes.dex`) | OK |
| Entradas no DEX del AAB (`BundleConfig.pb`, manifiesto, recursos) intactas | OK |
| `takya keep-rules` emite las mismas reglas `-keep` que `takya-mapping` | OK |
| Parser `mapping.txt` R8 formato 2.2 (comentarios indentados / residual signature) | OK |

Códigos de salida: `0` éxito, `2` uso, `3` config, `4` input, `5` protect/verify, `6` I/O.

## Plugin Gradle

```bash
cargo build -p takya-cli
cd gradle-plugin
./gradlew test functionalTest --no-configuration-cache -PtakyaCliBinary=../target/debug/takya
```

| Validación | Resultado |
|---|---|
| DSL `takya { enabled, localBinaryPath, cliVersion, variants { stringEncryption, resourceObfuscation, integrity, signing } }` | OK |
| Serialización determinista de `takya-config.json` | OK |
| Generación de reglas `-keep` (`TakyaStrings`, vault, `@TakyaKeep`) | OK |
| Resolución `localBinaryPath` y clasificador OS/Arch con verificación SHA-256 | OK |
| TestKit: `takyaProtect` sobre DEX/APK/AAB reales invocando el binario `cargo build` | OK (`encrypted 3`) |
| Primera ejecución TestKit | `Configuration cache entry stored.` |
| Segunda ejecución TestKit | `Configuration cache entry reused.` y tareas `UP-TO-DATE` |
| `takya verify` sobre el DEX extraído del APK protegido | OK |

## Sample Android

Android SDK instalado en este entorno (`/tmp/android-sdk`, platforms 34/35, build-tools 34.0.0/35.0.0). AGP 8.7.3 + Kotlin 2.0.21 + Compose.

```bash
export ANDROID_HOME=/tmp/android-sdk
cd samples/sample-kotlin-compose
./gradlew :app:assembleRelease :app:bundleRelease --configuration-cache
```

| Validación | Resultado |
|---|---|
| `assembleRelease` + `bundleRelease` | BUILD SUCCESSFUL |
| Configuration Cache | `Configuration cache entry reused.` en la segunda ejecución |
| Keep rules inyectadas a R8 | `generateReleaseTakyaKeepRules` escribió `takya-rules.pro` |
| `mapping.txt` real de R8 8.7.18 consumido por `takya protect` | OK |
| APK: `encrypted 1`, secreto `https://api.takya.example/v1/sample-secret` ausente | OK |
| AAB: `base/dex/classes.dex` protegido; `takya inspect` lista el bundle | OK |
| `@TakyaKeep` conserva `kept-by-annotation-takya` | OK |
| `takya verify` + `dexdump -c` (`Checksum verified`, DEX 038) | OK |

El sample deja el APK/AAB sin re-firmar (`signing.enabled=false`) y el log lo indica. Activar `signing { enabled.set(true); ... }` ejecuta `zipalign` + `apksigner` o `jarsigner` cuando las herramientas están disponibles.

## Limitaciones técnicas conocidas

- Los binarios precompilados por clasificador (`linux-x86_64`, `linux-aarch64`, `macos-aarch64`, `macos-x86_64`, `windows-x86_64`) todavía no se publican. El resolvedor exige `localBinaryPath` o un artefacto con SHA-256 registrado; un binario sin checksum se rechaza.
- `resourceObfuscation` e `integrity` se serializan en `takya-config.json` y el CLI las registra en el reporte; los pases correspondientes llegan en las Etapas 4 y 5.
- R8 puede inlinear literales de la app dentro de clases `androidx.*`. Esas cadenas quedan excluidas (`framework_package`) por la política conservadora de ADR-004. El sample conserva `ApiClient` con `-keep` para que el secreto permanezca en el paquete de la aplicación.
- La transformación de `SingleArtifact.APK` usa `toTransformMany` porque AGP declara APK como artefacto `ContainsMany`. El AAB usa `wiredWithFiles` + `toTransform(SingleArtifact.BUNDLE)`.
- Un APK/AAB modificado sigue necesitando re-firma antes de instalar o subir a Play Console.
- No se ejecutaron tests instrumentados en dispositivo/emulador.
- No se publica nada en crates.io ni Maven Central.
