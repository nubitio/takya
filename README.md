# Takya — Herramienta Open Source de Protección y Ofuscación Android en Rust

> **Estado:** Etapa 0 + Etapa 1 + Etapa 2 + Etapa 3 + Etapa 4 + Etapa 5 (integridad runtime + `takya-runtime-jni`). MVP cerrado.  
> **Licencia:** Apache-2.0  
> **Coordenadas:** `io.nubit.takya`  
> **Nombre:** **Takya** (*takyay* en quechua: firmeza, solidez, estabilidad) — ver [ADR-001](docs/adr/ADR-001-nombre-y-posicionamiento.md).

## 1. Resumen ejecutivo

**Takya** es una herramienta open source de protección y endurecimiento de aplicaciones Android (APK y AAB). El producto es un **motor de alto rendimiento escrito en Rust**, expuesto como binario (`takya`), que se integra como **un paso de CI** sobre el artefacto ya compilado por R8. Para proyectos que lo prefieran, un **plugin de Gradle opcional** (AGP 8.x/9.x) cablea ese mismo binario dentro del build y habilita la selección por anotación. Ver [ADR-009](docs/adr/ADR-009-cli-primero-plugin-opcional.md).

El principio rector es **complementar a R8 sin reinventarlo**: R8 ya resuelve de forma madura el *shrinking*, *tree-shaking*, *inlining*, desugaring, optimización y renombrado base de clases/métodos/campos. Takya se ubica como una etapa auditable de **post-procesamiento y endurecimiento** que cubre las capas que R8 no provee:

1. **Análisis, IR y reescritura segura de DEX** en Rust (DEX v035–v041 incluido el formato contenedor, multidex, verificación estructural + `dexdump` / `d8`).
2. **Ofuscación coordinada con R8** (gestión automática de reglas `-keep`, diccionarios deterministas, adaptación de `mapping.txt`, preservación segura de Kotlin `@Metadata`, Jetpack Compose y JNI).
3. **Cifrado de strings en bytecode DEX** con clave por build, algoritmo ligero (ChaCha20/XOR+KDF), vault particionado, sales por call-site, nombres sintéticos del runtime y lista de exclusión automática para reflexión, anotaciones, enums y keys de Compose. El polimorfismo sigue el principio de Kerckhoffs: el algoritmo es público; cada build usa una semilla fresca (`OsRng`) o `TAKYA_BUILD_SEED` / `--seed` para reproducibilidad. La semilla no entra en el APK.
4. **Protección de recursos** para APK (`resources.arsc` + AXML) y AAB (`resources.pb` en protobuf de AAPT2), con preservación explícita de recursos consultados por `getIdentifier` y metadatos del manifiesto.
5. **Integridad runtime opcional** (verificación de firma APK/AAB, hashes de `classes*.dex`, detección básica de debug/repackaging) mediante `takya-integrity`, `takya-runtime-android` y el módulo nativo **`takya-runtime-jni` (Rust NDK)**, con modelo de amenazas explícito y honesto.
6. **Plugin Gradle opcional** sobre `AndroidComponentsExtension` y `Artifacts API` (`SingleArtifact.APK` / `SingleArtifact.BUNDLE`), compatible con Configuration Cache, Build Cache y distribución de binarios Rust multiplataforma. El mismo binario se usa idénticamente desde cualquier CI sin Gradle (camino recomendado).

## 2. Arquitectura del pipeline

```text
  Kotlin / Java / Compose / JNI / Res
                  │
                  ▼
      [ Compilación + AAPT2 ]
                  │
                  ▼
   [ R8 (Full Mode + Reglas Takya) ]
     • Shrinking, inlining, optimización
     • Renombrado base + mapping.txt
                  │
                  ▼
     [ Empaquetado APK / AAB ]
                  │
                  ▼
  ╔═══════════════════════════════════════╗
  ║     Takya Engine (Rust CLI / Core)    ║
  ║  1. Lectura APK/AAB + mapping.txt     ║
  ║  2. DEX IR (v035–v041, multidex)      ║
  ║  3. Pass: Cifrado de strings          ║
  ║  4. Pass: Reglas/Ofuscación extra     ║
  ║  5. Pass: Recursos (ARSC / PB)        ║
  ║  6. Pass: Integridad (hash/firma)     ║
  ║  7. Escritura DEX + checksum/SHA-1    ║
  ║  8. Verificación (internal + dexdump) ║
  ╚═══════════════════════════════════════╝
                  │
                  ▼
   [ Re-alineación (zipalign) + Firma ]
     • APK: apksigner (v2/v3/v4)
     • AAB: jarsigner / bundletool
                  │
                  ▼
  Artefacto protegido + takya-report.json
```

## 3. Estructura del repositorio (estado actual)

```text
takya/
├── Cargo.toml                  # Rust Workspace
├── LICENSE                     # Apache-2.0
├── crates/
│   ├── takya-dex/              # Parser, IR, writer, verificador y mutación DEX
│   ├── takya-mapping/          # mapping.txt R8, reglas -keep, takya-report.json
│   ├── takya-passes/           # Pases de endurecimiento (cifrado de strings)
│   ├── takya-res/              # Ofuscación de resources.pb (AAB) y resources.arsc (APK)
│   ├── takya-integrity/        # Manifiesto de integridad, hashes DEX y verificación
│   ├── takya-attestation/      # Verificación de Android Key Attestation (cadena, política, revocación)
│   └── takya-cli/              # takya inspect / verify / protect / verify-integrity / verify-attestation
├── gradle-plugin/              # Plugin Gradle `io.nubit.takya`
├── runtime/
│   ├── takya-runtime-android/  # TakyaStrings, TakyaIntegrity, TakyaNativeBridge
│   └── takya-runtime-jni/      # libtakya_runtime_jni.so (TracerPid, maps, CT compare)
├── samples/
│   ├── sample-kotlin-compose/  # App Compose + AGP 8.7 + plugin Takya
│   └── sample-jni/             # Sample de métodos native + integridad
├── docs/
│   ├── adr/                    # ADR-001 a ADR-011
│   ├── validation-stage-1.md
│   ├── validation-stage-2.md
│   ├── validation-stage-3.md
│   ├── validation-stage-4.md
│   ├── validation-stage-5.md
│   └── production-guide.md
└── .github/workflows/ci.yml    # fmt, clippy, test, JNI host harness, gradle-plugin
```

## 4. Uso rápido

```bash
cargo test --workspace
cargo run -p takya-cli -- inspect path/to/classes.dex
cargo run -p takya-cli -- inspect path/to/app.apk
cargo run -p takya-cli -- inspect path/to/app.aab
cargo run -p takya-cli -- verify path/to/classes.dex
cargo run -p takya-cli -- roundtrip path/to/classes.dex -o /tmp/out.dex
cargo run -p takya-cli -- protect \
  --input path/to/app.aab \
  --output /tmp/protected.aab \
  --config takya-config.json \
  --report /tmp/takya-report.json \
  --report-html /tmp/takya-report.html
# reproducible: --seed <hex>  or  TAKYA_BUILD_SEED=<hex>
# default: fresh OsRng entropy per invocation
cargo run -p takya-cli -- verify-integrity /tmp/protected.apk
cargo run -p takya-cli -- verify-attestation --chain chain.pem --challenge "$NONCE" \
  --expected-package com.example.app --expected-cert-sha256 "$PLAY_APP_SIGNING_SHA256"
```

`takya protect` acepta `.dex`, `.apk` y `.aab`. En un AAB reescribe `base/dex/classes*.dex` y cualquier `*/dex/classes*.dex`. Con `integrity.enabled=true` fija política, chequeos y certificado en `TakyaIntegrityPin.CONFIG` y embebe `assets/takya-integrity.json` (APK) o `base/assets/takya-integrity.json` (AAB) **después** del cifrado de strings y la ofuscación de recursos. El JSON solo aporta los hashes DEX. Un APK modificado debe pasar por `zipalign` y `apksigner`; un AAB, por `jarsigner`.

`expectedCertSha256` acepta hex de 64 caracteres o bytes separados por `:`. Con Play App Signing hay que pegar la huella de la **App Signing Key**.

En CI el camino recomendado es un paso tras el build de R8 — `takya keep-rules` (a R8) → `takya protect` → `zipalign` + `apksigner` — sin Gradle. La receta completa está en [docs/production-guide.md](docs/production-guide.md).

### Plugin Gradle (opcional)

```kotlin
plugins {
    id("com.android.application")
    id("io.nubit.takya")
}

takya {
    enabled.set(true)
    localBinaryPath.set(layout.projectDirectory.file("../target/debug/takya"))
    variants {
        register("release") {
            stringEncryption {
                enabled.set(true)
                includePackages.add("com.example.app")
            }
            resourceObfuscation {
                enabled.set(true)
                whitelist.add("mipmap/ic_launcher*")
                whitelist.add("string/app_name")
                dryRun.set(false)
            }
            integrity {
                enabled.set(true)
                expectedCertSha256.set("7faf26e1f2cd013827574da951bd77ebc800727caa64999b8b9f978e04535f91")
                policy.set("report_only") // report_only | callback | fail_fast
                checkSignature.set(true)
                checkDex.set(true)
                checkDebug.set(true)
                enableJni.set(true)
                checkRoot.set(false)
                checkHooking.set(false)
                checkEmulator.set(false)
            }
            signing {
                enabled.set(false)
            }
        }
    }
}
```

El plugin inyecta reglas `-keep` a R8 (incluye `TakyaNativeBridge` y métodos `native`), genera `takya-config.json` y transforma `SingleArtifact.APK` / `SingleArtifact.BUNDLE` invocando el CLI. Es compatible con Configuration Cache. Si `localBinaryPath` no está definido, descarga el CLI publicado, verifica su SHA-256 y lo cachea en `$GRADLE_USER_HOME/takya/cli`. En este repositorio los samples siguen usando un binario local (`cargo build -p takya-cli`). Guía de producción: [docs/production-guide.md](docs/production-guide.md).

La app host llama:

```kotlin
val result = TakyaIntegrity.check(context)
// result.valid, signatureMatches, dexMatches, debuggable, findings, nativeAvailable,
// rootDetected, hookingDetected, emulatorDetected, …
```

Tests del plugin:

```bash
cargo build -p takya-cli
cd gradle-plugin
./gradlew test functionalTest -PtakyaCliBinary=../target/debug/takya
```

Sample:

```bash
cargo build -p takya-cli
cd samples/sample-kotlin-compose
./gradlew :app:assembleRelease :app:bundleRelease --configuration-cache
```

JNI nativo (host + Android):

```bash
cargo build -p takya-runtime-jni
cargo test -p takya-runtime-jni
# Android ABIs (requiere NDK + cargo-ndk):
# cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 \
#   -o samples/sample-jni/app/src/main/jniLibs \
#   build -p takya-runtime-jni --release
```

## 5. Índice de ADRs

| ADR | Título | Decisión clave |
|---|---|---|
| [ADR-001](docs/adr/ADR-001-nombre-y-posicionamiento.md) | Nombre y posicionamiento | Adoptar **Takya** (Apache-2.0, `io.nubit.takya`), sin colisiones en crates.io ni conflicto con Nubit Web3. |
| [ADR-002](docs/adr/ADR-002-integracion-r8-y-posicion-en-pipeline.md) | Integración con R8 y posición en el pipeline | Post-R8 sobre artefactos transformables de AGP; Takya genera reglas `-keep` y consume `mapping.txt`. |
| [ADR-003](docs/adr/ADR-003-motor-dex-en-rust-y-estrategia-rewriting.md) | Motor DEX en Rust y estrategia de reescritura | Desarrollar `takya-dex` propio con IR seguro y escritura completa/determinista para DEX v035–v041. |
| [ADR-004](docs/adr/ADR-004-cifrado-de-strings-y-compatibilidad-kotlin-compose.md) | Cifrado de strings y compatibilidad Kotlin/Compose | Transformación post-R8 sobre `const-string` con filtro conservador por clase/anotación/JNI/Compose y stub mínimo. |
| [ADR-005](docs/adr/ADR-005-proteccion-de-recursos-apk-y-aab.md) | Protección de recursos en APK y AAB | Fase 1 en AAB (`resources.pb` vía `prost`) y soporte binario `resources.arsc` en APK, coordinado con `optimizeResources`. |
| [ADR-006](docs/adr/ADR-006-integridad-runtime-y-modelo-de-amenazas.md) | Integridad runtime y modelo de amenazas | Defensa en profundidad honesta; `takya-runtime-jni` entra en el primer MVP. |
| [ADR-007](docs/adr/ADR-007-plugin-gradle-agp-y-puente-rust.md) | Plugin Gradle (AGP 8.x/9.x) y puente con Rust | `AndroidComponentsExtension` + invocación CLI determinista con binarios precompilados por plataforma. |
| [ADR-008](docs/adr/ADR-008-workspace-rust-testing-y-cicd.md) | Rust Workspace, pruebas automatizadas y CI/CD | Pirámide de tests: unitarios, property-based/fuzzing DEX, validación con `dexdump`/`d8` y tests E2E en Android. |
| [ADR-009](docs/adr/ADR-009-cli-primero-plugin-opcional.md) | CLI primero, plugin Gradle opcional | El binario `takya` es el camino de integración de primera clase (paso de CI); el plugin queda como opción para el flujo de anotaciones. |
| [ADR-010](docs/adr/ADR-010-key-attestation.md) | Android Key Attestation | Complementa la integridad local: raíz de confianza en TEE/StrongBox y verificación en backend. |
| [ADR-011](docs/adr/ADR-011-cifrado-ligado-a-la-firma.md) | Cifrado de strings ligado a la firma | La clave del vault se envuelve con la huella del certificado; la re-firma rompe el descifrado sin un booleano que parchear (modo `dex`). |

## 6. Roadmap incremental del MVP

| Etapa | Alcance técnico | Criterio de validación (Definition of Done) |
|---|---|---|
| **Etapa 0 — Fundaciones** | Rust Workspace, ADRs, CI/CD base (`fmt`, `clippy`, `test`). | `cargo test`, `clippy` y `fmt` verdes. |
| **Etapa 1 — Motor DEX round-trip** | `takya-dex`: parser + IR + writer + recálculo Adler-32/SHA-1 (DEX v035–v040; detección explícita de v041). `takya-cli`: `inspect`, `verify`, `roundtrip`. | Round-trip verificable; `DexVerifier` OK; `dexdump`/`d8` validan fixtures cuando están disponibles. |
| **Etapa 2 — Cifrado de strings + R8** | `takya-passes` (string encryption), `takya-mapping`, `takya-runtime-android` (stub mínimo). | Strings sensibles desaparecen del DEX; `takya verify` y `dexdump` OK. Ver [validation-stage-2.md](docs/validation-stage-2.md). |
| **Etapa 3 — Plugin Gradle AGP 8/9** | `gradle-plugin` con `SingleArtifact.APK` / `BUNDLE`, Configuration Cache y re-firma. | `assembleRelease` y `bundleRelease` en `sample-kotlin-compose` funcionan con Configuration Cache activo. Ver [validation-stage-3.md](docs/validation-stage-3.md). |
| **Etapa 4 — Protección de recursos** | `takya-res`: ofuscación de `resources.pb` (AAB) y `resources.arsc` (APK) con lista blanca. | `bundletool build-apks` genera APKs válidos; rutas/nombres ofuscados sin romper `getIdentifier` ni Compose. Ver [validation-stage-4.md](docs/validation-stage-4.md). |
| **Etapa 6 — Validación en dispositivo, piloto y releases** | Samples y apps reales (Lency, Nubit ERP) corriendo protegidas en ART; soporte de contenedor DEX v041; pipeline de releases firmados (CLI, AAR, plugin). | `scripts/adb-smoke.sh` y el job `device` del CI; `.github/workflows/release.yml`. Ver [RELEASING.md](RELEASING.md). |
| **Etapa 5 — Integridad runtime y endurecimiento** | `takya-integrity` + `takya-runtime-android` + **`takya-runtime-jni`**: verificación de firma, hashes DEX y anti-tampering básico (TracerPid / maps). Política y certificado fijados en el DEX. | El pin del DEX coincide con los hashes finales; un DEX alterado, un JSON reescrito o un certificado distinto fallan `takya verify-integrity`. Ver [validation-stage-5.md](docs/validation-stage-5.md). |

## 7. Licencia

Apache License 2.0. Ver [LICENSE](LICENSE).
