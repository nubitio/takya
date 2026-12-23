# ADR-008: Rust Workspace, estrategia de pruebas automatizadas y CI/CD

- **Estado:** Aceptado
- **Fecha:** 2026-12-22

## Contexto

Un ofuscador de bytecode que corrompe silenciosamente una app en producción destruye la confianza de sus usuarios. La calidad, auditabilidad y reproducibilidad deben ser requisitos de primer nivel desde el día 1.

## Decisión

### 1. Organización del Rust Workspace

- Un único `Cargo.toml` en la raíz con `resolver = "2"`, dependencias centralizadas en `[workspace.dependencies]` y lints estrictos (`unsafe_code = "forbid"` en crates de parsing/transformación, `clippy::all`, `clippy::pedantic` selectivo).
- Separación estricta de responsabilidades:
  - `takya-dex`: sin dependencias de ZIP ni de red; testeable con buffers binarios puros.
  - `takya-passes`: depende solo de `takya-dex` y `takya-mapping`.
  - `takya-res`: manipulación aislada de `resources.pb` / `resources.arsc`.
  - `takya-archive`: lectura/escritura determinista de APK/AAB.
  - `takya-integrity`: cálculo de hashes y generación de metadatos.
  - `takya-cli`: interfaz CLI, carga de configuración y reportes.

### 2. Pirámide de pruebas automatizadas

1. **Tests unitarios (Rust):** Codificación ULEB128/SLEB128/MUTF-8, decodificación/codificación de opcodes Dalvik, resolución de offsets de salto, `try/catch`, recálculo de checksum/SHA-1 y cifrado/descifrado de strings.
2. **Property-based testing y Fuzzing (`proptest` + `cargo-fuzz`):**
   - Propiedad clave: *todo DEX válido leído y reescrito sin pases (identidad) produce un DEX verificable por `dexdump -c`*.
   - Fuzzing del parser DEX y ARSC para garantizar que entradas malformadas nunca provoquen *panic* ni consumo descontrolado de memoria.
3. **Tests de integración con herramientas oficiales Android:**
   - Compilación de fixtures Java/Kotlin con `kotlinc` + `d8` en CI, aplicación de pases de Takya y verificación con `dexdump -c`, `d8` y `bundletool validate`.
   - Verificación de determinismo: dos ejecuciones con la misma semilla producen archivos binarios bit-a-bit idénticos (mismo SHA-256).
4. **Tests funcionales del Plugin Gradle (`Gradle TestKit`):**
   - Ejecución real de `assembleRelease` y `bundleRelease` con `--configuration-cache` y `--build-cache` sobre los proyectos de ejemplo (`sample-kotlin-compose` y `sample-jni`).
5. **Tests E2E en Android (Emulador / Robolectric / Instrumentación):**
   - Instalación del APK/AAB protegido y ejecución de pruebas que validan: arranque de Compose, `kotlinx.serialization`, coroutines, llamadas JNI, carga de recursos y detección de firma inválida en el escenario de tampering.

### 3. Pipeline CI/CD (GitHub Actions)

- **PR / Push (`ci.yml`):**
  - `rustfmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --workspace`, `cargo-deny` (auditoría de licencias y vulnerabilidades RustSec).
  - Build y tests del plugin Gradle + TestKit con Android SDK Build-Tools (`d8`, `dexdump`, `apksigner`, `zipalign`) y `bundletool`.
- **Nightly / Semanal (`e2e-and-fuzz.yml`):**
  - Tests instrumentados en emulador Android (API 26 y API 35) y corrida acotada de `cargo-fuzz`.
- **Release (`release.yml`, manual / por tag semántico):**
  - Compilación cruzada de binarios `takya` para Linux (x86_64/aarch64), macOS (aarch64/x86_64) y Windows (x86_64), publicación de checksums SHA-256, SBOM y artefactos firmados.

## Consecuencias

- **Positivas:** Cada etapa del roadmap tiene una compuerta objetiva y automatizada antes de avanzar a la siguiente; se minimiza el riesgo de regresiones sutiles en bytecode.
- **Coste:** Configurar Android Build-Tools y TestKit en CI requiere un poco más de tiempo inicial en la Etapa 0, pero se amortiza desde la Etapa 1.
