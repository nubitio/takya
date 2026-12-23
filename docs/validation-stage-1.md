# Validación Etapa 1 — `takya-dex` y `takya-cli`

Fecha: 2026-12-23  
Alcance: parser/IR/writer/verifier DEX v035–v040, detección explícita de v041, CLI `inspect` / `verify` / `roundtrip`.

## Comandos de calidad

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Estos tres comandos forman la puerta de CI (`.github/workflows/ci.yml`).

## Validaciones ejecutadas en este entorno

| Validación | Resultado |
|---|---|
| Unit tests MUTF-8 (ASCII, BMP, NUL `C0 80`, pares sustitutos / fuera de BMP) | OK |
| Unit tests ULEB128 / SLEB128 | OK |
| Unit tests Adler-32 / SHA-1 | OK |
| Walk de opcodes + payload `packed-switch` sin desalinearse | OK |
| Fixture DEX escrito por Takya (2 clases, `const-string`, `try/catch`, `native`, anotaciones, `kotlin.Metadata`, `packed-switch`) | Round-trip + `DexVerifier` OK |
| `dexdump` (build-tools 34.0.0) sobre el fixture Takya y su reescritura | OK |
| Fixture Java compilado con `javac --release 11` + `d8` (`classes.dex` v038) | Parse, verify, round-trip OK |
| `dexdump` sobre el DEX `d8` original y reescrito | OK |
| Mutación: insertar string + reemplazar literal `const-string`, reordenar `string_ids` y remapear referencias | OK, verificado con `DexVerifier` y `dexdump` |
| `takya inspect` sobre `.dex` y `.apk` (`classes.dex` dentro del ZIP) | OK |
| Detección de magic `dex\n041\0` | Error explícito `Dex041Detected` |

## Limitaciones técnicas actuales

- **DEX 041**: se detecta por magic/header (`0x78`, `container_size`, `header_offset`) y se rechaza para parse/write completo. El soporte de contenedor queda para una etapa posterior, como indica ADR-003.
- **Escritura canónica**: el writer reordena tablas según la especificación DEX y reubica secciones. El round-trip es semántico (IR + verificación), no necesariamente bit-idéntico al archivo de entrada.
- **Hidden API**: el ítem se preserva como blob. Si una mutación reordena `class_defs`, ese blob puede dejar de ser válido; los fixtures de Etapa 1 no dependen de hidden API.
- **Promoción de instrucciones**: Etapa 1 reescribe índices existentes. No inserta nuevas instrucciones ni promociona `const-string` a jumbo / `goto` a `goto/16` (necesario en Etapa 2).
- **`d8` / `dexdump`**: no forman parte de la CI mínima de Etapa 0/1. Los tests los usan cuando están en `PATH` o en `/tmp/android-sdk/build-tools/34.0.0`. Sin esas herramientas, la suite sigue validando el fixture DEX generado por Takya.
- **`takya-runtime-jni`**: entra en el primer MVP (ADR-006 actualizado), pero su implementación nativa corresponde a la etapa de integridad, no a este PR.

## Cómo reproducir la validación Android local

```bash
javac --release 11 -d /tmp/takya-j11 fixtures/java/Stage1Fixture.java
d8 --min-api 26 --output /tmp/takya-d8 /tmp/takya-j11/takya/fixtures/*.class
cargo run -p takya-cli -- inspect /tmp/takya-d8/classes.dex
cargo run -p takya-cli -- verify /tmp/takya-d8/classes.dex
cargo run -p takya-cli -- roundtrip /tmp/takya-d8/classes.dex -o /tmp/takya-rt.dex
dexdump /tmp/takya-rt.dex
```
