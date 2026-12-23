# Validación Etapa 2 — cifrado de strings, mapping R8 y runtime mínimo

Fecha: 2026-12-23  
Alcance: `takya-mapping`, `takya-passes` (cifrado `const-string`), `runtime/takya-runtime-android`, CLI `takya protect`.

## Comandos de calidad

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Resultado en este entorno: los tres comandos terminaron en verde.

## Validaciones ejecutadas

| Validación | Resultado |
|---|---|
| Parser `mapping.txt` R8 (comentarios `#`, clases, campos, métodos, rangos de línea) y resolución bidireccional | OK |
| Generación de reglas `-keep` para `TakyaStrings.d(I)Ljava/lang/String;`, vault y `@TakyaKeep` | OK |
| ChaCha20 RFC 8439 + round-trip UTF-8 (español / emoji) | OK |
| Reescritura `CodeItem` con `if-*` / `goto`, `try/catch` y `packed-switch` | OK, `DexVerifier` |
| Fixture Etapa 1: literales `const-string` cifrados; valores de anotación `kotlin-like` intactos | OK |
| `mapping.txt` + `--include-package` sobre clase ofuscada `La/a;` | OK |
| Integración `javac --release 11 -parameters` + `d8 --min-api 21` sobre `fixtures/java/Stage2Fixture.java` + runtime | OK |
| CLI `takya protect --seed … --report takya-report.json` | encrypted 6, excluded 5 (`enum` 2, `takya_keep` 2, `reflection_or_jni` 1) |
| Strings sensibles ausentes del DEX protegido (`secret-token`, ramas, handler, `boom-stage2`, `canción española`) | OK |
| Literales excluidos conservados (`kept-by-annotation-takya`, `kept-method-literal`, `Class.forName`, `RED`) | OK |
| `takya verify` + `dexdump -c` / `dexdump -d` sobre el DEX protegido | OK (`Checksum verified`, DEX 035) |
| Descifrado cruzado Rust → Java (`TakyaStringsCheck`) | OK, 4 strings incluyendo emoji |

## Comandos de la prueba de integración real

```bash
javac --release 11 -parameters -encoding UTF-8 -d /tmp/takya-stage2-cli/classes \
  runtime/takya-runtime-android/src/main/java/io/nubit/takya/runtime/*.java \
  fixtures/java/Stage2Fixture.java
d8 --min-api 21 --output /tmp/takya-stage2-cli/dex /tmp/takya-stage2-cli/classes/**/*.class
cargo run -p takya-cli -- protect \
  --input /tmp/takya-stage2-cli/dex/classes.dex \
  --output /tmp/takya-stage2-cli/protected.dex \
  --include-package takya.fixtures \
  --seed 74616b79612d737461676532 \
  --report /tmp/takya-stage2-cli/takya-report.json
cargo run -p takya-cli -- verify /tmp/takya-stage2-cli/protected.dex
dexdump -c /tmp/takya-stage2-cli/protected.dex
dexdump -d /tmp/takya-stage2-cli/protected.dex
```

`d8` 8.2.2 de build-tools 34.0.0 aborta al dexar enums compilados con `javac` 21 salvo que se use `-parameters` (NPE interno por `MethodParameters` sin nombre). La validación usa `-parameters` por esa razón.

## Esquema criptográfico

Clave de 256 bits por build (`SHA-256(seed)` si hay `--seed`, CSPRNG si no). Cada string `i` se cifra con IETF ChaCha20; el nonce son los primeros 12 bytes de `SHA-256(key || "takya-string-v1" || i_le32)`. El vault `TakyaStringVault` guarda `KEY` y el blob `TKY1`. `TakyaStrings.d(int)` descifra y cachea en `AtomicReferenceArray<String>`.

## Limitaciones técnicas conocidas

- El cifrado oculta literales frente a `strings` / JADX; no impide extraer el claro en runtime (Frida/debugger). La clave viaja en el DEX.
- Solo se reescriben `const-string` / `const-string/jumbo` en `CodeItem`. Anotaciones, `SourceFile`, nombres y `encoded_value` estáticos (`static final String`) permanecen en claro, conforme a ADR-004.
- La heurística de reflexión/JNI mira el `const-string` más reciente que escribió el registro argumento; flujos más complejos pueden dejar literales cifrados o excluidos de más. Cada hallazgo queda en `takya-report.json`.
- Un método con `registers_size == 256` no puede recibir el registro temporal.
- Cada DEX de un APK recibe su propio vault; no hay fusión multidex.
- Un APK modificado requiere `zipalign` + `apksigner`. Esta etapa no re-firma.
- DEX 041 sigue sin parse/write completo.
- No se ejecutaron tests instrumentados en dispositivo/emulador Compose en este entorno.
- `d8` sin `android.jar` emite un warning al dexar enums (`java.lang.Enum` no encontrado); el DEX resultante sí verifica.
