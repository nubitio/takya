# ADR-007: Plugin Gradle (AGP 8.x/9.x) y puente con el motor Rust

- **Estado:** Aceptado
- **Fecha:** 2026-12-22

## Contexto

Android Gradle Plugin (AGP) 8.x y 9.x eliminaron definitivamente la antigua `Transform API`. Las extensiones modernas deben usar `AndroidComponentsExtension` y la `Artifacts API`, además de ser 100% compatibles con **Gradle Configuration Cache** y **Build Cache** (obligatorios en proyectos Android modernos).

Además, el plugin en Kotlin/JVM debe invocar el motor principal escrito en **Rust** en entornos heterogéneos de desarrollo y CI (Linux x86_64/arm64, macOS arm64/x86_64, Windows x86_64).

### Alternativas para el puente Gradle <-> Rust

1. **JNI / JNA / UniFFI dentro del Gradle Daemon:**
   - *Desventajas:* Un fallo nativo o *panic* tumba el Gradle Daemon completo; problemas complejos de classloader/recarga de `.so`/`.dylib`/`.dll` entre builds; más difícil de depurar y aislar memoria.
2. **Daemon persistente de Takya (socket/gRPC):**
   - *Desventajas:* Sobrecarga operativa y ciclo de vida complejo en CI efímeros sin beneficio claro en el MVP (el binario Rust arranca en <15 ms).
3. **Invocación CLI determinista (`ProcessOperations.exec` / `ValueSource`):**
   - *Ventajas:* Aislamiento total de procesos, arranque en milisegundos, cero fugas de memoria en el Gradle Daemon, reutilizable idénticamente desde CI sin Gradle, trivial de probar y 100% compatible con Configuration Cache.

## Decisión

1. **Integración moderna con AGP 8.x / 9.x:**
   - Usar `androidComponents.onVariants { variant -> ... }`.
   - Registrar tareas tipadas (`DefaultTask` con `@CacheableTask`, `@InputFile`, `@InputDirectory`, `@OutputFile`, `@OutputDirectory` y `PathSensitivity.RELATIVE`).
   - Conectar transformaciones post-R8 usando:
     - `variant.artifacts.use(taskProvider).wiredWithDirectories(...).toTransform(SingleArtifact.APK)`
     - `variant.artifacts.use(taskProvider).wiredWithFiles(...).toTransform(SingleArtifact.BUNDLE)`
   - Inyectar reglas R8 generadas mediante `variant.proguardFiles` y leer `SingleArtifact.OBFUSCATION_MAPPING_FILE` como entrada opcional.
   - Re-alinear (`zipalign`) y re-firmar con las herramientas del Android SDK (`apksigner` / configuración de firma de la variante) cuando el artefacto sea modificado.

2. **Puente con Rust vía CLI determinista:**
   - El plugin invoca el binario `takya` pasando un manifiesto de configuración JSON (`takya-config.json`) y rutas de entrada/salida explícitas.
   - El binario retorna códigos de salida estructurados y genera `takya-report.json` para auditoría.

3. **Distribución del binario Rust:**
   - Publicar artefactos precompilados por clasificador OS/Arch en Maven Central / GitHub Releases (`linux-x86_64`, `linux-aarch64`, `macos-aarch64`, `macos-x86_64`, `windows-x86_64`), resueltos automáticamente por el plugin como dependencia de configuración Gradle (con caché local verificada por SHA-256) y opción `localBinaryPath` para desarrollo local desde `cargo build`.

4. **DSL Kotlin idiomático:**
```kotlin
takya {
    enabled.set(true)
    variants {
        register("release") {
            stringEncryption {
                enabled.set(true)
                includePackages.add("pe.nubit.myapp")
            }
            resourceObfuscation {
                enabled.set(true)
                whitelist.add("drawable/ic_launcher*")
            }
            integrity {
                enabled.set(false)
                expectedCertSha256.set("...")
            }
        }
    }
}
```

## Consecuencias y limitaciones

- **Positivas:** Máxima estabilidad del Gradle Daemon, compatibilidad limpia con Configuration Cache y posibilidad de usar `takya-cli` de forma independiente (ej. en pipelines Flutter/React Native/CI custom).
- **Limitaciones:** La transformación de `SingleArtifact.APK` / `BUNDLE` ocurre después de la firma estándar de AGP, lo que requiere un paso explícito de re-firma en la tarea de Takya. En versiones futuras se evaluará si AGP expone un hook estable pre-firma para AAB/APK sin APIs internas.
