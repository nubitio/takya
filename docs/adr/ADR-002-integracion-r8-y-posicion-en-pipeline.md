# ADR-002: Integración con R8 y posición de Takya en el pipeline de build

- **Estado:** Aceptado
- **Fecha:** 2026-12-22

## Contexto

R8 es el compilador y ofuscador oficial de Android (AGP 8.x/9.x). En *full mode*, R8 realiza:
- *Shrinking* y eliminación de código muerto (*tree-shaking*).
- *Inlining*, *class merging*, optimización de bytecode y desugaring.
- Renombrado de clases, métodos y campos con generación de `mapping.txt` (formato ProGuard/R8) y adaptación de `kotlin.Metadata` cuando se configura `-keep class kotlin.Metadata`.
- Optimización básica de recursos vía AAPT2 (`shrinkResources`, `optimizeResources`).

Sin embargo, R8 **no ofrece**:
- Cifrado de strings ni de constantes sensibles.
- Ofuscación de nombres/rutas de recursos con control fino sobre `resources.arsc` / `resources.pb` y listas blancas personalizadas.
- Controles de integridad runtime (verificación de firma, anti-tampering).
- Reporte auditable unificado de superficie protegida ni pases extensibles en bytecode DEX post-compilación.

### Alternativas de ubicación en el pipeline

1. **Pre-R8 (sobre `.class` / JVM bytecode vía `ScopedArtifact.CLASSES`):**
   - *Ventaja:* Más fácil de analizar con herramientas JVM.
   - *Desventaja crítica:* R8 puede deshacer, optimizar o *inlinear* transformaciones (por ejemplo, propagar constantes o colapsar stubs de descifrado), además de desconocer los nombres finales renombrados y el layout multidex definitivo.
2. **Reemplazar a R8:**
   - *Desventaja crítica:* Coste masivo de mantenimiento, riesgo alto de romper compatibilidad con Kotlin/Compose/AGP y duplicación directa del trabajo del equipo de Android/Google.
3. **Post-R8 (sobre artefactos generados por AGP: APK / AAB):**
   - *Ventaja:* Opera sobre el DEX ya optimizado y renombrado por R8, con acceso exacto a `mapping.txt`, a los recursos finales (`resources.arsc` / `resources.pb`) y a la estructura final del paquete antes de la firma definitiva.

## Decisión

Takya operará como una **etapa post-R8 determinista**, complementada por una **coordinación pre-R8 ligera**:

1. **Pre-R8 (generación automática de reglas):** El plugin Gradle inyecta un archivo de reglas ProGuard/R8 generado (`takya-rules.pro`) que:
   - Preserva los puntos de entrada del runtime mínimo de Takya (`takya-runtime-android`).
   - Protege métodos `native` / JNI y anotaciones de control (`@TakyaKeep`, `@TakyaEncrypt`).
   - Opcionalmente aplica diccionarios deterministas de renombrado (`-obfuscationdictionary`, `-classobfuscationdictionary`, `-packageobfuscationdictionary`) y configuración recomendada para `kotlin.Metadata`.
2. **Post-R8 (motor Rust):** El plugin toma el artefacto transformable (`SingleArtifact.APK` o `SingleArtifact.BUNDLE`) junto con el `mapping.txt` emitido por R8, ejecuta `takya protect` sobre los DEX y recursos, verifica el resultado y vuelve a alinear/firmar el artefacto.
3. **Coordinación de `mapping.txt`:** Cualquier transformación que altere identificadores o inyecte clases auxiliares registra su mapeo en `takya-report.json` y mantiene compatibilidad con la desofuscación de *stack traces* (retrace / Play Console).

## Consecuencias y limitaciones

- **Positivas:** Cero duplicación con R8; compatibilidad natural con R8 *full mode*, Kotlin y Jetpack Compose.
- **Limitaciones:** Al transformar `SingleArtifact.APK` o `SingleArtifact.BUNDLE` después de la tarea de empaquetado/firma de AGP, el plugin debe ejecutar `zipalign` y re-firmar el APK (con `apksigner` v2/v3) o AAB (con la configuración de `signingConfig` de la variante). En variantes `debug` el pipeline de Takya queda desactivado por defecto para no penalizar el ciclo de desarrollo.
