# ADR-009: CLI primero, plugin Gradle opcional

- **Estado:** Aceptado
- **Fecha:** 2026-12-23

## Contexto

Takya se compone de un motor en Rust expuesto como binario (`takya`), un plugin de Gradle (`io.nubit.takya`) y un runtime Android (`takya-runtime-android`, AAR). Hasta ahora la documentación y el roadmap trataban el plugin de Gradle como el camino principal de integración, con el CLI como su back-end.

En la práctica, al validar sobre apps reales (incluido el piloto Nubit ERP: el APK de release ya firmado por CI, endurecido fuera de banda) confirmamos que endurecer un APK/AAB ya compilado con R8 se hace **íntegramente con el CLI**, sin Gradle: `takya protect` toma el artefacto, aplica las pasadas y produce uno nuevo que luego se re-alinea y re-firma. Es el mismo modelo que usan otras herramientas de hardening del mercado: un binario invocado como paso de CI, configurado por archivo, desacoplado del build del proyecto.

El plugin aporta **conveniencia y cableado correcto** —orden post-R8, `mapping.txt` automático, inyección de `takya-rules.pro`, descarga del CLI— y es el único camino que habilita de forma cómoda la **selección por anotación** a nivel de elemento (`@TakyaFlatten`, `@TakyaEncrypt`), porque la anotación vive en el fuente y sobrevive al renombrado vía keep rules. Pero también acopla Takya a la `Artifacts API` de AGP, que rompe entre versiones, y obliga a publicar y mantener un segundo artefacto en el Gradle Plugin Portal.

### El runtime AAR es necesario en ambos caminos

La pasada de cifrado de strings reescribe los literales para que se resuelvan vía `TakyaStrings.d(int)`, y la integridad usa `TakyaIntegrity*` / `TakyaNativeBridge`. Esas clases viven en `takya-runtime-android`. Por tanto **la app endurecida depende del AAR tanto si se integró con el plugin como si se hizo solo con el CLI**. Publicar el AAR no es opcional; publicar el plugin sí.

## Decisión

1. **El CLI es el producto y el camino de integración de primera clase.** La ruta soportada y documentada por defecto es un paso de CI:

   ```
   build (R8 Full Mode) → takya protect --config takya.json [--mapping mapping.txt] → zipalign → apksigner
   ```

   El CLI se distribuye por GitHub Releases con verificación SHA-256 (ya funciona hoy) y, más adelante, por crates.io.

2. **El plugin de Gradle pasa a ser opcional**, un camino "premium" para equipos que tienen el fuente y quieren:
   - selección por anotación (`@TakyaFlatten`, `@TakyaEncrypt`), y/o
   - cableado automático (mapping, keep rules, re-firma, orden post-R8).

   Se mantiene y se prueba, pero deja de ser el camino principal en la documentación.

3. **La publicación del plugin deja de ser bloqueante para 1.0.0.** El AAR sí se publica (GitHub Packages como registro interino → Maven Central), porque es dependencia en tiempo de ejecución de toda app endurecida. El plugin puede ir al Gradle Plugin Portal más tarde sin bloquear el release del motor.

4. **La configuración por nombre cubre el caso sin anotaciones.** Para seleccionar métodos a aplanar sin el plugin, `controlFlowFlattening.methods` en `takya-config.json` acepta nombres y patrones `prefijo.*`; con `--mapping` se resuelven sobre los nombres originales anteriores al renombrado de R8.

## Consecuencias

- La barrera de entrada baja: cualquier CI (no solo Gradle) puede integrar Takya con un binario y un JSON.
- Se reduce la superficie acoplada a AGP; sus roturas entre versiones dejan de afectar al camino principal.
- Se simplifica el alcance de 1.0.0: distribución del CLI (Releases) + AAR (Maven), con el plugin como entregable secundario.
- El flujo de anotaciones sigue siendo un diferenciador, pero quien no lo quiera no paga su coste.
- Contrapartida: sin el plugin, el equipo integrador se encarga de pasar `mapping.txt`, añadir las keep rules (`takya keep-rules`) a R8 y re-firmar. La guía de producción documenta estos pasos.

## Referencias

- [ADR-002](ADR-002-integracion-r8-y-posicion-en-pipeline.md) — Takya actúa después de R8.
- [ADR-007](ADR-007-plugin-gradle-agp-y-puente-rust.md) — el plugin ya invoca el CLI de forma determinista y "reutilizable idénticamente desde CI sin Gradle".
- [docs/production-guide.md](../production-guide.md) — receta de CI (camino CLI) y el plugin como opción.
