# ADR-006: Integridad runtime y modelo de amenazas

- **Estado:** Aceptado
- **Fecha:** 2026-12-22

## Contexto

Muchos ofuscadores prometen protección "inquebrantable" o mezclan heurísticas frágiles que producen falsos positivos en dispositivos legítimos (ROMs personalizadas, emuladores corporativos, perfiles de trabajo). Para que Takya sea **auditable y apto para producción**, debe establecer un modelo de amenazas honesto y controles runtime opcionales, predecibles y verificables.

## Modelo de amenazas (explícito)

- **Qué SÍ mitiga Takya:**
  - Ingeniería inversa estática casual y automatizada (descompilación directa con JADX/apktool, extracción de strings/endpoints con `strings`, lectura de nombres de recursos).
  - *Repackaging* y re-firmado no autorizado del APK (modificación de bytecode/recursos y distribución fuera de la tienda oficial).
  - Depuración trivial en builds de producción (`android:debuggable`, attach simple de debugger).
- **Qué NO puede garantizar por sí solo (límites fundamentales del cliente):**
  - Un atacante experto con dispositivo rooteado, instrumentación dinámica (Frida, Xposed/LSPosed) y tiempo suficiente puede parchear cualquier verificación que corra únicamente en el dispositivo.
  - Por ello, Takya **no reemplaza** controles del lado servidor (Play Integrity API, validación de tokens/permisos en backend, certificate pinning gestionado por servidor).

## Decisión

1. **Módulo opcional y desacoplado (`takya-integrity` + `takya-runtime-android` + `takya-runtime-jni`):**
   - La integridad runtime es **opt-in** por variante y configurable mediante políticas (`ReportOnly`, `Callback`, `FailFast`).
   - **Decisión de alcance (Johan, 2026-12-23):** el módulo nativo JNI (`takya-runtime-jni` en Rust NDK) **entra desde el primer MVP**. No queda diferido a post-MVP. Sigue siendo opt-in en runtime, auditable y desacoplado del motor DEX.
2. **Controles incluidos en el primer MVP (Etapa 5 del roadmap; JNI nativo in-scope):**
   - **Verificación de firma del certificado APK/AAB:** En build-time, `takya-integrity` embebe el hash SHA-256 esperado del certificado de firma (configurado explícitamente para Play App Signing o keystore local). En runtime, se valida mediante `PackageManager.GET_SIGNING_CERTIFICATES` (API 28+) con fallback a `GET_SIGNATURES` (API 24–27).
   - **Verificación de integridad de DEX (`classes*.dex`):** Hash esperado generado en build-time sobre los DEX finales e inyectado como metadato protegido (válido para distribución directa; en AAB se documenta que Play re-empaqueta splits, por lo que el chequeo de DEX se aplica sobre las entradas DEX propias del APK base instalado).
   - **Detección básica de entorno de depuración / manipulación:** Comprobación de `FLAG_DEBUGGABLE`, `Debug.isDebuggerConnected()`, y **en capa nativa Rust** (`takya-runtime-jni`, compilada vía `cargo-ndk` para `arm64-v8a`, `armeabi-v7a`, `x86_64`) lectura directa de `/proc/self/status` (`TracerPid`) y verificación básica de mapas de memoria (`/proc/self/maps`) sin depender únicamente de llamadas Java fácilmente *hookeables*.
3. **API auditable para la app host:**
   - La app recibe un objeto estructurado `TakyaIntegrityResult` (o callback) para decidir si registra telemetría, degrada funcionalidad o aborta la sesión, evitando *crashes* silenciosos difíciles de depurar en producción.

## Consecuencias y limitaciones

- **Positivas:** Cero caja negra; el desarrollador sabe exactamente qué chequeos corren, en qué APIs y cómo probarlos en CI. El runtime nativo JNI forma parte del primer MVP y no se aplaza.
- **Alcance de implementación:** las Etapas 0 y 1 entregan fundaciones y el motor DEX (`takya inspect` ya identifica métodos `native` / JNI). `takya-runtime-jni` se implementa dentro del primer MVP, en la etapa de integridad, no después del MVP.
- **Limitaciones:** Con **Google Play App Signing**, el certificado final que firma los APKs entregados al usuario es la *App Signing Key* de Google (no la *Upload Key* local). Takya debe aceptar la huella SHA-256 de la *App Signing Key* por configuración, nunca asumir que el keystore local de CI es el definitivo en Play Store.

## Enmienda (2026-12-23): la configuración se fija en el DEX

La política, los chequeos y el certificado esperado se leían de `assets/takya-integrity.json`, así que bastaba con reescribir ese archivo para que una app modificada y re-firmada pasara. Ahora `takya protect` los escribe en `TakyaIntegrityPin.CONFIG`, dentro del DEX, antes de calcular los hashes. Del JSON solo se toman los hashes DEX.

- `takya protect --integrity` falla si la app no incluye `TakyaIntegrityPin`: el CLI y `takya-runtime-android` deben ser de la misma versión.
- Las comparaciones de hashes se hacen en Java, no en `libtakya_runtime_jni.so`, que es un archivo reemplazable. El `.so` sigue registrando los métodos nativos desde `JNI_OnLoad` + `RegisterNatives`, sin exportar `Java_io_nubit_takya_*`.
- Con `checkSignature=false` los hashes DEX se pueden regenerar: no hay protección contra *repackaging*.
- R8 debe conservar `TakyaIntegrityPin.CONFIG` (reglas `-keep` generadas) para que el campo no se inlinee antes de que `takya protect` lo parchee. El renombrado sintético post-R8 de PR #15 no cambia el nombre de esta clase.

**Lo que sigue sin cubrir.** El formato del pin es público: quien conozca Takya puede reescribirlo en el DEX (incluso volviendo a ejecutar `takya protect` con su certificado). El cambio obliga a modificar código en vez de un JSON, no impide el ataque. Las librerías nativas no entran en los hashes y se pueden reemplazar, y un atacante puede interceptar `PackageManager`. Para eso hace falta verificación en servidor (Play Integrity).

## Enmienda (2026-12-26): root, hooking y emulador como chequeos opt-in

Stage 5 admite tres flags adicionales, apagados por defecto para no romper configuraciones existentes: `checkRoot`, `checkHooking` y `checkEmulator`. Se serializan en `takya.json` / el DSL Gradle, se fijan en los bits 4–6 de `TakyaIntegrityPin.CONFIG` y el runtime combina fallbacks Java con detectores nativos registrados por `JNI_OnLoad`. Siguen siendo heurísticas de cliente: un atacante con root o Frida puede ocultarlas, y un dispositivo legítimo (ROM de usuario, GLib, emulador de CI) puede dispararlas. El modelo de amenazas de este ADR no cambia: no sustituyen Play Integrity.

Las defensas opt-in frente a malware en pantalla (overlay, accesibilidad, captura, clon, ADB, VPN) se documentan en [ADR-012](ADR-012-defensas-malware-en-pantalla.md). Overlay usa el bit 7 del mismo pin TKI1.
