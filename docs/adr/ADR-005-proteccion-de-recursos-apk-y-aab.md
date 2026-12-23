# ADR-005: Protección de recursos en APK y AAB

- **Estado:** Aceptado
- **Fecha:** 2026-12-22

## Contexto

Incluso con R8 activado, un APK o AAB suele exponer nombres descriptivos de recursos (`res/layout/activity_payment_pin.xml`, `res/drawable/ic_internal_badge.png`, nombres en `resources.arsc` o `resources.pb`), lo que facilita la ingeniería inversa y la localización de pantallas críticas.

### Estado actual del ecosistema

- **AabResGuard** (ByteDance) está **archivado** y **AndResGuard** (WeChat) no soporta adecuadamente flujos modernos de AAB / AGP 8+.
- **AAPT2** incluye `optimizeResources` (acortamiento de rutas de recursos en builds release), pero no ofrece políticas configurables de renombrado/ofuscación orientadas a seguridad ni reportes auditables integrados.
- **Formatos distintos entre APK y AAB:**
  - **AAB (estándar obligatorio en Google Play):** Utiliza formato **Protocol Buffers** (`base/resources.pb` y XML compilados en proto según `tools/aapt2/Resources.proto` de AOSP).
  - **APK:** Utiliza formato binario propietario de Android (**`resources.arsc`** y **AXML** binario).
- **Crates de Rust (diciembre 2026):** `prost` (0.14.6) es maduro y estándar para compilar `Resources.proto` en AAB; para formato binario existen `resand` (0.3.0, lectura/escritura, temprano) y `apk-info-axml` (1.1.1, solo lectura).

## Decisión

Implementar el crate **`takya-res`** con estrategia dual y priorización realista:

1. **Prioridad 1 — AAB (`resources.pb` vía `prost`):**
   - Modelar los esquemas oficiales `Resources.proto` de AOSP con structs `prost::Message` (sin exigir `protoc` en CI).
   - Ofuscar nombres de entradas de recursos (`Entry.name`) y acortar/ofuscar rutas dentro de `base/res/` (ej. `res/a/a.xml`), actualizando consistentemente las referencias en el `ResourceTable` y el ZIP del bundle.
   - Validar la salida con `bundletool validate` y `bundletool build-apks`.
2. **Prioridad 2 — APK (`resources.arsc` + AXML):**
   - Implementar manipulación binaria segura sobre el *string pool* de claves (`key_strings`) y rutas en `resources.arsc` + renombrado de entradas `res/*` en el ZIP, evaluando `resand` o un escritor acotado propio para garantizar estabilidad y licencia Apache-2.0.
3. **Lista blanca obligatoria y compatibilidad:**
   - Preservar automáticamente recursos referenciados por `AndroidManifest.xml` (ej. `@mipmap/ic_launcher`, temas públicos, *shortcuts*, *app links*), `res/raw/` si se solicita, y reglas explícitas para `Resources.getIdentifier()` (ej. patrones tipo `R.drawable.ic_flag_*`, Firebase/Crashlytics, Google Services `google_app_id`, etc.).
   - Compatibilidad con **Compose Resources** (Compose Multiplatform / `composeResources` empaquetados en assets/res) excluyéndolos por defecto hasta tener pruebas específicas.
   - Detectar si AGP `android.enableResourceOptimizations` / `optimizeResources` ya acortó rutas para operar de forma idempotente sin colisiones.

## Consecuencias y limitaciones

- **Positivas:** Cubre AAB (el formato real de distribución en Play Store) con tecnología sólida (`prost` + esquema oficial AOSP) sin depender de herramientas archivadas.
- **Limitaciones:** Cualquier librería de terceros que use `getIdentifier(name, type, pkg)` dinámicamente fallará si el recurso se renombra sin estar en la *whitelist*. Por eso Takya incluirá una *whitelist* base de SDKs populares (Firebase, Play Services, AppCompat) y un modo `dry-run` / diagnóstico que lista los recursos que serán renombrados.
