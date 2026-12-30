# ADR-004: Cifrado de strings y compatibilidad con Kotlin, Jetpack Compose y JNI

- **Estado:** Aceptado
- **Fecha:** 2026-12-22

## Contexto

El cifrado de strings es una de las protecciones más demandadas porque R8 deja todos los literales en texto plano dentro de `string_ids` (URLs, nombres de endpoints, claves de configuración, mensajes internos, nombres de tablas). Sin embargo, cifrar strings de forma indiscriminada rompe fácilmente aplicaciones Android modernas:

- **Kotlin:** `@Metadata` (anotación en runtime/compile-time), `kotlinx.serialization` (nombres de campos/serializadores), *data classes* (`toString`), reflexión (`KClass`) y nombres de `enum`.
- **Jetpack Compose:** El compilador de Compose genera llaves de grupos, información de *live literals* / *source information* y metadatos de estabilidad. Si se alteran anotaciones o constantes esperadas por el runtime, puede fallar la recomposición o degradarse severamente el rendimiento.
- **Android / JNI:** Nombres de clases en `AndroidManifest.xml`, llamadas `Class.forName`, `Resources.getIdentifier`, firmas JNI (`RegisterNatives`, `GetMethodID`).
- **Rendimiento:** Descifrar strings en bucles calientes o durante `Application.onCreate` / recomposiciones de Compose puede afectar el *startup time* y los *frame times*.

## Decisión

1. **Alcance conservador y configurable (Opt-in / Reglas de exclusión seguras):**
   - El pase opera **solo sobre instrucciones `const-string` / `const-string/jumbo`** dentro de cuerpos de métodos (`CodeItem`), **nunca** sobre valores de anotaciones (`encoded_annotation`), `kotlin.Metadata`, `SourceFile`, nombres de clases/campos/métodos ni inicializadores estáticos de `enum` (`values()` / `valueOf`).
   - Exclusión automática por defecto de paquetes de framework y librerías estándar (`android.*`, `androidx.*`, `kotlin.*`, `kotlinx.*`, `java.*`, `javax.*`, `com.google.android.*`), además de anotaciones de control `@TakyaKeep` y patrones configurables (`includePackages`, `excludePackages`, longitud mínima).
   - Modo recomendado: **cifrado por paquete de la app** (por defecto el `applicationId` / `namespace` configurado en Gradle) o explícito mediante anotaciones.

2. **Esquema criptográfico y almacenamiento:**
   - **Clave aleatoria por build** (256 bits) generada durante la compilación (o derivada de una semilla configurable para builds reproducibles en CI).
   - Cifrado simétrico rápido en tiempo constante y sin dependencias pesadas en el stub: **ChaCha20** (o XOR stream derivado con BLAKE3/SHA-256 por índice + *nonce* por string) almacenando los *payloads* cifrados en un bloque binario compacto o arreglo de bytes en una clase stub generada.
   - El bytecode original `const-string vA, "secret"` se transforma en:
     1. Carga de identificador entero `const vTmp, <id>`
     2. `invoke-static {vTmp}, L<stub>;->d(I)Ljava/lang/String;`
     3. `move-result-object vA`
   - El registro `vTmp` se asigna de forma segura gestionando la ventana de registros y promoviendo a `invoke-static/range` si `vTmp > 15`.
   - El stub implementa un **caché acotado o lazy por índice** (evitando re-descifrar en bucles de Compose) y el original se elimina de `string_ids` si no tiene otras referencias.

3. **Protección de Kotlin / Compose / JNI:**
   - No se modifican strings usados en inicializadores de campos `static final` referenciados como constantes de compilación salvo que se resuelvan dentro de `<clinit>`.
   - Detección heurística en el analizador DEX de llamadas sensibles (`Class.forName`, `getDeclaredMethod`, `getIdentifier`) para emitir advertencias en `takya-report.json` y opcionalmente excluir sus literales inmediatos.

## Alternativas descartadas

- **Cifrado en fase fuente (KSP / Kotlin Compiler Plugin):** Solo cubre código fuente propio y no protege librerías internas compiladas; además R8 podría inlinear o reordenar el código generado.
- **AES-GCM usando `javax.crypto.Cipher` por cada string:** Demasiado lento en *cold start* y genera una firma de llamadas trivial de interceptar con Frida (`Cipher.doFinal`).

## Consecuencias y limitaciones honestas

- **Límite de seguridad:** El cifrado de strings impide la extracción trivial con `strings`, `apktool` o JADX (análisis estático), pero **no puede impedir** que un atacante con análisis dinámico (Frida/debugger) intercepte el resultado del stub en memoria. La clave necesaria para descifrar vive inevitablemente dentro del artefacto cliente. Esto se documenta explícitamente al usuario.

## Enmienda (2026-12-30): los inicializadores de `enum` se pueden cifrar

La decisión 1 excluía los inicializadores estáticos de `enum` por `values()` / `valueOf`. Esa razón no se sostiene: ambos leen el nombre que el constructor recibió en tiempo de ejecución, y el literal se descifra justo antes de llamarlo, así que el enum resultante es idéntico. Tampoco es un caso especial de inicialización, porque el pase ya cifra literales en el `<clinit>` de las clases que no son enum.

Dos cambios:

- **Los métodos de una clase `enum` se cifran siempre.** La implementación saltaba la clase entera; solo su `<clinit>` estaba dentro de la exclusión.
- **`stringEncryption.enumInitializers` (por defecto `false`)** cifra también los literales del `<clinit>` de los enum: los nombres de las constantes y los argumentos de sus constructores. No se distingue el nombre del resto de argumentos; hacerlo exige análisis de flujo dentro del inicializador y no aporta protección adicional.

Queda desactivado por defecto hasta tener más apps en producción con la opción. Lo validado al escribir esta enmienda, en ART con `apksim`: la app de muestra (enum con argumento de constructor y `valueOf`) y CloudMusic arrancan igual con la opción activada. En un APK de 25,8 MiB sin `includePackages` son 2 567 strings más cifrados; en una app que limita los paquetes y pasa por R8 suelen ser unos pocos, porque R8 elimina o desempaqueta la mayoría de los enum propios.

Límites que siguen aplicando: el nombre de una constante sigue en el DEX como nombre de campo salvo que R8 lo renombre, y un enum con cientos de constantes hace un descifrado por literal al cargarse la clase.
