# Guía de integración en producción

Takya actúa **después** de R8, sobre el APK o el AAB ya compilado. Hay dos formas de integrarlo; ver [ADR-009](adr/ADR-009-cli-primero-plugin-opcional.md):

- **Opción A — CLI en CI (recomendada).** Un paso de CI invoca el binario `takya` sobre el artefacto ya construido. No requiere Gradle ni el plugin, funciona en cualquier CI y es el camino soportado por defecto.
- **Opción B — plugin Gradle (opcional).** El plugin `io.nubit.takya` cablea todo dentro del build (mapping, keep rules, re-firma, orden post-R8) y habilita la selección por anotación (`@TakyaFlatten`, `@TakyaEncrypt`, `@TakyaVirtualize`). Útil para equipos que tienen el fuente y quieren ese flujo.

En **ambos casos** la app endurecida depende del runtime `takya-runtime-android` (AAR): las pasadas reescriben los strings para resolverlos vía `TakyaStrings.d(int)` y la integridad usa `TakyaIntegrity*`. El AAR no es opcional.

## 1. Opción A: CLI en CI (recomendada)

Después del build normal con R8, añade un paso que endurezca el artefacto y lo vuelva a firmar:

```bash
# 1. Reglas -keep que R8 debe conservar (una vez, vuélcalas a tu proguard):
takya keep-rules >> app/proguard-rules.pro

# 2. Endurecer el APK ya compilado por R8 (minifyEnabled true):
takya protect \
  --input  app-release.apk \
  --output app-hardened.apk \
  --config takya.json \
  --mapping app/build/outputs/mapping/release/mapping.txt \
  --report takya-report.json \
  --report-html takya-report.html

# 3. Re-alinear y re-firmar (Takya modificó el APK, la firma anterior ya no vale):
zipalign -f -P 16 4 app-hardened.apk app-aligned.apk
apksigner sign --ks release.jks --out app-final.apk app-aligned.apk
```

`protect` vuelve a escribir el APK y deja sin alinear a página las `.so` que van sin comprimir. `-P 16` las alinea a 16 KB, que es lo que pide Google Play; existe desde build-tools 35. Con build-tools 34 o anterior usa `-p`, que las alinea a 4 KB: sin `-p` ni `-P`, una app con `extractNativeLibs="false"` (lo habitual con `minSdk` 23+) falla al instalarse con `INSTALL_FAILED_INVALID_APK: Failed to extract native libraries`. El `apksigner` de build-tools 35 o posterior vuelve a alinearlas a 16 KB al firmar; los anteriores no. Compruébalo sobre el APK firmado con `zipalign -c -P 16 4 app-final.apk`. El plugin Gradle alinea igual cuando firma.

El `mapping.txt` es opcional, pero sin él la selección de métodos por nombre (`controlFlowFlattening.methods`) y `includePackages` solo ven los nombres ya renombrados por R8. Para un AAB, re-firma con `jarsigner`.

`takya.json` es el mismo manifiesto `takya-config/v1` que genera el plugin; puedes escribirlo a mano:

```json
{
  "schema": "takya-config/v1",
  "stringEncryption": { "enabled": true },
  "resourceObfuscation": { "enabled": true, "dryRun": true },
  "integrity": { "enabled": true, "policy": "report_only" }
}
```

El CLI se obtiene de GitHub Releases (`takya-<version>-<os>-<arch>`) con su `.sha256`; verifica el checksum antes de usarlo. Las banderas equivalentes (`--integrity`, `--obfuscate-resources`, `--include-package`, …) permiten prescindir del JSON para casos simples (`takya protect --help`).

## 2. Opción B: plugin Gradle (opcional)

```kotlin
plugins {
    id("com.android.application")
    id("io.nubit.takya")
}

dependencies {
    implementation("io.nubit.takya:takya-runtime-android:1.1.0")
}
```

Hasta que el AAR esté en Maven Central, el artefacto de GitHub Releases se llama `takya-runtime-android-<tag>.aar` (por ejemplo `takya-runtime-android-v1.1.0.aar`). El módulo nativo se publica junto al AAR como `libtakya_runtime_jni-<tag>-<abi>.so`. Coordenadas Maven: `io.nubit.takya:takya-runtime-android:<version sin v>`.

Si `takya.localBinaryPath` no está definido, el plugin descarga el CLI de GitHub Releases (`linux`/`macos`/`windows`, `x86_64`/`aarch64`), verifica el SHA-256 del archivo **antes** de extraerlo y lo cachea en `$GRADLE_USER_HOME/takya/cli/<versión>/<classifier>/`. La URL base se puede cambiar con `takya.cliDownloadBaseUrl`. Sin checksum registrado en `takya-cli-checksums.properties` la descarga se rechaza.

Los samples de este repositorio siguen compilando el runtime desde fuentes y apuntan `localBinaryPath` a `cargo build -p takya-cli`.

### Registro interino: GitHub Packages

Mientras no publicamos en Maven Central ni en el Gradle Plugin Portal, el AAR y el plugin se publican en **GitHub Packages** con las mismas coordenadas `io.nubit.takya` (el salto a Central será solo cambiar la URL del repo). GitHub Packages exige un token con `read:packages` **incluso para paquetes públicos**, así que este camino es para las apps de la organización (pilotos), no para consumo OSS externo.

En `~/.gradle/gradle.properties` (no se versiona):

```properties
gpr.user=<usuario-github>
gpr.key=<PAT con read:packages>
```

En `settings.gradle.kts` de la app:

```kotlin
pluginManagement {
    repositories {
        gradlePluginPortal()
        google()
        mavenCentral()
        maven {
            url = uri("https://maven.pkg.github.com/nubitio/takya")
            credentials {
                username = providers.gradleProperty("gpr.user").orNull ?: System.getenv("GITHUB_ACTOR")
                password = providers.gradleProperty("gpr.key").orNull ?: System.getenv("GITHUB_TOKEN")
            }
        }
    }
}

dependencyResolutionManagement {
    repositories {
        google()
        mavenCentral()
        maven {
            url = uri("https://maven.pkg.github.com/nubitio/takya")
            credentials {
                username = providers.gradleProperty("gpr.user").orNull ?: System.getenv("GITHUB_ACTOR")
                password = providers.gradleProperty("gpr.key").orNull ?: System.getenv("GITHUB_TOKEN")
            }
        }
    }
}
```

Con eso, `plugins { id("io.nubit.takya") version "<version>" }` y `implementation("io.nubit.takya:takya-runtime-android:<version>")` resuelven desde GitHub Packages. El CLI sigue descargándose de GitHub Releases con verificación SHA-256; no necesita este repo Maven.

## 3. R8 (ambas opciones)

Takya no sustituye a R8. Deja `minifyEnabled true` (Full Mode). Las reglas `-keep` necesarias las genera `takya keep-rules` (opción A, vuélcalas a tu `proguard-rules.pro`) o las inyecta el plugin automáticamente (opción B). Conservan:

- `TakyaStrings.d(int, int)`, `TakyaStringVault.KEY` / `PAYLOAD` / `BIND` (R8 ve los nombres canónicos; `takya protect` los sustituye por nombres sintéticos derivados de la semilla) y `TakyaSignature`
- `TakyaKeep`, `TakyaFlatten`, `TakyaEncrypt`, `TakyaVirtualize`, `TakyaEncryptClass`
- los métodos anotados con `@TakyaFlatten`, `@TakyaVirtualize`, `@TakyaObfuscateArithmetic`, `@TakyaHideCalls` o `@TakyaIntegrityProbe` como métodos propios y con su anotación (R8 puede renombrarlos y eliminar los que nadie usa, pero no integrarlos en sus llamadores), y las clases `@TakyaEncryptClass` completas y con su nombre
- `TakyaVm` y `TakyaVmVault` si usas virtualización
- `TakyaClasses` y `TakyaClassVault` si cifras clases
- `TakyaIntegrity*`, `TakyaIntegrityPin.CONFIG` y `TakyaNativeBridge` con sus métodos `native`
- `TakyaScreenGuard` y `TakyaScreenSignals`
- `TakyaKeyAttestation`, `TakyaAttestationOptions` y `TakyaAttestationResult`

Pasa `mapping.txt` al CLI (`--mapping`) o deja que el plugin lo entregue (lee `SingleArtifact.OBFUSCATION_MAPPING_FILE`). El mapping permite aplicar `includePackages` y la selección de métodos sobre los nombres originales después del renombrado.

No ofusques el paquete `io.nubit.takya.runtime`. Las reglas generadas ya lo impiden.

## 4. SHA-256 de la App Signing Key (Play Console)

`integrity.expectedCertSha256` debe ser la huella de la **App Signing Key**, no la de la upload key.

1. Play Console → la app → **Integridad de la app** (o **Configuración → Integridad de la app**).
2. En **Firma de apps de Play**, copia el certificado **SHA-256** de la clave de firma de la app.
3. Pega el valor en hex (64 caracteres) o separado por `:`.

```kotlin
integrity {
    enabled.set(true)
    expectedCertSha256.set("7faf26e1f2cd013827574da951bd77ebc800727caa64999b8b9f978e04535f91")
    policy.set("report_only")
}
```

Un APK firmado en local con la upload key **no** coincidirá con esa huella. Para builds internas usa la huella del keystore de ese build; para Play, la App Signing Key.

`TakyaIntegrity.check` corre en el hilo que lo llama y no abre conexiones en él. La primera llamada del proceso lee los APK instalados y calcula el SHA-256 de cada `classes*.dex`; las siguientes reutilizan ese resultado. Si el arranque de tu app es sensible y su DEX es grande, haz la primera llamada fuera del hilo principal.

`takya protect --integrity` escribe la política, los chequeos y el certificado en `TakyaIntegrityPin.CONFIG` dentro del DEX **antes** de hashear. `assets/takya-integrity.json` solo aporta los hashes DEX: reescribir el JSON o quitarlo no cambia `fail_fast` a `report_only`. El CLI y `takya-runtime-android` deben ser de la misma versión; si falta `TakyaIntegrityPin`, protect falla.

### Chequeos de entorno (opt-in)

`checkRoot`, `checkHooking` y `checkEmulator` están **apagados por defecto**. Un `takya.json` o un DSL Gradle que no los mencione sigue siendo válido. Actívalos solo si aceptas heurísticas de cliente:

```json
"integrity": {
  "enabled": true,
  "policy": "report_only",
  "checkSignature": true,
  "checkDex": true,
  "checkDebug": true,
  "enableJni": true,
  "checkRoot": true,
  "checkHooking": true,
  "checkEmulator": false
}
```

```kotlin
integrity {
    enabled.set(true)
    checkRoot.set(true)
    checkHooking.set(true)
    checkEmulator.set(false) // un emulador de CI o de empresa dispararía este chequeo
}
```

El CLI acepta `--check-root`, `--check-hooking` y `--check-emulator`. Los tres flags se fijan en `TakyaIntegrityPin.CONFIG` (bits 4–6 del byte de flags) junto con firma/DEX/debug: reescribir el JSON no los apaga.

En runtime, `TakyaIntegrity.check` combina sondas Java (`Build.TAGS`, `Build.FINGERPRINT`, rutas `su`, `/proc/self/maps`, clases Xposed) con el motor nativo cuando `libtakya_runtime_jni.so` está empaquetado. Si el `.so` no carga, las sondas Java siguen corriendo. Los hallazgos usan códigos `ROOT_DETECTED`, `HOOKING_DETECTED` y `EMULATOR_DETECTED` más un detalle, y respetan `report_only` / `callback` / `fail_fast`. En `report_only` un falso positivo no aborta el proceso.

**Límites honestos.** Magisk Hide / Zygisk, un Frida renombrado o un emulador con propiedades de dispositivo físico pueden evadir estas señales. Al revés: `test-keys`, `ro.debuggable=1`, `gmain`/`gdbus` (hilos de GLib, no solo Frida), ROMs de usuario y granjas de emuladores corporativos pueden marcar un dispositivo legítimo. No sustituyen Play Integrity ni una decisión de autorización en el servidor. Empieza en `report_only` y mide telemetría antes de pasar a `fail_fast`.

### Malware en pantalla (opt-in, 1.1)

`checkOverlay`, `checkAccessibility`, `checkScreenCapture`, `checkAppClone`, `checkDeveloperOptions` y `checkVpn` están **apagados por defecto**. Un `takya.json` 1.0 sigue siendo válido. Detalle del modelo: [ADR-012](adr/ADR-012-defensas-malware-en-pantalla.md).

```json
"integrity": {
  "enabled": true,
  "policy": "report_only",
  "checkOverlay": true,
  "checkAccessibility": true,
  "checkScreenCapture": true,
  "checkAppClone": true,
  "checkDeveloperOptions": false,
  "checkVpn": false,
  "accessibilityAllowlist": ["com.example.reader"]
}
```

```kotlin
integrity {
    enabled.set(true)
    checkOverlay.set(true)
    checkAccessibility.set(true)
    checkScreenCapture.set(true)
    checkAppClone.set(true)
    checkDeveloperOptions.set(false)
    checkVpn.set(false)
    accessibilityAllowlist.add("com.example.reader")
}
```

El CLI acepta `--check-overlay`, `--check-accessibility`, `--check-screen-capture`, `--check-app-clone`, `--check-developer-options`, `--check-vpn` y `--accessibility-allowlist` (repetible). Overlay usa el bit 7 del pin TKI1; el resto va en una extensión. Un pin de 38 bytes de 1.0.x deja estos chequeos apagados.

En las pantallas de PIN, OTP o desembolso la app host debe llamar a los helpers; activar el flag no endurece la ventana solo:

```java
TakyaScreenGuard.protectActivity(this);
TakyaScreenGuard.protectView(pinView);
TakyaScreenGuard.markAccessibilityDataSensitive(pinView); // API 34+
TakyaScreenGuard.observeTouch(event); // desde dispatchTouchEvent
```

`Window.setHideOverlayWindows(true)` (API 31+) exige `android.permission.HIDE_OVERLAY_WINDOWS` en el manifiesto de **tu** app. El AAR no declara ese permiso ni `QUERY_ALL_PACKAGES`. El AAR sí declara `<queries>` para clonadores conocidos.

Los hallazgos usan `OVERLAY_DETECTED`, `ACCESSIBILITY_DETECTED`, `SCREEN_CAPTURE_DETECTED`, `APP_CLONE_DETECTED`, `DEVELOPER_OPTIONS_DETECTED` y `VPN_DETECTED`. En `report_only` un falso positivo (TalkBack fuera de la allowlist, DeX, VPN corporativa, ADB de QA) no aborta el proceso.

En instalaciones con split APKs, `TakyaIntegrity` recorre `sourceDir` y `splitSourceDirs` al verificar hashes DEX y el certificado.

### Root oculto y malware instalado (opt-in)

`checkRootHiding` y `checkMalware` están **apagados por defecto**. Detalle: [ADR-021](adr/ADR-021-root-oculto-y-malware-instalado.md).

```json
"integrity": {
  "enabled": true,
  "policy": "report_only",
  "checkRootHiding": true,
  "checkMalware": true,
  "rootHidingThreshold": 40,
  "malwareAllowlist": ["com.example.bank"]
}
```

```kotlin
integrity {
    enabled.set(true)
    checkRootHiding.set(true)
    checkMalware.set(true)
    malwareAllowlist.add("com.example.bank")
}
```

El CLI acepta `--check-root-hiding`, `--check-malware`, `--root-hiding-threshold`, `--malware-list-url` y `--malware-allowlist`. El AAR declara `<queries>` para gestores de root y la lista curada; **no** declara `QUERY_ALL_PACKAGES`. Una app financiera puede justificar ese permiso ante Play si documenta el caso; no es el valor por defecto.

Con `--malware-list-url`, el runtime añade a la lista empaquetada la que publiques en esa dirección HTTPS. No la descarga durante el chequeo: usa la última copia guardada en la caché de la app y la renueva en segundo plano cada 6 horas. El primer chequeo tras instalar, o tras borrar la caché, solo ve la lista empaquetada.

Los hallazgos usan `ROOT_HIDING_DETECTED` y `MALWARE_DETECTED`. Un bootloader desbloqueado de QA puede alcanzar el umbral: empieza en `report_only`. En servidor, contrasta `RootOfTrust` con el `verifiedbootstate` del cliente (`boot_state_cross_check`).

## 5. dry-run antes de ofuscar recursos

Activa primero el plan sin reescribir nombres ni rutas:

```kotlin
resourceObfuscation {
    enabled.set(true)
    dryRun.set(true)
    whitelist.add("mipmap/ic_launcher*")
    whitelist.add("string/app_name")
}
```

Revisa `takya-report.json` (`resources.entries_obfuscated`, `excluded_by_reason`, `warnings`). Cuando el plan sea correcto, pon `dryRun.set(false)` y vuelve a generar el APK/AAB. Conserva en la whitelist todo recurso consultado por `Resources.getIdentifier` con un nombre construido en runtime.

## 6. Interpretar y depurar `takya-report.json`

El informe (`takya-report/v1`) se escribe en:

- APK: `build/takya/<variant>/apk-reports/<apk>-takya-report.json` (copia en `takya-report.json`)
- AAB: `build/takya/<variant>/takya-report.json`
- tarea standalone: `build/takya/takya-report.json`

Campos útiles:

| Campo | Significado |
|---|---|
| `strings_encrypted` / `strings_excluded` | Literales reescritos frente a los dejados en claro |
| `excluded_by_reason` | `takya_keep`, `enum`, `framework_package`, `reflection_or_jni`, `min_length`, `no_scratch_register`, … |
| `warnings` | Llamadas a reflexión/JNI, vault ausente, métodos no aplanados, … |
| `resources.*` | Plan o resultado de ofuscación; `dry_run: true` si no se reescribió nada |
| `integrity.*` | Política, hashes DEX y ruta del manifiesto embebido |
| `integrity_probes_injected` / `assets_encrypted` | Probes distribuidos inyectados y assets cifrados |
| `integrity_probes_pinned` | De los probes inyectados, los que llevan el byte que esperan del pin o del certificado. `0` sin `integrity` en la misma ejecución o con un runtime anterior |
| `methods_virtualized` | Métodos cuyo cuerpo pasó al intérprete nativo (ADR-017) |
| `methods_arithmetic_obfuscated` / `calls_hidden` | Métodos con MBA y sitios `invoke` ocultos |
| `notes` | Variante, qué se hizo con `baseline.prof` (reescrito con los índices nuevos, o retirado si no se puede), avisos de re-firma |

Si la app falla al arrancar con `IllegalStateException: Takya vault key is missing`, el runtime no está en el APK o R8 eliminó `TakyaStringVault`. Si un `Class.forName` deja de encontrar una clase, busca en `excluded_by_reason.reflection_or_jni` y en `warnings`; el literal debió quedar excluido. Tras modificar un APK hay que `zipalign` + `apksigner`; un AAB, `jarsigner`.

## 7. Flujo recomendado

1. Integrar el runtime AAR, R8 activo, Takya en `report_only` (vía CLI en CI o plugin).
2. `resourceObfuscation.dryRun = true`.
3. Revisar `takya-report.json` y probar el APK firmado.
4. Desactivar dry-run, fijar `expectedCertSha256` de Play, repetir la prueba.
5. Activar pases opt-in (`stringEncryption.enumInitializers`, `stringEncryption.signatureBinding`, `vaultMode = "native"`, `distributedIntegrity`, `assetEncryption`, `arithmeticObfuscation`, `callHiding`, `@TakyaFlatten`, `@TakyaEncrypt`, `@TakyaIntegrityProbe`, `@TakyaObfuscateArithmetic`, `@TakyaHideCalls`, `@TakyaVirtualize`, `stripSourceFile`) solo en el código que lo necesite. La selección por anotación requiere la opción B; con la opción A, lista los métodos en `controlFlowFlattening.methods`, `arithmeticObfuscation.methods`, `callHiding.methods` / `callHiding.targets` o `codeVirtualization.methods` del `takya.json`.

`stringEncryption.signatureBinding` (ADR-011 / ADR-015) liga la clave del vault a la firma: la clave no se guarda, sino envuelta por cada huella aceptada, y el runtime la recupera del certificado de la app instalada. Con `vaultMode = "native"` el `.so` calcula el digest desde el APK Signing Block. Una app re-firmada no descifra sus strings ni los assets cifrados, sin un chequeo booleano que parchear. Pasa las huellas con `--bind-cert-sha256` (repetible) o deja que tome `--expected-cert-sha256`; incluye la *App Signing Key* de Play y, si pruebas el APK de CI, también esa clave. El APK tiene que estar firmado con esquema v2 o v3 para el digest nativo.

`distributedIntegrity` inyecta `TakyaIntegrity.probe` en una fracción de métodos (`density`, 1–100, por defecto 8). Evita hot paths (`onDraw`, `onMeasure`, …) salvo que los desactives. Pon en `includePackages` los paquetes de tu app (`"includePackages": ["com.example.app"]`, que cubre también lo que cuelga de él): sin esa lista los probes se reparten por todo el DEX, y en una app corriente la mayoría cae en las librerías que empaqueta. `excludePackages` y `excludeMethods` quitan de lo incluido, y `@TakyaIntegrityProbe` fuerza el probe esté o no en la lista. Cada probe reacciona según `integrity.policy`: en `fail_fast` el método que lo lleva lanza `TakyaIntegrityException`; en `report_only` y `callback` el hallazgo solo va a la telemetría, porque un probe no tiene callback.

Con `integrity` activo en la misma ejecución, la mitad de los probes (`integrity_probes_pinned` en el informe) llevan en la propia llamada el byte que esperan del pin o del certificado, y la política del build. Un APK reempaquetado que reescribe el pin (su certificado, `checkSignature` apagado, política `report_only`) pasa `TakyaIntegrity.check` y falla esos probes. Dos consecuencias: el runtime tiene que ser de la versión del CLI (con uno anterior el informe avisa y ningún probe lleva su byte), y no se puede volver a pasar `protect --integrity` con otros ajustes sobre un APK ya protegido así: `protect` lo rechaza y hay que partir otra vez de la salida de R8.

`assetEncryption.globs` cifra assets (`secret/**`, `*.bin`, …). La app debe leerlos con `TakyaAssets.open(context, path)`, no con `AssetManager.open`. `takya-integrity.json` nunca se cifra.

`@TakyaFlatten` reescribe métodos con `try`/`catch` y `packed-switch` / `sparse-switch`. Se omiten constructores, `fill-array-data` y frames cerca de 255 registros; el motivo queda en `warnings` de `takya-report.json`. `vaultMode = "native"` exige `libtakya_runtime_jni.so` y guarda la clave enmascarada.

`arithmeticObfuscation` (`low` / `medium` / `high`) reescribe constantes y aritmética wrapping en los métodos anotados o listados. No toca división, resto ni coma flotante. El informe cuenta `methods_arithmetic_obfuscated`.

`@TakyaVirtualize` / `codeVirtualization` (ADR-017, fase 2 en ADR-020) es opt-in. Acepta métodos estáticos y de instancia cuyo cuerpo esté en el subconjunto: primitivos, referencias, arrays, campos, strings, `invoke-*` y `try`/`catch`. Quedan fuera constructores, `native`, `abstract`, `synchronized` y `bridge`. Úsalo en comprobaciones de licencia, derivación de claves o lógica de negocio pequeña. **No** lo actives en hot paths (`onDraw`, `onMeasure`, bucles por muestra o por byte): el stub JNI más el intérprete cuestan órdenes de magnitud más que el DEX nativo, y cada `iget`/`invoke` es otra llamada JNI. Un método seleccionado fuera del subconjunto aborta el build (`onUnsupported: "error"`) o se deja intacto (`"warn"`). Hace falta el AAR y `libtakya_runtime_jni.so`. Con la opción A, lista los métodos en `codeVirtualization.methods`. Los objetos viven en un frame local JNI mientras corre el método; no virtualices bucles que asignen sin límite.

Orden de pases: MBA, ocultación de llamadas, aplanado, probes y, al final, virtualización. Si un método está seleccionado a la vez para virtualizar y para MBA u ocultación de llamadas, **gana la virtualización**: MBA y call hiding lo omiten y el motivo queda en `warnings`. Así el traductor ve el cuerpo original y no un trampolín con `invoke-*`, que la fase 1 rechazaría.

`callHiding.targets` lista las APIs a ocultar (`com.example.Foo.bar` o el descriptor DEX). Los trampolines necesitan el vault y `TakyaCalls` en el AAR. `invoke-super` y constructores sin `new-instance` adyacente se omiten. El informe cuenta `calls_hidden` y nombra cada trampolín en `notes`.

## 8. Key Attestation (complemento de la integridad local)

La integridad de la Etapa 5 corre en el dispositivo. Key Attestation mueve la raíz de confianza al TEE o StrongBox y **se verifica en el backend**. Detalle: [ADR-010](adr/ADR-010-key-attestation.md) y [ADR-013](adr/ADR-013-key-attestation-produccion.md). El verificador se contrasta con cadenas reales públicas (fábrica, RKP, raíz ECDSA de 2026, StrongBox, software).

### Flujo de extremo a extremo

1. El backend emite un nonce de un solo uso (`POST /v1/nonce` en `examples/attestation-server`) y lo entrega a la app.
2. La app decodifica el nonce y genera la cadena (API 24+):

```java
byte[] nonce = TakyaServerNonce.decode(nonceFromBackend);
TakyaAttestationOptions options = new TakyaAttestationOptions(
        "session-attest", nonce, true, true, requestPayload);
TakyaAttestationResult attested = TakyaKeyAttestation.attest(options);
// attested.status: OK | UNSUPPORTED_API | HARDWARE_UNAVAILABLE | ERROR
// enviar attested.certificateChainPem() o certificateChainBase64() y attested.signature
```

Por defecto se intenta StrongBox en API 28+ y se cae a TEE si el elemento seguro no está. `minSdk` del AAR sigue en 21: por debajo de API 24 el helper devuelve `UNSUPPORTED_API`.

Play Integrity es opcional y **no** va en el AAR. El helper de ejemplo está en `runtime/takya-play-integrity/`. El token debe ligarse al mismo nonce.

3. El backend consume el nonce, refresca la lista de revocación y verifica. El servidor de referencia:

```bash
export TAKYA_PACKAGE=com.example.app
export TAKYA_CERT_SHA256="$PLAY_APP_SIGNING_SHA256"
# export GOOGLE_APPLICATION_CREDENTIALS=/ruta/service-account.json
cargo run -p takya-attestation-server
```

O el CLI, con una lista ya descargada:

```bash
takya verify-attestation \
  --chain chain.pem \
  --challenge "$NONCE" \
  --challenge-hex \
  --expected-package com.example.app \
  --expected-cert-sha256 "$PLAY_APP_SIGNING_SHA256" \
  --min-security-level tee \
  --revocation-list attestation-status.json
```

`--challenge` es obligatorio: sin el nonce de la sesión, una cadena capturada en otro dispositivo pasaría. También hace falta `--expected-package` o `--expected-cert-sha256`; sin ninguno de los dos la verificación falla, porque cualquier app en un dispositivo legítimo sería válida. `--allow-any-app` desactiva ese vínculo de forma explícita.

`--chain` acepta un bundle PEM o un JSON de certificados DER en Base64 (hoja primero). `--challenge-hex` fuerza hex; si no, un valor hex de longitud par se interpreta como bytes. `--report-only` imprime hallazgos sin salir con error. `--allow-unlocked` y `--allow-boot-state` relajan la política por defecto (`deviceLocked` y `Verified`). `--at-timestamp` fija el instante de vigencia (tests y cadenas RKP de laboratorio).

### Raíces y revocación

Las anclas por defecto son las raíces hardware de Google embebidas: RSA-4096 de fábrica (2022 y anteriores) y ECDSA P-384 `Key Attestation CA1` (rotación 2026). Salen de <https://android.googleapis.com/attestation/root>. Hay que confiar en **las dos** raíces vigentes: los dispositivos de fábrica siguen en RSA; los RKP modernos, en CA1. `--trust-anchor` permite anclas propias en tests. La raíz ML-DSA-87 no se usa en este verificador clásico.

La lista `https://android.googleapis.com/attestation/status` se cachea según `Cache-Control` / `ETag`. El servidor de referencia admite instantánea offline y *fail-closed* por defecto (`TAKYA_REVOCATION_FAIL_OPEN=1` solo en laboratorio).

### Política combinada (fintech)

| Decisión | Cuándo |
|---|---|
| `deny` | Nonce desconocido, caducado o reutilizado; cadena inválida o revocada; paquete/certificado distintos; bootloader desbloqueado; nivel software; Play Integrity mal ligado o app no reconocida |
| `step_up` | Atestación correcta sin token de Play Integrity; solo `MEETS_BASIC_INTEGRITY`; cuenta `UNLICENSED` |
| `allow` | Atestación estricta correcta y, si hay token, `PLAY_RECOGNIZED` + `MEETS_DEVICE_INTEGRITY` |

### Límites

La atestación prueba propiedades de la clave y del dispositivo, no la integridad de la app por sí sola. Un *keybox* de fábrica filtrado puede producir cadenas válidas hasta que Google revoque el serial. RKP reduce ese riesgo y obliga a respetar la caducidad de los intermedios. No verifiques la cadena solo en el teléfono.

Para Play Integrity hace falta un proyecto de Google Cloud con la API activada, una cuenta de servicio y el vínculo con Play Console. El JSON de la cuenta no se versiona.

## 9. Telemetría de amenazas (opt-in, autoalojada)

Alternativa abierta a un ThreatCast comercial: el publicador recibe señales
de integridad en **su** colector. Detalle: [ADR-014](adr/ADR-014-telemetria-de-amenazas.md)
y [privacy-telemetry.md](privacy-telemetry.md). Apagada por defecto. Takya no
opera el servidor.

Hace falta `integrity.enabled` (el endpoint se pinea en el DEX) y un
`endpoint` `https://`. El AAR no declara `INTERNET`; añádelo en la app host.

```json
"integrity": { "enabled": true, "policy": "report_only" },
"telemetry": {
  "enabled": true,
  "endpoint": "https://telemetry.example.com/v1/events",
  "sampling": 100,
  "batchSize": 8,
  "maxQueue": 64,
  "includeDeviceModel": false,
  "attestSigningKey": false
}
```

```kotlin
integrity { enabled.set(true) }
telemetry {
    enabled.set(true)
    endpoint.set("https://telemetry.example.com/v1/events")
    sampling.set(100)
    batchSize.set(8)
    maxQueue.set(64)
}
```

CLI: `--telemetry true --telemetry-endpoint https://…` (también
`--telemetry-sampling`, `--telemetry-batch`, `--telemetry-max-queue`,
`--telemetry-include-device-model`, `--telemetry-attest-key`). HTTP en claro
se rechaza.

`TakyaIntegrity.check` encola hallazgos. `TakyaTelemetry.setUserId` es
opt-in explícito. `rotateInstallId` cambia el seudónimo. En `fail_fast` hay
un flush breve antes de abortar.

Colector de referencia:

```bash
export TAKYA_TELEMETRY_TOKEN=cambia-esto
cargo run -p takya-telemetry-server
# panel: http://127.0.0.1:8090/?token=cambia-esto
```

Un dispositivo comprometido puede no enviar nada. La ausencia de eventos es
una señal, no una prueba de limpieza.

## 11. Cifrado de clases (ADR-022)

Opt-in. Marca clases con `@TakyaEncryptClass` o lístalas en
`classEncryption.classes` / `packages`. El resto de la app solo puede
alcanzarlas por una interfaz no cifrada o por `TakyaClasses.load`.
Declara esas fábricas en `classEncryption.entryPoints`.

```json
"classEncryption": {
  "enabled": true,
  "classes": ["com.example.SecretImpl"],
  "entryPoints": ["com.example.SecretFactory"],
  "onDirectReference": "error",
  "payloadLocation": "asset",
  "minSdkPolicy": "refuse"
}
```

Requisitos: AAR, `libtakya_runtime_jni.so` y `minSdk >= 26`. El payload
viaja dentro del APK/AAB (`assets/takya-classes.tkc`); no se descarga
código. Un DEX cargado en memoria no entra en la imagen AOT de dex2oat.
Tras el descifrado, un atacante con root puede volcar el DEX de memoria:
el pase encarece el análisis estático, no el dinámico.

El orden de pases aplica strings, MBA, call hiding, flatten,
virtualización y el renombrado del vault **antes** de extraer clases.

## 10. App Attest en iOS (fase 2)

Detalle: [ADR-019](adr/ADR-019-app-attest-en-ios.md) y [ios/README.md](../ios/README.md).
El cliente `TakyaAppAttest` genera la clave, atesta y firma aserciones. El
backend verifica. No verifiques el objeto solo en el teléfono.

1. Activa App Attest en el App ID y el entitlement
   `com.apple.developer.devicecheck.appattest-environment`
   (`development` en depuración, `production` en App Store / TestFlight).
2. El backend emite un challenge de un solo uso (`POST /v1/ios/challenge`).
3. La app llama a `attestIfNeeded` una vez y guarda el `keyId` en Keychain.
4. En peticiones sensibles, `assertion(for:)` firma el payload ligado al
   challenge. El servidor exige contador estrictamente creciente.
5. Si App Attest no está soportado (simulador, dispositivo antiguo), el
   cliente puede caer a DeviceCheck. Validar el token exige credenciales
   de Apple; sin ellas el servidor de referencia deniega.

```bash
export TAKYA_IOS_TEAM_ID=ABCDE12345
export TAKYA_IOS_BUNDLE_ID=com.example.app
export TAKYA_IOS_APP_ATTEST_ENV=production
cargo run -p takya-attestation-server
```

La raíz embebida es la Apple App Attestation Root CA
(<https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem>).
Desarrollo y producción no se mezclan. El receipt se guarda; el refresco y
`riskMetric` son opcionales y no se llaman en esta entrega.

**La verificación de extremo a extremo requiere un iPhone físico.** El
simulador no produce objetos anclados en la raíz de Apple.

## 7. Polimorfismo por build (principio de Kerckhoffs)

El código de Takya es público. Un APK concreto no debe poder revertirse con un script genérico que asuma nombres, índices o IDs fijos. Cada `takya protect` deriva de una **semilla maestra de 32 bytes**:

- Sin semilla explícita, el CLI usa `OsRng`. Dos builds consecutivos del mismo APK/AAB producen claves, permutaciones, IDs de estado y nombres sintéticos distintos.
- Para builds reproducibles o CI, fija `--seed <hex>`, `stringEncryption.seed` o la variable de entorno `TAKYA_BUILD_SEED`. La semilla **no** se escribe en el APK ni se imprime en logs.
- El informe privado `takya-report.json` registra `polymorphism.seed_source` (`osrng` | `explicit`) y el mapa nombre sintético → rol interno. Conserva ese informe fuera del artefacto distribuido.

Límites honestos del modelo *white-box*: las claves de descifrado viven en el APK (modo `dex`) o se recuperan en `takya-runtime-jni` (modo `native`). Un atacante con el APK, tiempo y un depurador puede extraer strings. El polimorfismo encarece automatizar esa extracción entre builds; no sustituye a un HSM ni a Play Integrity.
