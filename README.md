# Takya — endurecimiento Android post-R8, auditable y en Rust

[![CI](https://github.com/nubitio/takya/actions/workflows/ci.yml/badge.svg)](https://github.com/nubitio/takya/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/nubitio/takya)](https://github.com/nubitio/takya/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![MSRV](https://img.shields.io/badge/rustc-1.85%2B-orange.svg)](rust-toolchain.toml)

**Takya** protege APK y AAB de Android **después** de R8. El motor está escrito en Rust y se usa como binario (`takya`) en CI, o desde un plugin Gradle opcional (`io.nubit.takya`). Coordenadas: `io.nubit.takya`. Licencia: Apache-2.0.

El nombre viene del quechua *takyay*: firmeza, solidez. El posicionamiento está en [ADR-001](docs/adr/ADR-001-nombre-y-posicionamiento.md). Takya **complementa** a R8: R8 ya hace shrinking, inlining, desugaring y el renombrado base. Takya reescribe el DEX ya optimizado y añade las capas que R8 no cubre.

Versión publicada: [v1.1.0](https://github.com/nubitio/takya/releases/tag/v1.1.0). El detalle de cambios está en [CHANGELOG.md](CHANGELOG.md).

## Qué hace hoy

La versión publicada es la **v1.1.0**. `main` va por delante: lo que aparece en la segunda tabla solo existe compilando desde el código y saldrá en la próxima versión. El CLI, el plugin y el AAR de la v1.1.0 no lo incluyen.

### Publicado en v1.1.0

| Capacidad | Qué cubre |
|---|---|
| **Motor DEX** | Parseo, IR, reescritura y verificación de DEX v035–v041 (incluye contenedor), multidex, Adler-32 y SHA-1. |
| **Pases DEX** | Cifrado de strings, ofuscación de recursos, integridad embebida, aplanado opt-in y recorte de `SourceFile`. |
| **Polimorfismo por build** | Semilla `OsRng` por defecto, o `--seed` / `TAKYA_BUILD_SEED` para builds reproducibles. Claves, particiones de bóveda y nombres sintéticos cambian entre builds. La semilla no entra en el APK. Principio de Kerckhoffs: el algoritmo es público. |
| **`@TakyaFlatten`** | Aplanado de control de flujo opt-in, por anotación (plugin) o por lista/patrón en `controlFlowFlattening.methods`. Un gate de liveness prioriza que el DEX pase el verificador de ART. |
| **Cifrado de strings** | Literales `const-string` elegibles a una bóveda ChaCha20, clave por build, exclusiones para reflexión, enums, Compose y JNI. Modos de bóveda `dex` y `native`. Opt-in `signatureBinding` / `--bind-to-signature` (modo `dex`): la clave se envuelve con la huella del certificado y una re-firma no descifra. |
| **Pin de integridad DEX** | Política, chequeos y SHA-256 del certificado esperado quedan en `TakyaIntegrityPin.CONFIG` **antes** de hashear. `assets/takya-integrity.json` solo aporta hashes DEX. |
| **Root, hooking y emulador** | Chequeos opt-in (`checkRoot`, `checkHooking`, `checkEmulator`), apagados por defecto. Heurísticas de cliente, con fallback Java si el `.so` no carga. |
| **Malware en pantalla** | Opt-in (`checkOverlay`, `checkAccessibility`, `checkScreenCapture`, `checkAppClone`, `checkDeveloperOptions`, `checkVpn`). Helpers `TakyaScreenGuard` para overlay, `FLAG_SECURE` y captura. Ver [ADR-012](docs/adr/ADR-012-defensas-malware-en-pantalla.md). |
| **Key Attestation** | Helper `TakyaKeyAttestation` en el AAR y verificación en backend con `takya verify-attestation` (cadena, challenge, paquete/certificado, revocación). Experimental en esta versión: ver [ADR-010](docs/adr/ADR-010-key-attestation.md). |
| **Políticas** | `report_only`, `callback` y `fail_fast`. La ausencia del manifiesto no degrada `fail_fast` a `report_only`. |

### En `main`, sin publicar

**Experimental** quiere decir que la pieza solo se ha comprobado con el sample de este repositorio en un emulador, y que ya falló con código corriente que los tests de host daban por bueno. Pruébala con tu app en dispositivos reales antes de activarla en producción. Las tres reescriben bytecode o lo sacan del DEX, y un error ahí es un fallo en runtime de tu app.

| Capacidad | Estado | Qué cubre |
|---|---|---|
| **`@TakyaVirtualize`** | Experimental | Virtualización opt-in (fases 1–2): estáticos e instancia, con objetos, arrays, campos, llamadas y excepciones, pasan a un stub DEX y un intérprete nativo con ISA aleatoria por build. Ver [ADR-017](docs/adr/ADR-017-virtualizacion-de-codigo.md) y [ADR-020](docs/adr/ADR-020-virtualizacion-de-codigo-fase-2.md). |
| **`@TakyaEncryptClass`** | Experimental | Cifrado opt-in de clases: el DEX de las clases seleccionadas pasa a un payload `TKC1` empaquetado; el runtime nativo lo descifra y lo carga con `InMemoryDexClassLoader` (API 26+). Ver [ADR-022](docs/adr/ADR-022-cifrado-de-clases.md). |
| **`@TakyaObfuscateArithmetic`** | Experimental | MBA y constantes opacas opt-in (`arithmeticObfuscation`). Intensidad `low`/`medium`/`high`. Conserva overflow wrapping y la máscara de desplazamientos. Ver [ADR-016](docs/adr/ADR-016-mba-y-ocultacion-de-llamadas.md). |
| **`@TakyaHideCalls`** | Sin publicar | Ocultación opt-in de `invoke-*` hacia `callHiding.targets`. Trampolines + `TakyaCalls` (vault, caché, `MethodHandle` en API 26+). |
| **Binding de firma en modo `native`** | Sin publicar | Con `vaultMode = "native"` y `signatureBinding`, el `.so` calcula el digest del certificado desde el APK Signing Block. Ver [ADR-015](docs/adr/ADR-015-anti-reempaquetado-nativo-integridad-distribuida-y-assets.md). |
| **Integridad distribuida** | Sin publicar | Opt-in `distributedIntegrity`: probes polimórficos en métodos de la app (densidad, exclusiones, hot paths). `@TakyaIntegrityProbe` fuerza el probe. |
| **Cifrado de assets** | Sin publicar | Opt-in `assetEncryption.globs`. Lectura con `TakyaAssets.open` / `TakyaAssetInputStream`. |
| **Root oculto y malware instalado** | Sin publicar | Opt-in (`checkRootHiding`, `checkMalware`). Zygisk/Shamiko/DenyList y lista curada de paquetes. Ver [ADR-021](docs/adr/ADR-021-root-oculto-y-malware-instalado.md). |
| **Key Attestation en producción** | Sin publicar | `TakyaServerNonce`, `examples/attestation-server` y verificación contrastada con cadenas reales de fábrica, RKP y la raíz ECDSA de 2026. Play Integrity es opcional y vive fuera del AAR. Ver [ADR-013](docs/adr/ADR-013-key-attestation-produccion.md). |
| **Telemetría de amenazas** | Sin publicar | Opt-in, apagada por defecto. El desarrollador pinea un endpoint HTTPS propio; lotes firmados, cola local, colector `examples/telemetry-server`. Sin servidor de Takya. Ver [ADR-014](docs/adr/ADR-014-telemetria-de-amenazas.md). |
| **iOS** | Preview | Fase 1: SDK RASP `TakyaIOS` (SPM, iOS 15+) y núcleo Rust `takya-ios-core`. Fase 2: App Attest / DeviceCheck (`TakyaAppAttest`, `takya-app-attest`). **Sin ofuscación de código.** Ver [ADR-018](docs/adr/ADR-018-soporte-ios.md), [ADR-019](docs/adr/ADR-019-app-attest-en-ios.md) y [ios/README.md](ios/README.md). |

Otras piezas del mismo pipeline: reglas `-keep` para R8, ofuscación de `resources.arsc` / AXML (APK) y `resources.pb` (AAB) con lista blanca, informe JSON y HTML, y verificación offline (`takya verify-integrity`).

La app endurecida necesita el AAR `takya-runtime-android` cuando hay cifrado de strings o integridad. La ofuscación de recursos no lo necesita.

## Instalación

### CLI (camino recomendado)

Descarga el archivo de tu plataforma desde [GitHub Releases](https://github.com/nubitio/takya/releases) y verifica el SHA-256 contra `SHA256SUMS.txt` **antes** de ejecutarlo:

```bash
# Ejemplo: Linux x86_64, v1.1.0
curl -LO https://github.com/nubitio/takya/releases/download/v1.1.0/takya-v1.1.0-linux-x86_64.tar.gz
curl -LO https://github.com/nubitio/takya/releases/download/v1.1.0/SHA256SUMS.txt
grep ' takya-v1.1.0-linux-x86_64.tar.gz$' SHA256SUMS.txt | sha256sum -c
tar -xzf takya-v1.1.0-linux-x86_64.tar.gz
sudo install takya-v1.1.0-linux-x86_64/takya /usr/local/bin/takya
takya --version
```

Clasificadores publicados: `linux-x86_64`, `linux-aarch64`, `macos-aarch64`, `macos-x86_64`, `windows-x86_64`, `windows-aarch64`.

Desde el código:

```bash
cargo install --path crates/takya-cli --locked
# crates.io aún no está publicado; ver RELEASING.md
```

### Runtime AAR

Hasta que el AAR esté en Maven Central, las coordenadas Maven viven en GitHub Packages (pide un token `read:packages` incluso para paquetes públicos) o se toma el AAR de Releases:

- Maven: `io.nubit.takya:takya-runtime-android:1.1.0`
- Release: `takya-runtime-android-v1.1.0.aar`
- Nativo: `libtakya_runtime_jni-v1.1.0-<abi>.so` (`arm64-v8a`, `armeabi-v7a`, `x86_64`)

El CLI y el AAR deben ser de la misma versión cuando usas `--integrity` (hace falta `TakyaIntegrityPin` en el DEX).

### Plugin Gradle (opcional)

El plugin 1.1.0 está en GitHub Packages. El Gradle Plugin Portal aún no está publicado. Sin `localBinaryPath`, el plugin descarga el CLI cuya versión indica `cliVersion`, verifica SHA-256 y lo cachea en `$GRADLE_USER_HOME/takya/cli`. Esa versión tiene que tener checksums en `takya-cli-checksums.properties`: un release no puede llevar los checksums de sí mismo, así que el valor por defecto va un paso por detrás. El plugin 1.1.0 publicado usa por defecto el CLI **1.0.1**; este árbol ya registra los checksums de 1.1.0 y apunta `cliVersion` / `runtimeVersion` a **1.1.0**.

## Inicio rápido — CLI

Takya corre **después** del build con R8 (`minifyEnabled true`). Guía completa: [docs/production-guide.md](docs/production-guide.md).

```bash
# 1. Conservar el runtime frente a R8
takya keep-rules >> app/proguard-rules.pro

# 2. Endurecer el artefacto ya compilado
takya protect \
  --input  app-release.apk \
  --output app-hardened.apk \
  --config takya.json \
  --mapping app/build/outputs/mapping/release/mapping.txt \
  --report takya-report.json \
  --report-html takya-report.html
# reproducible: --seed <hex>  o  TAKYA_BUILD_SEED=<hex>
# por defecto: entropía OsRng nueva en cada invocación

# 3. Realinear y volver a firmar (-P 16 alinea las .so a 16 KB y pide build-tools 35+;
#    con uno anterior usa -p, que las alinea a 4 KB: sin ninguno de los dos no se instala)
zipalign -f -P 16 4 app-hardened.apk app-aligned.apk
apksigner sign --ks release.jks --out app-final.apk app-aligned.apk

# 4. Comprobar integridad offline y, si aplica, una cadena de atestación
takya verify-integrity app-final.apk --expected-cert-sha256 "$PLAY_APP_SIGNING_SHA256"
takya verify-attestation --chain chain.pem --challenge "$NONCE" \
  --expected-package com.example.app --expected-cert-sha256 "$PLAY_APP_SIGNING_SHA256"
```

`takya.json` mínimo:

```json
{
  "schema": "takya-config/v1",
  "stringEncryption": { "enabled": true },
  "resourceObfuscation": { "enabled": true, "dryRun": true },
  "controlFlowFlattening": { "enabled": false },
  "integrity": {
    "enabled": true,
    "policy": "report_only",
    "expectedCertSha256": "7faf26e1f2cd013827574da951bd77ebc800727caa64999b8b9f978e04535f91",
    "checkRoot": false,
    "checkHooking": false,
    "checkEmulator": false,
    "checkOverlay": false,
    "checkAccessibility": false,
    "checkScreenCapture": false,
    "checkAppClone": false,
    "checkDeveloperOptions": false,
    "checkVpn": false
  }
}
```

Este es el esquema de la v1.1.0, que rechaza las claves que no conoce. Las secciones `codeVirtualization`, `classEncryption`, `arithmeticObfuscation`, `callHiding`, `distributedIntegrity`, `assetEncryption` y `telemetry` solo las entiende un CLI compilado desde `main`.

`expectedCertSha256` acepta hex de 64 caracteres o bytes separados por `:`. Con Play App Signing hay que pegar la huella de la **App Signing Key**. Empieza en `report_only` y mide falsos positivos antes de `fail_fast`.

Otros subcomandos: `inspect`, `verify`, `roundtrip`, `keep-rules`, `benchmark`. `takya protect --help` lista las banderas.

## Inicio rápido — plugin Gradle

```kotlin
plugins {
    id("com.android.application")
    id("io.nubit.takya") version "1.1.0"
}

dependencies {
    implementation("io.nubit.takya:takya-runtime-android:1.1.0")
}

takya {
    enabled.set(true)
    // Sin localBinaryPath el plugin descarga el CLI publicado y verifica su SHA-256.
    // cliVersion / runtimeVersion por defecto: 1.0.1 en el plugin 1.1.0 ya
    // publicado; este árbol apunta a 1.1.0. En este repo los samples usan
    // un binario local.
    variants {
        register("release") {
            stringEncryption {
                enabled.set(true)
                includePackages.add("com.example.app")
            }
            controlFlowFlattening {
                enabled.set(true) // también @TakyaFlatten en el código
            }
            // Solo en `main` (experimental), no en el plugin 1.1.0:
            // codeVirtualization { enabled.set(true) } // también @TakyaVirtualize
            // classEncryption { enabled.set(true) }    // también @TakyaEncryptClass; API 26+
            resourceObfuscation {
                enabled.set(true)
                whitelist.add("mipmap/ic_launcher*")
                whitelist.add("string/app_name")
                dryRun.set(true)
            }
            integrity {
                enabled.set(true)
                expectedCertSha256.set("7faf26e1f2cd013827574da951bd77ebc800727caa64999b8b9f978e04535f91")
                policy.set("report_only") // report_only | callback | fail_fast
                checkSignature.set(true)
                checkDex.set(true)
                checkDebug.set(true)
                enableJni.set(true)
                checkRoot.set(false)
                checkHooking.set(false)
                checkEmulator.set(false)
                checkOverlay.set(false)
                checkAccessibility.set(false)
                checkScreenCapture.set(false)
                checkAppClone.set(false)
                checkDeveloperOptions.set(false)
                checkVpn.set(false)
            }
        }
    }
}
```

El plugin inyecta reglas `-keep`, genera `takya-config.json` y transforma `SingleArtifact.APK` / `SingleArtifact.BUNDLE`. Es compatible con Configuration Cache. La selección por `@TakyaFlatten` / `@TakyaEncrypt` / `@TakyaObfuscateArithmetic` / `@TakyaHideCalls` / `@TakyaEncryptClass` requiere el plugin; con el CLI se listan métodos, clases y paquetes en el JSON.

La app host llama:

```kotlin
val result = TakyaIntegrity.check(context)
// result.valid, signatureMatches, dexMatches, debuggable, findings, nativeAvailable,
// rootDetected, hookingDetected, emulatorDetected,
// overlayDetected, accessibilityDetected, screenCaptureDetected, …
```

Resolución desde GitHub Packages (registro interino): [docs/production-guide.md](docs/production-guide.md).

## Posicionamiento frente a otras herramientas

Takya no sustituye a R8 ni a Play Integrity. Comparación cualitativa, sin mediciones propias frente a productos cerrados:

| | R8 (AGP) | Takya | Ofuscadores comerciales (p. ej. DexGuard, Appdome, Promon) |
|---|---|---|---|
| Licencia | Apache-2.0, en el SDK | Apache-2.0, motor auditable | Comercial, caja negra habitual |
| Momento | Compilación / minify | Post-R8 sobre APK/AAB | Suele integrarse en el build o en un servicio |
| Shrinking e inlining | Sí, es su trabajo | No los reimplementa | A menudo parten de R8 o lo envuelven |
| Cifrado de strings | No | Sí, post-R8, con exclusiones | Habitual, con más modos en productos maduros |
| Integridad / RASP | No | Firma, hashes DEX, debug; root/hook/emu opt-in | Suelen ofrecer RASP más amplio y soporte |
| Atestación | Play Integrity es otro producto | Key Attestation verificada en backend | Varía; muchos integran Play Integrity |
| Encaje típico | Todo proyecto Android | Equipos que quieren un paso OSS auditable después de R8 | Equipos que pagan soporte, SLA y cobertura RASP |

Límites de esta tabla: no hay un benchmark público de Takya contra esas suites; la cobertura comercial cambia por versión y contrato; “más capas” no equivale a “más seguro” si el backend no valida nada.

## Modelo de amenazas

Takya **sí** encarece:

- la extracción trivial de literales (`strings`, JADX sobre `const-string` en claro);
- el reempaquetado casual y la re-firma, si la integridad está activa y el certificado esperado es el correcto, y también si `signatureBinding` está activo (la re-firma deja de descifrar strings);
- la depuración trivial (`debuggable`, debugger conectado, `TracerPid`).

Takya **no** garantiza, por sí solo:

- defensa frente a un atacante con root, Frida/LSPosed y tiempo: cualquier chequeo que corre solo en el dispositivo se puede parchear;
- secretos de servidor, pinning gestionado por el backend, ni autorización;
- equivalencia con Play Integrity API;
- ausencia de falsos positivos en `checkRoot` / `checkHooking` / `checkEmulator` (ROMs de usuario, `userdebug`, GLib, granjas de emuladores);
- ausencia de falsos positivos en overlay / accesibilidad / captura / clon / ADB / VPN (TalkBack no allowlisted, DeX, VPN corporativa, dispositivos de QA);
- Key Attestation en dispositivos sin TEE; un *keybox* de fábrica filtrado hasta que Google revoque el serial; ni la integridad de la app solo con la cadena (hace falta el binding de paquete/certificado y, si el riesgo lo pide, Play Integrity);
- que el cifrado de strings sea white-box: la clave vive en el APK (modo `dex`) o se recupera en el `.so` (modo `native`). Con `signatureBinding` la huella del certificado es pública, así que quien lee el APK original puede recuperar la clave offline.

El pin DEX obliga a tocar código en lugar de reescribir un JSON; el formato es público. Las `.so` no entran en los hashes DEX. Detalle: [ADR-006](docs/adr/ADR-006-integridad-runtime-y-modelo-de-amenazas.md), [ADR-010](docs/adr/ADR-010-key-attestation.md), [ADR-011](docs/adr/ADR-011-cifrado-ligado-a-la-firma.md), [docs/masvs-mapping.md](docs/masvs-mapping.md).

`stringEncryption.signatureBinding` ([ADR-011](docs/adr/ADR-011-cifrado-ligado-a-la-firma.md), [ADR-015](docs/adr/ADR-015-anti-reempaquetado-nativo-integridad-distribuida-y-assets.md), apagado por defecto) envuelve la clave del vault con la huella del certificado: una app re-firmada no descifra sus strings y no hay un chequeo booleano que parchear. Con `vaultMode = "native"` el digest se calcula en el `.so` a partir del APK Signing Block.

Las defensas frente a malware en pantalla (overlay, accesibilidad, captura, clon) están en [ADR-012](docs/adr/ADR-012-defensas-malware-en-pantalla.md). Key Attestation en producción (nonce, revocación, raíces 2026, Play Integrity) está en [ADR-013](docs/adr/ADR-013-key-attestation-produccion.md). La telemetría de amenazas opt-in y autoalojada está en [ADR-014](docs/adr/ADR-014-telemetria-de-amenazas.md). El soporte iOS (preview, fase 1 sin ofuscación) está en [ADR-018](docs/adr/ADR-018-soporte-ios.md). App Attest está en [ADR-019](docs/adr/ADR-019-app-attest-en-ios.md). El cifrado de clases está en [ADR-022](docs/adr/ADR-022-cifrado-de-clases.md).

## iOS (preview)

La fase 1 entrega un SDK de runtime, no un `takya protect` para IPA. El
paquete SPM `TakyaIOS` (iOS 15+) expone un builder de configuración, las
políticas `report_only` / `callback` / `fail_fast` y un callback con
hallazgos. El núcleo Rust se compila para `aarch64-apple-ios`,
`aarch64-apple-ios-sim` y `x86_64-apple-ios` y se empaqueta como
XCFramework.

Chequeos (opt-in salvo depurador e integridad): jailbreak, Frida/hooking,
`P_TRACED`, simulador, `LC_CODE_SIGNATURE` / pin de bundle y team,
captura de pantalla y `TakyaScreenGuard`. Telemetría opcional compatible
con TKT1 y `examples/telemetry-server`. Solo APIs públicas.

**La fase 1 no incluye ofuscación de código.** La fase 2 añade App Attest
(`TakyaAppAttest` + `takya-app-attest`); los pases LLVM quedan para la
fase 3. La verificación real de App Attest requiere un dispositivo
físico. Integración: [ios/README.md](ios/README.md).

## Desarrollo

```bash
cargo test --workspace
cargo run -p takya-cli -- inspect path/to/app.apk
cargo build -p takya-cli
cd gradle-plugin && ./gradlew test functionalTest -PtakyaCliBinary=../target/debug/takya
```

Estructura:

```text
takya/
├── crates/                 # dex, mapping, passes, res, integrity, attestation, app-attest, vm, cli
├── examples/               # servidores de referencia: atestación y telemetría
├── gradle-plugin/          # plugin io.nubit.takya
├── runtime/                # AAR Android + JNI Rust + núcleo iOS (+ Play Integrity opcional)
├── ios/                    # Paquete SPM TakyaIOS (preview, fase 1)
├── samples/                # Compose y JNI
├── docs/                   # ADRs, guía de producción, mapeo MASVS
└── RELEASING.md
```

| Documento | Contenido |
|---|---|
| [docs/production-guide.md](docs/production-guide.md) | Integración CLI / plugin, Play App Signing, dry-run, atestación, telemetría |
| [docs/privacy-telemetry.md](docs/privacy-telemetry.md) | Datos enviados, RGPD y Ley 29733 |
| [docs/masvs-mapping.md](docs/masvs-mapping.md) | Relación honesta con MASVS v2 RESILIENCE y pruebas MASTG |
| [RELEASING.md](RELEASING.md) | Artefactos, checksums y publicación (manual) |
| [ios/README.md](ios/README.md) | Integración SPM de TakyaIOS (preview; fase 1 sin ofuscación, fase 2 App Attest) |
| [docs/adr/](docs/adr/) | Decisiones de arquitectura (incluye ADR-016 a ADR-022) |

## Licencia

Apache License 2.0. Ver [LICENSE](LICENSE).
