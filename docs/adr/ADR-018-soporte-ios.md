# ADR-018: Soporte iOS

- **Estado:** Aceptado
- **Fecha:** 2027-01-01
- **Implementación:** fase 1 en este árbol (SDK RASP de runtime). Fase 2 en [ADR-019](ADR-019-app-attest-en-ios.md). Fase 3 (LLVM) queda planificada. ADR-017 cubre `@TakyaVirtualize`. ADR-016 cubre MBA y ocultación de llamadas.

## Contexto

Takya endurece APK/AAB **después** de R8: parsea DEX, cifra strings, ofusca
recursos y pinea integridad en el bytecode. Una app iOS no tiene DEX, R8 ni
Gradle. El binario es Mach-O compilado por LLVM desde Swift u Objective-C.
Copiar `takya protect` sobre un IPA no tiene sentido: no hay `classes.dex`
que reescribir, ni `TakyaIntegrityPin` que parchear, ni un AAR que inyectar.

El dueño del proyecto aprobó abrir soporte iOS. Hace falta un plan que
reutilice lo que sí es portable (cripto del vault, heurísticas de detección,
políticas, telemetría TKT1, atestación en servidor) y que no prometa
ofuscación de código en la primera entrega.

## Por qué no se trasladan los pases DEX / R8 / Gradle

| Pieza Android | Equivalente iOS | Consecuencia |
|---|---|---|
| DEX + ART | Mach-O + dyld, Swift/ObjC vía LLVM | No hay motor DEX que aplicar. |
| R8 (minify, rename) | El compilador Swift / `strip` / bitcode histórico | El renombrado no lo hace Takya. |
| Plugin AGP / `takya protect` | Xcode, `xcodebuild`, SPM | El pipeline de build es otro. |
| Pin `TKI1` en el DEX | No hay `const` parcheable igual de estable | La fase 1 configura el SDK en Swift; el pin TKT1 se reutiliza solo para telemetría. |
| `libtakya_runtime_jni.so` | XCFramework (`aarch64-apple-ios`, simulador arm64 y x86_64) | Mismo rol: núcleo Rust + API de plataforma. |
| Key Attestation / Play Integrity | App Attest / DeviceCheck | Fase 2, en el servidor de atestación. |

La ofuscación de strings, aplanado y MBA sobre DEX **no** se portan. En iOS
el sitio correcto es un pase LLVM (fase 3), con el riesgo de que cada
versión de Xcode/Swift cambie el IR o el ABI de los pases.

## Qué se reutiliza del núcleo Rust

- **Vault y cripto de strings.** El desenmascarado
  `SHA-256(pepper \|\| nonce \|\| dominio)` y el wipe de claves viven en
  `takya-ios-core` con los mismos dominios que `takya-runtime-jni`. La
  fase 1 no reescribe literales Swift; deja el primitivo listo para cuando
  exista un pase de build.
- **Lógica de detección.** El patrón de `detect.rs` (sonda inyectable,
  bitmask, detalle, tests en host) se replica para jailbreak, Frida/hooking,
  depurador y simulador. Un atacante con el dispositivo puede ocultar
  cualquiera de esas señales.
- **Política y configuración.** `report_only` / `callback` / `fail_fast` y
  flags opt-in, apagados por defecto, igual que Android. El resultado es
  estructurado (`TakyaIntegrityResult`), no un booleano opaco.
- **Concepto de pin.** En Android el pin vive en el DEX. En iOS la fase 1
  acepta un blob TKT1 (mismo formato que ADR-014) para endpoint, sampling y
  cola, y el resto de la config la fija el integrador en el builder Swift.
- **Telemetría TKT1 + `examples/telemetry-server`.** Mismo esquema
  `takya-telemetry/v1`, bytes canónicos, ECDSA P-256 y colector
  autoalojado. Eventos iOS: `JAILBREAK_DETECTED`, `HOOKING_DETECTED`,
  `SIMULATOR_DETECTED`, `DEBUG_DETECTED`, `TAMPER_DETECTED`,
  `SCREEN_CAPTURE_DETECTED`.
- **Servidor de atestación.** `examples/attestation-server` ya verifica
  Key Attestation. La fase 2 añade App Attest / DeviceCheck **al lado**,
  sin mezclar raíces ni políticas ([ADR-019](ADR-019-app-attest-en-ios.md)).

## Decisión: plan en tres fases

1. **Fase 1 — SDK RASP de runtime (esta entrega).** Crate
   `runtime/takya-ios-core`, XCFramework y paquete SPM `TakyaIOS` (iOS 15+).
   Chequeos con APIs públicas: jailbreak (ficheros, esquemas URL solo si el
   host los declara y activa el flag, prueba de escritura fuera del sandbox,
   dylibs vía `_dyld_image_count`), Frida/hooking (imágenes cargadas,
   puertos 27042/27043, heurística de símbolos al estilo fishhook),
   depurador (`sysctl` `P_TRACED`; `PT_DENY_ATTACH` opt-in y apagado),
   simulador, integridad (presencia de `LC_CODE_SIGNATURE`, pin de Team ID /
   Bundle ID, presencia de `embedded.mobileprovision` como señal), captura
   (`UIScreen.isCaptured` + helper `TakyaScreenGuard`). Telemetría opcional
   compatible con TKT1. **Sin ofuscación de código.**
2. **Fase 2 — App Attest / DeviceCheck.** Implementada en
   [ADR-019](ADR-019-app-attest-en-ios.md). Verificación en
   `examples/attestation-server` junto a Key Attestation. Challenge de un
   solo uso, binding de bundle/team. El cliente iOS solo obtiene el
   assertion; el veredicto es del backend.
3. **Fase 3 — ofuscación en build vía pases LLVM.** Strings, control de
   flujo y símbolos sobre IR de Swift/ObjC. Riesgo explícito: fragilidad
   frente a versiones de Xcode y Swift; un pase que compile hoy puede
   romper mañana. No entra en la fase 1.

## App Store y APIs públicas

La fase 1 usa solo APIs públicas: Foundation, UIKit, Security, Darwin
(`sysctl`, sockets, `dladdr`/`dlsym`), dyld (`_dyld_image_count`,
`_dyld_get_image_name`) y CryptoKit. No se llama a APIs privadas.

- `canOpenURL` para `cydia://` y similares **solo** si el host activa
  `checkJailbreakUrlSchemes` y declara los esquemas en
  `LSApplicationQueriesSchemes`. Si no, el chequeo se omite.
- `PT_DENY_ATTACH` usa `ptrace`, que Apple trata como no apto para App
  Store. Queda opt-in, apagado por defecto, documentado para enterprise /
  sideload. El chequeo por defecto es `sysctl` + `P_TRACED`.
- El AAR Android no declara `INTERNET`; el paquete iOS tampoco envía nada
  salvo que el integrador active telemetría HTTPS.

`embedded.mobileprovision` suele **no** estar en builds de App Store. Su
ausencia es una señal, no un fallo por sí sola. El pin de Team ID se
compara cuando el perfil o el integrador aportan el valor.

## Modelo de amenazas

**Qué encarece la fase 1**

- Jailbreak casual, Frida por defecto, `lldb` attach trivial, ejecución en
  simulador cuando el flag está activo, IPA sin `LC_CODE_SIGNATURE`,
  bundle/team distintos del pin, captura de pantalla en vistas sensibles
  si la app usa `TakyaScreenGuard`.

**Qué no garantiza**

- Un atacante con jailbreak, Frida renombrado y tiempo puede parchear
  cualquier chequeo que corra solo en el dispositivo.
- No sustituye App Attest, DeviceCheck ni autorización en servidor.
- Heurísticas con falsos positivos: simulador de CI, `gmain` no aplica
  igual que en Android, pero un puerto 27042 local o un dylib de
  desarrollo pueden marcar. El simulador relaja el sandbox: la prueba de
  escritura puede disparar ahí.
- El vault de fase 1 no cifra literales Swift. Extraer strings del Mach-O
  sigue siendo trivial hasta la fase 3.
- La telemetría se puede suprimir en un dispositivo comprometido.

## No objetivos (fase 1)

- Reescribir Mach-O, ofuscar Swift, aplanar control de flujo o strip de
  símbolos.
- App Attest / DeviceCheck en cliente o servidor (fase 2).
- Paridad con el plugin Gradle o con `takya protect` sobre IPA.
- Detección de todos los tweaks, ni anti-debug continuo.
- Publicar el XCFramework en un registro; el integrador construye desde
  este árbol o espera un artefacto de release posterior.
- Verificar en hardware físico en este PR: CI cubre host Linux + simulador
  macOS.

## Consecuencias

- El workspace gana `runtime/takya-ios-core` (`publish = false`) y `ios/`.
- CI añade un job macOS: targets Rust, XCFramework, `swift build` y
  `xcodebuild test` en simulador. Linux sigue con fmt/clippy/test/deny;
  el código iOS queda detrás de `cfg`.
- README, `ios/README.md`, CHANGELOG y el mapeo MASVS documentan que la
  fase 1 **no** incluye ofuscación de código.
- Seguimiento: fase 2 en [ADR-019](ADR-019-app-attest-en-ios.md). Fase 3
  (LLVM) cuando se implemente.
