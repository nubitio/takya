# Mapeo de Takya a OWASP MASVS v2 (RESILIENCE) y MASTG

Este documento relaciona las capacidades **actuales** de Takya con
[MASVS-RESILIENCE](https://mas.owasp.org/MASVS/11-MASVS-RESILIENCE/) y con las
pruebas Android de [MASTG](https://mas.owasp.org/MASTG/tests/). No es una
certificación ni un informe de pentest. MASVS trata la resiliencia como
defensa en profundidad: su ausencia no es, por sí sola, una vulnerabilidad, y
estos controles **no sustituyen** el resto de MASVS (almacenamiento, cripto,
red, autenticación) ni la validación en servidor. La telemetría opt-in envía
solo señales de integridad al backend del publicador; no cubre MASVS-PRIVACY
por sí sola ([privacy-telemetry.md](privacy-telemetry.md)).

Leyenda:

- **cubre**: Takya aporta el mecanismo; la app tiene que activarlo y llamarlo.
- **parcial**: hay señal o endurecimiento, con huecos explícitos.
- **no cubre**: fuera de alcance o no implementado.

Takya no endurece una app si el integrador no ejecuta `takya protect` / el
plugin, no incluye `takya-runtime-android` cuando hace falta, o no invoca
`TakyaIntegrity.check` / no verifica la atestación en el backend.

En iOS (preview) el integrador tiene que enlazar `TakyaIOS`, llamar
a `TakyaIntegrity.check` y verificar App Attest en servidor
([ADR-019](adr/ADR-019-app-attest-en-ios.md)). **La fase 1 no ofusca código
Swift ni Mach-O.** La verificación real de App Attest requiere un
dispositivo físico.

## Controles MASVS-RESILIENCE

| Control | Enunciado | Estado | Qué aporta Takya | Qué falta |
|---|---|---|---|---|
| [MASVS-RESILIENCE-1](https://mas.owasp.org/MASVS/controls/MASVS-RESILIENCE-1/) | La app valida la integridad de la plataforma. | **parcial** | `checkRoot`, `checkHooking` y `checkEmulator` (opt-in, default `false`); Key Attestation con `RootOfTrust` verificable en backend, contrastada con cadenas reales de fábrica/RKP y la raíz de 2026 ([ADR-013](adr/ADR-013-key-attestation-produccion.md)). El servidor de referencia combina atestación y Play Integrity (`allow` / `step_up` / `deny`). Chequeos opt-in de overlay, accesibilidad, captura, clon, ADB y VPN ([ADR-012](adr/ADR-012-defensas-malware-en-pantalla.md)). `checkRootHiding` y `checkMalware` opt-in ([ADR-021](adr/ADR-021-root-oculto-y-malware-instalado.md)). | Heurísticas de cliente, evadibles y con falsos positivos. Play Integrity exige proyecto Cloud, cuenta de servicio y vínculo con Play Console; no va en el AAR. Un *keybox* filtrado puede atestar hasta la revocación. Overlay y captura no se han medido en hardware. El flujo app → nonce → token no se ha ejecutado en un dispositivo físico en este árbol. |
| [MASVS-RESILIENCE-2](https://mas.owasp.org/MASVS/controls/MASVS-RESILIENCE-2/) | La app implementa anti-tampering. | **parcial** | Pin de política/certificado en `TakyaIntegrityPin.CONFIG`; hashes de `classes*.dex`; verificación de firma; `takya verify-integrity`; políticas `report_only` / `callback` / `fail_fast`. Opt-in `signatureBinding` (ADR-011 / ADR-015): la clave del vault se envuelve con la huella; en modo `native` el `.so` lee el APK Signing Block. Probes distribuidos opt-in. Una re-firma no descifra strings ni assets cifrados. | Un atacante con el APK puede reescribir el DEX (el formato del pin es público). Las `.so` no se hashean. La huella es pública: quien lee el APK original puede recuperar la clave offline. El digest nativo exige firma v2/v3. Sin `checkSignature` los hashes se pueden regenerar. |
| [MASVS-RESILIENCE-3](https://mas.owasp.org/MASVS/controls/MASVS-RESILIENCE-3/) | La app implementa anti-análisis estático. | **parcial** | Cifrado de strings, polimorfismo por build, ofuscación de recursos, `@TakyaFlatten` opt-in, recorte de `SourceFile`, cifrado opt-in de `assets/` (`TakyaAssets`), MBA / constantes opacas (`@TakyaObfuscateArithmetic`) y ocultación de llamadas (`@TakyaHideCalls`) opt-in ([ADR-016](adr/ADR-016-mba-y-ocultacion-de-llamadas.md)), virtualización fases 1–2 (`@TakyaVirtualize`, ADR-017 / ADR-020) de métodos estáticos y de instancia con objetos, arrays, campos, llamadas y excepciones, cifrado opt-in de clases (`@TakyaEncryptClass`, ADR-022). R8 sigue siendo quien renombra identificadores. | No hay ofuscación nativa del `.so`. El cifrado de clases no impide un volcado de memoria del DEX ya descifrado. La virtualización no cubre constructores, `invoke-polymorphic` ni métodos `synchronized`. Un método marcado para virtualizar no recibe MBA ni ocultación de llamadas. Literales excluidos (reflexión, enums por defecto, `min_length`) siguen en claro. Un analista con el APK puede extraer strings en runtime. Assets no listados en `globs` siguen en claro. MBA y trampolines encarecen el análisis; no lo impiden. |
| [MASVS-RESILIENCE-4](https://mas.owasp.org/MASVS/controls/MASVS-RESILIENCE-4/) | La app implementa anti-análisis dinámico. | **parcial** | Detección de debug (`debuggable`, debugger, `TracerPid`); hooking opt-in (Frida/Xposed/maps); probe conservador de trampolines en `libtakya_runtime_jni`. | No hay anti-debug continuo, ni detección de todos los instrumentadores, ni respuesta RASP más allá de la política configurada. Magisk Hide / Frida renombrado pueden no verse. |

## Pruebas MASTG (Android)

Las pruebas MASTG miden **presencia** de mecanismos, no su robustez. Un
“cubre” aquí significa que una app integrada con Takya puede presentar el
mecanismo; no significa que un laboratorio no pueda saltárselo.

| Prueba | Relación | Estado | Notas |
|---|---|---|---|
| [MASTG-TEST-0324](https://mas.owasp.org/MASTG/tests/android/MASVS-RESILIENCE/MASTG-TEST-0324/) References to Root Detection Mechanisms | RESILIENCE-1 | **parcial** | Solo si `checkRoot=true` o `checkRootHiding=true`. Busca rutas `su`/Magisk/KernelSU, montajes, propiedades y señales de ocultación (Zygisk/Shamiko). Apagado por defecto. |
| [MASTG-TEST-0325](https://mas.owasp.org/MASTG/tests/android/MASVS-RESILIENCE/MASTG-TEST-0325/) Runtime Use of Root Detection Techniques | RESILIENCE-1 | **parcial** | Igual: hay que activarlo y llamar a `TakyaIntegrity.check`. |
| [MASTG-TEST-0351](https://mas.owasp.org/MASTG/tests/android/MASVS-RESILIENCE/MASTG-TEST-0351/) Runtime Use of Emulator Detection Techniques | RESILIENCE-1 | **parcial** | `checkEmulator` mira propiedades y nodos QEMU (`qemu_pipe`, `goldfish`). Default `false` para no romper CI ni granjas. |
| [MASTG-TEST-0367](https://mas.owasp.org/MASTG/tests/android/MASVS-RESILIENCE/MASTG-TEST-0367/) Runtime Use of Virtual Device Detection Techniques | RESILIENCE-1 | **parcial** | Misma señal de emulador; no hay un detector aparte de “virtual device”. |
| Key Attestation (`RootOfTrust`) | RESILIENCE-1 | **parcial** | `TakyaKeyAttestation` + `TakyaServerNonce` + `takya verify-attestation` / `examples/attestation-server`. Nonce de un solo uso, paquete/certificado, CRL y raíces RSA + CA1. Play Integrity es un módulo aparte. La atestación no sustituye a Play Integrity ni al revés. |
| [MASTG-TEST-0224](https://mas.owasp.org/MASTG/tests/android/MASVS-RESILIENCE/MASTG-TEST-0224/) Usage of Insecure APK Signature Version | RESILIENCE-2 | **no cubre** | Takya no elige el esquema de firma. Tras `protect` hay que realinear y firmar con `apksigner` (v2/v3). |
| [MASTG-TEST-0225](https://mas.owasp.org/MASTG/tests/android/MASVS-RESILIENCE/MASTG-TEST-0225/) Usage of Insecure APK Signature Key Size | RESILIENCE-2 | **no cubre** | La clave es del publicador. |
| Integridad de `classes*.dex` y certificado (sucesor práctico de las comprobaciones de [MASTG-TEST-0047](https://mas.owasp.org/MASTG/tests/android/MASVS-RESILIENCE/MASTG-TEST-0047/), hoy deprecada) | RESILIENCE-2 | **parcial** | Hashes DEX + pin en el DEX + `PackageManager` / certificado esperado. Con `signatureBinding` el descifrado de strings también depende del certificado instalado. [MASTG-TEST-0338](https://mas.owasp.org/MASTG/tests/android/MASVS-RESILIENCE/MASTG-TEST-0338/) habla de integridad de *almacenamiento* (HMAC de prefs/ficheros): Takya **no cubre** eso. |
| [MASTG-TEST-0368](https://mas.owasp.org/MASTG/tests/android/MASVS-RESILIENCE/MASTG-TEST-0368/) Insufficient Obfuscation of Security-Relevant Java/Kotlin Code | RESILIENCE-3 | **parcial** | Strings cifrados, flatten opt-in, MBA opt-in, call hiding opt-in, recursos ofuscados, clases cifradas opt-in (`TKC1` + stub). El renombrado de clases/métodos lo hace R8, no Takya. El runtime `io.nubit.takya.runtime` se conserva a propósito (`-keep`). Un volcado de memoria recupera el DEX descifrado. |
| [MASTG-TEST-0369](https://mas.owasp.org/MASTG/tests/android/MASVS-RESILIENCE/MASTG-TEST-0369/) Insufficient Obfuscation of Security-Relevant Native Code | RESILIENCE-3 | **parcial** | El `.so` registra JNI desde `JNI_OnLoad` (sin `Java_io_nubit_takya_*` en `.dynsym`) y el vault `native` enmascara la clave. Sigue habiendo literales y lógica de detección analizables. |
| [MASTG-TEST-0352](https://mas.owasp.org/MASTG/tests/android/MASVS-RESILIENCE/MASTG-TEST-0352/) References to Debugging Detection APIs | RESILIENCE-4 | **cubre** (si integridad + `checkDebug`) | Java (`Debug.isDebuggerConnected`, `FLAG_DEBUGGABLE`) y nativo (`TracerPid`). |
| [MASTG-TEST-0353](https://mas.owasp.org/MASTG/tests/android/MASVS-RESILIENCE/MASTG-TEST-0353/) Runtime Use of Debugging Detection APIs | RESILIENCE-4 | **parcial** | Corre cuando la app llama a `TakyaIntegrity.check`. No hay re-chequeo continuo en cada pantalla. |
| [MASTG-TEST-0341](https://mas.owasp.org/MASTG/tests/android/MASVS-RESILIENCE/MASTG-TEST-0341/) Runtime Use of Hook Detection Techniques | RESILIENCE-4 | **parcial** | `checkHooking` busca artefactos de Frida/Xposed/LSPosed/Zygisk en maps, hilos y clases. No instrumenta cada API sensible ni garantiza abortar el hook. |
| Overlay / tapjacking, accesibilidad abusiva, captura de pantalla | RESILIENCE-1 / plataforma | **parcial** | Helpers `TakyaScreenGuard` (`filterTouchesWhenObscured`, `FLAG_SECURE`, `HIDE_OVERLAY_WINDOWS`, `ScreenCaptureCallback`) y chequeos opt-in. `QUERY_ALL_PACKAGES` no se usa. La app tiene que llamar a los helpers en las vistas sensibles. |
| Telemetría de amenazas autoalojada | RESILIENCE-1 / 2 | **parcial** | Opt-in `telemetry { endpoint }` pinned en el DEX ([ADR-014](adr/ADR-014-telemetria-de-amenazas.md)). Lotes firmados, cola local, colector de referencia. Un dispositivo comprometido puede suprimir eventos. |

## Controles iOS (preview, fases 1 y 2)

MASTG tiene pruebas iOS equivalentes. El estado describe el SDK de runtime,
no un binario ofuscado. Nada de esto se ha medido en un iPhone físico en
este árbol; CI cubre el simulador. App Attest de extremo a extremo no se
ha ejecutado en hardware.

| Control | Estado | Qué aporta TakyaIOS | Qué falta |
|---|---|---|---|
| MASVS-RESILIENCE-1 (plataforma) | **parcial** | Jailbreak opt-in (ficheros, sandbox, dylibs, esquemas URL solo si el host los declara), simulador opt-in, captura `UIScreen.isCaptured`. App Attest verificable en backend (`takya-app-attest`, challenge de un solo uso, binding `teamId.bundleId`, contador). DeviceCheck como fallback cuando App Attest no está soportado. | Heurísticas de cliente, evadibles. App Attest no identifica al usuario ni sustituye autorización. DeviceCheck exige credenciales de Apple. Receipt / `riskMetric` no se refrescan aquí. El flujo generateKey → attest → assert no se ha corrido en un iPhone físico en este árbol. |
| MASVS-RESILIENCE-2 (anti-tampering) | **parcial** | `LC_CODE_SIGNATURE`, pin de Bundle ID / Team ID, señal de `embedded.mobileprovision`. Políticas `report_only` / `callback` / `fail_fast`. | No hay re-firma ligada al vault. App Store omite el perfil: el Team ID puede no leerse. |
| MASVS-RESILIENCE-3 (anti-análisis estático) | **no cubre** | El vault Rust está preparado, pero la fase 1 **no cifra strings ni ofusca código**. | Fase 3 (pases LLVM). El binario Swift sigue legible. |
| MASVS-RESILIENCE-4 (anti-análisis dinámico) | **parcial** | `sysctl` `P_TRACED`; Frida (imágenes, puertos 27042/27043, heurística de símbolos); `PT_DENY_ATTACH` opt-in, no App Store. | Sin anti-debug continuo. Frida renombrado puede no verse. |
| Telemetría TKT1 | **parcial** | Mismo esquema y colector que Android, opt-in, HTTPS. | Un dispositivo comprometido puede suprimir eventos. |

## Controles MASVS que Takya no pretende cubrir

Almacenamiento seguro, criptografía de la app, autenticación, red, privacidad,
código y plataforma (salvo las señales de resiliencia anteriores) siguen
siendo responsabilidad de la app y de su backend. El servidor de referencia
puede decodificar Play Integrity, pero la cuenta de servicio, el veredicto de
negocio y el *certificate pinning* siguen siendo del operador. La lógica de
autorización no forma parte de Takya.

## Cómo usar este mapeo

1. Parte de `report_only` y del informe `takya-report.json` / HTML.
2. Activa root/hooking/emulador y los chequeos de malware en pantalla solo si aceptas heurísticas y mides falsos positivos.
3. Verifica Key Attestation **en el servidor**, con challenge de un solo uso.
4. Si activas telemetría, usa un colector tuyo, HTTPS y retención corta.
5. Encarga una prueba MASTG real sobre **tu** APK firmado: este documento no la reemplaza.

Referencias internas: [ADR-006](adr/ADR-006-integridad-runtime-y-modelo-de-amenazas.md),
[ADR-010](adr/ADR-010-key-attestation.md),
[ADR-011](adr/ADR-011-cifrado-ligado-a-la-firma.md),
[ADR-012](adr/ADR-012-defensas-malware-en-pantalla.md),
[ADR-013](adr/ADR-013-key-attestation-produccion.md),
[ADR-014](adr/ADR-014-telemetria-de-amenazas.md),
[ADR-015](adr/ADR-015-anti-reempaquetado-nativo-integridad-distribuida-y-assets.md),
[ADR-017](adr/ADR-017-virtualizacion-de-codigo.md),
[ADR-020](adr/ADR-020-virtualizacion-de-codigo-fase-2.md),
[ADR-016](adr/ADR-016-mba-y-ocultacion-de-llamadas.md),
[ADR-018](adr/ADR-018-soporte-ios.md),
[ADR-019](adr/ADR-019-app-attest-en-ios.md),
[ADR-021](adr/ADR-021-root-oculto-y-malware-instalado.md),
[ADR-022](adr/ADR-022-cifrado-de-clases.md),
[production-guide.md](production-guide.md).
