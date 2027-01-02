# Changelog

Todos los cambios notables de Takya se documentan aquí. El formato sigue
[Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y el proyecto usa
[Versionado Semántico](https://semver.org/lang/es/).

## [Sin publicar]

### Añadido

- **`distributedIntegrity.includePackages`** (JSON y DSL del plugin): los
  paquetes cuyos métodos pueden recibir un probe. Vacío, como hasta ahora,
  reparte los probes por todos los paquetes no excluidos, y `protect` avisa:
  en `nubit-mobile-skeleton`, con densidad 30, eran 1.826 probes, la mayoría
  en librerías; con `["io.nubit"]` son 143. `@TakyaIntegrityProbe` sigue
  forzando el probe fuera de la lista.
- **Cifrado de clases / packing DEX** ([ADR-022](docs/adr/ADR-022-cifrado-de-clases.md)):
  `@TakyaEncryptClass` o `classEncryption.classes` / `packages` extrae las
  clases seleccionadas a un DEX cifrado `TKC1` (asset empaquetado o vault).
  Cada clase queda como stub; `TakyaClasses` descifra en
  `libtakya_runtime_jni.so` y carga con `InMemoryDexClassLoader` (API 26+;
  por debajo se rechaza). Clave por build, binding de firma opcional e
  integridad SHA-256. `protect` aborta si una clase no cifrada nombra un
  tipo cifrado fuera de `entryPoints`. Informe: `classes_encrypted`.
  El DEX en memoria se interpreta o pasa por JIT, no por AOT. Un volcado
  de memoria tras el descifrado sigue siendo posible: esto sube el listón
  del análisis estático.
- **Root oculto y malware instalado** ([ADR-021](docs/adr/ADR-021-root-oculto-y-malware-instalado.md)):
  `checkRootHiding` y `checkMalware`, opt-in y apagados por defecto.
  Heurísticas nativas de Zygisk/Shamiko/DenyList/KernelSU/APatch con
  puntuación; lista JSON curada pineada por SHA-256; URL remota HTTPS
  opcional. `QUERY_ALL_PACKAGES` sigue apagado. Telemetría:
  `ROOT_HIDING_DETECTED` / `MALWARE_DETECTED` (matches hasheados).
- **Virtualización de código, fase 2** ([ADR-020](docs/adr/ADR-020-virtualizacion-de-codigo-fase-2.md)):
  `@TakyaVirtualize` acepta métodos de instancia y cuerpos con referencias,
  arrays, campos, strings, llamadas y `try`/`catch`. El host JNI usa
  `PushLocalFrame` y caché de `jfieldID` / `jmethodID`. Con
  `signatureBinding`, la ISA se deriva también de los certificados.
  Siguen fuera constructores, `native`, `abstract`, `synchronized` y
  `bridge`.
- **App Attest en iOS, fase 2** ([ADR-019](docs/adr/ADR-019-app-attest-en-ios.md)):
  crate `takya-app-attest` (CBOR, cadena `x5c` hasta la Apple App
  Attestation Root CA, nonce, `keyId`, `rpIdHash`, contador, `aaguid` de
  desarrollo o producción). Cliente `TakyaAppAttest` en `TakyaIOS`
  (`isSupported`, `prepare` / `attestIfNeeded` con Keychain, aserción por
  payload, async/await, transporte enchufable, fallback DeviceCheck).
  Rutas iOS en `examples/attestation-server` junto a las de Android.
  Entitlement `com.apple.developer.devicecheck.appattest-environment`.
  **La verificación real requiere un dispositivo físico.** El receipt se
  guarda; el refresco y `riskMetric` quedan opcionales.
- **Soporte iOS, fase 1** ([ADR-018](docs/adr/ADR-018-soporte-ios.md)): SDK
  RASP de runtime `TakyaIOS` (SPM, iOS 15+) y crate `takya-ios-core`
  empaquetado como XCFramework (`aarch64-apple-ios`,
  `aarch64-apple-ios-sim`, `x86_64-apple-ios`). API espejo de Android:
  builder, `report_only` / `callback` / `fail_fast`, flags y callback con
  hallazgos. Chequeos de jailbreak, Frida/hooking, depurador, simulador,
  firma/integridad y captura. Telemetría opcional compatible con TKT1.
  **La fase 1 no incluye ofuscación de código.** Los pases LLVM quedan
  para la fase 3. App Attest está en la fase 2 (ADR-019).
- **Virtualización de código, fase 1** ([ADR-017](docs/adr/ADR-017-virtualizacion-de-codigo.md)):
  `@TakyaVirtualize` o `codeVirtualization.methods` sustituye el cuerpo de
  métodos estáticos puros por un stub que llama al intérprete nativo.
  ISA aleatoria por build (opcodes, operandos, handlers), blobs `TKVA`
  cifrados con ChaCha20 y binding opcional a la firma. `onUnsupported`
  (`error` por defecto) rechaza métodos fuera del subconjunto. Informe:
  `methods_virtualized`. Requiere el AAR y `libtakya_runtime_jni.so`.
  Si un método también está marcado para MBA u ocultación de llamadas,
  gana la virtualización.
- **Ofuscación aritmética MBA** (`arithmeticObfuscation`, `@TakyaObfuscateArithmetic`;
  [ADR-016](docs/adr/ADR-016-mba-y-ocultacion-de-llamadas.md)): reescribe
  constantes y operaciones wrapping `int`/`long` con identidades MBA y
  constantes opacas, polimórficas por build. Intensidad `low` / `medium` /
  `high`. Opt-in: solo métodos anotados o listados; `enabled` por sí solo
  no selecciona ninguno. Una constante se reescribe solo si se demuestra
  que es un entero (todas sus lecturas son aritmética entera y no sale de
  su bloque); un `const` que puede ser `null`, `float` o `double` se
  conserva, porque reconstruirlo con aritmética entera no pasa el
  verificador de ART.
- **Ocultación de llamadas** (`callHiding`, `@TakyaHideCalls`; ADR-016):
  los `invoke-*` hacia `callHiding.targets` pasan por trampolines
  generados. `TakyaCalls` descifra los nombres con el vault, cachea
  `Method`/`Constructor` y usa `MethodHandle` desde API 26. El informe
  registra `methods_arithmetic_obfuscated` y `calls_hidden`.
- **Anti-reempaquetado nativo** ([ADR-015](docs/adr/ADR-015-anti-reempaquetado-nativo-integridad-distribuida-y-assets.md)):
  `stringEncryption.signatureBinding` se combina con `vaultMode = "native"`.
  `takya-runtime-jni` calcula el SHA-256 del certificado desde el APK Signing
  Block (v2/v3) y desenvuelve `BIND` dentro del `.so`. Una re-firma no
  descifra strings ni assets. En modo `dex` se intenta primero el digest
  nativo y se cae a `TakyaSignature` si el `.so` no carga.
- **Integridad distribuida** (`distributedIntegrity`, opt-in): probes
  polimórficos `TakyaIntegrity.probe` inyectados por densidad, con
  exclusiones, evitación de hot paths y `@TakyaIntegrityProbe`. Cada probe
  mira un fragmento de firma, hash DEX o pin y reacciona según la política.
- **Cifrado de assets** (`assetEncryption.globs`, opt-in): ficheros
  `assets/` seleccionados pasan a `TKA1`. Lectura con `TakyaAssets.open` y
  `TakyaAssetInputStream`. La clave vive en el vault; con binding depende de
  la firma.
- Plugin Gradle: `signatureBinding`, `distributedIntegrity { }` y
  `assetEncryption { }`. Informe: `integrity_probes_injected`,
  `assets_encrypted`.
- Telemetría de amenazas opt-in y autoalojada ([ADR-014](docs/adr/ADR-014-telemetria-de-amenazas.md)):
  apagada por defecto, endpoint HTTPS del publicador pinned en
  `TakyaIntegrityPin.CONFIG` (`TKT1`), cola local acotada, lotes firmados con
  clave de `AndroidKeyStore` (atestación opcional), `HttpURLConnection` sin
  dependencias nuevas. `TakyaTelemetry.setUserId` solo si la app lo llama.
  Colector de referencia `examples/telemetry-server` (axum, SQLite, panel
  HTML, Docker). Guía de privacidad (RGPD / Ley 29733) en
  `docs/privacy-telemetry.md`.
- Cadenas reales de Key Attestation (software, TEE, StrongBox, Keymaster 3/4,
  KeyMint 3/4/5, RSA/EC, RKP y raíz ECDSA de 2026) en
  `crates/takya-attestation/testdata/real/`, con origen y licencia Apache-2.0.
- Servidor de referencia `examples/attestation-server`: nonce de un solo uso,
  verificación, lista de revocación con caché/`ETag`/instantánea offline y
  Play Integrity opcional (`decodeIntegrityToken`). Política `allow` /
  `step_up` / `deny`. Sin secretos en el repositorio.
- `TakyaServerNonce` en el AAR. Play Integrity queda en
  `runtime/takya-play-integrity/`, fuera del AAR.
- [ADR-013](docs/adr/ADR-013-key-attestation-produccion.md), guía de
  producción y mapeo MASVS actualizados.

### Corregido

- **Alineación de las `.so`**: el README y la guía de producción indican
  `zipalign -f -P 16 4`, y el plugin alinea igual antes de firmar. `protect`
  vuelve a escribir el APK y deja sin alinear a página las `.so` que van sin
  comprimir. El `zipalign -f 4` que documentábamos no las alineaba: con
  build-tools 34, una app con `extractNativeLibs="false"` fallaba al
  instalarse (`Failed to extract native libraries, res=-2`). Con build-tools
  35 o posterior no se notaba, porque ese `apksigner` las realinea a 16 KB al
  firmar. El `-p` del plugin las alineaba a 4 KB; con un `zipalign` sin `-P`
  sigue haciéndolo, y ahora avisa. `scripts/adb-smoke.sh` comprueba la
  alineación a 16 KB del APK antes de instalarlo.
- **Baseline profile**: `protect` reescribe `baseline.prof` y `baseline.profm`
  con los índices que los mismos métodos y clases tienen en el DEX nuevo, en
  lugar de borrarlos. Antes solo se conservaba el perfil si las tablas de tipos
  y métodos no cambiaban, y el renombrado del runtime las cambia siempre: una
  app con cifrado de strings perdía su compilación AOT de arranque. Además el
  perfil se ajustaba antes del paso de integridad, que vuelve a escribir el
  DEX, de modo que el perfil que sí se conservaba apuntaba a un checksum que ya
  no existía y ART lo descartaba. Ahora se ajusta al final. Lo que ya no está
  en el DEX (una clase cifrada, una clase del runtime renombrada) sale del
  perfil; `notes` dice cuántas entradas se conservan y cuántas se descartan.
  Un contenedor con varios DEX cuyos índices cambian sigue perdiendo el perfil.
- **Informe**: el pase de strings solo avisa de reflexión, JNI y Compose en
  las clases que protege. Antes avisaba también en las excluidas, cuyos
  literales quedan en claro de todos modos: en `nubit-mobile-skeleton` el
  informe tenía 2.487 avisos, ninguno sobre el código de la app, y ahora
  tiene 4. Un aviso idéntico (misma categoría, mensaje, clase y método) se
  guarda una sola vez. Lo que se cifra y lo que se excluye no cambia.
- **Cifrado de clases**: el payload `TKC1` lleva solo los strings, tipos,
  prototipos, campos y métodos que nombran las clases cifradas. Antes era una
  copia de las tablas de todo el DEX con las demás clases quitadas: en el
  sample, una clase pequeña ocupaba 359.476 bytes y ahora 1.240, y quien
  descifraba el payload obtenía los nombres de toda la app. Si una clase
  cifrada usa un call site o un method handle, las tablas se conservan enteras
  como antes.
- Un patrón de paquete terminado en `.*` (`com.example.*`) no coincidía con
  nada en `stringEncryption.includePackages` / `excludePackages`. Ahora
  `com.example`, `com.example.` y `com.example.*` son el mismo patrón.
- Verificación ECDSA cuando un emisor P-384 firma con SHA-256 (cadenas Pixel
  de fábrica).
- PEM con `END` y `BEGIN` en la misma línea.
- Certificados de atestación Keymaster 3 con `BasicConstraints CA:FALSE`.
- Caducidad ignorada en cadenas de fábrica (claves no rotables); RKP sigue
  exigiendo vigencia. No se exige vigencia de la hoja.
- Las reglas `-keep` generadas conservan ahora los métodos anotados con
  `@TakyaFlatten`, `@TakyaVirtualize`, `@TakyaObfuscateArithmetic`,
  `@TakyaHideCalls` y `@TakyaIntegrityProbe` (o los de una clase anotada)
  como métodos propios y con su anotación, y las clases
  `@TakyaEncryptClass` completas y con su nombre. Antes R8 podía integrar
  el método en sus llamadores o quitarle la anotación y la protección se
  omitía sin aviso. Se permite renombrar y eliminar código sin uso.
- Virtualización, fallos que solo aparecían en un dispositivo:
  - un método virtualizado que llamaba a otro dejaba el hilo esperándose a
    sí mismo (el candado de la bóveda seguía tomado durante la llamada);
  - un método solo de primitivos que llamaba a otro método fallaba con
    `object host is not available`: el stub elegía la entrada nativa por la
    firma y no por lo que el cuerpo necesita;
  - las llamadas que devuelven `boolean`, `byte`, `short` o `char` daban
    siempre 0, y los elementos y campos `byte` / `short` se leían sin signo;
  - los arrays se leían y escribían con las funciones JNI de `int[]` fuera
    cual fuera su tipo: CheckJNI abortaba el proceso y, sin CheckJNI, un
    `byte[]` devolvía cuatro elementos como uno. Ahora decide el tipo real
    del array (`float[]`, `double[]`, `boolean[]`, `char[]`…), también en
    `fill-array-data`;
  - un cuerpo con literales cifrados llamaba al decodificador por su nombre
    canónico, que ya no existe tras el renombrado por build: la
    virtualización corre ahora después del renombrado;
  - una excepción lanzada por el método llamado, o una clase, método o campo
    inexistente en runtime, abortaba el proceso en la siguiente llamada JNI.
    Ahora llega al `catch` del método virtualizado o a quien lo llamó.
- Un panic del runtime nativo al descifrar un string, un asset o el payload
  de clases, o al ejecutar un método virtualizado, ya no aborta el proceso
  de la app anfitriona: llega a Java como `IllegalStateException`, igual que
  cualquier otro error de esas llamadas. Los chequeos de detección (root,
  hooking, emulador, mapas) no cambian.
- Los probes de `distributedIntegrity` no podían detener la app: en
  `fail_fast`, `TakyaIntegrity.probe` capturaba la `TakyaIntegrityException`
  que él mismo provocaba y el método seguía como si nada. Ahora la excepción
  sale del probe. En `report_only` y `callback` un probe no tiene a quién
  avisar: el hallazgo va a la telemetría, una vez por proceso.
- Un probe compara ahora los mismos datos que `TakyaIntegrity.check` (el
  certificado que da `PackageManager`, y cualquiera de los hashes DEX del
  manifiesto), y solo si `checkSignature` / `checkDex` están activos. Antes
  leía el certificado por otra vía (el APK Signing Block, con el `.so`) y
  comparaba un solo hash DEX, así que podía discrepar de `check` en una app
  legítima. Los datos se leen una vez por proceso, no en cada llamada al
  método que lleva el probe.
- La mitad de los probes de `distributedIntegrity` no comparaba nada (un
  cuarto) o solo la cabecera `TKI1` del pin (otro cuarto), y el resto
  comparaba la app con lo que dice el pin. Reescribir el pin con otro
  certificado y refirmar dejaba `check` y todos los probes conformes. Ahora,
  con `integrity` en la misma ejecución, esa mitad llama a
  `TakyaIntegrity.probeExpected` con un token que lleva el byte que el build
  espera (política, flags o certificado del pin, o el certificado que firma
  la app) y la política del build. Informe: `integrity_probes_pinned`.
  Requiere el runtime de esta versión; con uno anterior los probes quedan
  como estaban y el informe lo avisa. `protect --integrity` rechaza un pin
  que contradiga a los probes que el APK ya lleva.
- `TakyaIntegrity.check` calculaba el SHA-256 de todos los `classes*.dex`
  instalados en cada llamada. Ahora lo hace una vez por proceso.
- Con `malwareListUrl`, `TakyaIntegrity.check` descargaba la lista en el hilo
  que lo llamaba. En el hilo principal Android lo impide y la lista remota
  no se usaba nunca, sin aviso; en otro hilo el chequeo esperaba a la red.
  Ahora `check` no descarga nada: usa la última copia descargada (se
  guarda en la caché de la app) y la renueva en segundo plano cada 6 horas.
  El primer chequeo tras instalar solo ve la lista empaquetada en el APK.

### Cambiado

- El plugin registra los checksums del CLI **1.1.0** (archivos de
  `SHA256SUMS.txt` de la release v1.1.0 y SHA-256 de cada binario extraído) y
  pasa `cliVersion` / `runtimeVersion` por defecto a **1.1.0**.
- Las raíces hardware embebidas incluyen RSA de fábrica y
  `CN=Key Attestation CA1`. Origen: `https://android.googleapis.com/attestation/root`.
- El servidor de ejemplo de atestación ya no depende de `jsonwebtoken`
  (avisos GHSA-h395-gr6q-cpjc en la 9.x). Solo firmaba el JWT con el que la
  cuenta de servicio pide su token para Play Integrity; ahora lo firma con
  el crate `rsa` que ya usaba la verificación de atestación. Las versiones
  corregidas de `jsonwebtoken` traían un segundo `rsa` antiguo o una
  biblioteca en C.

## [1.1.0] - 2026-12-31

Cifrado de strings ligado a la firma (ADR-011) y defensas opt-in frente a
malware en pantalla (ADR-012). Los flags nuevos están apagados por defecto: un
`takya.json` o un pin de 1.0.x sigue siendo válido.

La 1.0.2 se preparó en el árbol (documentación, checksums del CLI 1.0.1 y
preparación de registros públicos) pero **no se etiquetó ni publicó**. 1.1.0 es
la siguiente versión publicable después de 1.0.1 e incluye esos cambios.

### Añadido

- **Cifrado de strings ligado a la firma** (`stringEncryption.signatureBinding`,
  `--bind-to-signature`; ADR-011, modo `dex`). La clave del vault no se guarda:
  se envuelve con la huella SHA-256 de cada certificado aceptado
  (`--bind-cert-sha256`, repetible, o `--expected-cert-sha256` por defecto) y el
  runtime la recupera del certificado de firma de la app instalada. Una app
  re-firmada no descifra sus strings y no hay un chequeo booleano que parchear.
  Apagado por defecto; hoy no se combina con `vaultMode = "native"`.
- Chequeos opt-in `checkOverlay`, `checkAccessibility`, `checkScreenCapture`,
  `checkAppClone`, `checkDeveloperOptions` y `checkVpn` (por defecto `false`).
  Se serializan en `takya.json` / el DSL Gradle `integrity { }`, se exponen
  como banderas CLI y se fijan en `TakyaIntegrityPin.CONFIG`. Overlay usa el
  bit 7 del blob TKI1; el resto va en una extensión compatible con pines de
  38 bytes. El binding de ADR-011 no usa bits de TKI1: vive en
  `TakyaStringVault.MODE` / `BIND`.
- Allowlist de accesibilidad configurable (`accessibilityAllowlist`), con
  TalkBack, Switch Access y Voice Access por defecto.
- Helpers `TakyaScreenGuard`: `setFilterTouchesWhenObscured`, `FLAG_SECURE`,
  `setHideOverlayWindows` (API 31+, requiere
  `android.permission.HIDE_OVERLAY_WINDOWS` en la app host),
  `setAccessibilityDataSensitive` (API 34+) y registro de
  `ScreenCaptureCallback` (API 34+).
- Códigos de señal `OVERLAY_DETECTED`, `ACCESSIBILITY_DETECTED`,
  `SCREEN_CAPTURE_DETECTED`, `APP_CLONE_DETECTED`,
  `DEVELOPER_OPTIONS_DETECTED` y `VPN_DETECTED`, con las políticas
  `report_only` / `callback` / `fail_fast`. Las heurísticas no abortan en
  `report_only`.
- [ADR-012](docs/adr/ADR-012-defensas-malware-en-pantalla.md): modelo de
  amenazas, falsos positivos y política de Play (`QUERY_ALL_PACKAGES` no se
  exige; el AAR declara `<queries>` solo para clonadores conocidos).

### Notas de actualización

- Los flags nuevos son **opt-in** y valen `false` si se omiten:
  `stringEncryption.signatureBinding` / `--bind-to-signature`, y
  `checkOverlay`, `checkAccessibility`, `checkScreenCapture`, `checkAppClone`,
  `checkDeveloperOptions`, `checkVpn`. Un config 1.0 sigue cifrando strings y
  verificando integridad como antes.
- `signatureBinding` exige el AAR `takya-runtime-android` **1.1.0** (campo
  `BIND` y `TakyaSignature`). El CLI y el AAR deben ser de la misma versión
  cuando hay `--integrity` o binding. Hoy no se combina con
  `vaultMode = "native"`.
- Un pin TKI1 de 38 bytes de 1.0.x sigue decodificando: los chequeos nuevos
  quedan apagados. Overlay ocupa el bit 7; accesibilidad, captura, clon,
  desarrollador y VPN van en la extensión. Reescribir
  `assets/takya-integrity.json` no apaga los flags.
- `android.permission.HIDE_OVERLAY_WINDOWS` **no** se declara en el AAR. La app
  host lo añade si usa `TakyaScreenGuard.setHideOverlayWindows` (API 31+).
  Activar `checkOverlay` no endurece la ventana solo: hay que llamar a los
  helpers en las pantallas sensibles.
- Estas señales de malware en pantalla son heurísticas de cliente. Empieza en
  `report_only`.
- Sin dispositivo no se ha medido overlay OEM, captura real ni
  `ScreenCaptureCallback` en hardware.
- El plugin 1.1.0, cuando se publique, descargará el CLI **1.0.1**: no hay
  release v1.0.2, y un release no puede llevar los checksums de sí mismo. Los
  checksums de 1.1.0 se registrarán después. Hasta entonces, para las
  capacidades de 1.1.0 usa el CLI y el AAR 1.1.0 (o `localBinaryPath`).

## [1.0.2] - 2026-12-31

Preparación de distribución y presentación. El motor, el CLI y el AAR no
cambian de comportamiento respecto a 1.0.1. Esta versión se documentó en el
árbol y **no se etiquetó ni publicó**; el contenido llega a consumidores en
1.1.0.

### Añadido

- README reescrito: capacidades actuales, instalación, inicio rápido del CLI y
  del plugin, posicionamiento frente a R8 y a suites comerciales, y límites
  del modelo de amenazas. Badges de CI, release, licencia y MSRV.
- [docs/masvs-mapping.md](docs/masvs-mapping.md): relación honesta de Takya con
  MASVS v2 RESILIENCE y pruebas MASTG (cubre / parcial / no cubre).
- Metadatos de crates.io (`description`, `repository`, `keywords`,
  `categories`, `readme`, `license`). `takya-runtime-jni` queda
  `publish = false`.
- Configuración de Maven Central para el AAR (POM ya existente, firma GPG
  cuando hay clave, jars de sources y javadoc, bundle para Central Portal) y
  del Gradle Plugin Portal (`com.gradle.plugin-publish`, `website`, `vcsUrl`,
  tags). Secretos y pasos manuales en [RELEASING.md](RELEASING.md).
- Workflow `publish.yml` solo por `workflow_dispatch`, apagado salvo
  confirmación explícita. CI ejecuta el dry-run de empaquetado de crates y
  `publishToMavenLocal` del plugin.

### Cambiado

- El plugin registra los checksums del CLI **1.0.1** (archivos de
  `SHA256SUMS.txt` de la release v1.0.1 y SHA-256 de cada binario extraído) y
  pasa `cliVersion` / `runtimeVersion` por defecto a **1.0.1**.

### Notas

- Esta versión **no** publica en crates.io, Maven Central ni el Gradle Plugin
  Portal. Hace falta que el dueño registre namespaces, cree las cuentas y
  cargue los secretos.
- El plugin 1.0.2, cuando se publique, descargará el CLI 1.0.1. Los checksums
  de 1.0.2 se registrarán después, como en 1.0.0 → 1.0.1.

## [1.0.1] - 2026-12-31

### Corregido

- **El plugin Gradle descarga el CLI por sí solo.** El plugin 1.0.0 se publicó
  con la tabla de checksums vacía y rechazaba la descarga. El 1.0.1 incluye los
  checksums del CLI 1.0.0 para las seis plataformas: sin `localBinaryPath`,
  descarga el CLI de GitHub Releases, verifica su SHA-256 y lo cachea.

### Notas

- El plugin 1.0.1 usa por defecto el CLI y el runtime **1.0.0**
  (`cliVersion`, `runtimeVersion`), la última versión con checksums
  registrados. El CLI y el AAR 1.0.1 son idénticos en funcionalidad a los
  1.0.0; quien use el camino CLI no necesita actualizar.

## [1.0.0] - 2026-12-30

Primera versión estable. Takya endurece APK/AAB de Android **después de R8 (Full
Mode)**, operando sobre el DEX ya optimizado; no reemplaza a R8, lo complementa.

### Añadido

- **Cifrado de strings (Stage 2).** Los literales `const-string` elegibles se
  mueven a una bóveda cifrada (ChaCha20) y se resuelven en runtime vía el AAR
  `takya-runtime-android`. Modos de bóveda `dex` y `native` (JNI).
- **Ofuscación de recursos (Stage 4).** Renombrado de entradas y rutas de
  recursos, con lista blanca configurable y modo `dry-run`.
- **Integridad (Stage 5).** Política, checks y SHA-256 del certificado esperado
  fijados en el DEX (`TakyaIntegrityPin.CONFIG`) antes del hashing, en lugar de
  confiar en `assets/takya-integrity.json` (que solo aporta hashes DEX);
  verificación de firma, de DEX y de depuración; políticas `report_only`,
  `callback` y `fail_fast` (la ausencia del manifiesto ya no degrada
  `fail_fast` a `report_only`); comparaciones de firma y hashes en Java
  (`constantTimeEqualsHexJava`); verificación offline con
  `takya verify-integrity --expected-cert-sha256`; puente JNI opcional.
  Chequeos opt-in `checkRoot`, `checkHooking` y `checkEmulator` (por defecto
  `false`) fijados en el mismo pin DEX; motor nativo de root / Frida /
  Zygisk / LSPosed / emulador con parsers testeables en host y fallbacks
  Java cuando el `.so` no está.
- **Android Key Attestation (experimental).** Helper cliente `TakyaKeyAttestation` en
  `takya-runtime-android` (API 24+ EC P-256 en Android Keystore, StrongBox en
  API 28+ con fallback a TEE, firma opcional `SHA256withECDSA`), crate
  verificador de backend `takya-attestation` (validación X.509 contra raíces de
  Google Hardware Attestation, lista de revocación JSON, parser ASN.1 de la
  extensión `1.3.6.1.4.1.11129.2.1.17` para Keymaster 2/3/4 y KeyMint 1/2/3,
  motor de políticas `strict`/`report_only`, verificación de firma con clave
  atestada) y subcomando `takya verify-attestation`; ver
  [ADR-010](docs/adr/ADR-010-key-attestation.md). El verificador exige el
  *challenge* de la sesión y un paquete o certificado esperado
  (`--allow-any-app` lo desactiva de forma explícita).
- **Aplanado de control de flujo (opt-in).** Por anotación `@TakyaFlatten` o por
  lista/patrón en `controlFlowFlattening.methods`. Dispatcher con sparse-switch;
  un gate de liveness garantiza que el resultado pasa el verificador de ART
  (corrección por encima de cobertura).
- **Polimorfismo por build (Kerckhoffs).** Semilla maestra `OsRng` por defecto
  (builds que divergen entre sí); builds reproducibles con `--seed <hex>`,
  `stringEncryption.seed` o `TAKYA_BUILD_SEED`. Nombres de decoder/bóveda
  derivados de la semilla, particionado de la bóveda en shards, y registro JNI
  desde `JNI_OnLoad` (sin símbolos `Java_io_nubit_takya_*` en `.dynsym`). La
  semilla nunca se escribe en el APK; el mapeo sintético vive solo en el reporte
  privado.
- **CLI `takya`** con los subcomandos `inspect`, `verify`, `roundtrip`,
  `protect`, `verify-integrity`, `verify-attestation`, `keep-rules` y
  `benchmark`. Es el camino de integración de primera clase (paso de CI sobre
  el artefacto ya construido por R8); ver
  [ADR-009](docs/adr/ADR-009-cli-primero-plugin-opcional.md).
- **Reporte de protección en HTML.** `takya protect --report-html <ruta>`
  escribe un único archivo sin scripts ni peticiones de red: qué se protegió,
  qué quedó sin proteger y por qué (strings por motivo, métodos que el aplanado
  saltó, recursos que conservan su nombre) y los avisos que impiden publicar.
  No incluye los nombres derivados de la semilla ni rutas de la máquina de
  build.
- **Plugin Gradle opcional** (`io.nubit.takya`) para quienes prefieran integrar
  desde el build en lugar de un paso de CI.
- **Runtime distribuido como AAR** `io.nubit.takya:takya-runtime-android`,
  publicado al registro interino de GitHub Packages (mismas coordenadas que
  tendrá en Maven Central). POM completo (url, licencia, developers, scm).

### Rendimiento

- `takya protect` escala a apps reales: pipeline completo (cifrado de strings +
  recursos + integridad) en ~2–3 s sobre un `classes.dex` de 9 MB con ~52 000
  métodos.

### Notas

- En una clase `enum` se cifran los literales de sus métodos. Los de su
  inicializador estático (nombres de las constantes y argumentos de sus
  constructores) quedan legibles por defecto (motivo `enum` en el reporte);
  `stringEncryption.enumInitializers = true` los cifra también. Ver la
  enmienda de [ADR-004](docs/adr/ADR-004-cifrado-de-strings-y-compatibilidad-kotlin-compose.md).
- Key Attestation es experimental: el verificador solo se ha probado con
  cadenas generadas para los tests, no con la cadena de un dispositivo real.
- `checkRoot`, `checkHooking` y `checkEmulator` son heurísticas del lado del
  cliente, con falsos positivos posibles en ROMs personalizadas e imágenes
  `userdebug`. Empieza en `report_only` y mide antes de pasar a `fail_fast`.
- El plugin Gradle no puede descargar todavía el CLI de esta versión: la tabla
  de checksums que verifica la descarga se completa después de publicar. Hasta
  entonces usa `takya.localBinaryPath`, o el camino CLI.
- El cifrado de strings y la integridad requieren el AAR `takya-runtime-android`
  en la app (en ambos caminos, CLI y plugin). La ofuscación de recursos no lo
  necesita.
- Con `--integrity`, la CLI y el AAR `takya-runtime-android` deben corresponder
  a la misma versión (requiere `TakyaIntegrityPin` en el DEX).
- `stringEncryption.enabled` es `true` por defecto: un config que lo omita sigue
  cifrando strings.

[Sin publicar]: https://github.com/nubitio/takya/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/nubitio/takya/compare/v1.0.1...v1.1.0
[1.0.2]: https://github.com/nubitio/takya/compare/v1.0.1...HEAD
[1.0.1]: https://github.com/nubitio/takya/releases/tag/v1.0.1
[1.0.0]: https://github.com/nubitio/takya/releases/tag/v1.0.0
