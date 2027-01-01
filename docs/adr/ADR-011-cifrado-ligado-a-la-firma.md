# ADR-011: Cifrado de strings ligado a la firma de la app

- **Estado:** Aceptado
- **Fecha:** 2026-12-31
- **Implementación:** modo `dex` en la 1.1.0. El modo `native` y la opción en el
  plugin Gradle quedan como seguimiento (ver «Alcance de la primera entrega»).

## Contexto

Hoy la clave maestra ChaCha20 del cifrado de strings (ADR-004) se guarda en
`TakyaStringVault.KEY`: en claro con `vaultMode = "dex"`, o enmascarada con un
*pepper* de compilación con `vaultMode = "native"`. En ambos casos el runtime
descifra sin mirar quién firmó el APK instalado. La verificación de firma vive
aparte, en `takya-integrity` / `TakyaIntegrity.verifySignature`, como un control
que devuelve verdadero o falso.

Ese control booleano es el eslabón débil frente al reempaquetado. Un atacante
que modifica el APK y lo re-firma con su propia clave solo necesita encontrar el
`if` de la verificación de firma y neutralizarlo; el cifrado de strings sigue
funcionando igual, porque su clave no depende de la firma. ADR-006 ya deja
escrito que los chequeos de cliente se pueden parchear en un dispositivo
comprometido.

La evaluación de la 1.0 situó el reempaquetado y re-firma como la mayor brecha
entre Takya y los ofuscadores comerciales: ellos no comprueban la firma, la
**entrelazan** con la ejecución, de modo que no hay un único punto que
desactivar. Este ADR traslada esa idea al cifrado de strings.

## Decisión

Ofrecer un modo opt-in en el que la clave maestra del vault se **deriva en parte
de la huella del certificado de firma esperado**, en vez de guardarse tal cual.

1. **Material ligado a la firma.** En `protect`, dado el SHA-256 del certificado
   de la *App Signing Key* (el mismo valor que ya se pasa como
   `--expected-cert-sha256` para integridad), se calcula
   `bind = HKDF-SHA256(cert_sha256, dominio "takya-sig-bind-v1")` y se guarda la
   clave envuelta `stored = key XOR bind`. La huella **no** se guarda en el
   artefacto.

2. **Desenvolver en runtime a partir de la firma propia.** En el primer
   descifrado, el runtime lee su propio certificado de firma (vía
   `ActivityThread.currentApplication()` y `PackageManager`, la misma huella que
   `TakyaIntegrity`), recalcula `bind` y recupera `key = wrapped XOR bind`. Un
   APK re-firmado produce una huella distinta, un `bind` distinto y una clave
   inservible: los strings se descifran a basura y la app deja de funcionar, sin
   que exista un valor booleano que invertir.

3. **Selección por autenticador, sin huella en claro.** Por cada huella
   aceptada se guarda `wrapped = stored XOR bind(cert)` y un autenticador
   `auth = SHA-256("takya-sig-auth-v1" || stored || cert)[..16]`. El runtime
   calcula `bind` de su propio certificado, lo aplica a cada copia y acepta la
   candidata cuyo `auth` coincide (comparación en tiempo constante). La huella no
   se guarda; `auth` es un hash truncado que no revela la clave. Una firma no
   aceptada no valida ninguna copia y no recupera clave.

4. **Lista de firmas aceptadas para no romper debug ni rotación.** `protect`
   acepta varias huellas (`--bind-cert-sha256` repetible, o
   `--expected-cert-sha256` por defecto). Esto cubre la clave de debug, la
   *Upload Key* y la *App Signing Key* de Play. El orden de las entradas se baraja
   de forma determinista a partir de la clave, para no revelar en qué orden se
   pasaron las huellas.

5. **Composición con `vaultMode = "native"` (seguimiento).** El objetivo es que,
   con modo nativo, el desenvolvimiento por firma ocurra **dentro** de
   `takya-runtime-jni`, sobre la clave ya desenmascarada con el *pepper*, para
   acumular las dos capas. La primera entrega no lo incluye: binding con
   `vaultMode=native` se rechaza en `protect` con un error claro. En modo `dex`
   el desenvolvimiento ocurre en `TakyaStrings`.

6. **Opt-in y apagado por defecto.** Nueva opción
   `stringEncryption.signatureBinding` (`takya.json`) y
   `--bind-to-signature` en la CLI, por defecto `false`. Sin ella, el vault se
   comporta exactamente como en la 1.0. El modo exige al menos una huella; si no
   se da ninguna, `protect` falla con un error claro en vez de producir un APK
   que no arranca.

## Modelo de amenazas

- **Qué mitiga:** el reempaquetado con re-firma deja de ser un `if` que
  neutralizar. La capacidad de descifrar strings queda atada a la cadena de
  firma, que el atacante no posee. Cuando el modo nativo lo soporte (seguimiento),
  recuperar la clave exigirá además el *pepper* del `.so`, no solo volcar el DEX.

- **Qué NO mitiga, y hay que decirlo sin adornos:** la huella del certificado es
  **pública** — cualquiera la lee del APK original. Un atacante con análisis
  dinámico puede leer `TakyaStringVault.KEY` desenvuelta en memoria tras el
  primer uso, igual que hoy. Uno con análisis estático y paciencia puede extraer
  la huella del APK original, calcular `bind` y parchear el runtime para que use
  esa constante en lugar de leer el certificado instalado. Esto **sube el coste**
  de la re-firma; no la hace imposible. La clave sigue viviendo, de una u otra
  forma, dentro del cliente (ADR-004), y esto no reemplaza Play Integrity ni la
  validación en servidor.

- **Falsos positivos:** un dispositivo que altere la cadena de firma vista por
  `PackageManager` (ciertos *rootings*, perfiles clonados) rompería el
  desenvolvimiento. Por eso es opt-in y por eso existe la lista de huellas
  aceptadas: el desarrollador controla exactamente qué firmas producen una app
  funcional.

## Compatibilidad y operación

- **Google Play App Signing.** La huella que debe pasarse es la de la *App
  Signing Key*, no la *Upload Key* (misma salvedad que `expectedCertSha256` en
  ADR-006). Para seguir probando el APK de CI firmado con la *Upload Key*, se
  añade también esa huella a la lista.
- **Builds reproducibles.** `bind` es determinista dada la huella, así que un
  `--seed` fijo sigue produciendo un artefacto reproducible.
- **Formato del vault.** No cambia el *magic* del payload (`TKY2`). El modo se
  señala con el bit 1 de `TakyaStringVault.MODE` (bit 0 = nativo, bit 1 =
  ligado) y la tabla de claves envueltas va en un campo nuevo `BIND`; con binding
  `KEY` queda vacío. Un vault 1.0 (sin bit 1, `BIND` vacío) se comporta igual que
  antes, así que los dos conviven.
- **API < 28.** `GET_SIGNING_CERTIFICATES` es API 28. Por debajo se cae a
  `GET_SIGNATURES`; si tampoco está disponible, el modo ligado no puede operar y
  `protect` debe advertirlo al activarse para una `minSdk` menor.
- **Crashlytics / mapping.** No afecta: solo cambia cómo se obtiene la clave, no
  qué literales se cifran ni los números de línea.

## Alternativas descartadas

- **Derivar la clave *solo* de la firma, sin aleatoriedad por build.** Haría la
  clave predecible a partir de un dato público. Se descarta: la aleatoriedad por
  build (ADR-004) se mantiene y la firma solo *envuelve*.
- **Guardar la huella esperada en el artefacto y compararla.** Es exactamente el
  `if` booleano que este ADR quiere eliminar.
- **Atar a Play Integrity en vez de a la firma.** Es un control
  complementario y en servidor (ADR-010 ya cubre atestación); este trabaja
  offline y en el propio artefacto.

## Consecuencias

- El reempaquetado con re-firma pasa, en la escala de la evaluación 1.0, de ~5 a
  ~8 sobre 10, sin tocar el arranque de forma apreciable (una lectura de
  certificado y un par de SHA-256 en el primer descifrado).
- Una rama de runtime en `TakyaStrings` (recuperación por firma en
  `TakyaSignature`). Hay que cubrir con tests el desenvolvimiento correcto y el
  fallo deliberado ante una huella distinta.
- El desarrollador asume una responsabilidad operativa nueva: declarar todas las
  firmas legítimas (debug, upload, App Signing, historial de rotación). Una
  huella olvidada produce una app que no arranca, no un fallo silencioso.
- Queda como cimiento para repartir los chequeos de integridad (siguiente paso
  del roadmap): una vez que descifrar depende de la firma, varios puntos del
  código dependen de ella sin esfuerzo adicional.

## Alcance de la primera entrega (1.1.0)

- **Incluido:** modo `dex`. `--bind-to-signature` / `stringEncryption.signatureBinding`,
  con `--bind-cert-sha256` (repetible) o, por defecto, `--expected-cert-sha256`.
  Recuperación por firma en `TakyaSignature`, campo `BIND` en el vault y bit 1 de
  `MODE`. Reglas `-keep` para `TakyaSignature` y el campo `BIND`.
- **Seguimiento original:** desenvolvimiento dentro del `.so` para
  `vaultMode=native`. Eso queda cubierto por
  [ADR-015](ADR-015-anti-reempaquetado-nativo-integridad-distribuida-y-assets.md):
  el `.so` calcula el digest del certificado desde el APK Signing Block y
  desenvuelve `BIND`. El plugin Gradle serializa `signatureBinding`. Derivar
  las huellas solas desde `signingConfig` sigue siendo seguimiento.

## Validación

Verificado de extremo a extremo sobre ART (apksim) con una app real:

- Un APK ligado y firmado con la clave esperada arranca con normalidad y los
  strings se descifran.
- El mismo APK protegido, re-firmado con otra clave, aborta en el primer
  descifrado con `IllegalStateException: Takya vault key is not bound to this
  app's signature` — sin un punto booleano que parchear.

Más la paridad Rust ↔ Java del envoltorio y del autenticador en tests de host, y
un test de integración que comprueba que la clave en claro desaparece del DEX al
activar binding.
