# ADR-011: Cifrado de strings ligado a la firma de la app

- **Estado:** Propuesto
- **Fecha:** 2026-12-31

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
   descifrado, el runtime lee su propio certificado de firma con
   `PackageManager.GET_SIGNING_CERTIFICATES` (la misma ruta que
   `TakyaIntegrity.signingCertSha256`), recalcula `bind` y recupera
   `key = stored XOR bind`. Un APK re-firmado produce una huella distinta, un
   `bind` distinto y una clave inservible: los strings se descifran a basura y la
   app deja de funcionar, sin que exista un valor booleano que invertir.

3. **Composición con `vaultMode = "native"`, no sustitución.** Con modo nativo,
   el desenvolvimiento por firma ocurre **dentro** de `takya-runtime-jni`, sobre
   la clave ya desenmascarada con el *pepper*. Las dos capas se acumulan: para
   recuperar la clave hay que conocer el *pepper* (en el `.so`) y además la
   huella con la que se construyó. La huella viaja al JNI como bytes, nunca como
   `String` reconstruible desde el DEX.

4. **Lista de firmas aceptadas para no romper debug ni rotación.** `protect`
   acepta varias huellas (`--bind-cert-sha256` repetible). Se guarda una copia
   envuelta por cada huella, más un índice sin la huella en claro. El runtime
   prueba el `bind` de su certificado actual contra cada copia y usa la que
   produce un payload `TKY2` con *magic* válido. Esto cubre la clave de debug, la
   *Upload Key* y la rotación de claves de Play (`getSigningCertificateHistory`)
   sin dejar la huella legible.

5. **Opt-in y apagado por defecto.** Nueva opción
   `stringEncryption.signatureBinding` (`takya.json`) y
   `--bind-to-signature` en la CLI, por defecto `false`. Sin ella, el vault se
   comporta exactamente como en la 1.0. El modo exige al menos una huella; si no
   se da ninguna, `protect` falla con un error claro en vez de producir un APK
   que no arranca.

## Modelo de amenazas

- **Qué mitiga:** el reempaquetado con re-firma deja de ser un `if` que
  neutralizar. La capacidad de descifrar strings queda atada a la cadena de
  firma, que el atacante no posee. Combinado con el modo nativo, recuperar la
  clave exige el *pepper* del `.so` y entender la derivación, no solo volcar el
  DEX.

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
  `--seed` fijo sigue produciendo un artefacto reproducible. Cambia el formato
  del vault: se incrementa el *magic* del payload a `TKY3` (o un byte de versión)
  para que el runtime distinga vault ligado de vault 1.0 y los dos convivan.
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
  certificado y un HKDF en el primer descifrado).
- Nuevo formato de vault (`TKY3`) y una rama de runtime en `TakyaStrings` y en
  `takya-runtime-jni`. Hay que mantener las dos rutas y cubrir con tests el
  desenvolvimiento correcto y el fallo deliberado ante una huella distinta.
- El desarrollador asume una responsabilidad operativa nueva: declarar todas las
  firmas legítimas (debug, upload, App Signing, historial de rotación). Una
  huella olvidada produce una app que no arranca, no un fallo silencioso.
- Queda como cimiento para repartir los chequeos de integridad (siguiente paso
  del roadmap): una vez que descifrar depende de la firma, varios puntos del
  código dependen de ella sin esfuerzo adicional.
