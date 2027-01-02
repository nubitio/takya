# ADR-015: Anti-reempaquetado nativo, integridad distribuida y cifrado de assets

- **Estado:** Aceptado
- **Fecha:** 2027-01-01
- **Implementación:** opt-in. Binding nativo, probes distribuidos y `assetEncryption` apagados o acotados por defecto.

## Contexto

ADR-011 ligó la clave del vault a la firma, pero solo en `vaultMode = "dex"` y
leyendo el certificado con `PackageManager`. Un atacante que re-firma el APK
aún podía, en modo nativo, desenvolver la clave sin que el `.so` mirara la
firma. El chequeo de integridad seguía concentrado en `TakyaIntegrity.check`:
un único `if` que parchear. Los ficheros de `assets/` quedaban en claro.

Este ADR cierra esas tres brechas sin implementar virtualización
(`@TakyaVirtualize` queda reservado a v2.0) ni los pases de MBA / call hiding.

## Decisión

1. **Binding en el vault nativo.** `signatureBinding` se admite con
   `vaultMode = "native"`. El desenvolvimiento ocurre en `takya-runtime-jni`.
   El SHA-256 del certificado se calcula leyendo el APK Signing Block (esquemas
   v2 / v3 / v3.1) del APK mapeado en `/proc/self/maps`, no confiando solo en
   APIs Java. Una re-firma produce otra huella, ningún autenticador coincide y
   el descifrado de strings (y de assets) falla. En modo `dex` el runtime
   intenta primero el digest nativo y cae a `TakyaSignature` si el `.so` no
   está.

2. **Chequeos de integridad distribuidos.** El pase opt-in
   `distributedIntegrity` inyecta `TakyaIntegrity.probe(token)` al entrar en
   métodos elegibles. Cada token elige un fragmento (byte de certificado,
   byte de hash DEX o byte del pin `TKI1`). Densidad, exclusiones y evitación
   de hot paths (`onDraw`, `onMeasure`, …) son configurables.
   `@TakyaIntegrityProbe` fuerza el probe. No hay un único sitio que anular.
   Cada probe reacciona según la política pinned: en `fail_fast` lanza
   `TakyaIntegrityException` desde el método que lo lleva; en `report_only`
   y `callback` no hay a quién avisar y el hallazgo va a la telemetría, una
   vez por proceso. El probe lee lo mismo que `TakyaIntegrity.check` (el
   certificado de `PackageManager` y los hashes DEX del manifiesto), una vez
   por proceso, para no fallar donde `check` acepta ni cargar el coste en
   cada llamada.

   Esas comparaciones confían en el pin: quien reempaqueta y escribe en el
   pin su propio certificado, apaga `checkSignature` o baja la política, las
   pasa todas, y el pin es un solo sitio. Por eso, cuando `protect` instala
   el pin en la misma ejecución, los probes cuyo tipo no comparaba nada, o
   solo la cabecera `TKI1`, llaman a `TakyaIntegrity.probeExpected(token)`
   y el token lleva el byte que el build espera: del propio pin (política,
   flags, certificado) o del certificado que firma la app. También lleva la
   política del build, que es la que se aplica si el byte no está. Son la
   mitad de los probes y hay que encontrarlos uno a uno. `protect` se niega
   a instalar un pin que contradiga a los probes que ya hay en el APK.

3. **Cifrado de assets.** `assetEncryption.globs` cifra ficheros de
   `assets/` (APK) o `module/assets/` (AAB) con ChaCha20. Formato
   `TKA1 | flags | ciphertext`. La clave por fichero deriva del master del
   vault; con binding, recuperar el master exige la firma. La app lee con
   `TakyaAssets.open(Context, path)` o el `InputStream`
   `TakyaAssetInputStream`. `assets/takya-integrity.json` nunca se cifra.

4. **Opt-in y Kerckhoffs.** Los tres mecanismos están apagados por defecto.
   Semilla por build, tokens de probe y orden de la tabla `BIND` siguen el
   polimorfismo existente. El algoritmo es público.

## Modelo de amenazas

- **Qué mitiga:** re-firma + vault nativo; un único check de integridad;
  lectura trivial de assets seleccionados.
- **Qué no mitiga:** la huella del certificado es pública. Un atacante con el
  APK original puede extraerla y parchear el runtime. Root + Frida puede
  interceptar el plaintext. El digest nativo exige un APK firmado con v2/v3;
  un APK solo v1 no alimenta el unwrap nativo. Los probes son de cliente:
  anular `TakyaIntegrity.probe` y `probeExpected` en el runtime los apaga
  todos, y el certificado que comparan sale de `PackageManager`, que un
  hook puede falsear. Lo que `probeExpected` quita es que baste con
  reescribir el pin.
- **Falsos positivos:** igual que ADR-011 si `PackageManager` o el Signing
  Block no reflejan la firma esperada. Los probes en `fail_fast` abortan.

## Compatibilidad

- Kotlin / Compose / JNI: no se tocan constructores, `<clinit>`, métodos
  `native` ni paquetes de framework. Hot paths se omiten por defecto.
- El verificador ART: el probe añade un scratch y un `invoke-static`;
  `verify_container` corre tras el pase.
- Play App Signing: mismas huellas que `--expected-cert-sha256` /
  `--bind-cert-sha256`.
- API: `TakyaAssets` requiere el AAR. El modo nativo exige el `.so`.

## Consecuencias

- `signatureBinding` + `vaultMode=native` deja de rechazarse.
- El informe gana `integrity_probes_injected` y `assets_encrypted`, y
  `integrity_probes_pinned`: cuántos probes llevan el byte que esperan.
- Un APK protegido con `distributedIntegrity` e `integrity` no admite que se
  le vuelva a pasar `protect --integrity` con otra política, otros chequeos
  u otro certificado: hay que proteger de nuevo la salida de R8.
- Con un runtime anterior, sin `probeExpected`, todos los probes quedan como
  `probe` y el informe lo avisa.
- El benchmark de `protect` activa los probes para medir tamaño y tiempo.
- Seguimiento: MBA / constantes opacas y ocultación de llamadas (no en esta
  entrega). `@TakyaVirtualize` sigue reservado.
