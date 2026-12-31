# ADR-013: Key Attestation lista para producción

- **Estado:** Aceptado
- **Fecha:** 2026-12-31

## Contexto

[ADR-010](ADR-010-key-attestation.md) dejó Key Attestation como complemento de
la integridad local: el AAR genera la cadena y el backend la verifica. Hasta
ahora el crate solo se había contrastado con cadenas X.509 sintéticas. Eso no
basta para una app de fintech o microcrédito: las cadenas reales usan
Keymaster 3/4 y KeyMint 3/4/5, raíces RSA y ECDSA, aprovisionamiento de
fábrica y RKP, intermedios de vida corta, y certificados de lote con
`BasicConstraints CA:FALSE`. Google rotó la raíz hardware en 2026
(`CN=Key Attestation CA1`) y las cadenas RKP apuntan a ella desde abril.

Además, la atestación **no** demuestra por sí sola la integridad de la app.
Play Integrity es un control distinto. Un backend de producción necesita nonce
de un solo uso, lista de revocación operable y una política que combine ambas
señales.

## Decisión

1. **Contrastar con cadenas reales redistribuibles.** Los fixtures viven en
   `crates/takya-attestation/testdata/real/` y salen de
   [android/keyattestation](https://github.com/android/keyattestation) y
   [google/android-key-attestation](https://github.com/google/android-key-attestation),
   ambos Apache-2.0. El README de ese directorio registra URL, commit y
   licencia de cada grupo. Cubren software, TEE, StrongBox, RSA/EC, RKP,
   la raíz de 2026, KeyMint 500 y casos inválidos o caducados.

2. **Corregir lo que las cadenas reales revelaron.**
   - Un emisor P-384 puede firmar con SHA-256: el hash corto se rellena a la
     izquierda (FIPS 186-4).
   - PEM concatenado (`END` y `BEGIN` en la misma línea) se acepta.
   - El certificado de atestación Keymaster 3 de fábrica puede ser `CA:FALSE`.
   - En cadenas de fábrica se ignora la caducidad (Google no puede rotar esas
     claves). En RKP la caducidad de los intermedios sigue siendo estricta.
   - No se comprueba la vigencia de la hoja: la fija el dispositivo.
   - `check_validity_at` / `--at-timestamp` inyectan el instante; los tests no
     dependen del reloj.

3. **Raíces.** Se confía en las dos raíces hardware clásicas vigentes
   (RSA-4096 de fábrica 2022 y ECDSA P-384 `Key Attestation CA1`) más las RSA
   de fábrica anteriores, todas embebidas. Origen:
   <https://android.googleapis.com/attestation/root>. La raíz ML-DSA-87 queda
   fuera: este crate verifica RSA y ECDSA. Las raíces software de AOSP se
   pueden cargar en tests; **no** son anclas de producción.

4. **Revocación operable.** El verificador sigue sin I/O. El servidor de
   referencia descarga `https://android.googleapis.com/attestation/status`,
   respeta `Cache-Control` (Google publica `max-age=86400`), `ETag` y
   `Last-Modified`, guarda caché en disco y admite una instantánea offline.
   Por defecto es *fail-closed*: sin lista usable, se deniega. *Fail-open*
   existe para laboratorio y deja un hallazgo.

5. **Backend de referencia.** `examples/attestation-server` (`publish = false`)
   emite un nonce hex de un solo uso con TTL, consume el nonce, verifica la
   cadena y, si hay token, llama a Play Integrity `decodeIntegrityToken` con
   `GOOGLE_APPLICATION_CREDENTIALS`. La política combinada devuelve
   `allow` / `step_up` / `deny`. No hay secretos en el repositorio.

6. **Android.** `TakyaServerNonce` decodifica el nonce del backend.
   Play Integrity vive en `runtime/takya-play-integrity/`, fuera del AAR, para
   no forzar esa dependencia.

## Modelo de amenazas y límites

**Qué aporta.** Una cadena que termina en una raíz hardware de Google, no
revocada, con challenge de esta sesión, paquete y certificado esperados,
nivel TEE/StrongBox, bootloader bloqueado y arranque `Verified`, demuestra
propiedades de la **clave** y del **dispositivo**. Un APK reempaquetado no
puede fabricar esa cadena.

**Qué no aporta.**

- Integridad de la app por sí sola: hace falta `attestationApplicationId` **y**,
  si el riesgo lo pide, Play Integrity.
- Defensa frente a un TEE/StrongBox roto o a un *keybox* de fábrica filtrado.
  Esas claves aparecen en la lista de revocación cuando Google las publica;
  hasta entonces una cadena robada puede verificar. Por eso el nonce es de un
  solo uso y conviene cruzar con Play Integrity y con señales de servidor.
- RKP reduce la filtración de claves de fábrica, pero los intermedios caducan
  en días: un verificador que ignore la hora aceptaría cadenas RKP viejas.
- Dispositivos solo software, bootloader desbloqueado o `userdebug` de
  laboratorio no pasan la política estricta.
- Reloj del backend: hay que usar hora fiable. Los tests inyectan el instante.

## Consecuencias

- `takya-attestation` deja de ser experimental respecto a cadenas reales
  públicas. Sigue haciendo falta un dispositivo físico para el flujo completo
  app → nonce → Play Integrity → backend.
- El operador debe refrescar la CRL, custodiar la cuenta de servicio de Play
  Integrity y vincular Play Console con el proyecto de Google Cloud.
- ADR-010 sigue vigente; este ADR lo concreta para producción.

## Referencias

- [ADR-010](ADR-010-key-attestation.md)
- [Verify hardware-backed keys with key attestation](https://developer.android.com/privacy-and-security/security-key-attestation)
- [Raíces](https://android.googleapis.com/attestation/root) y [estado](https://android.googleapis.com/attestation/status)
