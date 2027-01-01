# Servidor de referencia: Key Attestation + Play Integrity + App Attest

Backend de ejemplo (`publish = false`) para apps de fintech / microcrédito.
No contiene secretos. Play Integrity usa `GOOGLE_APPLICATION_CREDENTIALS`.
Las rutas iOS no mezclan raíces ni políticas con Android.

## Flujo

1. `POST /v1/nonce` emite un nonce hex de 32 bytes, de un solo uso, con TTL de 5 minutos.
2. La app genera una clave atestada con ese nonce (`TakyaKeyAttestation`) y, si está disponible, pide un token de Play Integrity ligado al mismo nonce.
3. `POST /v1/attest` consume el nonce, verifica la cadena con `takya-attestation` (challenge, paquete, SHA-256 del certificado, TEE mínimo, bootloader bloqueado, `Verified`, lista de revocación) y, si hay token, lo decodifica con `decodeIntegrityToken`.
4. La respuesta es `allow` / `step_up` / `deny` más `reasons`.

## Política combinada

| Situación | Decisión |
|---|---|
| Cadena inválida, nonce reutilizado/caducado, paquete o certificado distintos | `deny` |
| Atestación correcta, sin token de Play Integrity | `step_up` (la atestación no prueba integridad de la app por sí sola) |
| `PLAY_RECOGNIZED` + `MEETS_DEVICE_INTEGRITY` (o `MEETS_STRONG_INTEGRITY`) + nonce | `allow` |
| Solo `MEETS_BASIC_INTEGRITY`, o `UNLICENSED` | `step_up` |
| Token mal ligado, `UNEVALUATED` / app no reconocida, dispositivo sin integridad | `deny` |

## iOS: App Attest

1. `POST /v1/ios/challenge` emite un challenge hex de un solo uso (mismo
   TTL de 5 minutos que el nonce Android).
2. `POST /v1/ios/attest` consume el challenge, verifica el objeto con
   `takya-app-attest` y guarda `keyId`, clave pública, contador y receipt.
3. `POST /v1/ios/assert` verifica la aserción y exige contador creciente.
4. `POST /v1/ios/devicecheck` es el fallback. Sin credenciales de Apple
   (`APPLE_DEVICECHECK_*`) la decisión es `deny`.

```bash
export TAKYA_IOS_TEAM_ID=ABCDE12345
export TAKYA_IOS_BUNDLE_ID=com.example.app
export TAKYA_IOS_APP_ATTEST_ENV=development   # o production
```

El estado iOS es en memoria, igual que los nonces. Producción debe
persistirlo. La verificación real de App Attest requiere un dispositivo
físico; el simulador no produce objetos anclados en la raíz de Apple.

## Arranque

```bash
export TAKYA_PACKAGE=com.example.app
export TAKYA_CERT_SHA256=<sha256 hex de la App Signing Key>
export TAKYA_REVOCATION_SNAPSHOT=crates/takya-attestation/testdata/revocation/google-status-excerpt.json
# Producción: fail-closed (por defecto). TAKYA_REVOCATION_FAIL_OPEN=1 solo en laboratorio.
# Play Integrity (opcional):
# export GOOGLE_APPLICATION_CREDENTIALS=/ruta/al/service-account.json
cargo run -p takya-attestation-server
```

Hace falta un proyecto de Google Cloud con la API Play Integrity activada, una cuenta de servicio, y el vínculo Play Console ↔ Cloud. El JSON de la cuenta **no** se versiona.

## Revocación

El servidor descarga `https://android.googleapis.com/attestation/status`, respeta `Cache-Control` / `ETag` / `Last-Modified` y puede caer a una instantánea offline. Por defecto, si no hay lista fresca, la verificación falla (`fail-closed`).
