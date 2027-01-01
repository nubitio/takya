# ADR-019: App Attest en iOS

- **Estado:** Aceptado
- **Fecha:** 2027-01-01
- **Implementación:** fase 2 de [ADR-018](ADR-018-soporte-ios.md). El verificador vive en `takya-app-attest`. El cliente es `TakyaAppAttest` en el paquete `TakyaIOS`. El backend de referencia añade rutas iOS a `examples/attestation-server`.

## Contexto

La fase 1 entregó un SDK RASP de runtime. Esos chequeos corren en el
dispositivo y un atacante con jailbreak puede parchearlos. App Attest mueve
la raíz de confianza al Secure Enclave y a la PKI de Apple: el servidor
comprueba que la petición sale de una clave atestada, ligada al App ID
(`teamId.bundleId`) y a un challenge de un solo uso.

DeviceCheck es el fallback cuando App Attest no está disponible (simulador,
dispositivos anteriores a iOS 14). No sustituye a App Attest.

## Flujo

1. La app llama a `DCAppAttestService.generateKey`. El `keyId` es el
   SHA-256 de la clave pública X9.62 sin comprimir. Se guarda en el
   Keychain (`ThisDeviceOnly`).
2. El backend emite un challenge de un solo uso con TTL (mismo concepto
   que `TakyaServerNonce` / `/v1/nonce`).
3. La app llama a `attestKey(_:clientDataHash:)` con
   `SHA256(challenge)` y envía el objeto CBOR y el `keyId`.
4. El servidor verifica el objeto (abajo), guarda `keyId`, clave pública,
   contador `0` y el receipt, y consume el challenge.
5. En cada petición sensible la app pide otro challenge, llama a
   `generateAssertion` sobre el payload (ligado al challenge) y el
   servidor verifica la firma y exige un contador estrictamente creciente.

## Verificación en servidor

El crate `takya-app-attest` no hace I/O. El llamador aporta el objeto, el
challenge, el App ID y el `keyId`.

Atestación (`fmt = apple-appattest`):

1. Decodificar CBOR (`authData`, `attStmt.x5c`, `attStmt.receipt`).
2. Validar la cadena `x5c` (hoja primero) hasta la **Apple App Attestation
   Root CA**. La raíz se embebe desde
   <https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem>
   (PKI privada de Apple). Huella SHA-256:
   `1C:B9:82:3B:A2:8B:A6:AD:2D:33:A0:06:94:1D:E2:AE:4F:51:3E:F1:D4:E8:31:B9:F7:E0:FA:7B:62:42:C9:32`.
   La raíz y el intermedio son P-384; la hoja es P-256.
3. `nonce = SHA256(authData || SHA256(clientData))`. El `clientData` de
   atestación es el challenge del servidor.
4. Extraer la extensión `1.2.840.113635.100.8.2` de la hoja (secuencia DER
   con un octeto) y compararla con el nonce.
5. `SHA256(clave pública de la hoja) == keyId`.
6. `rpIdHash == SHA256(teamId.bundleId)`.
7. Contador `== 0`.
8. `aaguid`: `appattestdevelop` (desarrollo) o `appattest` + 7 bytes `0x00`
   (producción).
9. `credentialId == keyId`.

Aserción:

1. `nonce = SHA256(authData || SHA256(clientData))`.
2. Verificar la firma ECDSA P-256 con la clave guardada. En dispositivos
   reales Apple firma el nonce como mensaje, así que el verificador aplica
   `SHA256(nonce)` (no trata el nonce como prehash).
3. `rpIdHash` igual que arriba.
4. Contador estrictamente mayor que el último aceptado.

## Estado en servidor

Por cada clave atestada el backend guarda:

- `keyId`
- clave pública
- contador
- receipt (para la métrica de riesgo opcional)

El servidor de referencia usa un mapa en memoria, igual que los nonces
Android. Producción debe persistir el estado y separar desarrollo de
producción: una clave de un entorno no vale en el otro.

## Entornos

El entitlement
`com.apple.developer.devicecheck.appattest-environment` vale
`development` o `production`. Un build de desarrollo produce
`aaguid = appattestdevelop`. App Store y TestFlight usan producción.
El verificador exige el entorno configurado; no acepta ambos a la vez.

La verificación real **requiere un dispositivo físico**. El simulador
devuelve `isSupported == false`. CI cubre el simulador (camino
unsupported / DeviceCheck) y el verificador Rust con fixtures públicos.

## DeviceCheck

Si `DCAppAttestService.isSupported` es falso, `TakyaAppAttest` puede
pedir un token `DCDevice.generateToken` y enviarlo a
`POST /v1/ios/devicecheck`. Validar el token exige la API de Apple
(clave `.p8`, Team ID, Key ID). Sin esas credenciales el servidor de
referencia deniega. DeviceCheck no prueba la integridad de la app con la
misma fuerza que App Attest.

## Receipt y métrica de riesgo (opcional)

El receipt de atestación permite una llamada servidor-a-servidor a Apple
para refrescar el receipt y leer `riskMetric` (número de claves atestadas
en el dispositivo). Esta entrega **guarda** el receipt y no llama a Apple.
El operador puede añadir el refresco cuando tenga credenciales.

## Modelo de amenazas

**Qué aporta.** Una atestación que termina en la raíz de Apple, con
challenge de esta sesión, App ID esperado y entorno correcto, demuestra
que una clave del Secure Enclave de un dispositivo Apple genuino se
generó para esa app. Una aserción posterior demuestra posesión de esa
clave y un contador que no retrocede.

**Qué no aporta.**

- No identifica al usuario.
- Un dispositivo jailbreak con el Secure Enclave intacto puede seguir
  atestando; App Attest no sustituye las heurísticas de la fase 1 ni la
  autorización de negocio.
- El simulador no produce objetos verificables contra la raíz de Apple.
- DeviceCheck es una señal más débil y depende de la API de Apple.
- El receipt y `riskMetric` no se consultan en esta entrega.
- Reloj del backend: los certificados hoja de App Attest caducan en días.
  Hay que usar hora fiable. Los tests inyectan el instante.

## Límites de esta entrega

- No hay verificación en un iPhone físico en este árbol.
- No se llama a la API de DeviceCheck de Apple ni al refresco de receipts.
- Los fixtures reales salen de
  [veehaitch/devicecheck-appattest](https://github.com/veehaitch/devicecheck-appattest)
  (Apache-2.0), iOS 14.4, entorno de desarrollo. Las cadenas sintéticas
  usan una raíz de test detrás de `trust_anchors`.
- La ofuscación LLVM sigue siendo la fase 3.

## Consecuencias

- El workspace gana `crates/takya-app-attest`.
- `examples/attestation-server` expone `/v1/ios/challenge`,
  `/v1/ios/attest`, `/v1/ios/assert` y `/v1/ios/devicecheck` junto a las
  rutas Android.
- `TakyaIOS` gana `TakyaAppAttest` (async/await, transporte enchufable,
  Keychain).
- ADR-018 sigue vigente; este ADR concreta la fase 2.

## Referencias

- [Validating apps that connect to your server](https://developer.apple.com/documentation/devicecheck/validating-apps-that-connect-to-your-server)
- [Apple App Attestation Root CA](https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem)
- [ADR-013](ADR-013-key-attestation-produccion.md), [ADR-018](ADR-018-soporte-ios.md)
