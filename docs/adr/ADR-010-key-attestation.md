# ADR-010: Android Key Attestation y raíz de confianza en hardware

- **Estado:** Aceptado
- **Fecha:** 2026-12-24

## Contexto

La Etapa 5 (ADR-006) verifica en el dispositivo la firma del APK, los hashes de `classes*.dex` y señales básicas de depuración. Esos controles encarecen el *repackaging* casual, pero corren en el mismo entorno que un atacante con root, un bootloader desbloqueado o instrumentación dinámica puede parchear. El propio ADR-006 deja escrito el límite: la integridad local **no sustituye** una verificación en servidor.

Android Key Attestation mueve la raíz de confianza al TEE o a StrongBox. El dispositivo genera un par de claves en `AndroidKeyStore` y el hardware emite una cadena X.509 cuya hoja (o el certificado de lote más cercano a la raíz) contiene la extensión `1.3.6.1.4.1.11129.2.1.17`. Esa extensión describe el nivel de seguridad de la clave, el *challenge* anti-repetición, el `RootOfTrust` (arranque verificado y bloqueo del bootloader) y el `AttestationApplicationId` (paquete y SHA-256 del certificado de firma). Un backend que valida la cadena contra las raíces oficiales de Google obtiene una afirmación criptográfica que el APK no puede falsificar solo reescribiendo DEX o JSON.

## Decisión

1. **Complemento, no reemplazo, de la integridad local.** `takya-integrity` y `TakyaIntegrity` siguen cubriendo el artefacto instalado. Key Attestation se usa cuando el backend necesita saber que la petición procede de una clave hardware-backed, en un dispositivo con bootloader bloqueado y arranque `Verified`, y de la app esperada.
2. **Verificación solo fuera del dispositivo.** `TakyaKeyAttestation` genera la cadena y, opcionalmente, firma un payload. `takya-attestation` y `takya verify-attestation` validan cadena, revocación y política. Verificar la cadena en el mismo teléfono no aporta confianza si el sistema está comprometido.
3. **Crate `takya-attestation` sin I/O.** El llamador aporta la cadena, el *challenge* y, si quiere, la lista de revocación ya descargada. El verificador embebe las raíces RSA y ECDSA oficiales de Google (incluidas las RSA de fábrica anteriores) y acepta anclas personalizadas para tests y entornos empresariales.
4. **Política estricta por defecto, `report_only` para telemetría.** El modo estricto rechaza *challenge* distinto, nivel por debajo de TEE, bootloader desbloqueado, estado de arranque distinto de `Verified`, paquete o certificado inesperados, certificado caducado, firma rota o serial revocado/suspendido. `report_only` devuelve el mismo `AttestationReport` (`valid`, `findings`, `key_description`) sin convertir el fallo en error de proceso.

## Modelo de amenazas

- **Qué mitiga:** claves software presentadas como hardware; cadenas que no terminan en una raíz de Google; *challenges* reutilizados o inventados por el cliente; bootloader desbloqueado o arranque no verificado; apps reempaquetadas cuyo `AttestationApplicationId` ya no coincide; certificados de atestación revocados por Google.
- **Qué no mitiga por sí solo:** un TEE o StrongBox comprometido; un backend que no comprueba el *challenge* de un solo uso; dispositivos sin atestación hardware (API &lt; 24, o implementaciones software firmadas con la clave pública de AOSP); filtraciones de la clave de firma de la app. Play Integrity sigue siendo un control distinto y complementario.

## Flujo nonce / challenge (anti-repetición)

1. El backend genera un nonce criptográfico de un solo uso, lo asocia a la sesión y lo entrega a la app.
2. La app llama a `TakyaKeyAttestation.attest` con ese `challenge`. El Keymaster/KeyMint lo graba en `attestationChallenge`.
3. La app envía al backend la cadena (PEM o Base64 DER) y, si se pidió, la firma ECDSA del payload de la petición hecha con la clave atestada.
4. El backend ejecuta `takya verify-attestation` (o la API Rust) con `--challenge` igual al nonce emitido. La comparación es en tiempo constante. Un *challenge* distinto, vacío o reutilizado invalida la atestación.

Sin este nonce, un atacante podría reenviar una cadena válida capturada de otro dispositivo o de otra sesión. Por eso el verificador no lo trata como opcional: una política sin `expected_challenge` produce un hallazgo y `takya verify-attestation` exige `--challenge`. Lo mismo vale para el vínculo con la app: una política sin paquete ni certificado esperados falla, salvo que se pida `allow_unbound_app` (`--allow-any-app`).

## Raíces oficiales y lista de revocación

Las anclas por defecto son los certificados raíz de Google Hardware Attestation publicados en `https://android.googleapis.com/attestation/root`: la raíz RSA vigente, la raíz ECDSA P-384 y las raíces RSA de fábrica anteriores (mismo sujeto `SERIALNUMBER=f92009e853b6b045`). La raíz ML-DSA-87 queda fuera de este crate: las cadenas clásicas siguen anclando en RSA o ECDSA.

Google publica el estado de revocación en `https://android.googleapis.com/attestation/status` con el formato `{"entries": {"<serial_hex_lower>": {"status": "REVOKED"|"SUSPENDED", "reason": ...}}}`. El serial es el `serialNumber` X.509 en hexadecimal minúsculo, sin ceros a la izquierda. El backend debe refrescar esa lista según el `Cache-Control` de la respuesta (no hace falta una petición por cada verificación) y pasarla al verificador. Un serial `REVOKED` o `SUSPENDED` en cualquier certificado de la cadena invalida la atestación.

Los certificados de fábrica anteriores a 2021 pueden estar caducados y seguir siendo de confianza si no aparecen en la lista de revocación. El verificador omite la caducidad solo para esas raíces RSA de fábrica, y solo cuando el certificado es además un ancla de confianza: el *subject* de la hoja lo elige la app (`setCertificateSubject`), así que por sí solo no exime de nada. Las cadenas RKP siguen exigiendo vigencia.

Solo se confía en la **primera** extensión de atestación encontrada al recorrer la cadena desde la raíz hacia la hoja. Una extensión añadida después por software no es evidencia de hardware.

## Compatibilidad de API y fallback

| API | Comportamiento de `TakyaKeyAttestation` |
|---|---|
| &lt; 24 | `UNSUPPORTED_API`. No hay `setAttestationChallenge`. |
| 24–25 | Se puede generar la clave atestada; la atestación hardware no era obligatoria hasta API 26. El backend debe exigir raíz Google y nivel TEE/StrongBox. |
| 26–27 | Atestación hardware en dispositivos con Google Play. StrongBox aún no existe (`setIsStrongBoxBacked` es API 28). |
| 28+ | Si `preferStrongBox` (por defecto `true`), se intenta StrongBox. Ante `StrongBoxUnavailableException` y `fallbackToTee` (`true` por defecto) se genera la clave en TEE. Si `fallbackToTee` es `false`, el resultado es `HARDWARE_UNAVAILABLE`. |

El fallback a TEE es un compromiso deliberado: muchos dispositivos no tienen StrongBox, y exigir StrongBox dejaría fuera hardware legítimo. Quien necesite el elemento seguro debe poner `preferStrongBox=true` y `fallbackToTee=false`, y el backend `min_security_level=strongbox`. Un fallback silencioso a software no está permitido: el mínimo por defecto de la política es `TrustedEnvironment`.

Keymaster 2/3/4 y KeyMint 1/2/3 usan el mismo `KeyDescription`; cambian `attestationVersion` / `keymasterVersion` y aparecen campos posteriores (`verifiedBootHash`, `vendorPatchLevel`, `bootPatchLevel`). El parser acepta esas variantes.

## Consecuencias

- El backend obtiene una prueba de hardware, arranque y binding de app que la Etapa 5 no puede dar sola.
- Hay que operar el refresco de raíces y de la lista de revocación; una lista caducada deja pasar seriales comprometidos.
- La app debe tratar `UNSUPPORTED_API` y `HARDWARE_UNAVAILABLE` de forma explícita (telemetría o degradación), igual que `TakyaIntegrityResult`.
- Los tests del crate usan cadenas X.509 generadas con anclas propias y, desde [ADR-013](ADR-013-key-attestation-produccion.md), cadenas reales públicas. No dependen de la clave privada de Google.

## Referencias

- [ADR-006](ADR-006-integridad-runtime-y-modelo-de-amenazas.md) — integridad local y límites del cliente.
- [Verify hardware-backed keys with key attestation](https://developer.android.com/privacy-and-security/security-key-attestation)
- [Android key attestation schema](https://source.android.com/docs/security/features/keystore/attestation)
