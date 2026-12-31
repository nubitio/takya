# Cadenas reales de Android Key Attestation

Estas cadenas proceden de dispositivos reales (o de muestras oficiales
publicadas por Google). Se redistribuyen aquí para que `takya-attestation`
se contraste con Keymaster/KeyMint de verdad, no solo con certificados
sintéticos.

Todas las fuentes siguientes son **Apache-2.0**, compatible con la licencia
de Takya. No se incluye material CC0, GPL ni de origen dudoso.

## Fuentes

| Directorio | Origen | Commit | Licencia |
|---|---|---|---|
| `software/`, `factory/`, `rkp/`, `rkp-2026/`, `invalid/` | [android/keyattestation](https://github.com/android/keyattestation) `testdata/` | `0ec989f0b7c9298ed6a9272059bbf514289c3a6a` | Apache-2.0 |
| `google-sample/` | [google/android-key-attestation](https://github.com/google/android-key-attestation) `src/test/resources/pem/` | `f9846cd019289f1788cec65b062d9f81c0c4884c` | Apache-2.0 |

Los JSON junto a cada PEM son el `KeyDescription` esperado publicado en el
mismo repositorio. En `tegu/sdk36` el JSON original lleva comentarios `//`;
aquí se guardan sin ellos.

## Qué cubre cada grupo

| Archivo | Nivel | Aprovisionamiento | Raíz | Notas |
|---|---|---|---|---|
| `software/marlin-sdk29-software-ec.pem` | Software | software | raíz software AOSP EC | No ancla en las raíces hardware de Google |
| `software/marlin-sdk29-software-rsa.pem` | Software | software | raíz software AOSP RSA | Igual |
| `factory/walleye-sdk27-tee-ec.pem` | TEE, Keymaster 3 | fábrica | RSA 2016 | Intermedios caducados en 2026 |
| `factory/blueline-sdk28-tee-ec.pem` | TEE, Keymaster 4 | fábrica | RSA 2016 | EC P-256 firmado por intermedio P-384 + SHA-256 |
| `factory/blueline-sdk28-tee-rsa.pem` | TEE | fábrica | RSA 2016 | Hoja RSA |
| `factory/blueline-sdk28-strongbox-rsa.pem` | StrongBox | fábrica | RSA 2016 | |
| `factory/sony-xperia10-iii-sdk33-tee-ec.pem` | TEE, Keymaster 4.1 | fábrica | RSA 2016 | OEM; intermedios caducados en 2026 |
| `google-sample/ec-tee-chain.pem` | TEE | fábrica | RSA 2016 | Muestra Google; PEM concatenado en una línea |
| `google-sample/rsa-tee-chain.pem` | TEE | fábrica | RSA 2016 | Hoja RSA |
| `rkp/akita-sdk34-tee-ec.pem` | TEE, KeyMint 3 | RKP | RSA 2019 | Intermedios de vida corta |
| `rkp/akita-sdk34-tee-rsa.pem` | TEE, KeyMint 3 | RKP | RSA 2019 | |
| `rkp/akita-sdk34-strongbox-rsa.pem` | StrongBox | RKP | RSA 2019 | |
| `rkp/caiman-sdk36-tee-ec-rkp.pem` | TEE, KeyMint 4 | RKP | RSA 2019 | Bootloader bloqueado, `Verified` |
| `rkp/caiman-sdk36-strongbox-ec-rkp.pem` | StrongBox | RKP | RSA 2019 | |
| `rkp-2026/tegu-sdk36-tee-ec-2026.pem` | TEE, KeyMint 4 | RKP | ECDSA CA1 (2026) | Rotación de raíz |
| `rkp-2026/tegu-sdk36-strongbox-ec-2026.pem` | StrongBox | RKP | ECDSA CA1 (2026) | |
| `rkp-2026/frankel-sdk37-tee-ec-keymint500.pem` | TEE, KeyMint 5 | RKP | ECDSA CA1 (2026) | `attestationVersion` 500 |
| `invalid/malformed-rot-device-locked.pem` | TEE | fábrica | RSA 2019 | BOOLEAN BER (`0x01`) en `deviceLocked` |
| `invalid/tags-not-in-ascending-order.pem` | — | fábrica | RSA 2022 | Firma de la hoja rota |

Las cadenas RKP caducan en semanas. Los tests fijan `check_validity_at` al
`creationDateTime` del JSON. Verificarlas «ahora» debe fallar por caducidad:
eso es el comportamiento de producción, no un fallo del parser.

Las raíces hardware vigentes se documentan en `src/roots.rs` y salen de
<https://android.googleapis.com/attestation/root>.
