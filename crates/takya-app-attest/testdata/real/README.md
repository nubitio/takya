# Fixtures reales de Apple App Attest

Estos objetos proceden de un dispositivo real. Se redistribuyen para que
`takya-app-attest` se contraste con App Attest de verdad, no solo con
cadenas sintéticas.

## Fuente

| Archivo | Origen | Commit | Licencia |
|---|---|---|---|
| `ios-14.4.yaml` | [veehaitch/devicecheck-appattest](https://github.com/veehaitch/devicecheck-appattest) `src/test/resources/ios-14.4.yaml` | `cb26211f63c1e2e7949deafe2efdf352daca27fa` | Apache-2.0 |
| `veehaitch-ios-14.4.json` | Conversión YAML→JSON del mismo vector (attestation + assertion) | igual | Apache-2.0 |
| `LICENSE-veehaitch` | Copia de la licencia Apache-2.0 del repositorio origen | igual | Apache-2.0 |

El vector es un build de desarrollo del team `6MURL8TA57`, bundle
`de.vincent-haupert.apple-appattest-poc`, entorno `development`
(`aaguid` = `appattestdevelop`). `clientData` es `wurzelpfropf`. El
certificado hoja caduca el 2021-01-25: los tests fijan
`check_validity_at` al `timestamp` del YAML.

La raíz embebida sale de
<https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem>.

No se incluye el ejemplo de la guía de Apple: esa muestra usa el challenge
en crudo como `clientDataHash` y el hash de clave pública publicado no
coincide con el `keyId`. Los vectores de veehaitch siguen la especificación
narrativa (`SHA256(challenge)`).
