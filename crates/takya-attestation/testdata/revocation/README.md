# Instantáneas de revocación

| Archivo | Origen | Licencia |
|---|---|---|
| `google-sample-status.json` | [google/android-key-attestation `src/test/resources/status.json`](https://github.com/google/android-key-attestation/blob/master/src/test/resources/status.json) | Apache-2.0 |
| `google-status-excerpt.json` | Extracto de 20 entradas de <https://android.googleapis.com/attestation/status> tomado el 2026-12-31 | Lista pública de Google; se incluye solo como instantánea offline de prueba |

Producción debe refrescar `https://android.googleapis.com/attestation/status`
según `Cache-Control` (Google publica `max-age=86400`). Una instantánea
caducada no sustituye esa lista.
