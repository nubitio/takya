# Servidor de referencia: telemetría de amenazas

Colector autoalojado (`publish = false`) para los eventos opt-in de
`TakyaTelemetry`. Takya **no** opera este servicio. El desarrollador de la app
elige el endpoint y lo fija en el pin del DEX.

## Flujo

1. La app, solo si `telemetry.enabled` y el endpoint HTTPS están pinned, encola
   hallazgos de `TakyaIntegrity.check`.
2. `POST /v1/events` recibe un lote firmado (`takya-telemetry/v1`). El colector
   verifica ECDSA P-256, rechaza nonces repetidos y secuencias que no avanzan,
   y guarda los eventos en SQLite.
3. El panel HTML (`GET /?token=…`) y la API JSON (`/api/stats`, `/api/events`)
   piden `TAKYA_TELEMETRY_TOKEN`.

## Arranque

```bash
export TAKYA_TELEMETRY_TOKEN=cambia-esto
export TAKYA_TELEMETRY_DB=takya-telemetry.sqlite
export TAKYA_TELEMETRY_RETENTION_DAYS=90
# Opcional: ligar una cadena de atestación al paquete / certificado
# export TAKYA_PACKAGE=com.example.app
# export TAKYA_CERT_SHA256=<sha256>
# export TAKYA_TELEMETRY_REQUIRE_ATTESTATION=1
cargo run -p takya-telemetry-server
```

En producción pon TLS delante (el ejemplo escucha HTTP en localhost). Un
dispositivo comprometido puede dejar de enviar eventos: la ausencia de
telemetría es también una señal.

## Docker

```bash
docker compose -f examples/telemetry-server/docker-compose.yml up --build
```
