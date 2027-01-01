# ADR-014: Telemetría de amenazas opt-in y autoalojada

- **Estado:** Aceptado
- **Fecha:** 2026-12-31

## Contexto

Las heurísticas de [ADR-006](ADR-006-integridad-runtime-y-modelo-de-amenazas.md)
y [ADR-012](ADR-012-defensas-malware-en-pantalla.md) corren en el dispositivo.
Sin un canal de reporte, el publicador no ve root, hooking, overlay ni una
re-firma en el parque instalado. Productos comerciales (p. ej. Guardsquare
ThreatCast) cubren ese hueco con un backend del proveedor. Takya es Apache-2.0
y no opera infraestructura de clientes.

Un canal de telemetría mal diseñado filtra identificadores, se puede
redirigir parcheando un JSON, o bloquea el hilo de UI. También es fácil
prometer más de lo que un cliente comprometido puede garantizar.

## Decisión

1. **Apagado por defecto.** Nada se envía salvo que el desarrollador active
   `telemetry.enabled` y configure un `endpoint` **HTTPS que él posee**. No hay
   servidor de Takya ni SDK de terceros. El AAR no declara `INTERNET`: la app
   host lo añade si activa telemetría.

2. **Datos mínimos.** Tipo de evento (`ROOT_DETECTED`, `HOOKING_DETECTED`,
   `EMULATOR_DETECTED`, `OVERLAY_DETECTED`, `ACCESSIBILITY_DETECTED`,
   `SCREEN_CAPTURE_DETECTED`, `APP_CLONE_DETECTED`,
   `DEVELOPER_OPTIONS_DETECTED`, `VPN_DETECTED`, fallos de firma / DEX /
   depuración / tamper, `ATTESTATION_VERDICT`), códigos de detalle, versión y
   build de la app, versión de Takya, modo de política, nivel de API, id
   seudónimo aleatorio por instalación (rotable) y marca de tiempo.
   Fabricante y modelo solo si `includeDeviceModel`. Un `userId` solo si la
   app llama a `TakyaTelemetry.setUserId`. No se lee IMEI, `ANDROID_ID` ni
   advertising id.

3. **Pin en el DEX.** El endpoint y el flag viven en `TakyaIntegrityPin.CONFIG`
   detrás de la extensión TKI1, con magia `TKT1`. Un pin de 38 bytes o de
   1.1.x sigue decodificando; la telemetría queda apagada. Reescribir
   `takya-integrity.json` no cambia el destino. El runtime rechaza cualquier
   URL que no sea `https://`.

4. **Runtime.** `TakyaIntegrity.check` encola hallazgos. Cola local acotada,
   lotes firmados, reintentos con backoff, `HttpURLConnection` sin
   dependencias nuevas. Nunca bloquea la UI ni tumba la app. En `fail_fast`
   hay un flush de mejor esfuerzo (~800 ms) antes de abortar. `report_only`
   no cambia.

5. **Integridad del lote.** Cada lote lleva nonce, número de secuencia y
   firma ECDSA P-256 de una clave en `AndroidKeyStore`. Opcionalmente la
   clave se genera con `TakyaKeyAttestation`. El colector fija la clave
   pública en el primer lote de ese `installId` (TOFU) y rechaza replay.
   Un dispositivo comprometido puede **suprimir** eventos; la ausencia de
   telemetría es también una señal.

6. **Colector de referencia.** `examples/telemetry-server` (`publish = false`,
   axum + SQLite) verifica firmas, deduplica, aplica retención, expone JSON
   y un panel HTML mínimo con token. Dockerfile y Compose de ejemplo.

## Privacidad (RGPD y Ley 29733)

El publicador de la app es el responsable del tratamiento. Takya no recibe
los datos. El id de instalación es seudónimo, no anónimo: con retención
larga y modelo de dispositivo puede acercarse a un identificador. Hay que
informar en la política de privacidad, fijar retención, atender derechos
ARCO / acceso y no activar `userId` sin base jurídica. Perú: Ley 29733 y
su reglamento; UE: RGPD arts. 5, 13, 25 y 32. Este ADR no es asesoría legal.

## Límites

- El pin es público: un atacante con el APK puede leer el endpoint.
- TOFU: el primer lote de un `installId` registra la clave; un atacante que
  llegue antes puede ocupar ese id. Rotar el id y, si el riesgo lo pide,
  exigir atestación (`attestSigningKey` + verificación en el colector).
- Las heurísticas de cliente siguen siendo evadibles.
- El flujo Keystore + HTTPS no se ha ejecutado en un dispositivo físico en
  este árbol; los tests de host cubren cola, pin, serialización y el
  colector.

## Consecuencias

- `takya.json`, el DSL Gradle `telemetry { }` y las banderas CLI pueden
  activar el canal. Hace falta `integrity.enabled` para pinear el DEX.
- El operador custodia `TAKYA_TELEMETRY_TOKEN`, TLS y la retención.

## Referencias

- [ADR-006](ADR-006-integridad-runtime-y-modelo-de-amenazas.md)
- [ADR-012](ADR-012-defensas-malware-en-pantalla.md)
- [ADR-013](ADR-013-key-attestation-produccion.md)
- [Ley 29733](https://www.gob.pe/institucion/anpd/informes-publicaciones/ley-29733)
- [RGPD](https://eur-lex.europa.eu/eli/reg/2016/679/oj)
