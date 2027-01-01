# Privacidad de la telemetría de amenazas

Takya **no** opera un colector. La telemetría está apagada por defecto. Solo
sale tráfico si el desarrollador pinea un endpoint HTTPS propio
([ADR-014](adr/ADR-014-telemetria-de-amenazas.md)).

## Qué se envía

| Campo | Por defecto | Notas |
|---|---|---|
| Tipo de evento y detalle | sí | Códigos `ROOT_DETECTED`, `ROOT_HIDING_DETECTED`, `MALWARE_DETECTED` (paquete hasheado), fallos de integridad, veredicto de atestación, … |
| Lista completa de paquetes instalados | nunca | Es dato personal (RGPD / Ley 29733). Solo viaja el SHA-256 de un match. |
| Versión / build de la app, versión de Takya, política | sí | Sin el nombre de usuario del dispositivo |
| `sdkInt` | sí | Nivel de API, no el número de serie |
| Fabricante / modelo | no | Opt-in `includeDeviceModel` |
| Id seudónimo de instalación | sí | 16 bytes aleatorios, rotatable con `TakyaTelemetry.rotateInstallId` |
| `userId` | no | Solo si la app llama a `TakyaTelemetry.setUserId` |
| IMEI, `ANDROID_ID`, advertising id, cuentas | nunca | El AAR no los lee |

## Responsable

El publicador de la app decide finalidad, base jurídica, retención y
encargados. El colector de referencia (`examples/telemetry-server`) corre en
infraestructura del publicador.

## RGPD (UE)

- Minimización y privacy by default (arts. 5 y 25): flags apagados, modelo
  de dispositivo opt-in, sin identificadores publicitarios.
- Información (art. 13): la política de privacidad de la app debe mencionar
  el reporte de señales de integridad al backend del publicador.
- Seguridad (art. 32): HTTPS obligatorio, lotes firmados, token del panel.
- El id de instalación es seudónimo. Cruzado con retención larga puede
  volver a identificar un dispositivo. Rota el id y limita
  `TAKYA_TELEMETRY_RETENTION_DAYS`.

## Perú — Ley 29733

La Ley de Protección de Datos Personales y su reglamento exigen
consentimiento o otra base, finalidad determinada, calidad, seguridad y
derechos ARCO. Un id seudónimo de instalación y señales de root/hooking
pueden ser datos personales si permiten identificar a alguien. El
publicador debe inscribir el banco de datos si aplica, informar y atender
derechos. Esta nota no es asesoría legal.

## Límites honestos

Un dispositivo comprometido puede bloquear el envío. No uses la ausencia de
eventos como prueba de que el parque está limpio: úsala como señal más,
junto con Play Integrity y Key Attestation.
