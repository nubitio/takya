# ADR-001: Nombre del proyecto, licencia y posicionamiento open source

- **Estado:** Aceptado
- **Fecha:** 2026-12-22
- **Decisores:** Johan Guerreros (Nubitlabs)

## Contexto

El proyecto busca consolidarse como una herramienta **open source** moderna, auditable y apta para producción para protección y ofuscación de aplicaciones Android, con motor en Rust y plugin Gradle. Se evaluaron tres nombres propuestos por el dueño: `takya`, `nubit-guard` y `nubit-shield`.

### Verificación de colisiones (diciembre 2026)

| Candidato | crates.io | GitHub / Web | Riesgo de marca / ecosistema |
|---|---|---|---|
| **`takya`** | Disponible (404) | Sin proyectos relevantes en Rust/Android/Seguridad (solo un repo React Native menor `Ilchampo/takya` y un crate de layout CSS llamado `takia`). | **Muy bajo.** Nombre corto, distintivo y con significado en quechua (*takyay* / *takya*: firmeza, solidez, estabilidad). Coherente con la familia de productos de Nubitlabs (Illari, Vinka, Jawka). |
| **`nubit-guard`** | Disponible (404) | Existe **Nubit** (`nubit.org`, RiemaLabs), un proyecto conocido de *Bitcoin Data Availability* en el ecosistema Web3/Rust, además de un paquete npm `niubi_guard`. | **Medio-Alto.** Posible confusión con Nubit Web3 en búsquedas globales y percepción de herramienta acoplada a un único proveedor corporativo. |
| **`nubit-shield`** | Disponible (404) | Mismo solapamiento de marca con Nubit Web3; varios crates `*-shield` en crates.io. | **Medio-Alto.** Más genérico y menos memorable para adopción comunitaria OSS. |

## Decisión

1. **Nombre principal:** **Takya** (binario CLI `takya`, workspace y crates `takya-*`, repo `nubitio/takya`).
2. **Coordenadas Maven/Gradle:** `io.nubit.takya` (plugin ID `io.nubit.takya`), manteniendo la autoría y respaldo de Nubitlabs sin limitar la adopción global de la marca.
3. **Licencia:** **Apache-2.0**, permisiva, estándar en el ecosistema Android/Gradle/Rust, con cláusula explícita de patentes y apta para uso empresarial sin fricción legal (a diferencia de GPLv2 usada por dProtect).
4. **Posicionamiento:** *"Modern, auditable Android app hardening & DEX protection engine written in Rust, built to complement R8."*

## Alternativas descartadas

- **`nubit-guard` / `nubit-shield`:** Descartados como nombre primario por la colisión de marca con Nubit Web3 y menor tracción comunitaria de nombres con prefijo de empresa. Siguen siendo viables si Johan prefiere enfatizar el branding Nubit sobre la adopción OSS independiente.
- **GPLv3 / AGPLv3:** Descartadas porque muchas empresas bloquean dependencias copyleft en sus pipelines de build o runtime embebido.

## Consecuencias

- **Positivas:** Identidad única, fácil de recordar, libre en crates.io, y alineada con el ADN peruano de Nubitlabs.
- **Riesgos:** Requiere registrar cuanto antes el nombre de paquete/organización si se planea publicar en crates.io y Gradle Plugin Portal.
