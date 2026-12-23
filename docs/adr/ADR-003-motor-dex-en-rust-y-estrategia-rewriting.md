# ADR-003: Motor DEX en Rust y estrategia de reescritura

- **Estado:** Aceptado
- **Fecha:** 2026-12-22

## Contexto

El corazón de Takya es leer, analizar, transformar y reescribir archivos DEX de forma segura, rápida y determinista. Se auditó el estado real de los crates de Rust disponibles en crates.io (diciembre 2026):

| Crate | Versión | Última act. | Capacidades | Evaluación para Takya |
|---|---|---|---|---|
| `dex` | 0.5.0 | May 2021 | Solo lectura (`mmap` + `scroll`) | Desactualizado; sin soporte de escritura ni DEX 040/041. |
| `dexparser` | 0.6.2 | Mar 2021 | Solo lectura (`nom`) | Desactualizado; sin soporte de escritura. |
| `asc-dex` | 0.2.1 | Nov 2026 | Solo lectura, *zero-copy*, soporta DEX 041 | Interesante como referencia para DEX 041, pero muy temprano (178 descargas) y solo lectura. |
| `smali` | 0.7.0 | Nov 2026 | Lectura/escritura de Smali y parcheo DEX | Orientado a desensamblado Smali (texto), no a un IR tipado de bytecode ni reescritura verificada para producción. |

### Complejidad real del formato DEX moderno

- **Versiones activas:** DEX `035` (clásico), `037` (default methods), `038` (invoke-polymorphic), `039` (const-method-handle), `040` (Android 10+, SimpleName extendido), y `041` (Android 16+, formato contenedor con header de `0x78` bytes, `container_size`, `header_offset` y tablas compartidas).
- **Restricciones críticas al reescribir DEX:**
  - Todas las tablas de IDs (`string_ids`, `type_ids`, `proto_ids`, `field_ids`, `method_ids`) deben quedar **estrictamente ordenadas** según el orden lexicográfico / por índice especificado por AOSP.
  - Al modificar instrucciones (ej. reemplazar `const-string` por `const-string` + `invoke-static` + `move-result-object`), cambian:
    - Los **offsets de salto** (`goto`, `if-*`, `packed-switch`, `sparse-switch`, `fill-array-data`).
    - Los rangos de **`try_item` y `catch_handler`**.
    - Los contadores de registros (**`registers_size`**, `ins_size`, `outs_size`) y restricciones de 4-bit vs 8-bit/16-bit en operandos (ej. `invoke-static` vs `invoke-static/range`, `const-string` vs `const-string/jumbo`).
    - El límite de **65,535 referencias** (`method_ids`, `field_ids`, `type_ids`) por archivo DEX (riesgo de desbordamiento en multidex).
    - El **checksum Adler-32** y la **firma SHA-1** del header, además del `map_list` y alineaciones de 4 bytes.

## Decisión

Construir un crate propio **`takya-dex`** dentro del Rust Workspace, con arquitectura en tres capas:

1. **Capa Raw/Wire (`wire`):** Lectura *zero-copy* y serialización binaria exacta de headers, tablas, ULEB128/SLEB128, MUTF-8 y `map_list`. Soporte de escritura completo para **DEX v035–v040** en el MVP y **lectura + detección explícita para DEX v041** (con soporte de escritura v041 planificado tras estabilizar v035–v040).
2. **Capa IR (`ir`):** Modelo tipado en memoria (`DexModule`, `ClassDef`, `MethodDef`, `CodeItem`, instrucciones decodificadas con etiquetas simbólicas para saltos, `try/catch` y payloads). Permite añadir strings, métodos y modificar bytecode sin calcular offsets manualmente.
3. **Capa Layout/Writer + Verificador (`writer`, `verify`):**
   - Resuelve referencias simbólicas, reordena tablas según la especificación AOSP, promociona instrucciones (`const-string` -> `const-string/jumbo`, `goto` -> `goto/16` / `goto/32`) cuando es necesario, recalcula `outs_size` / `registers_size` y genera salida **100% determinista**.
   - Controla el límite de 64K referencias (si un pase excede el límite en un DEX, falla con diagnóstico claro o deriva la clase stub a un DEX secundario).
   - Incluye un **verificador estructural propio** + integración en tests con herramientas oficiales de Android (**`dexdump -c`** y **`d8`**).

## Alternativas descartadas

- **Envolver `dexlib2` / Smali en JVM:** Contradice el objetivo del motor en Rust, introduce sobrecarga de JVM y acopla el core al ecosistema Java.
- **Usar `smali` crate vía texto:** Serializar y parsear Smali en texto es lento, propenso a errores de formato y difícil de auditar frente a un IR binario tipado.
- **Parcheo in-place sin IR:** Demasiado frágil para inserción de llamadas, reordenamiento de `string_ids` y ajuste de `try/catch`.

## Consecuencias y limitaciones

- **Positivas:** Control total sobre rendimiento, seguridad de memoria, determinismo y soporte futuro de DEX 041.
- **Limitaciones honestas:** Implementar un escritor DEX completo es la pieza técnicamente más exigente del proyecto. Por ello la **Etapa 1 del roadmap** se dedica exclusivamente a lograr un *round-trip* perfecto verificado con `dexdump` y `d8` antes de agregar ofuscación.
