# ADR-020: Virtualización de código, fase 2

- **Estado:** Aceptado
- **Fecha:** 2027-01-01
- **Implementación:** fase 2, opt-in. Extiende [ADR-017](ADR-017-virtualizacion-de-codigo.md).
- **Números previos:** ADR-018 (iOS) y ADR-019 (App Attest) ya están asignados.

## Contexto

La fase 1 solo virtualizaba métodos estáticos con primitivos. Un método
sensible real usa `this`, campos, arrays, strings y llamadas. Dejar esos
opcodes fuera obligaba a `onUnsupported` o a no marcar el método.

## Decisión

1. **Mismo pase, subconjunto más amplio.** `@TakyaVirtualize` y
   `codeVirtualization` no cambian de API. El traductor acepta métodos de
   instancia (incluido `private` / `final`) y el cuerpo con referencias.
   Siguen fuera: constructores, `<clinit>`, `native`, `abstract`,
   `synchronized`, `bridge`, `invoke-polymorphic`, `invoke-custom` y
   `invoke-super` no resoluble.

2. **Registros con referencias.** El intérprete guarda un handle `u64` por
   registro (`0` es `null`). Las operaciones de objeto pasan por el trait
   `VmHost`. En dispositivo, `takya-runtime-jni` implementa el host con JNI:
   `PushLocalFrame` / `EnsureLocalCapacity`, borrado de locales al
   reescribir un registro, y `jfieldID` / `jmethodID` cacheados. Las
   clases resueltas quedan como referencias globales. Los nombres salen
   del DEX ya protegido, así que respetan el renombrado de R8.

3. **Excepciones.** Tras cada llamada JNI se comprueba `ExceptionCheck`.
   `NullPointerException`, `ArrayIndexOutOfBoundsException`,
   `NegativeArraySizeException`, `ClassCastException` y
   `ArithmeticException` conservan la semántica Dalvik. Los `try`/`catch`
   del método se traducen a rangos de PC de la VM; `move-exception`
   entrega el objeto. Si no hay handler, la excepción sigue pendiente al
   volver al stub.

4. **Blob `TKVM` v2.** Además del código, cada método lleva un pool de
   strings (UTF-16), tipos, campos, métodos y la tabla de tries. El vault
   `TKVA` pasa a versión 2 y sigue leyendo blobs v1 de fase 1.

5. **ISA ligada a la firma.** Si `signatureBinding` aporta certificados,
   la permutación de opcodes se deriva de `master || certs`. El bytecode
   cambia por app firmada. La tabla ISA viaja en el vault; el runtime no
   re-deriva la semilla.

6. **Orden de pases.** Se mantiene ADR-017: MBA y ocultación de llamadas
   corren antes; si el mismo método está marcado para virtualizar, gana
   la virtualización.

## Subconjunto fase 2

Además de la fase 1:

- `move-object`, `move-result*`, `move-exception`, `return-object`,
  `const-string` / jumbo, `const-class`, `new-instance`, `new-array`,
  `filled-new-array` (/range), `array-length`, `fill-array-data`,
  `aget*` / `aput*`, `iget*` / `iput*` / `sget*` / `sput*`,
  `invoke-virtual/super/direct/static/interface` (/range),
  `check-cast`, `instance-of`, `throw`, `monitor-enter/exit`.

## GC y referencias

Los argumentos objeto del stub son locales JNI. El host abre un frame
local dimensionado al número de registros y borra el local anterior
cuando un registro se reescribe, para no agotar la capacidad de
referencias locales en bucles. Los objetos que solo viven en registros
de la VM no son raíces ART fuera de ese frame: el frame local los
mantiene vivos hasta el retorno. No se guardan referencias globales de
instancias, solo de `jclass` cacheadas.

## Presupuesto

El stub de fase 2 empaqueta primitivos en `long[]` y referencias en
`Object[]`. Cada `iget` / `invoke` es una llamada JNI. Un método con
muchas llamadas puede ser decenas o cientos de veces más lento que DEX.
**No virtualizar hot paths.**

## Consecuencias

- ADR-017 sigue siendo la decisión base; esta ADR fija el alcance de la
  fase 2.
- Informe: `methods_virtualized`. Hacen falta el AAR y el `.so`.
- La verificación en ART real (excepciones, monitores, R8) queda para
  dispositivo; los tests de host cubren el traductor, el mock y el
  intérprete.
