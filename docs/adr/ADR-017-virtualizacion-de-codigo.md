# ADR-017: Virtualización de código (`@TakyaVirtualize`)

- **Estado:** Aceptado
- **Fecha:** 2027-01-01
- **Implementación:** fase 1, opt-in. Métodos estáticos puros.

## Contexto

Takya ya cifra strings, aplana CFG y liga el vault a la firma. El bytecode
Dalvik de un método sensible sigue siendo legible con `jadx` o `baksmali`.
Los productos comerciales (DexGuard, Promon, Jscrambler) sustituyen ese
cuerpo por un intérprete de una ISA propia. ADR-015 dejó
`@TakyaVirtualize` reservado a v2.0.

Un VM mal acotado rompe el verificador de ART, cambia la semántica de
desbordamiento o división, o se cuela en hot paths y dispara el tiempo de
fotograma. Esta entrega fija el diseño y la fase 1.

## Decisión

1. **ISA propia, aleatoria por build.** El traductor baja Dalvik a un
   registro-máquina Takya (no es Dalvik). Cada `protect` deriva del master:
   permutación de opcodes, máscara XOR de registros, máscara de inmediatos
   y barajado de la tabla de handlers. Principio de Kerckhoffs: el
   algoritmo es público; la semilla no entra en el APK.

2. **Blobs cifrados.** Cada método produce un blob `TKVM`. El vault de la
   app es `TKVA` + tabla `TKIS`. Con `encryptBytecode` (por defecto) el
   cuerpo se cifra con ChaCha20 y una clave `takya-vm-key-v1` derivada del
   master. Si `signatureBinding` está activo, la clave no se guarda: se
   envuelve en `BIND` igual que ADR-011 / ADR-015 y el `.so` la recupera
   del certificado del APK.

3. **Intérprete en Rust.** `takya-vm` comparte ISA, blobs e intérprete.
   `takya-runtime-jni` lo ejecuta. El despacho comprueba límites de PC,
   registros y opcode. `JNI_OnLoad` registra `nativeVm*` en
   `TakyaNativeBridge` con `RegisterNatives`; no hay símbolos `Java_*`.

4. **Stub DEX.** El cuerpo original se sustituye por un stub verificable:
   empaqueta los argumentos primitivos en un `long[]`, llama a
   `TakyaVm.execI/J/F/D(id, args)` y devuelve el resultado. La firma Java
   del método no cambia. `div` / `rem` por cero lanzan
   `ArithmeticException` vía `ThrowNew`, igual que Dalvik.

5. **Selección.** `@TakyaVirtualize` (método o clase) o
   `codeVirtualization.methods`. Un método seleccionado fuera del
   subconjunto **no se reescribe a medias**: `onUnsupported=error`
   (defecto) aborta `protect`; `warn` lo deja intacto y lo anota en el
   informe.

## Subconjunto fase 1

- Métodos `static` con parámetros y retorno `void`, `boolean`, `byte`,
  `short`, `char`, `int`, `long`, `float`, `double`.
- `move`, constantes, aritmética/lógica/desplazamientos (incluidos
  `/2addr` y `/lit`), conversiones, `cmp-*`, `if-*`, `goto`,
  `packed-switch`, `sparse-switch`, `return`.
- Semántica Java: wrap en overflow, máscara de desplazamiento 5/6 bits,
  `MIN / -1`, `cmpl`/`cmpg` con NaN.

Fuera de fase 1: métodos de instancia, campos, arrays, strings,
`invoke-*`, asignación, `monitor`, `throw` y `try`/`catch`.

## Modelo de amenazas

Frente a un analista estático, el DEX ya no contiene el algoritmo: ve un
stub y un blob. Frente a un atacante con root y Frida, el intérprete
acaba con registros en claro; la virtualización sube el coste, no lo
impide. DexGuard / Promon / Jscrambler cubren más opcodes (objetos,
llamadas, excepciones) y a menudo un JIT o handlers ofuscados en el
`.so`. Takya fase 1 no afirma paridad: cubre el núcleo aritmético y deja
el resto al roadmap.

La huella del certificado es pública. Quien tiene el APK original puede
recuperar la clave offline. El binding encarece una re-firma, no oculta
el material a quien ya posee el artefacto legítimo.

## Presupuesto de rendimiento

El stub añade un `long[]`, una llamada JNI y el bucle del intérprete.
En host, un método aritmético corto queda en el mismo orden de magnitud
que el intérprete Dalvik de referencia de los tests (cientos de ns a
pocos µs). En ART el sobrecoste JNI domina en métodos triviales y puede
ser de decenas a cientos de veces frente a DEX nativo. **No virtualizar
hot paths** (`onDraw`, bucles de física, parsers por byte). El pase no
omite hot paths solo: la selección es opt-in y explícita.

## Roadmap

- **Fase 1 (esta entrega):** estáticos puros, intérprete, stubs, ISA
  aleatoria, blobs cifrados, binding opcional.
- **Fase 2:** campos, arrays, strings, llamadas y excepciones. Ver
  [ADR-020](ADR-020-virtualizacion-de-codigo-fase-2.md).
- **Fase 3:** JIT o handlers ofuscados, y opcodes aún fuera (`invoke-polymorphic`).

## Orden respecto a MBA y ocultación de llamadas

`protect_app` aplica MBA y ocultación de llamadas **antes** de virtualizar.
Un método seleccionado para `@TakyaVirtualize` (o `codeVirtualization.methods`)
**no** recibe MBA ni trampolines: la virtualización gana. El traductor ve el
cuerpo original. Si se aplicara call hiding primero, el cuerpo tendría
`invoke-*` y la fase 1 lo rechazaría. El informe anota el método omitido
en `warnings`.

## Consecuencias

- Nuevo crate `takya-vm`, pase en `protect_app`, vault `TakyaVmVault`.
- Informe: `methods_virtualized`. Config: `codeVirtualization`.
- El AAR y `libtakya_runtime_jni.so` son obligatorios si se virtualiza
  algún método.
