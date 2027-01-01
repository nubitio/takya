# ADR-016: Ofuscación aritmética MBA y ocultación de llamadas

- **Estado:** Aceptado
- **Fecha:** 2027-01-01
- **Implementación:** opt-in. `arithmeticObfuscation` y `callHiding` apagados por defecto.

## Contexto

ADR-015 cerró el binding nativo, los probes distribuidos y el cifrado de
assets, y dejó explícitos dos pases: reescritura MBA / constantes opacas y
ocultación de llamadas. Ambos tocan el DEX ya optimizado por R8 y tienen
que conservar la semántica exacta de Dalvik y la verificación de ART.
`@TakyaVirtualize` sigue reservado a v2.0.

## Decisión

1. **`@TakyaObfuscateArithmetic` / `arithmeticObfuscation`.** En los
   métodos anotados o listados se reescriben constantes `int`/`long` y
   operaciones wrapping (`add`, `sub`, `xor`, y en intensidad `medium`/`high`
   también `and`/`or`/`neg`/`not`) con identidades MBA. Las constantes
   pasan a formas opacas (`(c ⊕ k) ⊕ k`, `(c + k) - k`, …) derivadas de la
   semilla del build. La intensidad `high` envuelve algunas reescrituras
   con un predicado opaco siempre falso hacia código muerto tipado.
   División, resto, coma flotante y conversiones no se tocan. Los
   desplazamientos literales conservan los 5 bits bajos que Dalvik usa
   como máscara.

2. **`@TakyaHideCalls` / `callHiding`.** Los `invoke-*` cuyo destino
   coincide con `callHiding.targets` se sustituyen por `invoke-static` a
   un trampolín generado (`TakyaCallTrampoline.tN`). El trampolín llama a
   `TakyaCalls.invoke`, que descifra clase, nombre y prototipo con el
   vault de strings, cachea `Method` / `Constructor` y, desde API 26,
   también el `MethodHandle`. Se cubren estáticos, virtuales, interfaces
   y constructores con `new-instance` adyacente. `InvocationTargetException`
   se desenvuelve. Hacen falta reglas `-keep` del runtime y del trampolín.

3. **Kerckhoffs y opt-in.** Semilla por build, identidades y claves
   opacas cambian entre protects. El algoritmo es público. Sin anotación
   ni lista, el DEX no cambia.

## Modelo de amenazas

- **Qué mitiga:** lectura trivial de constantes y de `invoke` hacia APIs
  sensibles; correlación estática ingenua entre builds.
- **Qué no mitiga:** un atacante con el APK puede ejecutar el trampolín
  o instrumentar `TakyaCalls`. MBA no es cifrado. Root + Frida ve los
  nombres ya descifrados. No sustituye R8 ni Play Integrity.

## Compatibilidad

- Se omiten constructores, `<clinit>`, el paquete `io.nubit.takya.runtime`
  y frames cerca de 255 registros.
- `replace_instructions` reescribe saltos, `try`/`catch` y debug.
- `invoke-super`, `invoke-polymorphic`, `invoke-custom` y constructores
  cuyo `new-instance` no es adyacente se dejan intactos y se avisan.
- El vault tiene que estar en el APK: los trampolines llaman a
  `TakyaStrings.d`.
- API mínima del AAR: 21. `MethodHandle` solo en API 26+.

## Consecuencias

- El informe gana `methods_arithmetic_obfuscated` y `calls_hidden`.
- El plugin Gradle expone `arithmeticObfuscation { }` y `callHiding { }`.
- Seguimiento: `@TakyaVirtualize` permanece reservado.
