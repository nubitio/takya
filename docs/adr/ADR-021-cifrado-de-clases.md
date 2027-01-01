# ADR-021: Cifrado de clases y packing DEX (`@TakyaEncryptClass`)

- **Estado:** Aceptado
- **Fecha:** 2027-01-01
- **Implementación:** opt-in. Apagado por defecto.

## Contexto

Takya ya cifra strings, assets y blobs de virtualización. El bytecode de una
clase sensible sigue en `classes*.dex`: `jadx`, `baksmali` o un volcado del
APK lo leen sin ejecutar la app. Los productos comerciales (DexGuard class
encryption, Verimatrix / Arxan DEX encryption) extraen clases o DEX enteros
a un payload cifrado y los restauran en runtime.

Un packing mal acotado rompe el `ClassLoader` de la app (delegación
padre-primero), el verificador de ART, multidex, los splits de un App
Bundle o las reglas de Play sobre código ejecutable. Esta entrega fija el
diseño y la fase 1.

## Decisión

1. **Selección opt-in por clase o paquete.** `@TakyaEncryptClass` (plugin,
   sobre la clase) o `classEncryption.classes` / `classEncryption.packages`
   en `takya.json` / CLI. Las clases anidadas (`Lfoo/Bar$…;`) se incluyen
   con la exterior. No se cifran clases del runtime Takya, componentes de
   framework (`Activity`, `Service`, `Application`, `ContentProvider`,
   `BroadcastReceiver`) ni clases con métodos `native` (el enlace JNI usa
   el `ClassLoader` que define la clase).

2. **Payload empaquetado, no descargado.** Las clases seleccionadas se
   extraen a un DEX autónomo, se cifran con ChaCha20 y se guardan como
   `TKC1`. En APK/AAB el blob vive en `assets/takya-classes.tkc` (AAB:
   `base/assets/…`). En un `.dex` suelto el blob queda en
   `TakyaClassVault.PAYLOAD`. El payload **viaja dentro del artefacto**;
   no hay descarga de código ejecutable. Play lo admite: es el mismo
   modelo que un asset cifrado.

3. **Stub mínimo.** Cada clase cifrada se sustituye en el DEX principal
   por un stub con el mismo nombre, el mismo super e interfaces no
   cifradas, y un `<init>` que lanza
   `IllegalStateException: Takya encrypted class`. El stub hace fallar
   alto un `Class.forName` o un `new` accidental sobre el loader de la
   app. `TakyaClassVault` guarda la clave (o `BIND`), el SHA-256 del DEX
   en claro, la lista de nombres y, si aplica, el payload.

4. **Descifrado nativo y carga en memoria.** `libtakya_runtime_jni.so`
   descifra `TKC1`, comprueba el SHA-256 y devuelve el DEX. Java lo carga
   con `InMemoryDexClassLoader` (API 26+) cuyo padre es el loader de la
   app. El loader de Takya es *child-first* solo para los nombres
   cifrados: el stub del padre no tapa la clase real.
   `TakyaClasses.load(name)` es el punto de entrada.

5. **API < 26: rechazo.** `InMemoryDexClassLoader` no existe. No se
   escribe el DEX descifrado a disco (`DexClassLoader` exige un fichero y
   empeora el modelo). `classEncryption.minSdkPolicy` vale `refuse`
   (defecto): `TakyaClasses` lanza `UnsupportedOperationException`.
   `protect` avisa. Las apps que cifran clases deben declarar
   `minSdk >= 26`.

6. **Clave por build y binding de firma.** La clave es
   `SHA-256(master || "takya-class-key-v1")`. El nonce es determinista
   dado el master, para builds reproducibles. Con
   `stringEncryption.signatureBinding` la clave no se guarda: se envuelve
   en `BIND` igual que ADR-011 / ADR-015. El `.so` recupera el digest del
   certificado (APK Signing Block) y desenvuelve. Una re-firma no
   descifra.

7. **Integridad del payload.** `TKC1` lleva el SHA-256 del DEX en claro.
   Tras descifrar, el runtime compara en tiempo constante. Un blob
   truncado o manipulado no se carga.

8. **Frontera de carga.** El resto de la app no puede nombrar la clase
   cifrada en el DEX: el resolvedor usaría el stub del padre. La frontera
   permitida es una interfaz o clase de entrada **no** cifrada, o
   `TakyaClasses.load` / reflexión a través de ese loader.
   `protect` recorre super, interfaces, anotaciones e instrucciones de
   las clases no cifradas. Una referencia directa a un tipo cifrado
   aborta (`onDirectReference=error`, defecto) o se anota
   (`warn`). `classEncryption.entryPoints` lista clases autorizadas a
   cruzar la frontera (fábricas). No se reescriben referencias a un shim
   en esta fase: el shim por reflexión rompería identidad de tipos,
   constructores y el verificador. Queda como seguimiento.

## Composición con otros pases

Orden en `protect_app`:

1. strings estáticos y cifrado de strings
2. MBA
3. ocultación de llamadas
4. aplanado, recorte de debug, integridad distribuida
5. virtualización
6. instalación del vault de strings y renombrado polimórfico del runtime
7. **cifrado de clases** (último)

El payload ve el DEX ya reescrito: strings cifrados, stubs de VM,
trampolines. El vault de strings, `TakyaVm` y `TakyaIntegrity` permanecen
en el DEX principal; las clases cifradas los alcanzan por el loader
padre. Una clase marcada para cifrar **sí** puede tener métodos
virtualizados, aplanados o con MBA: esos pases corren antes y el
resultado viaja dentro del payload.

Conflictos:

- No cifrar `Takya*` ni clases que el framework instancia por nombre.
- Call hiding y cifrado de clases no se pisan: los trampolines quedan en
  el DEX principal o dentro del payload según la clase que los contiene.
- El renombrado polimórfico del vault de strings ocurre **antes** de
  extraer, así el payload llama a los nombres sintéticos correctos.

## Compatibilidad

- **R8 mapping.** La selección por lista usa nombres originales si se
  pasa `--mapping`. Las anotaciones se leen del DEX ya ofuscado. El
  informe registra descriptores post-R8.
- **Multidex.** Las clases seleccionadas de todos los `classes*.dex` se
  fusionan en un único DEX de payload (API 26 solo acepta un
  `ByteBuffer`). Las referencias a clases no cifradas quedan como
  type ids; el loader padre las resuelve.
- **App Bundles y splits.** El asset va en el módulo base
  (`base/assets/takya-classes.tkc`). Los splits de idioma o densidad no
  llevan DEX. Un feature module con clases cifradas debe incluir el
  runtime y el asset en ese módulo; esta fase cifra el conjunto de DEX
  que `protect` ve en el archivo, pensado para el módulo base.
- **Play.** El payload está empaquetado. No hay `DexClassLoader` sobre
  un fichero descargado ni escritura de código ejecutable fuera del
  APK. Sigue aplicando la política de Play sobre el contenido de la
  app, no una excepción de “carga dinámica”.
- **ART / dex2oat.** Un DEX cargado con `InMemoryDexClassLoader` **no**
  entra en la imagen AOT/`oat` del APK. ART lo interpreta o lo compila
  con JIT tras el calentamiento. El primer uso paga descifrado +
  verificación + carga. No cifrar hot paths de arranque ni clases de
  UI por frame. El DEX principal sí se puede AOT como siempre.

## Modelo de amenazas

Frente a un analista estático, `jadx` ve stubs y un blob `TKC1`. Frente
a root + Frida, el DEX descifrado vive en memoria: un volcado del
proceso o un hook de `InMemoryDexClassLoader` recupera las clases. Esto
**sube el listón del análisis estático**; no impide el análisis
dinámico. La huella del certificado es pública: el binding encarece la
re-firma, no oculta la clave a quien ya tiene el APK original.

## Consecuencias

- Pase final en `protect_app`, vault `TakyaClassVault`, runtime
  `TakyaClasses` / `TakyaEncryptClass`.
- Informe: `classes_encrypted`. Config: `classEncryption`.
- El AAR y `libtakya_runtime_jni.so` son obligatorios si se cifra
  alguna clase.
- Seguimiento: shim de referencias, cifrado por feature module, y
  limpieza del buffer descifrado tras la carga (ART puede retener el
  DEX mapeado).
