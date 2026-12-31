# takya-play-integrity (módulo opcional)

Este directorio **no** forma parte del AAR `takya-runtime-android`. Así el
runtime base no arrastra `com.google.android.play:integrity`.

La app host que quiera Play Integrity:

1. Añade la dependencia oficial en su `build.gradle`:

```kotlin
implementation("com.google.android.play:integrity:1.4.0")
```

2. Copia `TakyaPlayIntegrity.java` a la app, o compílalo como módulo propio
   con `compileOnly` / `implementation` de Play Integrity.

3. Pide el token **después** de recibir el nonce del backend y envíalo junto
   con la cadena de Key Attestation. El backend de referencia
   (`examples/attestation-server`) decodifica el token con
   `decodeIntegrityToken`.

Play Integrity no sustituye a Key Attestation: el primero habla de integridad
de app/dispositivo según Google Play; el segundo, de la clave y del
`RootOfTrust`. Un dispositivo con keybox filtrada puede atestar; un token de
Play Integrity no demuestra que la clave viva en StrongBox.
