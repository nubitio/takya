# takya-ios-core

Núcleo nativo de la fase 1 de soporte iOS ([ADR-018](../../docs/adr/ADR-018-soporte-ios.md)).
Se empaqueta como XCFramework y lo consume el paquete SPM `TakyaIOS`.

`publish = false`: no va a crates.io. Los tests de host cubren sondas
inyectables, parser Mach-O, pin TKT1, vault y telemetría canónica.

```bash
cargo test -p takya-ios-core
# En macOS, con Xcode:
bash ios/scripts/build-xcframework.sh
```

La fase 1 **no** ofusca código Swift ni reescribe el Mach-O.
