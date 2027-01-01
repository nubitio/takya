# TakyaIOS (preview)

SDK RASP de runtime para iOS 15+, fase 1 de [ADR-018](../docs/adr/ADR-018-soporte-ios.md).

**La fase 1 no incluye ofuscación de código.** No reescribe el Mach-O, no
cifra literales Swift y no aplica pases LLVM. Eso queda para la fase 3.
App Attest / DeviceCheck quedan para la fase 2.

Solo APIs públicas. `PT_DENY_ATTACH` está apagado por defecto y no es apto
para App Store.

## Construir el XCFramework

Hace falta macOS, Xcode y los targets Rust de iOS:

```bash
bash ios/scripts/build-xcframework.sh
```

El script genera `ios/Frameworks/TakyaIOSCore.xcframework` (no se versiona).
Incluye `aarch64-apple-ios`, `aarch64-apple-ios-sim` y `x86_64-apple-ios`.

## Integración SPM

En Xcode: File → Add Package Dependencies → Add Local… y elige la carpeta
`ios/` de este repositorio, **después** de construir el XCFramework.

`Package.swift` de la app:

```swift
.package(path: "../takya/ios")
```

```swift
.product(name: "TakyaIOS", package: "TakyaIOS")
```

## Ejemplo

```swift
import TakyaIOS

TakyaIntegrity.configure(
    TakyaConfig.builder()
        .policy(.reportOnly) // report_only | callback | fail_fast
        .checkJailbreak(true)
        .checkJailbreakUrlSchemes(false) // true solo si declaras LSApplicationQueriesSchemes
        .checkHooking(true)
        .checkDebugger(true)
        .denyAttach(false) // PT_DENY_ATTACH; no usar en App Store
        .checkSimulator(false) // true rompe tests en simulador
        .checkIntegrity(true)
        .expectedBundleId("com.example.app")
        .expectedTeamId("ABCDE12345")
        .checkScreenCapture(true)
        .telemetry(enabled: false, endpoint: "https://collector.example/v1/events")
        .build()
)

do {
    let result = try TakyaIntegrity.check { report in
        print(report.findings)
    }
    // result.valid, jailbreakDetected, hookingDetected, debuggerAttached,
    // simulatorDetected, integrityFailed, screenCaptureDetected, findings
} catch let error as TakyaIntegrityError {
    // fail_fast
    print(error.result.findings)
}

// Vista sensible: omite el contenido en capturas cuando UIKit lo permite.
// TakyaScreenGuard.protectView(pinView)
```

Empieza en `report_only` y mide falsos positivos. El simulador de CI relaja
el sandbox; `checkJailbreak` y `checkSimulator` pueden marcar ahí.

Telemetría: mismo pin TKT1 y el mismo colector `examples/telemetry-server`
que Android. Nada se envía si el endpoint no es HTTPS o el flag está
apagado.

## Tests

```bash
bash ios/scripts/build-xcframework.sh
cd ios
swift build --triple arm64-apple-ios15.0-simulator \
  --sdk "$(xcrun --sdk iphonesimulator --show-sdk-path)"
xcodebuild test -scheme TakyaIOS \
  -destination 'platform=iOS Simulator,name=iPhone 17'
```

Los tests de host Rust (`cargo test -p takya-ios-core`) corren en Linux.
