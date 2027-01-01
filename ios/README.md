# TakyaIOS (preview)

SDK RASP de runtime para iOS 15+, fase 1 de [ADR-018](../docs/adr/ADR-018-soporte-ios.md),
más App Attest / DeviceCheck de la fase 2 ([ADR-019](../docs/adr/ADR-019-app-attest-en-ios.md)).

**La fase 1 no incluye ofuscación de código.** No reescribe el Mach-O, no
cifra literales Swift y no aplica pases LLVM. Eso queda para la fase 3.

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

## App Attest (fase 2)

El veredicto es del backend. El cliente solo obtiene objetos:

```swift
import TakyaIOS

let transport = TakyaAppAttestHTTPTransport(baseURL: URL(string: "https://attest.example")!)
if TakyaAppAttest.isSupported {
    _ = try await TakyaAppAttest.attestIfNeeded(transport: transport)
    let assertion = try await TakyaAppAttest.assertion(
        for: requestBody,
        transport: transport
    )
    // enviar assertion.assertion / clientData; el servidor verifica
} else {
    // simulador o dispositivo antiguo: DeviceCheck si está disponible
    _ = try await TakyaAppAttest.attestIfNeeded(transport: transport)
}
```

`TakyaAppAttest.prepare` / `attestIfNeeded` guardan el `keyId` en el
Keychain. El transporte es enchufable (`TakyaAppAttestTransport`).

Hace falta el entitlement
`com.apple.developer.devicecheck.appattest-environment`
(`development` o `production`). Un build de desarrollo produce
`aaguid = appattestdevelop`; App Store usa `appattest` + ceros.

**La verificación real requiere un dispositivo físico.** El simulador
expone `isSupported == false`. Los tests de CI comprueban ese camino
unsupported y no fingen una atestación de Apple.

Servidor de referencia: `POST /v1/ios/challenge`, `/v1/ios/attest`,
`/v1/ios/assert`, `/v1/ios/devicecheck`. Variables:
`TAKYA_IOS_TEAM_ID`, `TAKYA_IOS_BUNDLE_ID`, `TAKYA_IOS_APP_ATTEST_ENV`.
