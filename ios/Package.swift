// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "TakyaIOS",
    platforms: [
        .iOS(.v15)
    ],
    products: [
        .library(name: "TakyaIOS", targets: ["TakyaIOS"])
    ],
    targets: [
        .binaryTarget(
            name: "TakyaIOSCore",
            path: "Frameworks/TakyaIOSCore.xcframework"
        ),
        .target(
            name: "TakyaIOS",
            dependencies: ["TakyaIOSCore"],
            linkerSettings: [
                .linkedFramework("UIKit"),
                .linkedFramework("Foundation"),
                .linkedFramework("Security"),
                .linkedFramework("CryptoKit"),
                .linkedFramework("DeviceCheck")
            ]
        ),
        .testTarget(
            name: "TakyaIOSTests",
            dependencies: ["TakyaIOS"]
        )
    ]
)
