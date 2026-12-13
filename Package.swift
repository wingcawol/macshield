// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "MacShield",
    defaultLocalization: "ko",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .library(name: "MacShieldCore", targets: ["MacShieldCore"]),
        .executable(name: "MacShield", targets: ["MacShield"])
    ],
    targets: [
        .target(
            name: "MacShieldCore",
            path: "Sources/MacShieldCore",
            swiftSettings: [
                .swiftLanguageMode(.v5)
            ]
        ),
        .executableTarget(
            name: "MacShield",
            dependencies: ["MacShieldCore"],
            path: "Sources/MacShield",
            swiftSettings: [
                .swiftLanguageMode(.v5)
            ]
        ),
        .executableTarget(
            name: "MacShieldBench",
            dependencies: ["MacShieldCore"],
            path: "Sources/MacShieldBench",
            swiftSettings: [
                .swiftLanguageMode(.v5)
            ]
        ),
        .testTarget(
            name: "MacShieldTests",
            dependencies: ["MacShieldCore"],
            path: "Tests/MacShieldTests",
            swiftSettings: [
                .swiftLanguageMode(.v5)
            ]
        )
    ]
)
