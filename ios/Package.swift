// swift-tools-version: 6.0
import PackageDescription

// Vault logic is flarepass-core (Rust) linked through UniFFI. Run ./build-core.sh first:
// it produces CoreFFI/FlarepassCoreFFI.xcframework and the generated Swift in CoreFFI/Swift.
let package = Package(
    name: "FlarepassShared",
    platforms: [
        .iOS(.v18),
        .macOS(.v15),
    ],
    products: [
        .library(name: "FlarepassShared", targets: ["FlarepassShared"]),
    ],
    targets: [
        .binaryTarget(name: "flarepass_ffiFFI", path: "CoreFFI/FlarepassCoreFFI.xcframework"),
        .target(name: "FlarepassFFI", dependencies: ["flarepass_ffiFFI"], path: "CoreFFI/Swift"),
        .target(name: "FlarepassShared", dependencies: ["FlarepassFFI"], path: "Shared"),
        .executableTarget(name: "FlarepassOracle", dependencies: ["FlarepassShared"], path: "Oracle"),
        .testTarget(
            name: "FlarepassSharedTests",
            dependencies: ["FlarepassShared"],
            path: "Tests"
        ),
    ]
)
