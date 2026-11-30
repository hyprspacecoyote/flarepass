// swift-tools-version: 6.0
import PackageDescription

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
        .target(
            name: "FlarepassShared",
            path: "Shared"
        ),
        .executableTarget(
            name: "FlarepassOracle",
            dependencies: ["FlarepassShared"],
            path: "Oracle"
        ),
        .testTarget(
            name: "FlarepassSharedTests",
            dependencies: ["FlarepassShared"],
            path: "Tests"
        ),
    ]
)
