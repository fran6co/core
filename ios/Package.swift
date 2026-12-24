// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "TunnetKit",
    platforms: [
        .iOS(.v16),
    ],
    products: [
        .library(
            name: "TunnetKit",
            targets: ["TunnetKit"]
        ),
    ],
    targets: [
        .binaryTarget(
            name: "TunnetMobileFFI",
            path: "TunnetMobileFFI.xcframework"
        ),
        .target(
            name: "TunnetKit",
            dependencies: ["TunnetMobileFFI"],
            linkerSettings: [
                .linkedFramework("NetworkExtension"),
                .linkedFramework("Security"),
                .linkedFramework("SystemConfiguration"),
                .linkedFramework("CoreFoundation"),
                .linkedLibrary("resolv"),
            ]
        ),
        .testTarget(
            name: "TunnetKitTests",
            dependencies: ["TunnetKit"]
        ),
    ]
)
