// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "PocketSignerKit",
    platforms: [
        .iOS(.v17),
        .macOS(.v15),
    ],
    products: [
        .library(
            name: "PocketSignerKit",
            targets: ["PocketSignerKit"]
        ),
    ],
    targets: [
        .target(
            name: "PocketSignerKit"
        ),
        .testTarget(
            name: "PocketSignerKitTests",
            dependencies: ["PocketSignerKit"]
        ),
    ]
)
