// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "StadeCore",
    platforms: [.iOS(.v16), .macOS(.v13)],
    products: [.library(name: "StadeCore", targets: ["StadeCore"])],
    targets: [
        .binaryTarget(name: "StadeCoreFFI", path: "StadeCoreFFI.xcframework"),
        .target(name: "StadeCore", dependencies: ["StadeCoreFFI"]),
        .testTarget(name: "StadeCoreTests", dependencies: ["StadeCore"])
    ]
)
