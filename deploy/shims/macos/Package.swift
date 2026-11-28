// swift-tools-version:5.9
//
// The platform-neutral core of the Endpoint Security extension: the DSVR
// codec, the deadline arithmetic, the volume classifier and the response
// table. `swift test` here runs its tests on any machine with a Swift
// toolchain -- they need no Endpoint Security, no entitlement and no
// signing.
//
// NEVER BUILT. No Swift toolchain was available where this was written.
//
// The extension and host app themselves are built from project.yml (XcodeGen)
// because a system extension is an app-embedded bundle SwiftPM cannot
// produce. They compile Sources/DSSOneShimCore directly into the extension.

import PackageDescription

let package = Package(
    name: "DSSOneShimCore",
    platforms: [.macOS(.v13)],
    products: [
        .library(name: "DSSOneShimCore", targets: ["DSSOneShimCore"]),
    ],
    targets: [
        .target(name: "DSSOneShimCore", path: "Sources/DSSOneShimCore"),
        .testTarget(
            name: "DSSOneShimCoreTests",
            dependencies: ["DSSOneShimCore"],
            path: "Tests/DSSOneShimCoreTests"
        ),
    ]
)
