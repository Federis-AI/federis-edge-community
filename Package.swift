// swift-tools-version: 6.0
import PackageDescription

// The root manifest supports native SwiftPM/Xcode integration in the combined repository.
let package = Package(
    name: "FederisEdge", platforms: [.iOS(.v16), .macOS(.v13)],
    products: [.library(name: "FederisEdge", targets: ["FederisEdge"]), .executable(name: "edge-example", targets: ["EdgeExample"])],
    targets: [
        .target(name: "FederisEdge", path: "packages/swift/Sources/FederisEdge", resources: [.process("PrivacyInfo.xcprivacy")]),
        .executableTarget(name: "EdgeExample", dependencies: ["FederisEdge"], path: "packages/swift/Sources/EdgeExample"),
        .target(name: "FederisEdgeTestSupport", dependencies: ["FederisEdge"], path: "packages/swift/Tests/FederisEdgeTests"),
        .executableTarget(name: "FederisEdgeTests", dependencies: ["FederisEdgeTestSupport"], path: "packages/swift/Tests/FederisEdgeTestRunner"),
        .testTarget(name: "FederisEdgeSimulatorTests", dependencies: ["FederisEdge", "FederisEdgeTestSupport"], path: "packages/swift/Tests/FederisEdgeSimulatorTests", resources: [.copy("Fixtures")])
    ]
)
