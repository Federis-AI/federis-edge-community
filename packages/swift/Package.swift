// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "FederisEdge", platforms: [.iOS(.v16), .macOS(.v13)],
    products: [.library(name: "FederisEdge", targets: ["FederisEdge"]), .executable(name: "edge-example", targets: ["EdgeExample"])],
    targets: [
        .target(name: "FederisEdge", resources: [.process("PrivacyInfo.xcprivacy")]),
        .executableTarget(name: "EdgeExample", dependencies: ["FederisEdge"]),
        .target(name: "FederisEdgeTestSupport", dependencies: ["FederisEdge"], path: "Tests/FederisEdgeTests"),
        .executableTarget(name: "FederisEdgeTests", dependencies: ["FederisEdgeTestSupport"], path: "Tests/FederisEdgeTestRunner"),
        .testTarget(name: "FederisEdgeSimulatorTests", dependencies: ["FederisEdge", "FederisEdgeTestSupport"], resources: [.copy("Fixtures")])
    ]
)
