import FederisEdgeTestSupport

if CommandLine.arguments.contains("--emit-swift-audit-fixture") { try await TestRunner.emitAuditFixture() }
else {
    precondition(CommandLine.arguments.count == 2, "Pass the shared governance fixture path")
    try await TestRunner.runGovernance()
    try await TestRunner.runSigned(fixturePath: CommandLine.arguments[1])
    try await TestRunner.runShared(fixturePath: CommandLine.arguments[1])
}
