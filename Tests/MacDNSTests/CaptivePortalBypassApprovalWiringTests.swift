// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import ObjectiveC
import Shared
import XCTest

/// Swift-side XPC and persistence-model guards for captive-portal full-bypass
/// approval. Rust orchestration and wall-clock approval guards live in
/// `macdns-agent/src/captive_orch.rs` and `macdns-agent/tests/captive_orch_tests.rs`.
final class CaptivePortalBypassApprovalWiringTests: XCTestCase {
    func testXPCInterfaceExposesTheApprovalEntrypoint() throws {
        let description = protocol_getMethodDescription(
            MacDNSXPCProtocol.self,
            NSSelectorFromString("approveCaptivePortalBypassWithReply:"),
            true,
            true
        )

        XCTAssertNotNil(
            description.name,
            "MacDNSXPCProtocol must expose approveCaptivePortalBypass; the approval has no other writer"
        )
    }

    /// An agent that predates the method makes NSXPC fail the message instead of
    /// answering it. The error handler must report a refusal, never an approval.
    func testAppApprovalCallFailsClosedWithoutAnAgentThatImplementsIt() throws {
        let body = try methodBody(
            of: "func approveCaptivePortalBypass",
            in: "Sources/MacDNS/Services/XPCClient.swift"
        )

        XCTAssertTrue(
            body.contains("getProxy { _ in completion(false) }"),
            "an unreachable or older agent must resolve the approval as refused"
        )
    }

    /// Runtime state only: a `Codable` approval could be written into
    /// `state.json`, which would outlive both the window and the network.
    func testTheApprovalCannotBeEncodedIntoPersistedState() {
        XCTAssertFalse(
            CaptivePortalFullBypassApproval.self is any Codable.Type,
            "the approval must stay memory-only"
        )
    }

    // MARK: - Source inspection

    private func methodBody(
        of declaration: String,
        in relativePath: String
    ) throws -> String {
        let contents = try source(relativePath)
        let start = try XCTUnwrap(
            contents.range(of: declaration),
            "\(declaration) not found in \(relativePath)"
        )
        let remainder = contents[start.upperBound...]
        guard let end = remainder.range(of: "\n    }") else { return String(remainder) }
        return String(remainder[..<end.lowerBound])
    }

    private func source(
        _ relativePath: String,
        from filePath: String = #filePath
    ) throws -> String {
        var directory = URL(fileURLWithPath: filePath).deletingLastPathComponent()
        while directory.path != "/" {
            let candidate = directory.appendingPathComponent(relativePath)
            if FileManager.default.fileExists(atPath: candidate.path) {
                return try String(contentsOf: candidate, encoding: .utf8)
            }
            directory = directory.deletingLastPathComponent()
        }
        throw XCTSkip("\(relativePath) not found above the test source path")
    }
}
