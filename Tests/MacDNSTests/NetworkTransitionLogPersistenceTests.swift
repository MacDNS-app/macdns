// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import XCTest

/// The unified log does not persist `.info`, so a network transition logged at
/// that level is gone by the time anyone runs `log show`. These lines are the
/// only record of which DNS path the agent chose, so they must emit at `.notice`
/// (`emit_notice` -> level 5 -> `AgentLogger.shared.notice`).
final class NetworkTransitionLogPersistenceTests: XCTestCase {
    private static let captiveOrchPath = "rust-resolver/crates/macdns-agent/src/captive_orch.rs"
    private static let agentFFIPath = "rust-resolver/crates/macdns-resolver/src/agent_ffi.rs"

    func testDetectorOutcomeTransitionsPersist() throws {
        let captiveOrch = try source(Self.captiveOrchPath)
        let agentFFI = try source(Self.agentFFIPath)

        XCTAssertTrue(captiveOrch.contains("\"Captive connectivity transition http="))
        XCTAssertTrue(captiveOrch.contains("\"Captive portal detected, polling every"))

        XCTAssertTrue(agentFFI.contains("format_detector_transition_notice("))
        XCTAssertTrue(agentFFI.contains("format_detector_polling_notice("))
        XCTAssertTrue(agentFFI.contains("crate::log_hooks::emit_notice(\"macdns_captive\", &notice)"))
        XCTAssertTrue(
            agentFFI.contains("crate::log_hooks::emit_notice(\"macdns_captive\", &poll_notice)")
        )
    }

    func testDetectorTransitionRecordsNetworkDNSEvidence() throws {
        let captiveOrch = try source(Self.captiveOrchPath)
        let line = try XCTUnwrap(
            captiveOrch.components(separatedBy: "\n").first {
                $0.contains("Captive connectivity transition http=")
            }
        )

        XCTAssertTrue(line.contains("network-dns={network_dns}"))
    }

    func testAgentForwardingAndBypassTransitionsPersist() throws {
        let captiveOrch = try source(Self.captiveOrchPath)

        for message in [
            "Network status changed: connected=",
            "Forwarding mode disabled due to network change",
            "Network compatibility mode enabled with DHCP DNS",
            "Portal cleared; restored scoped network compatibility forwarding",
            "Direct DoH health restored; network compatibility forwarding disabled",
            "Captive portal bypass enabled",
            "Captive portal bypass disabled - DNS back to local backend",
            "Captive-portal bypass approval dropped",
            "Captive-portal full bypass approved by the user",
        ] {
            XCTAssertTrue(
                isEmittedAsNotice(message, in: captiveOrch),
                "expected emit_notice for transition message: \(message)"
            )
        }
    }

    /// Confirms the closest logging call before `message` is `emit_notice(`.
    private func isEmittedAsNotice(_ message: String, in contents: String) -> Bool {
        guard let literal = contents.range(of: "\"\(message)") else {
            return false
        }
        let searchStart =
            contents.index(literal.lowerBound, offsetBy: -240, limitedBy: contents.startIndex)
            ?? contents.startIndex
        let prefix = contents[searchStart..<literal.lowerBound]
        guard let call = prefix.range(of: "emit_notice(", options: .backwards) else {
            return false
        }
        let between = prefix[call.upperBound...]
        return !between.contains(";")
    }

    private var repositoryRoot: URL {
        var url = URL(fileURLWithPath: #filePath)
        for _ in 0..<3 {
            url.deleteLastPathComponent()
        }
        return url
    }

    private func source(_ relativePath: String) throws -> String {
        try String(
            contentsOf: repositoryRoot.appendingPathComponent(relativePath),
            encoding: .utf8
        )
    }
}
