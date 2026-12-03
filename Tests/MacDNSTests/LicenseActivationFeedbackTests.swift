// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import XCTest

@testable import MacDNS
@testable import Shared

final class LicenseActivationFeedbackTests: XCTestCase {
    func testInvalidKeyNamesTheKey() {
        XCTAssertEqual(LicenseActivationFeedback(outcome: .success(.invalidKey)).message, "Invalid license key")
    }

    func testMissingAgentReplyNamesTheConnection() {
        let feedback = LicenseActivationFeedback(outcome: .failure(.agentNotResponding))

        XCTAssertEqual(feedback.message, "Failed to connect to agent")
    }

    /// The agent may still finish the activation after the App stops waiting,
    /// so a timeout must not read as a rejected key.
    func testTimeoutPointsToRefreshInsteadOfReportingARejection() {
        let feedback = LicenseActivationFeedback(outcome: .failure(.timeout))

        XCTAssertEqual(
            feedback.message,
            "MacDNS did not answer in time. Press Refresh to see if the key was activated."
        )
    }

    func testAgentMessagesArePassedThrough() {
        XCTAssertEqual(
            LicenseActivationFeedback(outcome: .success(.error(message: "License has expired"))).message,
            "License has expired"
        )
    }
}
