// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import ObjectiveC
import Shared
import XCTest

@testable import MacDNSAgent

/// Swift XPC boundary checks for lookup history.
/// Normalization and save rules live in `macdns-config` and `macdns-agent`.
final class AgentQueryHistoryConfigTests: XCTestCase {
    func testXPCInterfaceReadsAndClearsHistoryInsteadOfTheOldCounters() {
        let expected: [(String, Bool)] = [
            ("queryHistoryWithRequest:withReply:", true),
            ("clearQueryHistoryWithReply:", true),
            ("getBlocklistStatsWithReply:", false),
            ("clearBlocklistStatsWithReply:", false),
        ]
        for (selector, present) in expected {
            let description = protocol_getMethodDescription(
                MacDNSXPCProtocol.self,
                NSSelectorFromString(selector),
                true,
                true
            )
            XCTAssertEqual(description.name != nil, present, selector)
        }
    }

    /// The Agent's XPC handler refuses the request before it reaches the
    /// engine, so the App learns it sent a bad request instead of retrying.
    func testRequestThatIsNotAPlainUTF8StringIsACallerError() throws {
        guard case .success = CoreDylib.shared.ensureLoaded() else {
            throw XCTSkip("debug libmacdns_resolver.dylib not loadable; run 'make test-swift'")
        }
        let agent = MacDNSAgent(
            environment: AgentTestEnvironment.isolated(
                stateRoot: try makeHermeticTempDir(),
                resolverPort: try AgentTestEnvironment.allocateFreeLoopbackPort()
            )
        )
        for request in [Data([0xFF, 0xFE]), Data(#"{"kind":"status"}\#0{"#.utf8)] {
            let replied = expectation(description: "queryHistory replied")
            var reply: Data?
            agent.queryHistory(request: request) {
                reply = $0
                replied.fulfill()
            }
            wait(for: [replied], timeout: 10)

            let response = try JSONDecoder().decode(
                QueryHistoryResponse<QueryHistoryStatus>.self,
                from: try XCTUnwrap(reply)
            )
            guard case .error = response else {
                return XCTFail("expected a caller error, got \(response)")
            }
        }
    }
}
