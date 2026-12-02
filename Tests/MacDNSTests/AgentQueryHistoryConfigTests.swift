// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import ObjectiveC
import Shared
import XCTest

@testable import MacDNSAgent

/// Swift XPC and FFI C-string boundary checks for lookup history.
/// Normalization and save rules live in `macdns-config` and `macdns-agent`.
final class AgentQueryHistoryConfigTests: XCTestCase {
    func testClearWithoutAConfiguredStoreFails() {
        XCTAssertFalse(ResolverModule.shared.clearHistory())
    }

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

    func testRequestThatIsNotAPlainUTF8StringIsACallerError() throws {
        for request in [Data([0xFF, 0xFE]), Data(#"{"kind":"status"}\#0{"#.utf8)] {
            let response = try JSONDecoder().decode(
                QueryHistoryResponse<QueryHistoryStatus>.self,
                from: ResolverModule.shared.queryHistory(request)
            )

            guard case .error = response else {
                return XCTFail("expected a caller error, got \(response)")
            }
        }
    }
}
