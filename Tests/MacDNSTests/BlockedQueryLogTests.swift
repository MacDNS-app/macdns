// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import XCTest

@testable import MacDNSAgent

private final class RecordingBlockedLogger: BlockedLineLogging {
    enum Entry: Equatable {
        case info(String)
        case dnsBlocked(domain: String, rule: String, category: String)
    }

    private(set) var entries: [Entry] = []

    func info(_ message: String) {
        entries.append(.info(message))
    }

    func dnsBlocked(domain: String, rule: String, category: String) {
        entries.append(.dnsBlocked(domain: domain, rule: rule, category: category))
    }
}

/// Swift-side formatting check for `ResolverModule.writeBlockedLine`.
/// Sampler budgeting and 120-query UDP flood tests live in
/// `macdns-resolver/src/{blocklist,resolver_agent_e2e_tests}.rs`.
final class BlockedQueryLogTests: XCTestCase {
    func testSuppressionIsLoggedAtInfoWithItsExactTextBeforeTheBlockedLine() {
        let logger = RecordingBlockedLogger()

        ResolverModule.writeBlockedLine(
            domain: "a.example",
            rule: "example",
            category: "ads_tracking",
            suppressedBefore: 0,
            to: logger
        )
        ResolverModule.writeBlockedLine(
            domain: "f.example",
            rule: "f.example",
            category: "malware_security",
            suppressedBefore: 3,
            to: logger
        )

        XCTAssertEqual(
            logger.entries,
            [
                .dnsBlocked(domain: "a.example", rule: "example", category: "ads_tracking"),
                .info("blocked telemetry: 3 BLOCKED line(s) suppressed by the log budget"),
                .dnsBlocked(domain: "f.example", rule: "f.example", category: "malware_security"),
            ]
        )
    }
}
