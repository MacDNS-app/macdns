// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import XCTest

@testable import DNSProxyExtension
@testable import MacDNSAgent

/// Swift/macOS half of the resolver admission and descriptor budget contract.
/// The Rust half (`UDP_MAX_IN_FLIGHT >= 4096`,
/// `UDP_MAX_IN_FLIGHT + TCP_MAX_CONNECTIONS * 2 + 256 <= 8192`) is pinned in
/// `macdns-resolver/src/listener.rs`.
final class ResolverAdmissionCapacityTests: XCTestCase {
    private static let resolverUDPMaxInFlightFloor = 4096
    private static let resolverDescriptorBudgetCeiling = 8192

    func testProxyPendingLimitStaysStrictlyBelowResolverUDPAdmissionFloor() {
        XCTAssertLessThan(
            ResolverSocketPool.maxPendingQueries,
            Self.resolverUDPMaxInFlightFloor
        )
    }

    func testAgentDescriptorLimitCoversResolverDescriptorBudgetCeiling() {
        XCTAssertGreaterThanOrEqual(
            Int(AgentFileDescriptorLimit.target),
            Self.resolverDescriptorBudgetCeiling,
            "the Agent also holds listeners, databases, logs and XPC"
        )
    }

    /// macOS refuses a soft descriptor limit above `OPEN_MAX`.
    func testAgentDescriptorLimitIsOneMacOSAccepts() {
        XCTAssertLessThanOrEqual(AgentFileDescriptorLimit.target, rlim_t(OPEN_MAX))
    }

    func testRaisingTheDescriptorLimitReachesTheTargetOrTheHardLimit() {
        var before = rlimit()
        XCTAssertEqual(getrlimit(RLIMIT_NOFILE, &before), 0)

        let inForce = AgentFileDescriptorLimit.raise()

        var after = rlimit()
        XCTAssertEqual(getrlimit(RLIMIT_NOFILE, &after), 0)
        XCTAssertEqual(inForce, after.rlim_cur)
        XCTAssertGreaterThanOrEqual(
            after.rlim_cur,
            min(AgentFileDescriptorLimit.target, before.rlim_max)
        )
        XCTAssertGreaterThanOrEqual(after.rlim_cur, before.rlim_cur)
    }
}
