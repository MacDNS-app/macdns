// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import XCTest

@testable import MacDNS

/// Swift retry cadence, budget, reset and lifecycle guards of
/// `RuntimeStateRefreshRetryPolicy`. The `needs_refresh` decision lives in
/// `macdns-agent` (`runtime_state_needs_refresh`) and is pinned by
/// `AgentOpContractTests`.
final class RuntimeStateRefreshRetryPolicyTests: XCTestCase {
    func testProbeRecoveryAfterThirtySixSecondsIsObservedWithoutAnotherWake() {
        var retry = RuntimeStateRefreshRetryPolicy()
        var elapsed: UInt64 = 0
        var refreshes = 0
        var state = runtimeState(providerState: "bypass", reason: "probeFailed")

        while let delay = nextDelay(&retry, state: state) {
            elapsed += delay
            refreshes += 1
            state =
                elapsed >= 36_000_000_000
                ? runtimeState(providerState: "intercepting")
                : runtimeState(providerState: "bypass", reason: "probeFailed")
        }

        XCTAssertEqual(refreshes, 6)
        XCTAssertEqual(elapsed, 47_000_000_000)
        XCTAssertEqual(
            RuntimeStatePresentationPolicy.presentation(for: state).provider.interceptionState,
            "intercepting"
        )
    }

    func testUnreadableRuntimeExhaustsItsBudgetInsteadOfPollingForever() {
        var retry = RuntimeStateRefreshRetryPolicy()
        var delays: [UInt64] = []

        for _ in 0..<20 {
            guard let delay = nextDelay(&retry, state: nil) else { break }
            delays.append(delay)
        }

        XCTAssertEqual(
            delays,
            [
                1_000_000_000, 2_000_000_000, 4_000_000_000,
                8_000_000_000, 16_000_000_000, 16_000_000_000,
            ]
        )
        XCTAssertNil(nextDelay(&retry, state: nil))
    }

    func testPersistentTransitionCannotRenewTheRetryBudget() {
        var retry = RuntimeStateRefreshRetryPolicy()
        let state = runtimeState(providerState: nil, running: false, transitioning: true)
        var refreshes = 0

        for _ in 0..<20 {
            guard nextDelay(&retry, state: state) != nil else { break }
            refreshes += 1
        }

        XCTAssertEqual(refreshes, 6)
        XCTAssertNil(nextDelay(&retry, state: state))
    }

    func testStopUpdateAndStaleGenerationPreventRetriesWithoutSpendingBudget() {
        var retry = RuntimeStateRefreshRetryPolicy()

        XCTAssertNil(nextDelay(&retry, state: nil, desired: false))
        XCTAssertNil(nextDelay(&retry, state: nil, stopping: true))
        XCTAssertNil(nextDelay(&retry, state: nil, updating: true))
        XCTAssertNil(nextDelay(&retry, state: nil, current: false))
        XCTAssertEqual(nextDelay(&retry, state: nil), 1_000_000_000)
    }

    func testFreshForegroundRequestCanRetryAfterAnExhaustedCycle() {
        var retry = RuntimeStateRefreshRetryPolicy()
        for _ in 0..<6 {
            XCTAssertNotNil(nextDelay(&retry, state: nil))
        }
        XCTAssertNil(nextDelay(&retry, state: nil))

        retry.reset()

        XCTAssertEqual(nextDelay(&retry, state: nil), 1_000_000_000)
    }

    private func nextDelay(
        _ retry: inout RuntimeStateRefreshRetryPolicy,
        state: AgentRuntimeState?,
        desired: Bool = true,
        stopping: Bool = false,
        updating: Bool = false,
        current: Bool = true
    ) -> UInt64? {
        retry.nextDelay(
            for: state,
            runtimeDNSDesired: desired,
            isStoppingDNS: stopping,
            softwareUpdateSuspended: updating,
            generationsAreCurrent: current
        )
    }

    private func runtimeState(
        providerState: String?,
        reason: String? = nil,
        running: Bool = true,
        captive: Bool = false,
        transitioning: Bool = false
    ) -> AgentRuntimeState {
        AgentRuntimeState(
            servicesRunning: running,
            captivePortalDetected: captive,
            forwarding: false,
            lifecycleGeneration: 1,
            transitionInProgress: transitioning,
            proxyInterceptionState: providerState,
            proxyInterceptionReason: reason,
            proxyProviderVersion: "1.0.0",
            proxyControlUnreachable: false
        )
    }
}
