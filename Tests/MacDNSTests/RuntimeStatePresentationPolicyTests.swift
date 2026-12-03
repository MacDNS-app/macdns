// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import XCTest

@testable import MacDNS
@testable import Shared

/// What the App passes to the core after reading, or failing to read, the
/// Agent's runtime snapshot. The core's reading of it is replayed in
/// `AgentOpContractTests`.
final class RuntimeStatePresentationPolicyTests: XCTestCase {
    private func runtimeState(
        forwarding: Bool = false,
        proxyInterceptionState: String? = "intercepting",
        proxyInterceptionReason: String? = nil
    ) -> AgentRuntimeState {
        AgentRuntimeState(
            servicesRunning: true,
            captivePortalDetected: false,
            forwarding: forwarding,
            proxyInterceptionState: proxyInterceptionState,
            proxyInterceptionReason: proxyInterceptionReason
        )
    }

    /// The snapshot reaches the core as reported, a value from a newer
    /// extension included, so only the core decides what it means.
    func testSnapshotIsPassedAsReported() {
        let presentation = RuntimeStatePresentationPolicy.presentation(
            for: runtimeState(
                forwarding: true,
                proxyInterceptionState: "bypass",
                proxyInterceptionReason: "fromANewerExtension"
            )
        )

        XCTAssertEqual(
            presentation.provider,
            ProtectionStatusInput.ProviderReport(
                interceptionState: "bypass", interceptionReason: "fromANewerExtension", forwarding: true)
        )
        XCTAssertNil(presentation.resolverModeOverride)
    }

    /// AGENTS.md: unknown is never guessed as intercepting. A snapshot the App
    /// could not read passes no interception state and no forwarding.
    func testXPCFailureInvalidatesPreviouslyInterceptingState() {
        let unreadable = RuntimeStatePresentationPolicy.unavailable

        XCTAssertNil(unreadable.provider.interceptionState)
        XCTAssertNil(unreadable.provider.interceptionReason)
        XCTAssertFalse(unreadable.provider.forwarding)
        XCTAssertNil(unreadable.resolverModeOverride)
    }

    func testExhaustedTransitionIsPresentedAsUnknown() {
        let presentation = RuntimeStatePresentationPolicy.transitioning

        XCTAssertEqual(presentation.provider, .unreadable)
        XCTAssertEqual(presentation.resolverModeOverride, "Starting or stopping")
    }

    func testCaptiveBypassNamesTheSignInPause() {
        let presentation = RuntimeStatePresentationPolicy.captiveBypass

        XCTAssertEqual(presentation.provider, .unreadable)
        XCTAssertEqual(presentation.resolverModeOverride, "Paused for Wi-Fi sign-in")
    }
}
