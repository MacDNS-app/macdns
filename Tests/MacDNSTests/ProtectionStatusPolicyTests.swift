// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Shared
import XCTest

/// The words and icons the App shows for each status the core decides. The
/// decisions themselves are replayed in `AgentOpContractTests`.
final class ProtectionStatusPolicyTests: XCTestCase {
    private func status(
        _ status: ProtectionStatus.Status,
        bypassReason: ProtectionStatus.BypassReason? = nil,
        protectionActive: Bool = false,
        resolverMode: ProtectionStatus.ResolverMode = .unknown
    ) -> ProtectionStatus {
        ProtectionStatus(
            status: status,
            bypassReason: bypassReason,
            protectionActive: protectionActive,
            tone: .inactive,
            resolverMode: resolverMode,
            healthInterception: .unknown,
            healthSystemExtension: .inactive,
            healthResolverMode: .reported
        )
    }

    func testEnabledProxyInBypassReadsPausedAndInactive() {
        let bypassing = status(.providerBypass, bypassReason: .resolverNotReady, resolverMode: .paused)

        XCTAssertEqual(ProtectionStatusPolicy.statusMessage(for: bypassing), "Paused: getting ready")
        XCTAssertEqual(ProtectionStatusPolicy.headline(for: bypassing), "Protection Inactive")
        XCTAssertEqual(ProtectionStatusPolicy.iconName(for: bypassing), "StatusOff")
        XCTAssertEqual(ProtectionStatusPolicy.resolverMode(for: bypassing), "Paused: getting ready")
    }

    func testUnknownProviderReadsUnknownAndInactive() {
        let unknown = status(.providerUnknown)

        XCTAssertEqual(ProtectionStatusPolicy.statusMessage(for: unknown), "Protection state unknown")
        XCTAssertEqual(ProtectionStatusPolicy.headline(for: unknown), "Protection Inactive")
        XCTAssertEqual(ProtectionStatusPolicy.resolverMode(for: unknown), "Protection state unknown")
    }

    func testDegradedForwardingReadsLimitedProtection() {
        let forwarding = status(.degradedForwarding, protectionActive: true, resolverMode: .forwarding)

        XCTAssertEqual(ProtectionStatusPolicy.statusMessage(for: forwarding), "Using this network's DNS, unencrypted")
        XCTAssertEqual(ProtectionStatusPolicy.headline(for: forwarding), "Limited Protection")
        XCTAssertEqual(ProtectionStatusPolicy.iconName(for: forwarding), "StatusOn")
        XCTAssertEqual(ProtectionStatusPolicy.resolverMode(for: forwarding), "This network's DNS")
    }

    func testOnlyTheActiveStatusReadsActive() {
        let active = status(.active, protectionActive: true, resolverMode: .encrypted)
        XCTAssertEqual(ProtectionStatusPolicy.statusMessage(for: active), "Active")
        XCTAssertEqual(ProtectionStatusPolicy.headline(for: active), "Protection Active")
        XCTAssertEqual(ProtectionStatusPolicy.iconName(for: active), "StatusOn")
        XCTAssertEqual(ProtectionStatusPolicy.resolverMode(for: active), "Encrypted")

        let others: [(ProtectionStatus.Status, String)] = [
            (.ready, "Ready"),
            (.starting, "Starting..."),
            (.dnsProxyInactive, "MacDNS isn't receiving lookups"),
            (.captiveBypass, "Paused for Wi-Fi sign-in"),
            (.providerBypass, "Paused: unknown reason"),
            (.providerUnknown, "Protection state unknown"),
        ]
        for (value, message) in others {
            let inactive = status(value)
            XCTAssertEqual(ProtectionStatusPolicy.statusMessage(for: inactive), message, "\(value)")
            XCTAssertEqual(ProtectionStatusPolicy.headline(for: inactive), "Protection Inactive", "\(value)")
            XCTAssertEqual(ProtectionStatusPolicy.iconName(for: inactive), "StatusOff", "\(value)")
        }
    }

    func testPauseReasonsReadAsPlainWords() {
        XCTAssertEqual(
            ProtectionStatus.BypassReason.allCases.map { ProtectionStatusPolicy.pausedMessage($0) },
            [
                "Paused: starting", "Paused: MacDNS service not running", "Paused: connecting to MacDNS",
                "Paused: getting ready", "Paused: self-check failed", "Paused: no network DNS",
                "Paused: stopping", "Paused: unknown reason",
            ])
        XCTAssertEqual(ProtectionStatusPolicy.pausedMessage(nil), "Paused: unknown reason")
    }

    /// The core cannot answer: nothing may read as protected.
    func testUndecidedStatusIsNeverActive() {
        XCTAssertFalse(ProtectionStatus.undecided.protectionActive)
        XCTAssertEqual(ProtectionStatusPolicy.statusMessage(for: .undecided), "Protection state unknown")
        XCTAssertEqual(ProtectionStatusPolicy.iconName(for: .undecided), "StatusOff")
        XCTAssertEqual(
            ProtectionStatus.evaluate(
                ProtectionStatusInput(
                    isEnabled: true, dnsProxyEnabled: true, extensionActive: true, availability: .loaded,
                    servicesRunning: true, captivePortalDetected: false,
                    provider: .init(interceptionState: "intercepting", interceptionReason: nil, forwarding: false)),
                dylib: CoreDylib(pathProvider: { .failure(.libraryNotFound(path: "", message: "no core")) })),
            .undecided)
    }
}
