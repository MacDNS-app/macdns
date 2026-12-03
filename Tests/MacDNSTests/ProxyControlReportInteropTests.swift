// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import XCTest

@testable import DNSProxyExtension
@testable import Shared

/// Guards the JSON key contract between the provider's report encoder
/// (`ProxyInterceptionState.encodedReport`) and the Shared `ProxyControlStateReport`
/// decoder used by the agent. A typo on either side silently breaks the
/// stale-version restart detection.
final class ProxyControlReportInteropTests: XCTestCase {
    func testProviderVersionSurvivesExtensionToSharedDecode() throws {
        let data = try XCTUnwrap(
            DNSProxyExtension.ProxyInterceptionState
                .intercepting(sessionID: "logs-only").encodedReport(providerVersion: "1.2.0.519"))
        let report = try JSONDecoder().decode(Shared.ProxyControlStateReport.self, from: data)
        XCTAssertEqual(report.state, "intercepting")
        XCTAssertNil(report.reason)
        XCTAssertEqual(report.providerVersion, "1.2.0.519")
    }

    func testBypassReportOmitsVersionWhenNil() throws {
        let data = try XCTUnwrap(
            DNSProxyExtension.ProxyInterceptionState
                .bypass(.probeFailed).encodedReport(providerVersion: nil))
        let report = try JSONDecoder().decode(Shared.ProxyControlStateReport.self, from: data)
        XCTAssertEqual(report.state, "bypass")
        XCTAssertEqual(report.reason, "probeFailed")
        XCTAssertNil(report.providerVersion)
    }

    // MARK: - Constant Drift

    /// The provider cannot import `Shared`, so every proxy-control constant it
    /// needs exists twice. Nothing in the build fails when one copy is edited
    /// alone: the agent then talks to a Mach service the provider never
    /// registered, or presents a code-sign requirement the provider rejects, and
    /// the provider stays in bypass until someone notices DNS is unprotected.
    func testMachServiceNameMatchesShared() {
        XCTAssertEqual(
            DNSProxyExtension.machServiceName,
            Shared.proxyControlMachServiceName
        )
    }

    func testAgentRequirementMatchesShared() {
        XCTAssertEqual(
            DNSProxyExtension.proxyControlAgentRequirement,
            Shared.proxyControlAgentRequirement
        )
    }

    func testMaxPayloadBytesMatchesShared() {
        XCTAssertEqual(
            DNSProxyExtension.maxPayloadBytes,
            Shared.proxyControlMaxPayloadBytes
        )
    }

    /// A reason the core cannot read collapses to `unknown`, hiding why the
    /// provider stopped intercepting. Every reason the provider reports must
    /// survive the wire round trip the Agent performs and reach the core's
    /// `protection_status` as a reason it knows.
    func testEveryProviderBypassReasonIsKnownToTheCore() throws {
        for reason in DNSProxyExtension.ProxyInterceptionReason.allCases {
            let data = try XCTUnwrap(
                DNSProxyExtension.ProxyInterceptionState
                    .bypass(reason).encodedReport(providerVersion: nil),
                "encoding failed for \(reason.rawValue)"
            )
            let report = try JSONDecoder().decode(Shared.ProxyControlStateReport.self, from: data)
            let status = ProtectionStatus.evaluate(
                ProtectionStatusInput(
                    isEnabled: true, dnsProxyEnabled: true, extensionActive: true, availability: .loaded,
                    servicesRunning: true, captivePortalDetected: false,
                    provider: .init(
                        interceptionState: report.state, interceptionReason: report.reason, forwarding: false)))
            XCTAssertEqual(status.status, .providerBypass, reason.rawValue)
            XCTAssertNotNil(status.bypassReason, reason.rawValue)
            XCTAssertNotEqual(status.bypassReason, .unknown, "the core cannot read \(reason.rawValue)")
        }
    }
}
