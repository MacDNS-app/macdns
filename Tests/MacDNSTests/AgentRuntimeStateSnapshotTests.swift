// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Shared
import XCTest

final class AgentRuntimeStateSnapshotTests: XCTestCase {
    func testSnapshotRoundTripsAllLifecycleFields() throws {
        let snapshot = AgentRuntimeStateSnapshot(
            servicesRunning: true,
            captivePortalDetected: false,
            forwarding: true,
            lifecycleGeneration: 42,
            transitionInProgress: true
        )

        let data = try JSONCoding.encoder.encode(snapshot)
        let decoded = try JSONCoding.decoder.decode(
            AgentRuntimeStateSnapshot.self,
            from: data
        )

        XCTAssertEqual(decoded, snapshot)
    }

    func testSnapshotCarriesOptionalProviderState() throws {
        let snapshot = AgentRuntimeStateSnapshot(
            servicesRunning: true, captivePortalDetected: false, forwarding: false,
            lifecycleGeneration: 3, transitionInProgress: false,
            proxyInterceptionState: "intercepting", proxyInterceptionReason: nil)
        let data = try JSONEncoder().encode(snapshot)
        let back = try JSONDecoder().decode(AgentRuntimeStateSnapshot.self, from: data)
        XCTAssertEqual(back.proxyInterceptionState, "intercepting")
        XCTAssertNil(back.proxyInterceptionReason)
    }

    func testOldPayloadDecodesWithNilProviderState() throws {
        let json = """
            {"servicesRunning":true,"captivePortalDetected":false,"forwarding":false,\
            "lifecycleGeneration":1,"transitionInProgress":false}
            """.data(using: .utf8)!
        let back = try JSONDecoder().decode(AgentRuntimeStateSnapshot.self, from: json)
        XCTAssertNil(back.proxyInterceptionState)
    }

    func testLegacyPayloadWithoutProxyControlUnreachableDecodesAsNil() throws {
        let legacyJSON = """
            {"servicesRunning":true,"captivePortalDetected":false,"forwarding":true,
             "lifecycleGeneration":7,"transitionInProgress":false}
            """.data(using: .utf8)!
        let snapshot = try JSONDecoder().decode(AgentRuntimeStateSnapshot.self, from: legacyJSON)
        XCTAssertNil(snapshot.proxyControlUnreachable)
    }

    func testProxyControlUnreachableRoundTrips() throws {
        let snapshot = AgentRuntimeStateSnapshot(
            servicesRunning: true,
            captivePortalDetected: false,
            forwarding: true,
            lifecycleGeneration: 1,
            transitionInProgress: false,
            proxyControlUnreachable: true
        )
        let decoded = try JSONDecoder().decode(
            AgentRuntimeStateSnapshot.self, from: JSONEncoder().encode(snapshot))
        XCTAssertEqual(decoded.proxyControlUnreachable, true)
    }

    /// `AgentRuntimeStateSnapshot` as the build before `resolverStats` left the
    /// wire decoded it (`Sources/Shared/AgentRuntimeStateSnapshot.swift` at
    /// c0b17c59). The App and the Agent update at different times.
    private struct PreviousBuildSnapshot: Decodable {
        struct Stats: Decodable {
            let queriesTotal: UInt64
            let cacheHits: UInt64
            let cacheMisses: UInt64
            let blocked: UInt64
            let servfail: UInt64
            let prefetchRefills: UInt64
            let staleServed: UInt64
            let rebindingFiltered: UInt64
            let belowNXDomainHits: UInt64
            let udpOverloadDrops: UInt64
            let tcpOverloadDrops: UInt64
        }
        let servicesRunning: Bool
        let captivePortalDetected: Bool
        let forwarding: Bool
        let lifecycleGeneration: UInt64
        let transitionInProgress: Bool
        let proxyInterceptionState: String?
        let proxyInterceptionReason: String?
        let proxyProviderVersion: String?
        let proxyControlUnreachable: Bool?
        let resolverStats: Stats?
    }

    func testPreviousAppDecodesSnapshotThisAgentSends() throws {
        // The exact wire `get_runtime_state` produces (engine_tests.rs).
        let wire = Data(
            """
            {"captivePortalDetected":false,"forwarding":true,"lifecycleGeneration":1,\
            "proxyControlUnreachable":false,"proxyInterceptionState":"intercepting",\
            "proxyProviderVersion":"2.9.0","servicesRunning":true,"transitionInProgress":false}
            """.utf8)

        let previous = try JSONDecoder().decode(PreviousBuildSnapshot.self, from: wire)

        XCTAssertTrue(previous.servicesRunning)
        XCTAssertTrue(previous.forwarding)
        XCTAssertEqual(previous.proxyInterceptionState, "intercepting")
        XCTAssertNil(previous.resolverStats)
    }

    func testThisAppDecodesSnapshotThePreviousAgentSends() throws {
        let wire = Data(
            """
            {"captivePortalDetected":false,"forwarding":true,"lifecycleGeneration":1,\
            "proxyControlUnreachable":false,"proxyInterceptionState":"intercepting",\
            "proxyProviderVersion":"2.9.0","resolverStats":{"belowNXDomainHits":0,"blocked":5,\
            "cacheHits":30,"cacheMisses":12,"prefetchRefills":0,"queriesTotal":42,\
            "rebindingFiltered":0,"servfail":0,"staleServed":0,"tcpOverloadDrops":0,\
            "udpOverloadDrops":0},"servicesRunning":true,"transitionInProgress":false}
            """.utf8)

        let snapshot = try JSONDecoder().decode(AgentRuntimeStateSnapshot.self, from: wire)

        XCTAssertEqual(
            snapshot,
            AgentRuntimeStateSnapshot(
                servicesRunning: true,
                captivePortalDetected: false,
                forwarding: true,
                lifecycleGeneration: 1,
                transitionInProgress: false,
                proxyInterceptionState: "intercepting",
                proxyProviderVersion: "2.9.0",
                proxyControlUnreachable: false
            )
        )
    }
}
