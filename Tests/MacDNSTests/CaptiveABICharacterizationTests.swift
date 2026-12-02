// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared
import XCTest

@testable import MacDNSAgent

/// Gate 2A characterization of the Wave 2 captive-portal ABI fixtures.
///
/// Each JSON file under `Tests/Fixtures/captive-abi/` pins the `meta` inputs
/// and `baseline` outputs produced by today's Swift implementation. The Rust
/// port runs the exact same fixture files in `cargo test`.
final class CaptiveABICharacterizationTests: XCTestCase {
    private static func fixtureURL(_ filename: String, file: StaticString = #filePath) -> URL {
        URL(fileURLWithPath: "\(file)")
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("Fixtures/captive-abi")
            .appendingPathComponent(filename)
    }

    private static func loadFixture<T: Decodable>(_ filename: String, as type: T.Type) throws -> T {
        let url = fixtureURL(filename)
        let data = try Data(contentsOf: url)
        return try JSONDecoder().decode(T.self, from: data)
    }

    // MARK: - captive-decision-policy.json

    func testCaptiveDecisionPolicyFixture() throws {
        let fixture = try Self.loadFixture(
            "captive-decision-policy.json",
            as: DecisionPolicyFixtureFile.self
        )
        XCTAssertEqual(fixture.baselineSource, "swift")
        XCTAssertFalse(fixture.vectors.isEmpty)

        for vector in fixture.vectors {
            switch vector.meta.op {
            case "compatibility_mode_from_flags":
                let fullBypass = try XCTUnwrap(vector.meta.fullBypassActive, vector.name)
                let forwarding = try XCTUnwrap(vector.meta.forwarding, vector.name)
                let actual = CaptivePortalCompatibilityMode.from(
                    fullBypassActive: fullBypass,
                    forwarding: forwarding
                )
                XCTAssertEqual(encodeCompatibilityMode(actual), vector.baseline.mode, vector.name)

            case "approval_grant":
                let network = try XCTUnwrap(vector.meta.networkIdentity, vector.name)
                let now = Date(timeIntervalSince1970: try XCTUnwrap(vector.meta.nowEpochSecs, vector.name))
                let grant = CaptivePortalFullBypassApproval.grant(networkIdentity: network, at: now)
                XCTAssertEqual(grant.networkIdentity, vector.baseline.networkIdentity, vector.name)
                XCTAssertEqual(
                    grant.expiresAt.timeIntervalSince1970,
                    vector.baseline.expiresAtEpochSecs,
                    vector.name
                )
                XCTAssertEqual(
                    CaptivePortalFullBypassApproval.window,
                    vector.baseline.windowSecs,
                    vector.name
                )

            case "approval_authorizes":
                let appNet = try XCTUnwrap(vector.meta.approvalNetworkIdentity, vector.name)
                let appExp = try XCTUnwrap(vector.meta.approvalExpiresAtEpochSecs, vector.name)
                let now = Date(timeIntervalSince1970: try XCTUnwrap(vector.meta.nowEpochSecs, vector.name))
                let approval = CaptivePortalFullBypassApproval(
                    networkIdentity: appNet,
                    expiresAt: Date(timeIntervalSince1970: appExp)
                )
                let authorized = approval.authorizes(
                    networkIdentity: vector.meta.networkIdentity,
                    at: now
                )
                XCTAssertEqual(authorized, vector.baseline.authorized, vector.name)

            case "decision_policy_mode":
                let suspected = try XCTUnwrap(vector.meta.portalSuspected, vector.name)
                let now = Date(timeIntervalSince1970: try XCTUnwrap(vector.meta.nowEpochSecs, vector.name))
                let approval = makeApproval(
                    networkIdentity: vector.meta.approvalNetworkIdentity,
                    expiresAtEpochSecs: vector.meta.approvalExpiresAtEpochSecs
                )
                let policy = CaptivePortalDecisionPolicy(
                    portalSuspected: suspected,
                    networkIdentity: vector.meta.networkIdentity,
                    approval: approval,
                    now: now
                )
                XCTAssertEqual(encodeCompatibilityMode(policy.mode), vector.baseline.mode, vector.name)

            case "decision_policy_continuation":
                let fullBypass = try XCTUnwrap(vector.meta.fullBypassActive, vector.name)
                let now = Date(timeIntervalSince1970: try XCTUnwrap(vector.meta.nowEpochSecs, vector.name))
                let approval = makeApproval(
                    networkIdentity: vector.meta.approvalNetworkIdentity,
                    expiresAtEpochSecs: vector.meta.approvalExpiresAtEpochSecs
                )
                let actual = CaptivePortalDecisionPolicy.continuation(
                    fullBypassActive: fullBypass,
                    networkIdentity: vector.meta.networkIdentity,
                    approval: approval,
                    now: now
                )
                XCTAssertEqual(
                    encodeContinuation(actual),
                    vector.baseline.continuation,
                    vector.name
                )

            case "approval_activation_applies_immediately":
                let status = try XCTUnwrap(vector.meta.detectorStatus, vector.name)
                let fullBypass = try XCTUnwrap(vector.meta.fullBypassActive, vector.name)
                let data = try CaptiveOp.run([
                    "op": "approval_activation_applies_immediately",
                    "detector_status": status,
                    "full_bypass_active": fullBypass,
                ]).get()
                let actual = try CaptiveOp.boolean(
                    data,
                    "applies_immediately",
                    op: "approval_activation_applies_immediately"
                ).get()
                XCTAssertEqual(actual, vector.baseline.appliesImmediately, vector.name)

            case "approval_activation_needs_constrained_forwarding":
                let status = try XCTUnwrap(vector.meta.detectorStatus, vector.name)
                let data = try CaptiveOp.run([
                    "op": "approval_activation_needs_constrained_forwarding",
                    "detector_status": status,
                ]).get()
                let actual = try CaptiveOp.boolean(
                    data,
                    "needs_constrained_forwarding",
                    op: "approval_activation_needs_constrained_forwarding"
                ).get()
                XCTAssertEqual(actual, vector.baseline.needsConstrainedForwarding, vector.name)

            default:
                XCTFail("Unknown decision policy op \(vector.meta.op) in \(vector.name)")
            }
        }
    }

    // MARK: - Helpers

    private func encodeCompatibilityMode(_ mode: CaptivePortalCompatibilityMode) -> String {
        switch mode {
        case .none: return "none"
        case .scopedForwarding: return "scoped_forwarding"
        case .approvedFullBypass: return "approved_full_bypass"
        }
    }

    private func encodeContinuation(_ continuation: CaptiveFullBypassContinuation) -> String {
        switch continuation {
        case .none: return "none"
        case .keepBypass: return "keep_bypass"
        case .dropApproval: return "drop_approval"
        case .revokeBypass: return "revoke_bypass"
        }
    }

    private func makeApproval(
        networkIdentity: String?,
        expiresAtEpochSecs: Double?
    ) -> CaptivePortalFullBypassApproval? {
        guard let networkIdentity, let expiresAtEpochSecs else { return nil }
        return CaptivePortalFullBypassApproval(
            networkIdentity: networkIdentity,
            expiresAt: Date(timeIntervalSince1970: expiresAtEpochSecs)
        )
    }
}

// MARK: - Fixture Models

private struct DecisionPolicyFixtureFile: Decodable {
    let baselineSource: String
    let vectors: [DecisionPolicyVector]

    enum CodingKeys: String, CodingKey {
        case baselineSource = "baseline_source"
        case vectors
    }
}

private struct DecisionPolicyVector: Decodable {
    let name: String
    let meta: DecisionPolicyMeta
    let baseline: DecisionPolicyBaseline
}

private struct DecisionPolicyMeta: Decodable {
    let op: String
    let fullBypassActive: Bool?
    let forwarding: Bool?
    let portalSuspected: Bool?
    let networkIdentity: String?
    let approvalNetworkIdentity: String?
    let approvalExpiresAtEpochSecs: Double?
    let nowEpochSecs: Double?
    let detectorStatus: String?

    enum CodingKeys: String, CodingKey {
        case op
        case fullBypassActive = "full_bypass_active"
        case forwarding
        case portalSuspected = "portal_suspected"
        case networkIdentity = "network_identity"
        case approvalNetworkIdentity = "approval_network_identity"
        case approvalExpiresAtEpochSecs = "approval_expires_at_epoch_secs"
        case nowEpochSecs = "now_epoch_secs"
        case detectorStatus = "detector_status"
    }
}

private struct DecisionPolicyBaseline: Decodable, Equatable {
    let mode: String?
    let networkIdentity: String?
    let expiresAtEpochSecs: Double?
    let windowSecs: Double?
    let authorized: Bool?
    let continuation: String?
    let appliesImmediately: Bool?
    let needsConstrainedForwarding: Bool?

    enum CodingKeys: String, CodingKey {
        case mode
        case networkIdentity = "network_identity"
        case expiresAtEpochSecs = "expires_at_epoch_secs"
        case windowSecs = "window_secs"
        case authorized
        case continuation
        case appliesImmediately = "applies_immediately"
        case needsConstrainedForwarding = "needs_constrained_forwarding"
    }
}
