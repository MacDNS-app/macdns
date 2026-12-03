// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import XCTest

@testable import MacDNS
@testable import Shared

/// Replays `Tests/Fixtures/license-abi/license-app-decisions.json` through
/// `LicenseDecisions`, the App's typed path to `enable_gate`,
/// `first_run_enable_gate`, `activation_feedback` and `license_attention`:
/// each vector's `meta` is rebuilt from the App's own types, so the facade's
/// encoding is checked too.
final class LicenseDecisionsContractTests: XCTestCase {
    func testEveryVectorOfTheContractAnswersItsBaseline() throws {
        guard case .success = CoreDylib.shared.ensureLoaded() else {
            throw XCTSkip("debug libmacdns_resolver.dylib not loadable; run 'make test-swift'")
        }
        for vector in try Self.loadVectors() {
            let name = try XCTUnwrap(vector["name"] as? String)
            let meta = try XCTUnwrap(vector["meta"] as? [String: Any], name)
            let baseline = try XCTUnwrap(vector["baseline"] as? [String: Any], name)
            switch meta["op"] as? String {
            case "enable_gate":
                let answer = LicenseDecisions.blocksEnable(
                    try Self.license(meta["license"]),
                    agentInstalled: try XCTUnwrap(meta["agent_installed"] as? Bool, name)
                )
                XCTAssertEqual(answer, try XCTUnwrap(baseline["blocks_enable"] as? Bool), name)
            case "first_run_enable_gate":
                let answer = LicenseDecisions.firstRunBlocksEnable(
                    try XCTUnwrap(try Self.license(meta["license"]), name),
                    now: Date(timeIntervalSince1970: try XCTUnwrap(meta["now_epoch_secs"] as? Double, name))
                )
                XCTAssertEqual(answer, try XCTUnwrap(baseline["blocks_enable"] as? Bool), name)
            case "activation_feedback":
                let answer = LicenseDecisions.activation(try Self.outcome(meta["outcome"] as? String))
                XCTAssertEqual(answer.succeeded, try XCTUnwrap(baseline["succeeded"] as? Bool), name)
                XCTAssertEqual(answer.reloadLicense, try XCTUnwrap(baseline["reload_license"] as? Bool), name)
            case "license_attention":
                let status = try (meta["status"] as? String).map { try XCTUnwrap(LicenseStatus(rawValue: $0), name) }
                let answer = LicenseDecisions.needsAttention(status)
                XCTAssertEqual(answer, try XCTUnwrap(baseline["needs_attention"] as? Bool), name)
            default:
                XCTFail("\(name): op this facade does not serve")
            }
        }
    }

    /// The parent's decision for a core that cannot answer: Enable is never
    /// refused (the Agent decides, and a fresh install must reach Enable), an
    /// activation reads as failed and reloads the license, and the license is
    /// not flagged.
    func testCoreUnavailableNeverBlocksEnableAndReloadsAfterAnActivation() {
        let noCore = CoreDylib(pathProvider: { .failure(.libraryNotFound(path: "", message: "no core")) })
        let ended = LicenseInfo(status: .trialExpired, statusDescription: "ended", isServiceAllowed: false)

        XCTAssertFalse(LicenseDecisions.blocksEnable(ended, agentInstalled: true, dylib: noCore))
        XCTAssertFalse(
            LicenseDecisions.firstRunBlocksEnable(ended, now: Date(timeIntervalSince1970: 0), dylib: noCore))
        let activation = LicenseDecisions.activation(.success(.success(message: "done")), dylib: noCore)
        XCTAssertFalse(activation.succeeded)
        XCTAssertTrue(activation.reloadLicense)
        XCTAssertFalse(LicenseDecisions.needsAttention(.expired, dylib: noCore))
    }

    private static func license(_ value: Any?) throws -> LicenseInfo? {
        guard let object = value as? [String: Any] else { return nil }
        let status = try XCTUnwrap(LicenseStatus(rawValue: try XCTUnwrap(object["status"] as? String)))
        return LicenseInfo(
            status: status,
            statusDescription: status.rawValue,
            expiresAt: (object["expires_at_epoch_secs"] as? Double).map(Date.init(timeIntervalSince1970:)),
            isServiceAllowed: try XCTUnwrap(object["is_service_allowed"] as? Bool)
        )
    }

    private static func outcome(_ tag: String?) throws -> Result<LicenseActivationResult, XPCError> {
        switch tag {
        case "success": return .success(.success(message: "done"))
        case "alreadyActivated": return .success(.alreadyActivated)
        case "error": return .success(.error(message: "refused"))
        case "machineLimit": return .success(.machineLimit(limit: 2))
        case "invalidKey": return .success(.invalidKey)
        case "networkError": return .success(.networkError(message: "offline"))
        case "replyTimeout": return .failure(.timeout)
        case "noReply": return .failure(.agentNotResponding)
        default:
            throw NSError(
                domain: "LicenseDecisionsContractTests", code: 1,
                userInfo: [NSLocalizedDescriptionKey: "unknown outcome \(tag ?? "nil")"])
        }
    }

    private static func loadVectors() throws -> [[String: Any]] {
        var root = URL(fileURLWithPath: #filePath)
        for _ in 0..<3 {
            root.deleteLastPathComponent()
        }
        let url = root.appendingPathComponent("Tests/Fixtures/license-abi/license-app-decisions.json")
        let object = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
        return try XCTUnwrap(object["vectors"] as? [[String: Any]]).filter { $0["baseline"] != nil }
    }
}
