// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared
import XCTest

@testable import MacDNS

/// A document with the 513 open containers `jsonObject(with:)` reads from
/// `state.json` (README of `Tests/Fixtures/config-abi/`, "Depth") stays on
/// the save paths: `isValidJSONObject` refuses it, so these paths hand it to
/// the core through `ConfigOp.storeDocument` instead.
@MainActor
final class DeepDocumentSaveTests: XCTestCase {
    /// 512 nested arrays under the root object, the innermost empty.
    private static var deep: Any {
        var value: Any = [Any]()
        for _ in 1..<512 { value = [value] }
        return value
    }

    override func setUpWithError() throws {
        guard case .success = CoreDylib.shared.ensureLoaded() else {
            throw XCTSkip("debug libmacdns_resolver.dylib not loadable; run 'make test-swift'")
        }
    }

    func testTheDocumentIsOneJSONSerializationAloneRefuses() {
        let document: [String: Any] = ["deep": Self.deep]
        XCTAssertFalse(JSONSerialization.isValidJSONObject(document))
        XCTAssertNotNil(ConfigOp.storeDocument(document))
    }

    func testCanonicalPayloadReadsTheNestingStateJSONHolds() throws {
        let payload = try ConfigRevisionPolicy.canonicalPayload(
            ["configRevision": 3, "deep": Self.deep, "isEnabled": true]
        )
        let expected = #"{"deep":"# + String(repeating: "[", count: 512) + String(repeating: "]", count: 512)
            + #","isEnabled":true}"#
        XCTAssertEqual(String(decoding: payload, as: UTF8.self), expected)
    }

    /// The edit base and the authoritative document both hold the deep value:
    /// a conflict from an Agent-owned revision bump resends the edit instead
    /// of dropping it as unprovable.
    func testAConflictOverADeepDocumentResendsTheEdit() async {
        var requests: [[String: Any]] = []
        var applied: [[String: Any]] = []
        var outcomes: [FullConfigSaveOutcome] = []
        let base: [String: Any] = ["value": "base", "deep": Self.deep]
        let coordinator = FullConfigSaveCoordinator(
            revision: 0,
            saveToAgent: { request in
                requests.append(request)
                return .success(
                    FullConfigSaveResponse(
                        status: requests.count == 1 ? .conflict : .committed,
                        authoritativeRevision: requests.count == 1 ? 2 : 3
                    )
                )
            },
            loadAuthoritative: { base.merging(["configRevision": 2]) { _, new in new } },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { applied.append($0); return true },
            publishOutcome: { outcomes.append($0) }
        )
        coordinator.adopt(loaded: base.merging(["configRevision": 0]) { _, new in new })

        coordinator.enqueue(["value": "A", "deep": Self.deep])
        for _ in 0..<1_000 where !coordinator.isIdle {
            await Task.yield()
        }

        XCTAssertTrue(coordinator.isIdle)
        XCTAssertEqual(requests.map { $0["value"] as? String }, ["A", "A"])
        XCTAssertTrue(applied.isEmpty)
        XCTAssertEqual(outcomes, [.committed])
    }
}
