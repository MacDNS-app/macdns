// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared
import XCTest

@testable import MacDNSAgent

/// The revision and schema facades over `dns_config_store_json`: values a
/// Foundation decode hands them read by the decision 6 rules, and a core that
/// cannot run gives no verdict that rewrites, moves aside or overwrites a file.
final class ConfigRevisionFacadeTests: XCTestCase {
    private let unavailable = CoreDylib(pathProvider: {
        .failure(.libraryNotFound(path: "/nonexistent", message: "no dylib in this test"))
    })

    override func setUpWithError() throws {
        guard case .success = CoreDylib.shared.ensureLoaded() else {
            throw XCTSkip("debug libmacdns_resolver.dylib not loadable; run 'make test-swift'")
        }
    }

    private func decoded(_ text: String) throws -> [String: Any] {
        try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
    }

    func testRevisionsAreExactIntegersAfterAFoundationDecode() throws {
        XCTAssertEqual(
            ConfigRevisionPolicy.revision(from: try decoded(#"{"configRevision":1e16}"#)),
            10_000_000_000_000_000
        )
        XCTAssertEqual(
            ConfigRevisionPolicy.revision(from: try decoded(#"{"configRevision":92233720368547758e2}"#)),
            9_223_372_036_854_775_800
        )
        XCTAssertEqual(
            ConfigRevisionPolicy.revision(from: try decoded(#"{"configRevision":2.0000000000000004}"#)),
            0
        )
    }

    func testSchemaVersionIsAnExactIntegerAfterAFoundationDecode() throws {
        XCTAssertEqual(
            ConfigSchemaPolicy.compatibility(of: try decoded(#"{"schemaVersion":92233720368547758e2}"#)),
            .incompatible(version: 9_223_372_036_854_775_800)
        )
        XCTAssertEqual(
            ConfigSchemaPolicy.compatibility(of: try decoded(#"{"schemaVersion":2e0}"#)),
            .incompatible(version: 2)
        )
    }

    func testRetryThatDiffersOnlyInKeyOrderIsIdempotent() throws {
        let classification = try AgentConfigRevisionPolicy.classify(
            incoming: ["configRevision": 7, "isEnabled": true, "dnssecEnabled": false, "timestamp": 1.0],
            persisted: ["dnssecEnabled": false, "isEnabled": true, "configRevision": 8, "timestamp": 2.0]
        )
        XCTAssertEqual(classification, .idempotentSuccess)
        XCTAssertEqual(
            try AgentConfigRevisionPolicy.classify(
                incoming: ["configRevision": 7, "isEnabled": true],
                persisted: ["configRevision": 8, "isEnabled": false]
            ),
            .conflict
        )
    }

    /// `v1-depth-512`: 513 open containers with an empty innermost, which
    /// `jsonObject(with:)` reads and `isValidJSONObject` refuses. The Agent
    /// classified a save of it before 1C, so the facade still does.
    func testASaveNestedAsDeepAsFoundationReadsIsClassified() throws {
        func document(revision: Int, arrays: Int) throws -> [String: Any] {
            let deep = String(repeating: "[", count: arrays) + String(repeating: "]", count: arrays)
            return try decoded(#"{"configRevision":\#(revision),"deep":\#(deep)}"#)
        }
        let persisted = try document(revision: 4, arrays: 512)
        XCTAssertFalse(JSONSerialization.isValidJSONObject(persisted))
        XCTAssertEqual(
            try AgentConfigRevisionPolicy.classify(incoming: try document(revision: 4, arrays: 512), persisted: persisted),
            .accept(nextRevision: 5)
        )
        XCTAssertEqual(
            try AgentConfigRevisionPolicy.classify(incoming: try document(revision: 3, arrays: 512), persisted: persisted),
            .idempotentSuccess
        )
        var deeper = persisted
        deeper["deep"] = [persisted["deep"] as Any]
        XCTAssertThrowsError(try AgentConfigRevisionPolicy.classify(incoming: deeper, persisted: persisted))
    }

    func testAnUnavailableCoreNeitherQuarantinesNorRewrites() {
        let state: [String: Any] = ["schemaVersion": 1, "configRevision": 3, "isEnabled": true]
        guard case .unavailable = ConfigSchemaPolicy.compatibility(of: state, dylib: unavailable) else {
            return XCTFail("an unavailable core must not judge the schema")
        }
        guard
            case .refuseUnreadable = PersistedStateRecoveryPolicy.decision(for: .valid(state), dylib: unavailable)
        else {
            return XCTFail("a file the core could not judge must stay where it is")
        }
    }

    func testAnUnavailableCoreNeverAcceptsASave() {
        XCTAssertEqual(ConfigRevisionPolicy.revision(from: ["configRevision": 3], dylib: unavailable), .max)
        XCTAssertEqual(
            ConfigRevisionPolicy.classify(
                expected: 4,
                current: 4,
                incoming: Data(),
                persisted: Data(),
                dylib: unavailable
            ),
            .conflict
        )
        XCTAssertThrowsError(
            try AgentConfigRevisionPolicy.classify(
                incoming: ["configRevision": 4],
                persisted: ["configRevision": 4],
                dylib: unavailable
            )
        )
        XCTAssertThrowsError(try ConfigRevisionPolicy.canonicalPayload(["isEnabled": true], dylib: unavailable))
    }
}
