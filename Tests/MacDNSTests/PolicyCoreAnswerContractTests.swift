// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
@testable import Shared
import XCTest

@testable import MacDNSAgent

/// An answer of the configuration core is a verdict only when it has the shape
/// its op promises. Anything else means the core gave no verdict, so a valid
/// `state.json` stays where it is and a save is refused as an internal fault,
/// never reported as the caller's error. A collection of the wrong JSON type is
/// judged by the core without sending its contents.
final class PolicyCoreAnswerContractTests: XCTestCase {
    /// Enabled, at revision 42, with a zone and an override the core accepts.
    private static let state: [String: Any] = [
        "schemaVersion": 1,
        "configRevision": 42,
        "isEnabled": true,
        "customZones": [
            [
                "id": "abcdefab-cdef-abcd-efab-000000000001",
                "domain": "corp.example",
                "forwardIP": "10.0.0.53",
                "enabled": true,
            ]
        ],
        "dnsOverrides": [
            [
                "id": "abcdefab-cdef-abcd-efab-000000000002",
                "domain": "host.example",
                "value": "10.0.0.10",
                "qtype": "A",
                "enabled": true,
            ]
        ],
    ]

    private static let docLimit = 96 * 1024 * 1024

    /// Answers of `policy_validate_structural` and `policy_build_runtime_snapshot`
    /// that are not one of the two verdicts.
    private static let malformedDocumentAnswers: [(String, [String: Any])] = [
        ("reviewer's answer", ["error": "unrecognized response", "document_b64": false]),
        ("both set", ["error": "rejected", "document_b64": "e30="]),
        ("both null", ["error": NSNull(), "document_b64": NSNull()]),
        ("error not a string", ["error": 5, "document_b64": NSNull()]),
        ("document not a string", ["error": NSNull(), "document_b64": 5]),
        ("document not base64", ["error": NSNull(), "document_b64": "%%%"]),
        ("document missing", ["error": "rejected"]),
        ("error missing", ["document_b64": "e30="]),
        ("empty", [:]),
    ]

    private var root: URL!

    override func setUpWithError() throws {
        guard case .success = CoreDylib.shared.ensureLoaded() else {
            throw XCTSkip("debug libmacdns_resolver.dylib not loadable; run 'make test-swift'")
        }
        root = FileManager.default.temporaryDirectory
            .appendingPathComponent("PolicyCoreAnswerContractTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        if let root { try? FileManager.default.removeItem(at: root) }
    }

    // MARK: - Malformed answers

    func testMalformedStructuralAnswerIsUnavailable() {
        for (label, data) in Self.malformedDocumentAnswers {
            let core = Self.core(answering: ["policy_validate_structural": .success(.ok(data: data))])
            guard case .failure(.unavailable) = DNSPolicyStructuralPolicy.validate(Self.state, dylib: core) else {
                XCTFail("\(label): a malformed answer must not be a verdict")
                continue
            }
        }
    }

    func testWellFormedStructuralRejectionStaysRejected() {
        let core = Self.core(answering: [
            "policy_validate_structural": .success(.ok(data: ["error": "bad entry", "document_b64": NSNull()]))
        ])
        XCTAssertEqual(
            DNSPolicyStructuralPolicy.validate(Self.state, dylib: core).failure,
            .rejected(reason: "bad entry")
        )
    }

    /// The reviewer's reproduction: the valid revision-42 file was quarantined.
    func testRecoveryKeepsTheFileWhenTheStructuralAnswerIsMalformed() throws {
        let core = Self.core(answering: [
            "policy_validate_structural": .success(
                .ok(data: ["error": "unrecognized response", "document_b64": false])
            )
        ])
        guard
            case .refuseUnreadable = PersistedStateRecoveryPolicy.decision(for: .valid(Self.state), dylib: core)
        else {
            return XCTFail("a malformed core answer must not quarantine a valid state")
        }

        let stateFile = root.appendingPathComponent("state.json")
        let bytes = try JSONSerialization.data(withJSONObject: Self.state, options: [.sortedKeys])
        try bytes.write(to: stateFile)
        var wroteDefaults = false
        try MacDNSAgent.recoverStateFile(stateFile, dylib: core) { wroteDefaults = true }
        XCTAssertFalse(wroteDefaults)
        XCTAssertEqual(try Data(contentsOf: stateFile), bytes)
        XCTAssertFalse(
            try FileManager.default.contentsOfDirectory(atPath: root.path).contains { $0.contains("quarantine") }
        )
    }

    func testMalformedRuntimeSnapshotAnswerIsNoSnapshot() {
        for (label, data) in Self.malformedDocumentAnswers {
            let core = Self.core(answering: ["policy_build_runtime_snapshot": .success(.ok(data: data))])
            if case .success = DNSPolicyStructuralPolicy.runtimeSnapshot(Self.state, dylib: core) {
                XCTFail("\(label): a malformed answer must not become a snapshot")
            }
        }
    }

    func testMalformedCanonicalizeAnswerAcceptsNoName() {
        let answers: [(String, [String: Any])] = [
            ("both set", ["canonical": "host.example", "error": "bad"]),
            ("both null", ["canonical": NSNull(), "error": NSNull()]),
            ("canonical not a string", ["canonical": false, "error": NSNull()]),
            ("error not a string", ["canonical": NSNull(), "error": 5]),
            ("empty", [:]),
        ]
        for (label, data) in answers {
            let core = Self.core(answering: ["domain_canonicalize": .success(.ok(data: data))])
            if case .success = DNSPolicySemanticPolicy.canonicalName("host.example", role: .overrideOwner, dylib: core)
            {
                XCTFail("\(label): canonicalName accepted a malformed answer")
            }
        }
    }

    /// For `rdata_target` the op only validates: `canonical` is always null.
    func testMalformedTargetNameAnswerAcceptsNoName() {
        let answers: [(String, [String: Any])] = [
            ("canonical set", ["canonical": "host.example", "error": NSNull()]),
            ("canonical not a string", ["canonical": false, "error": NSNull()]),
            ("error not a string", ["canonical": NSNull(), "error": 5]),
            ("canonical missing", ["error": NSNull()]),
            ("empty", [:]),
        ]
        for (label, data) in answers {
            let core = Self.core(answering: ["domain_canonicalize": .success(.ok(data: data))])
            XCTAssertNotNil(
                DNSPolicySemanticPolicy.targetNameRejection("host.example", dylib: core),
                "\(label): targetNameRejection accepted a malformed answer"
            )
        }
        let accepted = Self.core(answering: [
            "domain_canonicalize": .success(.ok(data: ["canonical": NSNull(), "error": NSNull()]))
        ])
        XCTAssertNil(DNSPolicySemanticPolicy.targetNameRejection("host.example", dylib: accepted))
    }

    func testMalformedSemanticAnswerIsUnavailable() {
        for (label, data) in [
            ("error not a string", ["error": false]),
            ("error missing", [:]),
        ] as [(String, [String: Any])] {
            let core = Self.core(answering: ["policy_validate_semantic_entries": .success(.ok(data: data))])
            XCTAssertEqual(
                MacDNSAgent.fullConfigAdmissionFailure(for: Self.state, dylib: core)?.isUnavailable,
                true,
                label
            )
        }
        let rejecting = Self.core(answering: [
            "policy_validate_semantic_entries": .success(.ok(data: ["error": "override host.example A: bad"]))
        ])
        XCTAssertEqual(
            MacDNSAgent.fullConfigAdmissionFailure(for: Self.state, dylib: rejecting),
            .rejected(reason: "override host.example A: bad")
        )
    }

    /// `validate_history_settings` answers `error` and `settings`, exactly
    /// one of them null. The reviewer's answer had `settings` and no `error`.
    func testMalformedHistorySettingsAnswerIsUnavailable() {
        let settings: [String: Any] = [
            "enabled": false, "retention_days": 30, "popular_count": 0, "popular_days": 7,
        ]
        let answers: [(String, [String: Any])] = [
            ("reviewer's answer: error missing", ["settings": settings]),
            ("settings missing", ["error": "queryHistoryEnabled has the wrong type"]),
            ("both set", ["error": "queryHistoryEnabled has the wrong type", "settings": settings]),
            ("both null", ["error": NSNull(), "settings": NSNull()]),
            ("error not a string", ["error": 5, "settings": settings]),
            ("settings not an object", ["error": NSNull(), "settings": "x"]),
            ("empty", [:]),
        ]
        for (label, data) in answers {
            let core = Self.storeCore(answering: ["validate_history_settings": .success(.ok(data: data))])
            XCTAssertThrowsError(try QueryHistorySettings(config: [:], dylib: core), label) { error in
                guard case QueryHistorySettings.ValidationError.unavailable = error else {
                    return XCTFail("\(label): a malformed answer must not be a verdict: \(error)")
                }
            }
        }
        let rejecting = Self.storeCore(answering: [
            "validate_history_settings": .success(
                .ok(data: ["error": "queryHistoryEnabled has the wrong type", "settings": NSNull()])
            )
        ])
        XCTAssertThrowsError(try QueryHistorySettings(config: [:], dylib: rejecting)) { error in
            XCTAssertEqual(error as? QueryHistorySettings.ValidationError, .wrongType(key: "queryHistoryEnabled"))
        }
        let accepting = Self.storeCore(answering: [
            "validate_history_settings": .success(.ok(data: ["error": NSNull(), "settings": settings]))
        ])
        XCTAssertEqual(
            try QueryHistorySettings(config: [:], dylib: accepting),
            QueryHistorySettings(enabled: false, retentionDays: 30, popularCount: 0, popularDays: 7)
        )
    }

    /// `validate_allowlist` answers `domains` null for `missing` and
    /// `invalid` and an array for `valid`. The reviewer's answer was
    /// `{"status": "missing"}`.
    func testMalformedAllowlistAnswerIsUnavailable() {
        let entry: [String: Any] = [
            "id": "abcdefab-cdef-abcd-efab-000000000003", "domain": "allowed.example", "enabled": true,
        ]
        let config: [String: Any] = ["allowlist": [entry]]
        let answers: [(String, [String: Any])] = [
            ("reviewer's answer: missing without domains", ["status": "missing"]),
            ("invalid without domains", ["status": "invalid"]),
            ("missing with domains", ["status": "missing", "domains": [entry]]),
            ("invalid with domains", ["status": "invalid", "domains": [Any]()]),
            ("valid without domains", ["status": "valid"]),
            ("valid with null domains", ["status": "valid", "domains": NSNull()]),
            ("status missing", ["domains": NSNull()]),
            ("empty", [:]),
        ]
        for (label, data) in answers {
            let core = Self.storeCore(answering: ["validate_allowlist": .success(.ok(data: data))])
            guard case .unavailable = AgentAllowlistConfigPolicy.classify(config, dylib: core) else {
                XCTFail("\(label): a malformed answer must not be a verdict")
                continue
            }
        }
        for (status, expectMissing) in [("missing", true), ("invalid", false)] {
            let core = Self.storeCore(answering: [
                "validate_allowlist": .success(.ok(data: ["status": status, "domains": NSNull()]))
            ])
            switch (AgentAllowlistConfigPolicy.classify(config, dylib: core), expectMissing) {
            case (.missing, true), (.invalid, false): break
            case (let other, _): XCTFail("\(status): \(other)")
            }
        }
        let valid = Self.storeCore(answering: [
            "validate_allowlist": .success(.ok(data: ["status": "valid", "domains": [entry]]))
        ])
        guard case .valid(_, let domains) = AgentAllowlistConfigPolicy.classify(config, dylib: valid) else {
            return XCTFail("a well-shaped valid answer must be trusted")
        }
        XCTAssertEqual(domains.map(\.domain), ["allowed.example"])
    }

    // MARK: - Wrong-typed collections

    /// The reviewer's input: the 700 000-number Gate 5 array inside an object
    /// where `customZones` must be an array. At `028bb11f` this file was
    /// quarantined at once. Sent in full it is 102 MB, above the `doc1` limit,
    /// and the core refused the request instead of judging the document.
    func testWrongTypedCollectionIsJudgedWithoutItsContents() throws {
        let numbers = Array(repeating: "100000000000000000e127", count: 700_000).joined(separator: ",")
        let text = #"{"schemaVersion":1,"configRevision":42,"customZones":{"k":["# + numbers + "]}}"
        let config = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
        XCTAssertGreaterThan(try JSONSerialization.data(withJSONObject: config).count, Self.docLimit)

        let sizes = DocSizes()
        let core = Self.core(answering: [:], sizes: sizes)
        XCTAssertEqual(
            PersistedStateRecoveryPolicy.decision(for: .valid(config), dylib: core),
            .quarantineThenCreateDefaults(
                quarantineName: "state.json.quarantine-42",
                reason: "malformed customZones or dnsOverrides"
            )
        )
        XCTAssertFalse(sizes.values.isEmpty)
        XCTAssertLessThan(sizes.values.max() ?? .max, Self.docLimit)
    }

    /// Entries and known fields of the wrong JSON type are judged the same
    /// way, each keeping its type so the core names the same problem.
    func testWrongTypedEntriesAndFieldsAreJudgedWithoutTheirContents() throws {
        let big = Array(repeating: 1, count: 2_000_000)
        let zone: [String: Any] = [
            "id": "abcdefab-cdef-abcd-efab-000000000001",
            "domain": "corp.example",
            "forwardIP": "10.0.0.53",
            "enabled": true,
        ]
        var zoneWithArrayDomain = zone
        zoneWithArrayDomain["domain"] = big
        var zoneWithObjectEnabled = zone
        zoneWithObjectEnabled["enabled"] = ["k": big]
        var zoneWithNumberEnabled = zone
        zoneWithNumberEnabled["enabled"] = 1
        let cases: [(String, [String: Any], String)] = [
            ("entry is an array", ["customZones": [big]], "customZones[0] is not an object"),
            ("entry is a string", ["customZones": ["corp.example"]], "customZones[0] is not an object"),
            ("collection is a string", ["dnsOverrides": "x"], "dnsOverrides is not an array"),
            ("collection is a number", ["dnsOverrides": 7], "dnsOverrides is not an array"),
            ("collection is null", ["dnsOverrides": NSNull()], "dnsOverrides is not an array"),
            ("domain is an array", ["customZones": [zoneWithArrayDomain]], "customZones[0].domain is not a string"),
            (
                "enabled is an object", ["customZones": [zoneWithObjectEnabled]],
                "customZones[0].enabled is not a JSON boolean"
            ),
            (
                "enabled is a number", ["customZones": [zoneWithNumberEnabled]],
                "customZones[0].enabled is not a JSON boolean"
            ),
        ]
        for (label, config, reason) in cases {
            let sizes = DocSizes()
            let core = Self.core(answering: [:], sizes: sizes)
            XCTAssertEqual(
                DNSPolicyStructuralPolicy.validate(config, dylib: core).failure,
                .rejected(reason: reason),
                label
            )
            XCTAssertLessThan(sizes.values.max() ?? .max, 1024, label)
        }
    }

    // MARK: - Agent save

    /// The semantic check after a structural verdict. The merged document is
    /// judged by `prepare_full_config_save` in the core, which has no seam.
    func testSaveRefusesAsInternalFaultWhenTheSemanticCheckCannotRun() {
        let refused = ConfigProtocolError(code: .invalidArgument, part: .doc1, message: "refused")
        let core = Self.core(answering: ["policy_validate_semantic_entries": .success(.protocolError(refused))])
        XCTAssertEqual(MacDNSAgent.fullConfigAdmissionFailure(for: Self.state, dylib: core)?.isUnavailable, true)
    }

    func testSaveAdmitsTheStateWhenTheCoreAnswers() {
        XCTAssertNil(MacDNSAgent.fullConfigAdmissionFailure(for: Self.state, dylib: Self.core(answering: [:])))
    }

    // MARK: - Helpers

    /// Answers the listed ops as given and forwards every other call to the
    /// real core, recording each `doc1` size in `sizes`.
    private static func core(
        answering answers: [String: Result<ConfigEnvelope, ConfigBindingsError>],
        sizes: DocSizes? = nil
    ) -> CoreDylib {
        CoreDylib(configAnswer: { meta, doc1, doc2 in
            sizes?.record(doc1?.count ?? 0)
            if let answer = answers[op(meta)] { return answer }
            return ConfigBindings.validate(meta: meta, doc1: doc1, doc2: doc2)
        })
    }

    /// Answers the listed `dns_config_store_json` ops as given and forwards
    /// every other call to the real core.
    private static func storeCore(
        answering answers: [String: Result<ConfigEnvelope, ConfigBindingsError>]
    ) -> CoreDylib {
        CoreDylib(
            configAnswer: { meta, doc1, doc2 in ConfigBindings.validate(meta: meta, doc1: doc1, doc2: doc2) },
            storeAnswer: { meta, doc1, doc2 in
                if let answer = answers[op(meta)] { return answer }
                return ConfigBindings.store(meta: meta, doc1: doc1, doc2: doc2)
            }
        )
    }

    private static func op(_ meta: Data) -> String {
        ((try? JSONSerialization.jsonObject(with: meta)) as? [String: Any])?["op"] as? String ?? "?"
    }
}

private final class DocSizes: @unchecked Sendable {
    private(set) var values: [Int] = []
    func record(_ size: Int) { values.append(size) }
}

extension Result {
    fileprivate var failure: Failure? {
        guard case .failure(let error) = self else { return nil }
        return error
    }
}

extension DNSPolicyStructuralFailure {
    fileprivate var isUnavailable: Bool {
        if case .unavailable = self { return true }
        return false
    }
}
