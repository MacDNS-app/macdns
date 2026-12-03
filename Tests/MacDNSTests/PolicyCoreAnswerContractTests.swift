// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
@testable import Shared
import XCTest

/// An answer of the configuration core to the App's policy facades is a
/// verdict only when it has the shape its op promises. Anything else means the
/// core gave no verdict, so the App reports an internal fault, never the
/// caller's error. A collection of the wrong JSON type is judged by the core
/// without sending its contents. The Agent calls the configuration core
/// in-process, so it has no answer envelope to check.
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

    /// The entries of `state`, as the App's semantic check receives them.
    private static let zones = [
        ForwardZone(
            id: UUID(uuidString: "abcdefab-cdef-abcd-efab-000000000001")!,
            domain: "corp.example",
            forwardIP: "10.0.0.53",
            enabled: true
        )
    ]
    private static let overrides = [
        DNSOverride(
            id: UUID(uuidString: "abcdefab-cdef-abcd-efab-000000000002")!,
            domain: "host.example",
            value: "10.0.0.10",
            qtype: "A",
            enabled: true
        )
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

    override func setUpWithError() throws {
        guard case .success = CoreDylib.shared.ensureLoaded() else {
            throw XCTSkip("debug libmacdns_resolver.dylib not loadable; run 'make test-swift'")
        }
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
    func testMalformedSemanticAnswerIsUnavailable() {
        for (label, data) in [
            ("error not a string", ["error": false]),
            ("error missing", [:]),
        ] as [(String, [String: Any])] {
            let core = Self.core(answering: ["policy_validate_semantic_entries": .success(.ok(data: data))])
            XCTAssertEqual(
                DNSPolicySemanticPolicy.failure(zones: Self.zones, overrides: Self.overrides, dylib: core)?
                    .isUnavailable,
                true,
                label
            )
        }
        let rejecting = Self.core(answering: [
            "policy_validate_semantic_entries": .success(.ok(data: ["error": "override host.example A: bad"]))
        ])
        XCTAssertEqual(
            DNSPolicySemanticPolicy.failure(zones: Self.zones, overrides: Self.overrides, dylib: rejecting),
            .rejected(reason: "override host.example A: bad")
        )
    }

    // MARK: - Wrong-typed collections

    /// The reviewer's input: the 700 000-number Gate 5 array inside an object
    /// where `customZones` must be an array. Sent in full it is 102 MB, above
    /// the `doc1` limit, and the core refused the request instead of judging
    /// the payload.
    func testWrongTypedCollectionIsJudgedWithoutItsContents() throws {
        let numbers = Array(repeating: "100000000000000000e127", count: 700_000).joined(separator: ",")
        let text = #"{"schemaVersion":1,"configRevision":42,"customZones":{"k":["# + numbers + "]}}"
        let config = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
        XCTAssertGreaterThan(try JSONSerialization.data(withJSONObject: config).count, Self.docLimit)

        let sizes = DocSizes()
        let core = Self.core(answering: [:], sizes: sizes)
        XCTAssertEqual(
            DNSPolicyStructuralPolicy.validate(config, dylib: core).failure,
            .rejected(reason: "customZones is not an array")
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

    // MARK: - Semantic check

    func testSemanticRefusalOfTheRequestIsAnInternalFault() {
        let refused = ConfigProtocolError(code: .invalidArgument, part: .doc1, message: "refused")
        let core = Self.core(answering: ["policy_validate_semantic_entries": .success(.protocolError(refused))])
        XCTAssertEqual(
            DNSPolicySemanticPolicy.failure(zones: Self.zones, overrides: Self.overrides, dylib: core)?.isUnavailable,
            true
        )
        XCTAssertNil(DNSPolicySemanticPolicy.failure(zones: Self.zones, overrides: Self.overrides, dylib: Self.core(answering: [:])))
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
