// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Shared
import XCTest

@testable import MacDNS

/// `state.json` keeps the text the user typed, so an edit that changes only
/// the bytes of a name or value is a change and must reach the save. `String
/// ==` treats canonically equivalent text as equal: retyping `K.example`
/// (U+212A KELVIN SIGN) as ASCII `K.example`, which a downgrade below 2.8
/// requires, or a TXT `é` (C3 A9) as `e` + U+0301 (65 CC 81), which changes
/// the DNS answer, would otherwise be dropped as no edit.
@MainActor
final class PolicyEditExactTextTests: XCTestCase {
    private static let target = "192.0.2.1"
    private static let kelvinName = "\u{212A}.example"
    private static let asciiName = "K.example"
    private static let composedE = "\u{E9}"
    private static let decomposedE = "e\u{301}"

    private var saves: [[String: Any]] = []

    private func loadedViewModel(
        zones: [ForwardZone] = [], overrides: [DNSOverride] = []
    ) throws -> AppViewModel {
        let coordinator = FullConfigSaveCoordinator(
            revision: 0,
            saveToAgent: { [weak self] config in
                self?.saves.append(config)
                return .success(FullConfigSaveResponse(status: .committed))
            },
            loadAuthoritative: { nil },
            saveFallback: { _, _ in nil },
            applyAuthoritative: { _ in true }
        )
        let viewModel = AppViewModel(
            withoutStartupForTesting: (), fullConfigSaveCoordinator: coordinator, policyCore: .shared)
        let config: [String: Any] = [
            "schemaVersion": 1,
            "configRevision": 1,
            "customZones": zones.map { $0.toDictionary() },
            "dnsOverrides": overrides.map { $0.toDictionary() },
        ]
        XCTAssertEqual(
            viewModel.applyLoadedPersistedConfig(
                config, agentResponding: true, sourceDescription: "PolicyEditExactTextTests"),
            .loaded)
        return viewModel
    }

    private func savedDocument() async throws -> [String: Any] {
        for _ in 0..<100 where saves.isEmpty { await Task.yield() }
        return try XCTUnwrap(saves.last, "the edit must reach the save")
    }

    private func savedField(
        _ document: [String: Any], list: String, field: String
    ) throws -> [UInt8] {
        let rows = try XCTUnwrap(document[list] as? [[String: Any]])
        let row = try XCTUnwrap(rows.first)
        return Array(try XCTUnwrap(row[field] as? String).utf8)
    }

    func testTheModelsCompareTheTextByteForByte() {
        XCTAssertEqual(Self.kelvinName, Self.asciiName, "the premise: String == folds canonical equivalents")
        let id = UUID()
        XCTAssertNotEqual(
            ForwardZone(id: id, domain: Self.kelvinName, forwardIP: Self.target),
            ForwardZone(id: id, domain: Self.asciiName, forwardIP: Self.target))
        XCTAssertNotEqual(
            DNSOverride(id: id, domain: Self.kelvinName, value: Self.target, qtype: "A"),
            DNSOverride(id: id, domain: Self.asciiName, value: Self.target, qtype: "A"))
        XCTAssertNotEqual(
            DNSOverride(id: id, domain: "t.example", value: Self.composedE, qtype: "TXT"),
            DNSOverride(id: id, domain: "t.example", value: Self.decomposedE, qtype: "TXT"))
    }

    /// The Agent decides whether a retry is idempotent by comparing the
    /// payloads with each spelling kept: retyping a name or a value in another
    /// spelling is a different save, not the one already committed.
    func testTheSavePayloadKeepsEachSpelling() throws {
        let id = UUID().uuidString
        func config(revision: Int, domain: String, value: String) -> [String: Any] {
            [
                "configRevision": revision,
                "dnsOverrides": [["id": id, "domain": domain, "value": value, "qtype": "TXT", "enabled": true]],
            ]
        }
        let persisted = config(revision: 5, domain: Self.kelvinName, value: Self.decomposedE)

        XCTAssertEqual(
            try PreparedSaveProbe.prepare(
                incoming: config(revision: 4, domain: Self.kelvinName, value: Self.decomposedE),
                persisted: persisted
            ).status,
            .alreadyCommitted
        )
        XCTAssertEqual(
            try PreparedSaveProbe.prepare(
                incoming: config(revision: 4, domain: Self.asciiName, value: Self.composedE),
                persisted: persisted
            ).status,
            .conflict
        )
    }

    func testRetypingAZoneNameInASCIIIsSaved() async throws {
        let zone = ForwardZone(domain: Self.kelvinName, forwardIP: Self.target)
        let viewModel = try loadedViewModel(zones: [zone])
        var retyped = zone
        retyped.domain = Self.asciiName

        XCTAssertNil(viewModel.applyPolicyEdit(zones: [retyped]))

        XCTAssertEqual(Array(viewModel.customZones[0].domain.utf8), Array(Self.asciiName.utf8))
        let document = try await savedDocument()
        XCTAssertEqual(try savedField(document, list: "customZones", field: "domain"), Array(Self.asciiName.utf8))
    }

    func testRetypingALocalRecordNameInASCIIIsSaved() async throws {
        let override = DNSOverride(domain: Self.kelvinName, value: Self.target, qtype: "A")
        let viewModel = try loadedViewModel(overrides: [override])
        var retyped = override
        retyped.domain = Self.asciiName

        XCTAssertNil(viewModel.applyPolicyEdit(overrides: [retyped]))

        XCTAssertEqual(Array(viewModel.dnsOverrides[0].domain.utf8), Array(Self.asciiName.utf8))
        let document = try await savedDocument()
        XCTAssertEqual(try savedField(document, list: "dnsOverrides", field: "domain"), Array(Self.asciiName.utf8))
    }

    func testRetypingATXTValueInAnotherNormalizationFormIsSaved() async throws {
        let override = DNSOverride(domain: "t.example", value: Self.composedE, qtype: "TXT")
        let viewModel = try loadedViewModel(overrides: [override])
        var retyped = override
        retyped.value = Self.decomposedE

        XCTAssertNil(viewModel.applyPolicyEdit(overrides: [retyped]))

        XCTAssertEqual(Array(viewModel.dnsOverrides[0].value.utf8), [0x65, 0xCC, 0x81])
        let document = try await savedDocument()
        XCTAssertEqual(try savedField(document, list: "dnsOverrides", field: "value"), [0x65, 0xCC, 0x81])
    }

    func testAByteIdenticalEditIsNoSave() async throws {
        let zones = [ForwardZone(domain: Self.kelvinName, forwardIP: Self.target)]
        let overrides = [
            DNSOverride(domain: Self.kelvinName, value: Self.target, qtype: "A"),
            DNSOverride(domain: "t.example", value: Self.decomposedE, qtype: "TXT"),
        ]
        let viewModel = try loadedViewModel(zones: zones, overrides: overrides)

        XCTAssertNil(viewModel.applyPolicyEdit(zones: zones, overrides: overrides))

        for _ in 0..<100 { await Task.yield() }
        XCTAssertTrue(saves.isEmpty)
        XCTAssertEqual(Array(viewModel.customZones[0].domain.utf8), Array(Self.kelvinName.utf8))
        XCTAssertEqual(Array(viewModel.dnsOverrides[1].value.utf8), Array(Self.decomposedE.utf8))
    }
}
