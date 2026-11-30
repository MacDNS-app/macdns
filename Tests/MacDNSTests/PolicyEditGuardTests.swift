// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Shared
import XCTest

@testable import MacDNS

/// Every App edit of the Forward Zones and Local Records lists goes through
/// `AppViewModel.applyPolicyEdit`, which applies it only when the save's
/// semantic gate admits the complete lists. An edit the save would refuse is
/// otherwise shown as done and then lost.
@MainActor
final class PolicyEditGuardTests: XCTestCase {
    private static let target = "192.0.2.1"

    private var saves: [[String: Any]] = []

    private func summary(_ overrides: [DNSOverride]) -> [String] {
        overrides.map { "\($0.domain) \($0.qtype) \($0.value) \($0.enabled ? "on" : "off")" }
    }

    private func zoneSummary(_ zones: [ForwardZone]) -> [String] {
        zones.map { "\($0.domain) \($0.forwardIP) \($0.enabled ? "on" : "off")" }
    }

    /// A view model showing `zones` and `overrides` as loaded state, with
    /// saves recorded instead of sent to the Agent.
    private func loadedViewModel(
        zones: [ForwardZone] = [],
        overrides: [DNSOverride] = [],
        policyCore: CoreDylib = .shared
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
            withoutStartupForTesting: (), fullConfigSaveCoordinator: coordinator, policyCore: policyCore)
        let config: [String: Any] = [
            "schemaVersion": 1,
            "configRevision": 1,
            "customZones": zones.map {
                ["id": $0.id.uuidString, "domain": $0.domain, "forwardIP": $0.forwardIP, "enabled": $0.enabled]
            },
            "dnsOverrides": overrides.map {
                [
                    "id": $0.id.uuidString, "domain": $0.domain, "value": $0.value, "qtype": $0.qtype,
                    "enabled": $0.enabled,
                ]
            },
        ]
        let outcome = viewModel.applyLoadedPersistedConfig(
            config, agentResponding: true, sourceDescription: "PolicyEditGuardTests")
        XCTAssertEqual(outcome, .loaded)
        return viewModel
    }

    private func assertUnchanged(
        _ viewModel: AppViewModel, zones: [ForwardZone], overrides: [DNSOverride],
        file: StaticString = #filePath, line: UInt = #line
    ) {
        XCTAssertEqual(viewModel.customZones, zones, file: file, line: line)
        XCTAssertEqual(viewModel.dnsOverrides, overrides, file: file, line: line)
    }

    // MARK: - Block with mixed spellings

    /// Codex Gate 8 round 8: Block turned the disabled `Ａ.example` row on
    /// beside the enabled `a.example` one, a duplicate the save refuses.
    func testBlockLeavesAnOffSpellingOffWhenAnotherSpellingIsOn() throws {
        let overrides = [
            DNSOverride(domain: "Ａ.example", value: "0.0.0.0", qtype: "A", enabled: false),
            DNSOverride(domain: "a.example", value: "0.0.0.0", qtype: "A"),
        ]
        let blocked = try XCTUnwrap(LocalRecordShortcut.blocking("a.example", in: overrides))
        XCTAssertEqual(
            summary(blocked),
            ["Ａ.example A 0.0.0.0 off", "a.example A 0.0.0.0 on", "a.example AAAA :: on"])
        XCTAssertNil(DNSPolicySemanticPolicy.rejection(zones: [], overrides: blocked))

        let viewModel = try loadedViewModel(overrides: overrides)
        XCTAssertTrue(viewModel.blockWithLocalRecords(host: "a.example"))
        XCTAssertEqual(summary(viewModel.dnsOverrides), summary(blocked))
        XCTAssertEqual(LocalRecordShortcut.block(for: "a.example", in: viewModel.dnsOverrides), .blocked)
    }

    func testBlockLeavesAnOffAAAASpellingOffWhenAnotherSpellingIsOn() throws {
        let overrides = [
            DNSOverride(domain: "Ａ.example", value: "::", qtype: "AAAA", enabled: false),
            DNSOverride(domain: "a.example", value: "::", qtype: "AAAA"),
        ]
        let blocked = try XCTUnwrap(LocalRecordShortcut.blocking("a.example", in: overrides))
        XCTAssertEqual(
            summary(blocked),
            ["Ａ.example AAAA :: off", "a.example AAAA :: on", "a.example A 0.0.0.0 on"])
        XCTAssertNil(DNSPolicySemanticPolicy.rejection(zones: [], overrides: blocked))
    }

    func testBlockStillTurnsOnAnOffSpellingWhenNoSpellingIsOn() throws {
        let overrides = [
            DNSOverride(domain: "Ａ.example", value: "0.0.0.0", qtype: "A", enabled: false),
            DNSOverride(domain: "a.example", value: "0.0.0.0", qtype: "A", enabled: false),
        ]
        let blocked = try XCTUnwrap(LocalRecordShortcut.blocking("a.example", in: overrides))
        XCTAssertEqual(
            summary(blocked),
            ["Ａ.example A 0.0.0.0 on", "a.example A 0.0.0.0 off", "a.example AAAA :: on"])
        XCTAssertNil(DNSPolicySemanticPolicy.rejection(zones: [], overrides: blocked))
    }

    func testUnblockRemovesTheBlockingRecordsOfEverySpelling() throws {
        let overrides = [
            DNSOverride(domain: "Ａ.example", value: "0.0.0.0", qtype: "A", enabled: false),
            DNSOverride(domain: "a.example", value: "0.0.0.0", qtype: "A"),
            DNSOverride(domain: "A.EXAMPLE.", value: "::", qtype: "AAAA"),
            DNSOverride(domain: "Ａ.example", value: "10 mail.example", qtype: "MX"),
            DNSOverride(domain: "b.example", value: "0.0.0.0", qtype: "A"),
        ]
        let viewModel = try loadedViewModel(overrides: overrides)
        XCTAssertEqual(LocalRecordShortcut.block(for: "a.example", in: overrides), .blocked)

        XCTAssertTrue(viewModel.unblockLocalRecords(host: "a.example"))

        XCTAssertEqual(
            summary(viewModel.dnsOverrides), ["Ａ.example MX 10 mail.example on", "b.example A 0.0.0.0 on"])
    }

    // MARK: - The guard, per mutation site

    /// Two enabled spellings of one record: a policy the save refuses. State
    /// written by an older build can hold it.
    private static let duplicates = [
        DNSOverride(domain: "a.example", value: target, qtype: "A"),
        DNSOverride(domain: "Ａ.example", value: target, qtype: "A"),
        DNSOverride(domain: "other.example", value: target, qtype: "A"),
    ]

    private static let duplicateZones = [
        ForwardZone(domain: "corp.example", forwardIP: target),
        ForwardZone(domain: "ＣＯＲＰ.example", forwardIP: target),
        ForwardZone(domain: "lab.example", forwardIP: target),
    ]

    /// Overrides page and menu bar popover: adding a record.
    func testAddingAnOverrideTheGateRefusesChangesNothing() throws {
        let overrides = [DNSOverride(domain: "a.example", value: Self.target, qtype: "A")]
        let viewModel = try loadedViewModel(overrides: overrides)
        let added = overrides + [DNSOverride(domain: "Ａ.example", value: Self.target, qtype: "A")]

        XCTAssertEqual(viewModel.applyPolicyEdit(overrides: added), "override Ａ.example A: duplicate entry")
        assertUnchanged(viewModel, zones: [], overrides: overrides)
        XCTAssertTrue(saves.isEmpty)
    }

    /// Overrides page: editing a row in place.
    func testEditingAnOverrideIntoADuplicateChangesNothing() throws {
        let overrides = [
            DNSOverride(domain: "a.example", value: Self.target, qtype: "A"),
            DNSOverride(domain: "b.example", value: Self.target, qtype: "A"),
        ]
        let viewModel = try loadedViewModel(overrides: overrides)
        var edited = overrides
        edited[1].domain = "Ａ.example"

        XCTAssertNotNil(viewModel.applyPolicyEdit(overrides: edited))
        assertUnchanged(viewModel, zones: [], overrides: overrides)
    }

    /// Overrides page switch and popover row: turning a record on.
    func testTurningOnAnOverrideTheGateRefusesChangesNothing() throws {
        let overrides = [
            DNSOverride(domain: "a.example", value: Self.target, qtype: "A"),
            DNSOverride(domain: "Ａ.example", value: Self.target, qtype: "A", enabled: false),
        ]
        let viewModel = try loadedViewModel(overrides: overrides)
        var toggled = overrides
        toggled[1].enabled = true

        XCTAssertNotNil(viewModel.applyPolicyEdit(overrides: toggled))
        assertUnchanged(viewModel, zones: [], overrides: overrides)
    }

    /// Overrides page: removing a row that leaves the list still refused.
    func testRemovingAnOverrideThatLeavesARefusedListChangesNothing() throws {
        let viewModel = try loadedViewModel(overrides: Self.duplicates)

        XCTAssertNotNil(viewModel.applyPolicyEdit(overrides: Self.duplicates.filter { $0.domain != "other.example" }))
        assertUnchanged(viewModel, zones: [], overrides: Self.duplicates)

        XCTAssertNil(viewModel.applyPolicyEdit(overrides: Self.duplicates.filter { $0.domain != "Ａ.example" }))
        XCTAssertEqual(viewModel.dnsOverrides.map(\.domain), ["a.example", "other.example"])
    }

    /// Queries page Block, Unblock and Add Local Record: the shortcuts' own
    /// checks pass, the guard still refuses a list the save would refuse.
    func testQueriesShortcutsChangeNothingTheGateRefuses() throws {
        let viewModel = try loadedViewModel(overrides: Self.duplicates)

        XCTAssertFalse(viewModel.blockWithLocalRecords(host: "ads.example"))
        assertUnchanged(viewModel, zones: [], overrides: Self.duplicates)

        XCTAssertFalse(viewModel.addLocalRecord(host: "new.example", qtype: "A", value: Self.target))
        assertUnchanged(viewModel, zones: [], overrides: Self.duplicates)

        let blocked = Self.duplicates + [DNSOverride(domain: "ads.example", value: "0.0.0.0", qtype: "A")]
        let blockedViewModel = try loadedViewModel(overrides: blocked)
        XCTAssertFalse(blockedViewModel.unblockLocalRecords(host: "ads.example"))
        assertUnchanged(blockedViewModel, zones: [], overrides: blocked)
        XCTAssertTrue(saves.isEmpty)
    }

    /// Forward Zones page: adding a zone.
    func testAddingAZoneTheGateRefusesChangesNothing() throws {
        let zones = [ForwardZone(domain: "corp.example", forwardIP: Self.target)]
        let viewModel = try loadedViewModel(zones: zones)
        let added = zones + [ForwardZone(domain: "ＣＯＲＰ.example", forwardIP: "192.0.2.2")]

        XCTAssertEqual(viewModel.applyPolicyEdit(zones: added), "forward zone ＣＯＲＰ.example: duplicate entry")
        assertUnchanged(viewModel, zones: zones, overrides: [])
    }

    /// Forward Zones page: editing a zone in place.
    func testEditingAZoneIntoADuplicateChangesNothing() throws {
        let zones = [
            ForwardZone(domain: "corp.example", forwardIP: Self.target),
            ForwardZone(domain: "lab.example", forwardIP: Self.target),
        ]
        let viewModel = try loadedViewModel(zones: zones)
        var edited = zones
        edited[1].domain = "Corp.Example."

        XCTAssertNotNil(viewModel.applyPolicyEdit(zones: edited))
        assertUnchanged(viewModel, zones: zones, overrides: [])
    }

    /// Forward Zones page switch: turning a zone on.
    func testTurningOnAZoneTheGateRefusesChangesNothing() throws {
        let zones = [
            ForwardZone(domain: "corp.example", forwardIP: Self.target),
            ForwardZone(domain: "ＣＯＲＰ.example", forwardIP: Self.target, enabled: false),
        ]
        let viewModel = try loadedViewModel(zones: zones)
        var toggled = zones
        toggled[1].enabled = true

        XCTAssertNotNil(viewModel.applyPolicyEdit(zones: toggled))
        assertUnchanged(viewModel, zones: zones, overrides: [])
    }

    /// Forward Zones page: removing a zone that leaves the list still refused.
    func testRemovingAZoneThatLeavesARefusedListChangesNothing() throws {
        let viewModel = try loadedViewModel(zones: Self.duplicateZones)

        XCTAssertNotNil(viewModel.applyPolicyEdit(zones: Self.duplicateZones.filter { $0.domain != "lab.example" }))
        assertUnchanged(viewModel, zones: Self.duplicateZones, overrides: [])
    }

    /// The gate judges both lists together: a zone edit is refused while the
    /// overrides it would be saved with are refused.
    func testAZoneEditIsJudgedWithTheCurrentOverrides() throws {
        let viewModel = try loadedViewModel(overrides: Self.duplicates)
        let zones = [ForwardZone(domain: "corp.example", forwardIP: Self.target)]

        XCTAssertNotNil(viewModel.applyPolicyEdit(zones: zones))
        assertUnchanged(viewModel, zones: [], overrides: Self.duplicates)
    }

    func testAnAdmittedEditIsAppliedAndSaved() async throws {
        let viewModel = try loadedViewModel()
        let zones = [ForwardZone(domain: "corp.example", forwardIP: Self.target)]
        let overrides = [DNSOverride(domain: "a.example", value: Self.target, qtype: "A")]

        XCTAssertNil(viewModel.applyPolicyEdit(zones: zones, overrides: overrides))

        XCTAssertEqual(zoneSummary(viewModel.customZones), ["corp.example 192.0.2.1 on"])
        XCTAssertEqual(summary(viewModel.dnsOverrides), ["a.example A 192.0.2.1 on"])
        for _ in 0..<100 where saves.isEmpty { await Task.yield() }
        XCTAssertFalse(saves.isEmpty, "an admitted edit must reach the save")
    }

    /// A core that cannot run gives no verdict, so no edit applies and the
    /// reason says why.
    func testACoreThatCannotRunRefusesEveryEdit() throws {
        let overrides = [DNSOverride(domain: "a.example", value: Self.target, qtype: "A")]
        let viewModel = try loadedViewModel(
            overrides: overrides,
            policyCore: CoreDylib(pathProvider: {
                .failure(.libraryNotFound(path: "/nonexistent", message: "no dylib in this test"))
            }))

        let reason = viewModel.applyPolicyEdit(overrides: [])
        XCTAssertNotNil(reason)
        assertUnchanged(viewModel, zones: [], overrides: overrides)
        XCTAssertFalse(viewModel.blockWithLocalRecords(host: "b.example"))
        assertUnchanged(viewModel, zones: [], overrides: overrides)
        XCTAssertNil(
            viewModel.applyPolicyEdit(zones: [], overrides: overrides), "an unchanged list is no edit to refuse")
    }
}
