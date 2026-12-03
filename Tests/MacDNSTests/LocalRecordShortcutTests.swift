// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Shared
import XCTest

@testable import MacDNS

/// How the App applies the core's Local Record answers: the indexes it turns
/// on or removes, and the records it appends with new IDs. The decisions are
/// replayed in `macdns-config` (`validate-local_record_*.json`).
final class LocalRecordShortcutTests: XCTestCase {
    private func record(_ domain: String, _ qtype: String, _ value: String, enabled: Bool = true) -> DNSOverride {
        DNSOverride(domain: domain, value: value, qtype: qtype, enabled: enabled)
    }

    private func summary(_ overrides: [DNSOverride]) -> [String] {
        overrides.map { "\($0.domain) \($0.qtype) \($0.value) \($0.enabled ? "on" : "off")" }
    }

    func testBlockTurnsOnTheRecordAtItsIndexAndAppendsTheMissingOneWithANewID() throws {
        let existing = [
            record("nas.lan", "A", "10.0.0.5"),
            record("ads.example.com", "A", "0.0.0.0", enabled: false),
        ]

        let blocked = try XCTUnwrap(LocalRecordShortcut.blocking("ads.example.com", in: existing))

        XCTAssertEqual(
            summary(blocked),
            ["nas.lan A 10.0.0.5 on", "ads.example.com A 0.0.0.0 on", "ads.example.com AAAA :: on"])
        XCTAssertEqual(blocked.prefix(2).map(\.id), existing.map(\.id), "existing records keep their IDs")
        XCTAssertFalse(existing.map(\.id).contains(blocked[2].id))
    }

    func testUnblockRemovesTheIndexesTheCoreNamesAndKeepsTheRest() throws {
        let existing = [
            record("ads.example.com", "A", "0.0.0.0"),
            record("ads.example.com", "MX", "10 mail.example.com"),
            record("ADS.example.com", "AAAA", "::"),
            record("other.example.com", "A", "0.0.0.0"),
        ]

        let unblocked = try XCTUnwrap(LocalRecordShortcut.unblocking("ads.example.com", in: existing))

        XCTAssertEqual(unblocked.map(\.id), [existing[1].id, existing[3].id])
    }

    func testAddingAppendsAnEnabledRecordWithANewID() throws {
        let existing = [record("nas.lan", "A", "10.0.0.5")]

        let added = try XCTUnwrap(
            LocalRecordShortcut.adding(host: "api.example.com", qtype: "AAAA", value: "fd00::9", to: existing))

        XCTAssertEqual(summary(added), ["nas.lan A 10.0.0.5 on", "api.example.com AAAA fd00::9 on"])
        XCTAssertNotEqual(added[1].id, existing[0].id)
        XCTAssertNil(LocalRecordShortcut.adding(host: "api.example.com", qtype: "A", value: "", to: existing))
    }
}
