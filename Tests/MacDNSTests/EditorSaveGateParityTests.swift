// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Shared
import XCTest

@testable import MacDNS

/// An editor closes on the value it accepts, and the edit is lost when the
/// save gate then refuses it. Every field with a save-gate counterpart must
/// therefore never accept what that gate rejects.
final class EditorSaveGateParityTests: XCTestCase {
    private static let target = "192.0.2.1"

    private static let names = [
        // Wildcards
        "*.example.com", "*.Ａ.example", "*.test", "*.com", "*.münchen.de", "*.example.com.", "*.", "*",
        "*.*.example.com", "a.*.example.com",
        // Single labels and reserved TLDs
        "server", "test", "corp", "local", "localhost", "onion", "com", "Ａ", "ＴＥＳＴ", "１２３",
        "foo.local", "foo.test", "*.local",
        // IDNA spellings, approved and refused
        "Ａ.example", "K.example", "é.xn--4db", "☃.test", "corp\u{200B}.example", "ﬁ.example",
        "①.example", "ⅷ.example", "ⓐ.example", "ǅ.example", "é.xn--mnchen-3ya", "ab--é.example",
        "ab--cd.é", "٠.example", "x٣۳.example", "münchen.de", "xn--mnchen-3ya.de", "MÜNCHEN.DE",
        "faß.de", "a\u{3002}test", "example.１２３", "a\u{200C}.example",
        // Surrounding whitespace, root dot, empty labels, underscores, lengths
        " example.com", "example.com ", "host.example\u{200B}", "\u{200B}host.example", "example.com.",
        "a..b.com", ".a.com", "_sip.example.com", "-a.example.com", "example.123",
        String(repeating: "a", count: 64) + ".example",
        Array(repeating: String(repeating: "a", count: 63), count: 4).joined(separator: "."),
    ]

    // MARK: - Forward Zones

    func testForwardZoneEditorRefusesAWildcardApex() {
        for apex in ["*.Ａ.example", "*.example.com", "*.test", "*.example.com."] {
            XCTAssertNotNil(Self.saveRejection(zone: apex), "\(apex): the save gate must refuse it")
            guard case .failure(let error) = DomainValidator.validateForwardZone(apex) else {
                XCTFail("\(apex): the Forward Zones editor accepted an apex the save gate refuses")
                continue
            }
            XCTAssertEqual(error.localizedDescription, "wildcard is not allowed")
        }
    }

    func testForwardZoneEditorKeepsItsOwnMessagesAndAcceptsAnApex() {
        XCTAssertEqual(
            DomainValidator.validateForwardZone("*.com").failureMessage,
            DomainValidator.validate("*.com").failureMessage,
            "a fault the editor names itself keeps the editor's message"
        )
        for apex in ["corp.example", "Ａ.example", "test", "münchen.de"] {
            XCTAssertNil(DomainValidator.validateForwardZone(apex).failureMessage, apex)
        }
    }

    func testForwardZoneEditorNeverAcceptsWhatTheSaveGateRejects() {
        for apex in Self.names where DomainValidator.validateForwardZone(apex).failureMessage == nil {
            XCTAssertNil(Self.saveRejection(zone: apex), "\(apex): accepted by the editor")
        }
    }

    func testForwardTargetEditorNeverAcceptsWhatTheSaveGateRejects() {
        let targets = [
            "192.0.2.1", "127.0.0.1", "::1", "2001:db8::1", "0.0.0.0", "255.255.255.255", "224.0.0.1", "::",
            "ff02::1", "fe80::1%en0", "::ffff:0.0.0.0", "::ffff:224.0.0.1", "1.2.3", "01.2.3.4", "1.2.3.4 ",
            " 1.2.3.4", "1.2.3.4\u{200B}", "dns.example",
        ]
        for target in targets where DomainValidator.validateIP(target).failureMessage == nil {
            XCTAssertNil(
                Self.saveRejection(zone: "corp.example", forwardIP: target), "\(target): accepted by the editor")
        }
    }

    // MARK: - Overrides and Local Records

    /// The owner check of the Overrides editor, the menu bar popover and the
    /// Queries page shortcuts.
    func testOverrideOwnerEditorNeverAcceptsWhatTheSaveGateRejects() {
        for owner in Self.names
        where DomainValidator.validate(owner, allowsSingleLabelHost: true).failureMessage == nil {
            XCTAssertNil(
                Self.saveRejection(override: DNSOverride(domain: owner, value: Self.target, qtype: "A")),
                "\(owner): accepted by the editor")
        }
    }

    func testOverrideValueEditorNeverAcceptsWhatTheSaveGateRejects() {
        let targets = Self.names + [
            "a\\046b.example", "\\097.example", "_é.example", "host\\.café.example", "_sip._tcp.example.com",
        ]
        let values: [(qtype: String, values: [String])] = [
            ("CNAME", targets), ("PTR", targets), ("NS", targets),
            ("MX", targets + targets.map { "10 \($0)" } + ["65536 mail.example", "10  mail.example", " 10 mail.example"]),
            ("A", ["192.0.2.1", "1.2.3", "::1", " 192.0.2.1"]),
            ("AAAA", ["::1", "fe80::1%en0", "192.0.2.1", "::ffff:192.0.2.1"]),
            ("TXT", ["hello", " padded ", String(repeating: "x", count: 256), String(repeating: "😀", count: 64)]),
        ]
        for (qtype, candidates) in values {
            for value in candidates
            where DomainValidator.validateOverrideValue(value, forType: qtype).failureMessage == nil {
                XCTAssertNil(
                    Self.saveRejection(override: DNSOverride(domain: "host.example", value: value, qtype: qtype)),
                    "\(qtype) \(value): accepted by the editor")
            }
        }
    }

    // MARK: - Lists

    /// Spellings of one canonical name: fullwidth, Kelvin sign, case, root
    /// dot and A-label forms.
    private static let spellings: [[String]] = [
        ["a.example", "Ａ.example", "A.EXAMPLE", "a.example."],
        ["k.example", "\u{212A}.example"],
        ["é.xn--4db", "É.xn--4db", "xn--9ca.xn--4db"],
        ["münchen.de", "MÜNCHEN.DE", "xn--mnchen-3ya.de"],
    ]

    private static var spellingPairs: [(existing: String, proposed: String)] {
        spellings.flatMap { group in
            group.flatMap { existing in group.filter { $0 != existing }.map { (existing, $0) } }
        }
    }

    /// What the Forward Zones editor checks before it closes on `zone`.
    private static func zoneEditorRejection(saving zone: ForwardZone, in zones: [ForwardZone]) -> String? {
        DomainValidator.validateForwardZone(zone.domain).failureMessage
            ?? DomainValidator.validateIP(zone.forwardIP).failureMessage
            ?? DomainValidator.zoneListRejection(saving: zone, in: zones)
    }

    /// What the Overrides editor and the menu bar popover check before they
    /// close on `override`.
    private static func overrideEditorRejection(saving override: DNSOverride, in overrides: [DNSOverride]) -> String? {
        DomainValidator.validate(override.domain, allowsSingleLabelHost: true).failureMessage
            ?? DomainValidator.validateCNAMEExclusivity(
                domain: override.domain, qtype: override.qtype, existingOverrides: overrides,
                excludeId: overrides.contains { $0.id == override.id } ? override.id : nil)
            ?? DomainValidator.validateOverrideValue(override.value, forType: override.qtype).failureMessage
    }

    private static func replacing<Entry: Identifiable>(_ entry: Entry, in entries: [Entry]) -> [Entry] {
        entries.contains { $0.id == entry.id }
            ? entries.map { $0.id == entry.id ? entry : $0 } : entries + [entry]
    }

    func testForwardZoneEditorRefusesAnotherSpellingOfAnEnabledApex() {
        for (existing, proposed) in Self.spellingPairs {
            let zones = [ForwardZone(domain: existing, forwardIP: Self.target)]
            let zone = ForwardZone(domain: proposed, forwardIP: "192.0.2.2")
            let gate = Self.saveRejection(zones: zones + [zone], overrides: [])
            XCTAssertEqual(gate, "forward zone \(proposed): duplicate entry", "\(existing) + \(proposed)")
            XCTAssertEqual(
                Self.zoneEditorRejection(saving: zone, in: zones), gate,
                "\(existing) + \(proposed): the editor closed on a zone the save gate refuses")
        }
    }

    func testForwardZoneEditorAcceptsARowEditedInPlace() {
        let edited = ForwardZone(domain: "a.example", forwardIP: Self.target)
        let zones = [edited, ForwardZone(domain: "b.example", forwardIP: Self.target)]
        for spelling in Self.spellings[0] {
            let zone = ForwardZone(id: edited.id, domain: spelling, forwardIP: "192.0.2.2")
            XCTAssertNil(Self.saveRejection(zones: Self.replacing(zone, in: zones), overrides: []), spelling)
            XCTAssertNil(Self.zoneEditorRejection(saving: zone, in: zones), spelling)
        }
        let renamed = ForwardZone(id: edited.id, domain: "Ｂ.example", forwardIP: Self.target)
        XCTAssertEqual(Self.zoneEditorRejection(saving: renamed, in: zones), "forward zone Ｂ.example: duplicate entry")
    }

    /// The save gate publishes enabled zones only, so a disabled duplicate
    /// saves, and turning it on is what the gate refuses.
    func testForwardZoneEditorFollowsTheGateOnDisabledDuplicates() {
        let enabled = ForwardZone(domain: "a.example", forwardIP: Self.target)
        let disabled = ForwardZone(domain: "a.example", forwardIP: Self.target, enabled: false)
        let added = ForwardZone(domain: "Ａ.example", forwardIP: Self.target)
        XCTAssertNil(Self.saveRejection(zones: [disabled, added], overrides: []))
        XCTAssertNil(Self.zoneEditorRejection(saving: added, in: [disabled]))

        let off = ForwardZone(domain: "Ａ.example", forwardIP: Self.target, enabled: false)
        XCTAssertNil(Self.saveRejection(zones: [enabled, off], overrides: []))
        XCTAssertNil(Self.zoneEditorRejection(saving: off, in: [enabled]))

        var on = off
        on.enabled = true
        let gate = Self.saveRejection(zones: [enabled, on], overrides: [])
        XCTAssertNotNil(gate)
        XCTAssertEqual(DomainValidator.zoneListRejection(saving: on, in: [enabled, off]), gate)
    }

    func testOverrideEditorRefusesAnotherSpellingOfAnEnabledOwner() {
        let cases: [(existingType: String, existingValue: String, qtype: String, value: String)] = [
            ("A", "192.0.2.1", "A", "192.0.2.2"),
            ("A", "192.0.2.1", "CNAME", "target.example"),
            ("CNAME", "target.example", "AAAA", "2001:db8::1"),
            ("CNAME", "target.example", "CNAME", "other.example"),
        ]
        for (existing, proposed) in Self.spellingPairs {
            for record in cases {
                let overrides = [DNSOverride(domain: existing, value: record.existingValue, qtype: record.existingType)]
                let override = DNSOverride(domain: proposed, value: record.value, qtype: record.qtype)
                let label = "\(existing) \(record.existingType) + \(proposed) \(record.qtype)"
                XCTAssertNotNil(Self.saveRejection(zones: [], overrides: overrides + [override]), label)
                XCTAssertNotNil(
                    Self.overrideEditorRejection(saving: override, in: overrides),
                    "\(label): the editor closed on a record the save gate refuses")
            }
        }
    }

    func testOverrideEditorNeverAcceptsAPairTheSaveGateRejects() {
        let owners = Self.names.filter {
            DomainValidator.validate($0, allowsSingleLabelHost: true).failureMessage == nil
        }
        let records = [("A", Self.target), ("CNAME", "target.example")]
        for existing in owners {
            for (existingType, existingValue) in records {
                let overrides = [DNSOverride(domain: existing, value: existingValue, qtype: existingType)]
                for proposed in owners {
                    for (qtype, value) in records {
                        let override = DNSOverride(domain: proposed, value: value, qtype: qtype)
                        guard Self.overrideEditorRejection(saving: override, in: overrides) == nil else { continue }
                        XCTAssertNil(
                            Self.saveRejection(zones: [], overrides: overrides + [override]),
                            "\(existing) \(existingType) + \(proposed) \(qtype): accepted by the editor")
                    }
                }
            }
        }
    }

    func testOverrideEditorAcceptsARowEditedInPlace() {
        let edited = DNSOverride(domain: "a.example", value: Self.target, qtype: "CNAME")
        let overrides = [edited, DNSOverride(domain: "b.example", value: Self.target, qtype: "A")]
        for spelling in Self.spellings[0] {
            let override = DNSOverride(id: edited.id, domain: spelling, value: Self.target, qtype: "A")
            XCTAssertNil(Self.saveRejection(zones: [], overrides: Self.replacing(override, in: overrides)), spelling)
            XCTAssertNil(Self.overrideEditorRejection(saving: override, in: overrides), spelling)
        }
    }

    /// A disabled record that would conflict once on keeps its switch off
    /// (`cnameConflictMessage` in the Overrides page and the popover).
    func testOverrideEditorFollowsTheGateOnDisabledDuplicates() {
        let disabled = DNSOverride(domain: "a.example", value: "target.example", qtype: "CNAME", enabled: false)
        let added = DNSOverride(domain: "Ａ.example", value: Self.target, qtype: "A")
        XCTAssertNil(Self.saveRejection(zones: [], overrides: [disabled, added]))
        XCTAssertNil(Self.overrideEditorRejection(saving: added, in: [disabled]))

        var on = disabled
        on.enabled = true
        XCTAssertNotNil(Self.saveRejection(zones: [], overrides: [added, on]))
        XCTAssertNotNil(
            DomainValidator.validateCNAMEExclusivity(
                domain: disabled.domain, qtype: disabled.qtype, existingOverrides: [added, disabled],
                excludeId: disabled.id))
    }

    func testLocalRecordShortcutRefusesAnotherSpellingOfAnEnabledOwner() {
        for (existing, proposed) in Self.spellingPairs {
            let address = [DNSOverride(domain: existing, value: Self.target, qtype: "A")]
            XCTAssertNotNil(
                Self.saveRejection(
                    zones: [], overrides: address + [DNSOverride(domain: proposed, value: "192.0.2.2", qtype: "A")]))
            XCTAssertNotNil(
                LocalRecordShortcut.addCheck(host: proposed, qtype: "A", value: "192.0.2.2", in: address).error,
                "\(existing) + \(proposed)")
            XCTAssertNil(LocalRecordShortcut.adding(host: proposed, qtype: "A", value: "192.0.2.2", to: address))

            let alias = [DNSOverride(domain: existing, value: "target.example", qtype: "CNAME")]
            guard case .unavailable = LocalRecordShortcut.block(for: proposed, in: alias) else {
                XCTFail("\(existing) CNAME: Block was offered for \(proposed)")
                continue
            }
            XCTAssertNil(LocalRecordShortcut.blocking(proposed, in: alias))
        }
    }

    /// Whatever Block writes, the save gate accepts.
    func testLocalRecordShortcutBlockNeverWritesWhatTheSaveGateRejects() {
        let records: [[DNSOverride]] = Self.spellingPairs.flatMap { existing, _ in
            [
                [DNSOverride(domain: existing, value: "0.0.0.0", qtype: "A", enabled: false)],
                [DNSOverride(domain: existing, value: "::", qtype: "AAAA")],
                [DNSOverride(domain: existing, value: "target.example", qtype: "CNAME", enabled: false)],
                [DNSOverride(domain: existing, value: "mail.example", qtype: "MX")],
            ]
        }
        for overrides in records {
            for (_, proposed) in Self.spellingPairs {
                guard let blocked = LocalRecordShortcut.blocking(proposed, in: overrides) else { continue }
                XCTAssertNil(Self.saveRejection(zones: [], overrides: blocked), "\(overrides) + Block \(proposed)")
            }
        }
    }

    // MARK: - Save gate

    private static func saveRejection(zone domain: String, forwardIP: String = target) -> String? {
        saveRejection(zones: [ForwardZone(domain: domain, forwardIP: forwardIP)], overrides: [])
    }

    private static func saveRejection(override: DNSOverride) -> String? {
        saveRejection(zones: [], overrides: [override])
    }

    /// The Agent's admission of a full configuration: the structural gate,
    /// then the semantic gate on the entries it validated.
    private static func saveRejection(zones: [ForwardZone], overrides: [DNSOverride]) -> String? {
        let config: [String: Any] = [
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
        switch DNSPolicyStructuralPolicy.validate(config) {
        case .failure(.rejected(let reason)):
            return reason
        case .failure(.unavailable(let reason)):
            XCTFail("configuration core unavailable: \(reason)")
            return reason
        case .success(let validated):
            return DNSPolicySemanticPolicy.rejection(
                zones: validated.customZones, overrides: validated.dnsOverrides
            )?.reason
        }
    }
}

extension Result where Failure == DomainValidator.ValidationError {
    fileprivate var failureMessage: String? {
        if case .failure(let error) = self { return error.localizedDescription }
        return nil
    }
}
