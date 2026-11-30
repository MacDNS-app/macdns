// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import XCTest

@testable import Shared

/// `DNSPolicySemanticPolicy` as the 1B facade over `macdns_config::policy_semantic`.
/// Its rules are pinned by `DNSPolicySemanticPolicyTests` and the
/// `policy_validate_semantic` fixture. This pins what the facade adds: a core
/// that cannot answer rejects instead of returning a Swift verdict.
final class DNSPolicySemanticFacadeTests: XCTestCase {
    private let unreachable = CoreDylib(pathProvider: {
        .failure(.libraryNotFound(path: "/nonexistent", message: "no dylib in this test"))
    })

    func testUnreachableCoreRejectsTheValidPolicyItWouldAccept() {
        let zones = [ForwardZone(domain: "corp.example", forwardIP: "10.0.0.53")]
        let overrides = [DNSOverride(domain: "host.example", value: "192.0.2.1", qtype: "A")]
        XCTAssertNil(DNSPolicySemanticPolicy.rejection(zones: zones, overrides: overrides))

        let rejection = DNSPolicySemanticPolicy.rejection(
            zones: zones,
            overrides: overrides,
            dylib: unreachable
        )
        XCTAssertEqual(rejection?.reason.hasPrefix("configuration core unavailable: "), true)
    }

    func testUnreachableCoreAcceptsNoName() {
        XCTAssertEqual(
            try? DNSPolicySemanticPolicy.canonicalName("Host.Example.", role: .overrideOwner).get(),
            "host.example"
        )
        XCTAssertNil(
            try? DNSPolicySemanticPolicy.canonicalName(
                "host.example",
                role: .overrideOwner,
                dylib: unreachable
            ).get()
        )
        XCTAssertNil(DNSPolicySemanticPolicy.targetNameRejection("target.example."))
        XCTAssertNotNil(DNSPolicySemanticPolicy.targetNameRejection("target.example.", dylib: unreachable))
    }

    /// The entries are sent as typed values, so a record the structural gate
    /// would refuse still gets the semantic reason that names it.
    func testTypedEntriesSkipTheStructuralGate() {
        XCTAssertEqual(
            DNSPolicySemanticPolicy.rejection(
                zones: [],
                overrides: [DNSOverride(domain: " host.example", value: "192.0.2.1", qtype: "A")]
            ),
            nil,
            "the owner is trimmed by the semantic rules"
        )
        XCTAssertEqual(
            DNSPolicySemanticPolicy.rejection(
                zones: [],
                overrides: [DNSOverride(domain: "host.example", value: "x", qtype: "CAA")]
            ),
            nil,
            "a generic type is checked by name only"
        )
    }
}
