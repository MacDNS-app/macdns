// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared
import XCTest

@testable import MacDNSAgent

/// `dohProviders` is read from a user-writable `state.json`, so whatever it
/// holds must load with the result the 1.x Swift rule gave (known ids once
/// each, canonical order, defaults when none is known) and never stop the
/// process. Only a core that cannot answer may do that.
final class DoHProviderCanonicalizationTests: XCTestCase {
    /// Past `MAX_META_BYTES` (1 MiB) once sent as `meta`.
    private static let longUnknownID = String(repeating: "x", count: 1_100_000)

    func testLongUnknownIDNextToAKnownOneKeepsTheKnownOne() {
        XCTAssertEqual(DoHProviderID.canonicalized(["quad9", Self.longUnknownID]), [.quad9])
    }

    func testOversizedArrayKeepsTheKnownIDsInCanonicalOrder() {
        let raw = Array(repeating: "quad9", count: 200_000) + ["unknown"] + ["cloudflare"]
        XCTAssertEqual(DoHProviderID.canonicalized(raw), [.cloudflare, .quad9])
    }

    func testOnlyUnknownIDsFallBackToTheDefaults() {
        XCTAssertEqual(
            DoHProviderID.canonicalized([Self.longUnknownID, "Google"]),
            [.cloudflare, .google, .quad9]
        )
    }

    /// The reviewer's `state.json` through the Agent's configuration load.
    func testAgentLoadsTheReviewersProviders() throws {
        let raw: [String: Any] = ["dohProviders": ["quad9", Self.longUnknownID]]
        XCTAssertEqual(MacDNSAgent.resolverOptions(from: raw).dohProviders, [.quad9])
        let normalized = try XCTUnwrap(FullConfigNormalizationPolicy.normalized(raw))
        XCTAssertEqual(normalized["dohProviders"] as? [String], ["quad9"])
    }

    /// An array that is not all strings is not a provider list: the defaults
    /// apply, as in 1.x.
    func testNonStringJunkLoadsTheDefaults() throws {
        let raw: [String: Any] = ["dohProviders": ["quad9", 7, NSNull()] as [Any]]
        XCTAssertEqual(MacDNSAgent.resolverOptions(from: raw).dohProviders, [.cloudflare, .google, .quad9])
        let normalized = try XCTUnwrap(FullConfigNormalizationPolicy.normalized(raw))
        XCTAssertEqual(normalized["dohProviders"] as? [String], ["cloudflare", "google", "quad9"])
    }
}
