// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Shared
import XCTest

/// Swift-side pre-filtering boundary for `DoHProviderID.canonicalized`:
/// `state.json` is user-writable, so Swift filters to known provider IDs before
/// crossing `ConfigOp` so oversized unknown IDs or arrays cannot push `meta`
/// past the 1 MiB bridge limit. Canonical ordering and normalization rules live
/// in `macdns-config/src/normalization/tests.rs`.
final class DoHProviderCanonicalizationTests: XCTestCase {
    func testLongUnknownIDNextToAKnownOneKeepsTheKnownOne() {
        let oversized = String(repeating: "x", count: 1_100_000)
        XCTAssertEqual(DoHProviderID.canonicalized([oversized, "quad9"]), [.quad9])
    }

    func testOversizedArrayKeepsTheKnownIDsInCanonicalOrder() {
        let huge = Array(repeating: "unknown", count: 200_000) + ["quad9", "cloudflare"]
        XCTAssertEqual(DoHProviderID.canonicalized(huge), [.cloudflare, .quad9])
    }
}
