// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import XCTest

@testable import MacDNS

/// `PublicTopLevelDomains.all` and the core's `PUBLIC_TLDS` come from the same
/// IANA file. Every Swift entry must draw the warning the core computes, so
/// the frozen reserved-TLD check in `DomainValidatorTests` runs on a list the
/// App actually warns about.
final class PublicTopLevelDomainsTests: XCTestCase {
    func testEverySwiftEntryDrawsTheCoreWarning() {
        let silent = PublicTopLevelDomains.all.filter { DomainValidator.publicTLDWarning(forOverrideDomain: $0) == nil }
        XCTAssertEqual(silent, [])
    }

    func testReservedAndUndelegatedNamesDrawNoWarning() {
        for name in DomainValidator.reservedTLDs.sorted() + ["server", "nas", "printer"] {
            XCTAssertNil(DomainValidator.publicTLDWarning(forOverrideDomain: name), name)
        }
    }
}
