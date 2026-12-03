// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Shared
import XCTest

@testable import MacDNS

/// Thin Swift facade smoke checks verifying that `DomainValidator` and
/// `DNSPolicySemanticPolicy` delegate to `ConfigOp`. Exhaustive domain and
/// address vectors live in `macdns-config` and
/// `macdns-resolver/src/domain_name.rs`.
final class DomainValidatorTests: XCTestCase {
    func testDomainValidatorDelegatesToConfigOp() {
        XCTAssertTrue(DomainValidator.isValid("example.com"))
        XCTAssertFalse(DomainValidator.isValid("a..b.com"))
        XCTAssertEqual(DomainValidator.canonicalHost("münchen.de"), "xn--mnchen-3ya.de")
        XCTAssertNotNil(DomainValidator.publicTLDWarning(forOverrideDomain: "Dev"))
        XCTAssertNil(DomainValidator.publicTLDWarning(forOverrideDomain: "server"))

        if case .success = DomainValidator.validateOverrideValue(
            String(repeating: "😀", count: 64),
            forType: "TXT"
        ) {
            XCTFail("TXT payload larger than 255 UTF-8 bytes must be rejected")
        }

        if case .failure = DomainValidator.validateIP("10.0.0.53") {
            XCTFail("usable IPv4 forward target must be accepted")
        }
        if case .success = DomainValidator.validateIP("0.0.0.0") {
            XCTFail("unusable IPv4 forward target must be rejected")
        }
    }

    func testSharedPolicyFacadeDelegatesToConfigOp() throws {
        let canonical = try DNSPolicySemanticPolicy.canonicalName("MÜNCHEN.DE", role: .overrideOwner).get()
        XCTAssertEqual(canonical, "xn--mnchen-3ya.de")
    }
}
