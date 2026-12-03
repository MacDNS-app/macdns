// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Shared
import XCTest

/// An App and an Agent of different builds share `LicenseInfo` over XPC
/// during an upgrade, in either order.
final class LicenseInfoWireCompatibilityTests: XCTestCase {
    /// `LicenseInfo` as the build before `trialHoursRemaining` left the wire
    /// decoded it (`Sources/Shared/LicenseModels.swift` at c0b17c59).
    private struct PreviousBuildLicenseInfo: Decodable {
        let status: LicenseStatus
        let statusDescription: String
        let expiresAt: Date?
        let trialDaysRemaining: Int?
        let trialHoursRemaining: Int?
        let licenseKey: String?
        let isServiceAllowed: Bool
        let blockReason: String?
    }

    func testPreviousAppDecodesInfoThisAgentSends() throws {
        let info = LicenseInfo(
            status: .trial,
            statusDescription: "Trial: 5 hours left",
            expiresAt: Date(timeIntervalSinceReferenceDate: 800_000_000),
            trialDaysRemaining: 0,
            isServiceAllowed: true
        )
        let wire = try JSONCoding.encoder.encode(info)

        let keys = try XCTUnwrap(JSONSerialization.jsonObject(with: wire) as? [String: Any]).keys
        XCTAssertFalse(keys.contains("trialHoursRemaining"))
        let previous = try JSONCoding.decoder.decode(PreviousBuildLicenseInfo.self, from: wire)
        XCTAssertEqual(previous.status, .trial)
        XCTAssertEqual(previous.statusDescription, "Trial: 5 hours left")
        XCTAssertEqual(previous.trialDaysRemaining, 0)
        XCTAssertNil(previous.trialHoursRemaining)
        XCTAssertTrue(previous.isServiceAllowed)
    }

    func testThisAppDecodesInfoThePreviousAgentSends() throws {
        let wire = Data(
            """
            {"status":"trial","statusDescription":"Trial: 5 hours left","expiresAt":800000000,\
            "trialDaysRemaining":0,"trialHoursRemaining":5,"isServiceAllowed":true}
            """.utf8)

        let info = try JSONCoding.decoder.decode(LicenseInfo.self, from: wire)

        XCTAssertEqual(info.status, .trial)
        XCTAssertEqual(info.statusDescription, "Trial: 5 hours left")
        XCTAssertEqual(info.trialDaysRemaining, 0)
        XCTAssertTrue(info.isServiceAllowed)
    }
}
