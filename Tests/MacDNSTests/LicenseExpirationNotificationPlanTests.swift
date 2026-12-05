// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import XCTest

@testable import MacDNS
@testable import Shared

/// Swift notification copy formatting over `LicenseDecisions.expirationNotificationPlan`.
/// Threshold math, IDs and `remove_ids` live in `macdns-license` and are
/// pinned by `LicenseDecisionsContractTests`.
final class LicenseExpirationNotificationPlanTests: XCTestCase {
    private let now = Date(timeIntervalSince1970: 1_700_000_000)

    func testTrialReminderCopyUsesTrialTitlesAndBodies() {
        let plan = LicenseExpirationNotificationPlan.make(
            for: licenseInfo(
                status: .trial,
                expiresAt: now.addingTimeInterval(48 * 60 * 60)
            ),
            now: now
        )

        XCTAssertEqual(plan.notifications.count, 4)
        XCTAssertEqual(plan.notifications.first?.title, "Trial Expiring Soon")
        XCTAssertEqual(
            plan.notifications.first?.body,
            "Your trial expires in 24 hours. Get a license to continue using MacDNS."
        )
        XCTAssertEqual(plan.notifications.last?.title, "Trial Expired")
        XCTAssertEqual(
            plan.notifications.last?.body,
            "Your trial has expired. Get a license to continue using MacDNS."
        )
    }

    func testPaidLicenseReminderCopyUsesLicenseTitlesAndBodies() {
        let plan = LicenseExpirationNotificationPlan.make(
            for: licenseInfo(
                status: .valid,
                expiresAt: now.addingTimeInterval(48 * 60 * 60)
            ),
            now: now
        )

        XCTAssertEqual(plan.notifications.count, 4)
        XCTAssertEqual(plan.notifications.first?.title, "License Expiring Soon")
        XCTAssertEqual(
            plan.notifications.first?.body,
            "Your license expires in 24 hours. Renew your subscription to continue using MacDNS."
        )
        XCTAssertEqual(plan.notifications.last?.title, "License Expired")
        XCTAssertEqual(
            plan.notifications.last?.body,
            "Your license has expired. Renew your subscription to continue using MacDNS."
        )
    }

    private func licenseInfo(
        status: LicenseStatus,
        expiresAt: Date?
    ) -> LicenseInfo {
        LicenseInfo(
            status: status,
            statusDescription: status.rawValue,
            expiresAt: expiresAt,
            licenseKey: status == .valid ? "paid-key" : nil,
            isServiceAllowed: true
        )
    }
}
