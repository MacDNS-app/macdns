// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared
import XCTest

@testable import MacDNSAgent

/// When the captive core library cannot run, every captive-portal policy facade
/// fails closed: no full bypass is granted, active bypasses are revoked, stale
/// approvals are dropped, connectivity falls back to retry, and forwarding
/// transitions refuse to publish or claim bypass.
final class CaptiveCoreUnavailableTests: XCTestCase {
    private let unavailable = CoreDylib(pathProvider: {
        .failure(.libraryNotFound(path: "/nonexistent", message: "no dylib in this test"))
    })

    // MARK: - Decision policy & approval

    func testDecisionPolicyNeverGrantsFullBypassWhenCoreUnavailable() {
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let activeApproval = CaptivePortalFullBypassApproval(
            networkIdentity: "wifi-cafe",
            expiresAt: now.addingTimeInterval(600)
        )

        let suspected = CaptivePortalDecisionPolicy(
            portalSuspected: true,
            networkIdentity: "wifi-cafe",
            approval: activeApproval,
            now: now
        )
        XCTAssertEqual(suspected.mode(dylib: unavailable), .none)
        XCTAssertNotEqual(suspected.mode(dylib: unavailable), .approvedFullBypass)

        let clear = CaptivePortalDecisionPolicy(
            portalSuspected: false,
            networkIdentity: "wifi-cafe",
            approval: activeApproval,
            now: now
        )
        XCTAssertEqual(clear.mode(dylib: unavailable), .none)

        XCTAssertEqual(
            CaptivePortalCompatibilityMode.from(
                fullBypassActive: true,
                forwarding: true,
                dylib: unavailable
            ),
            .approvedFullBypass
        )
        XCTAssertEqual(
            CaptivePortalCompatibilityMode.from(
                fullBypassActive: false,
                forwarding: true,
                dylib: unavailable
            ),
            .scopedForwarding
        )
        XCTAssertEqual(
            CaptivePortalCompatibilityMode.from(
                fullBypassActive: false,
                forwarding: false,
                dylib: unavailable
            ),
            .none
        )
    }

    func testDecisionPolicyContinuationRevokesBypassAndDropsApprovalWhenCoreUnavailable() {
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let activeApproval = CaptivePortalFullBypassApproval(
            networkIdentity: "wifi-cafe",
            expiresAt: now.addingTimeInterval(600)
        )

        for (bypass, approval) in [(true, activeApproval), (false, activeApproval), (false, nil)] as [(Bool, CaptivePortalFullBypassApproval?)] {
            XCTAssertEqual(
                CaptivePortalDecisionPolicy.continuation(
                    fullBypassActive: bypass,
                    networkIdentity: "wifi-cafe",
                    approval: approval,
                    now: now,
                    dylib: unavailable
                ),
                .revokeBypass
            )
        }
    }

    func testApprovalGrantAndAuthorizesFailClosedWhenCoreUnavailable() {
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let granted = CaptivePortalFullBypassApproval.grant(
            networkIdentity: "wifi-cafe",
            at: now,
            dylib: unavailable
        )
        XCTAssertLessThanOrEqual(granted.expiresAt, now)

        let liveApproval = CaptivePortalFullBypassApproval(
            networkIdentity: "wifi-cafe",
            expiresAt: now.addingTimeInterval(600)
        )
        XCTAssertFalse(
            liveApproval.authorizes(
                networkIdentity: "wifi-cafe",
                at: now,
                dylib: unavailable
            )
        )
    }
}
