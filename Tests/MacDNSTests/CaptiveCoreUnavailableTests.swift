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
        XCTAssertEqual(suspected.mode(dylib: unavailable), .scopedForwarding)
        XCTAssertNotEqual(suspected.mode(dylib: unavailable), .approvedFullBypass)

        let clear = CaptivePortalDecisionPolicy(
            portalSuspected: false,
            networkIdentity: "wifi-cafe",
            approval: activeApproval,
            now: now
        )
        XCTAssertEqual(clear.mode(dylib: unavailable), .none)
    }

    func testDecisionPolicyContinuationRevokesBypassAndDropsApprovalWhenCoreUnavailable() {
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let activeApproval = CaptivePortalFullBypassApproval(
            networkIdentity: "wifi-cafe",
            expiresAt: now.addingTimeInterval(600)
        )

        XCTAssertEqual(
            CaptivePortalDecisionPolicy.continuation(
                fullBypassActive: true,
                networkIdentity: "wifi-cafe",
                approval: activeApproval,
                now: now,
                dylib: unavailable
            ),
            .revokeBypass
        )
        XCTAssertEqual(
            CaptivePortalDecisionPolicy.continuation(
                fullBypassActive: false,
                networkIdentity: "wifi-cafe",
                approval: activeApproval,
                now: now,
                dylib: unavailable
            ),
            .dropApproval
        )
        XCTAssertEqual(
            CaptivePortalDecisionPolicy.continuation(
                fullBypassActive: false,
                networkIdentity: "wifi-cafe",
                approval: nil,
                now: now,
                dylib: unavailable
            ),
            .none
        )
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

    func testApprovalActivationNeverAppliesImmediatelyWhenCoreUnavailable() {
        for status: CaptivePortalStatus in [.unknown, .normal, .captive, .dnsIntercepted] {
            XCTAssertFalse(
                CaptiveApprovalActivationPolicy.appliesImmediately(
                    detectorStatus: status,
                    fullBypassActive: false,
                    dylib: unavailable
                )
            )
            XCTAssertFalse(
                CaptiveApprovalActivationPolicy.appliesImmediately(
                    detectorStatus: status,
                    fullBypassActive: true,
                    dylib: unavailable
                )
            )
        }
    }

    // MARK: - Connectivity policy & confirmation tracker

    func testConnectivityPolicyFailsClosedWhenCoreUnavailable() {
        XCTAssertEqual(
            CaptiveConnectivityPolicy.decide(
                http: .normal,
                directDoH: .success,
                networkDNS: .notRun,
                resolver: .available(warmingUp: false),
                dylib: unavailable
            ),
            .retry
        )
        XCTAssertEqual(
            CaptiveConnectivityPolicy.decide(
                http: .captive,
                directDoH: .notRun,
                networkDNS: .notRun,
                resolver: .unavailable,
                dylib: unavailable
            ),
            .retry
        )
        XCTAssertFalse(
            CaptiveConnectivityPolicy.needsNetworkDNSProbe(
                http: .normal,
                directDoH: .failure,
                resolver: .available(warmingUp: false),
                dylib: unavailable
            )
        )
    }

    func testConnectivityTrackerFailsClosedWithoutMutatingConfirmedOutcome() {
        var tracker = CaptiveConnectivityConfirmationTracker(
            confirmationsRequired: 1,
            dylib: unavailable
        )
        XCTAssertEqual(tracker.consume(.candidate(.healthy)), .retry)
        XCTAssertNil(tracker.confirmedOutcome)

        XCTAssertEqual(tracker.consume(.candidate(.captive)), .retry)
        XCTAssertNil(tracker.confirmedOutcome)
    }

    // MARK: - Forwarding transition & compatibility policies

    func testForwardingTransitionPolicyFailsClosedWhenCoreUnavailable() {
        XCTAssertNil(
            ForwardingTransitionPolicy.nextIntent(
                currentStopGeneration: 1,
                currentTransitionGeneration: 2,
                currentLifecycleGeneration: 3,
                callbackLifecycleGeneration: 3,
                acceptingCallbacks: true,
                isStopping: false,
                resolverRunning: true,
                captiveBypassEnabled: false,
                dylib: unavailable
            )
        )

        let intent = ForwardingTransitionIntent(stopGeneration: 1, transitionGeneration: 2)
        XCTAssertFalse(
            ForwardingTransitionPolicy.isCurrentIntent(
                intent,
                currentStopGeneration: 1,
                currentTransitionGeneration: 2,
                isStopping: false,
                resolverRunning: true,
                captiveBypassEnabled: false,
                dylib: unavailable
            )
        )

        let snapshot = ForwardingTransitionSnapshot(
            stopGeneration: 1,
            transitionGeneration: 2,
            resolverRunning: true,
            forwardingEnabled: false
        )
        XCTAssertFalse(
            ForwardingTransitionPolicy.mayPublish(
                captured: snapshot,
                current: snapshot,
                dylib: unavailable
            )
        )

        XCTAssertEqual(
            ForwardingTransitionPolicy.generationAfterFailSafeStateChange(
                expectedGeneration: 5,
                currentGeneration: 5,
                dylib: unavailable
            ),
            6
        )
    }

    func testFailSafeAuthorizationNeverClaimsFullBypassWhenCoreUnavailable() {
        let combinations: [(Bool, Bool, Bool, Bool, Bool)] = [
            (false, true, true, false, true),
            (false, true, true, true, true),
            (false, true, false, true, true),
            (false, true, false, false, true),
            (true, true, true, true, true),
            (false, false, true, true, true),
        ]
        for (isStopping, stopMatches, transitionMatches, bypassActive, authorized) in combinations {
            let action = ForwardingFailSafeAuthorizationPolicy.action(
                isStopping: isStopping,
                stopGenerationMatches: stopMatches,
                transitionGenerationMatches: transitionMatches,
                bypassAlreadyActive: bypassActive,
                fullBypassAuthorized: authorized,
                dylib: unavailable
            )
            XCTAssertNotEqual(action, .claimFullBypass)
        }
    }

    func testCompatibilityTransitionNeverKeepsApprovedBypassWhenCoreUnavailable() {
        for forwarding in [false, true] {
            for fullBypass in [false, true] {
                for portalCleared in [false, true] {
                    let action = CompatibilityTransitionPolicy.action(
                        forwardingEnabled: forwarding,
                        fullBypassActive: fullBypass,
                        portalCleared: portalCleared,
                        dylib: unavailable
                    )
                    XCTAssertNotEqual(action, .keepApprovedBypass)
                    XCTAssertEqual(
                        action,
                        forwarding ? .keepScopedForwarding : .establishScopedForwarding
                    )
                }
            }
        }
    }

    // MARK: - Polling phase & HTTP probe classification

    func testCaptivePollingPhaseFailsClosedWhenCoreUnavailable() {
        var polling = CaptivePollingPhase(maxAttempts: 5, dylib: unavailable)
        XCTAssertEqual(
            polling.confirmCaptive(statusChanged: true, isPolling: false),
            .remainInHealthCheck
        )
        XCTAssertEqual(polling.attempts, 0)
        XCTAssertFalse(polling.isExhausted)

        XCTAssertFalse(polling.recordAttempt())
        XCTAssertEqual(polling.attempts, 0)
        XCTAssertFalse(polling.isExhausted)
    }

    func testHTTPProbeClassificationFailsClosedWhenCoreUnavailable() {
        let successBody = Data("<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>".utf8)
        XCTAssertEqual(
            CaptivePortalDetector.classifyHTTPProbe(
                transportErrorKind: "none",
                statusCode: 200,
                body: successBody,
                dylib: unavailable
            ),
            .error
        )
        XCTAssertEqual(
            CaptivePortalDetector.classifyHTTPProbe(
                transportErrorKind: "too_many_redirects",
                statusCode: nil,
                body: nil,
                dylib: unavailable
            ),
            .error
        )
    }
}
