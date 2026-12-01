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
                    XCTAssertEqual(action, .establishScopedForwarding)
                }
            }
        }
    }

    func testForwardingTransitionOrchestratorFailsClosedWhenCoreUnavailable() {
        let intent = ForwardingTransitionIntent(stopGeneration: 1, transitionGeneration: 2)
        var restarted = false
        XCTAssertFalse(
            ForwardingTransitionOrchestrator.restartIfCurrent(
                intent: intent,
                isCurrent: { true },
                restart: { _ in
                    restarted = true
                    return true
                },
                dylib: unavailable
            )
        )
        XCTAssertFalse(restarted)

        let snap = ForwardingTransitionSnapshot(
            stopGeneration: 1,
            transitionGeneration: 2,
            resolverRunning: true,
            forwardingEnabled: false
        )
        XCTAssertEqual(
            ForwardingTransitionOrchestrator.commitReadiness(
                captured: snap,
                current: { snap },
                setReady: { true },
                publish: { true },
                dylib: unavailable
            ),
            .readinessRejected
        )

        var enteredFailSafe = false
        var wokeReady = false
        let finishResult = ForwardingTransitionOrchestrator.finishCaptiveResolution(
            commitReadiness: { .committed(wasBypassing: false) },
            enterFailSafe: { enteredFailSafe = true },
            wakeReady: { wokeReady = true },
            republishNetworkProfile: {},
            dylib: unavailable
        )
        XCTAssertEqual(finishResult, .readinessRejected)
        XCTAssertTrue(enteredFailSafe)
        XCTAssertFalse(wokeReady)

        var publishedBypass = false
        XCTAssertEqual(
            ForwardingTransitionOrchestrator.commitFailSafeBypass(
                decide: { .claimFullBypass },
                restoreInterception: {},
                publishBypass: {
                    publishedBypass = true
                    return true
                },
                commit: { _ in (.published, false) },
                dylib: unavailable
            ),
            .noLongerNeeded
        )
        XCTAssertFalse(publishedBypass)

        var restoredOnKeepClosed = false
        XCTAssertEqual(
            ForwardingTransitionOrchestrator.commitFailSafeBypass(
                decide: { .keepProtectionClosed },
                restoreInterception: { restoredOnKeepClosed = true },
                publishBypass: { true },
                commit: { _ in (.published, false) },
                dylib: unavailable
            ),
            .noLongerNeeded
        )
        XCTAssertTrue(
            restoredOnKeepClosed,
            "keepProtectionClosed must restore interception even when core is unavailable"
        )

        var stoppedResolver = false
        var wokeProxy = false
        _ = ForwardingTransitionOrchestrator.enterFailSafe(
            commitBypass: { .bypassRejected },
            resolverIsRunning: { true },
            stopResolver: { stoppedResolver = true },
            wakeProxy: { wokeProxy = true },
            dylib: unavailable
        )
        XCTAssertTrue(stoppedResolver)
        XCTAssertTrue(wokeProxy)

        // When commitFailSafeBypass already restored interception (.noLongerNeeded),
        // enterFailSafe must NOT stop the resolver or wake proxy bypass.
        var stoppedOnNoOp = false
        var wokeOnNoOp = false
        XCTAssertEqual(
            ForwardingTransitionOrchestrator.enterFailSafe(
                commitBypass: { .noLongerNeeded },
                resolverIsRunning: { true },
                stopResolver: { stoppedOnNoOp = true },
                wakeProxy: { wokeOnNoOp = true },
                dylib: unavailable
            ),
            .noLongerNeeded
        )
        XCTAssertFalse(stoppedOnNoOp)
        XCTAssertFalse(wokeOnNoOp)

        var recoveryFailSafe: Bool?
        XCTAssertEqual(
            ForwardingTransitionOrchestrator.completeDirectDoHRecovery(
                isCurrent: { true },
                disableForwarding: { true },
                publishReadiness: { true },
                commitDisabledState: { false },
                enterFailSafe: { recoveryFailSafe = $0 },
                republishNetworkProfile: {},
                dylib: unavailable
            ),
            .stale
        )
        XCTAssertEqual(recoveryFailSafe, true)

        XCTAssertFalse(
            ForwardingTransitionOrchestrator.disableAndPublish(
                disableForwarding: { true },
                publishDisabledState: { true },
                dylib: unavailable
            )
        )
    }
}
