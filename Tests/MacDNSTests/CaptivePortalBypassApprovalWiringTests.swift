// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import ObjectiveC
import Shared
import XCTest

@testable import MacDNSAgent

/// The approval is the only writer of `captive_full_bypass_approval`, so it decides
/// whether the whole DNS security model can be switched off. The pure policy is
/// covered in `CaptivePortalDecisionPolicyTests` and `macdns-agent` unit tests;
/// the selected source structure in `captive_orch.rs`, `MacDNSXPCProtocol`, and
/// `XPCClient.swift` is checked here.
final class CaptivePortalBypassApprovalWiringTests: XCTestCase {
    private static let captiveOrchPath = "rust-resolver/crates/macdns-agent/src/captive_orch.rs"

    func testXPCInterfaceExposesTheApprovalEntrypoint() throws {
        let description = protocol_getMethodDescription(
            MacDNSXPCProtocol.self,
            NSSelectorFromString("approveCaptivePortalBypassWithReply:"),
            true,
            true
        )

        XCTAssertNotNil(
            description.name,
            "MacDNSXPCProtocol must expose approveCaptivePortalBypass; the approval has no other writer"
        )
    }

    /// The grant must bind to the network attached at grant time and must come
    /// from `CaptivePortalFullBypassApproval::grant`, whose deadline is derived
    /// from the grant instant, never from a probe result.
    func testAgentGrantsOnlyANetworkBoundApproval() throws {
        let body = try methodBody(
            of: "pub fn approve_captive_bypass",
            in: Self.captiveOrchPath
        )

        XCTAssertTrue(
            body.contains("self.host.current_network_identity()"),
            "the approval must bind to the currently attached network"
        )
        XCTAssertTrue(
            body.contains("CaptivePortalFullBypassApproval::grant(identity, now)"),
            "the approval must come from the grant factory bound to that identity"
        )
        XCTAssertTrue(
            body.contains("return false;"),
            "an unidentifiable network must refuse the grant"
        )
    }

    /// An agent that predates the method makes NSXPC fail the message instead of
    /// answering it. The error handler must report a refusal, never an approval.
    func testAppApprovalCallFailsClosedWithoutAnAgentThatImplementsIt() throws {
        let body = try methodBody(
            of: "func approveCaptivePortalBypass",
            in: "Sources/MacDNS/Services/XPCClient.swift"
        )

        XCTAssertTrue(
            body.contains("getProxy { _ in completion(false) }"),
            "an unreachable or older agent must resolve the approval as refused"
        )
    }

    /// Pressing the button while the constrained compatibility mode is already
    /// running has to change something. A probe re-confirmation cannot deliver
    /// the approval, so the grant has to be applied on its own.
    func testAGrantedApprovalAppliesToAPortalTheDetectorAlreadySuspects() throws {
        XCTAssertTrue(try evalAppliesImmediately(detectorStatus: "captive", fullBypassActive: false))
        XCTAssertTrue(try evalAppliesImmediately(detectorStatus: "dns_intercepted", fullBypassActive: false))
    }

    func testAGrantedApprovalChangesNothingWithoutASuspectedPortal() throws {
        XCTAssertFalse(
            try evalAppliesImmediately(detectorStatus: "normal", fullBypassActive: false),
            "an approval must not switch protection off on a healthy network"
        )
        XCTAssertFalse(
            try evalAppliesImmediately(detectorStatus: "unknown", fullBypassActive: false)
        )
        XCTAssertFalse(
            try evalAppliesImmediately(detectorStatus: "captive", fullBypassActive: true),
            "a bypass that is already running needs no second transition"
        )
    }

    /// Leaving the bypass returns to the constrained compatibility mode for
    /// every status that could have justified the grant. Restoring only for
    /// `.captive` would drop a known-intercepted network into unconstrained
    /// resolution.
    func testLeavingTheBypassCoversEveryStatusAGrantCouldHaveCovered() throws {
        XCTAssertTrue(try evalNeedsConstrainedForwarding(detectorStatus: "captive"))
        XCTAssertTrue(try evalNeedsConstrainedForwarding(detectorStatus: "dns_intercepted"))
        XCTAssertFalse(try evalNeedsConstrainedForwarding(detectorStatus: "normal"))
        XCTAssertFalse(try evalNeedsConstrainedForwarding(detectorStatus: "unknown"))
    }

    /// The reconciliation pass reads the approval, then acts on it outside that
    /// read. A grant that landed in between owns the decision, so revoking on
    /// the stale one would kill the new approval before its transition runs.
    func testRevocationStopsWhenTheApprovalItReadWasReplaced() throws {
        let body = try methodBody(
            of: "fn reconcile_captive_full_bypass_authorization",
            in: Self.captiveOrchPath
        )
        let branch = try XCTUnwrap(
            body.range(of: "CaptiveFullBypassContinuation::RevokeBypass => {"),
            "reconciliation must handle RevokeBypass"
        )
        let revocation = String(body[branch.upperBound...])

        let clear = try XCTUnwrap(
            revocation.range(
                of: "if !self.clear_captive_full_bypass_approval(approval_record.as_ref()) {"
            ),
            "revocation must abort when the approval it evaluated is no longer current"
        )
        let restore = try XCTUnwrap(
            revocation.range(of: "self.restore_protection_after_approval_lapsed(")
        )

        XCTAssertTrue(
            clear.lowerBound < restore.lowerBound,
            "the guard must run before protection is restored"
        )
    }

    /// Structurally requires a direct rearm in the keep branch.
    func testKeepBypassSourceBranchContainsADirectDeadlineRearm() throws {
        let body = try methodBody(
            of: "fn reconcile_captive_full_bypass_authorization",
            in: Self.captiveOrchPath
        )

        XCTAssertTrue(
            keptBypassHasScopedRearm(in: body),
            "the KeepBypass branch must directly rearm the deadline"
        )
    }

    /// Checks retry placement under the still-bypassed condition.
    func testRestorationSourceSchedulesRetryInsideStillBypassedGuard() throws {
        let body = try methodBody(
            of: "fn restore_protection_after_approval_lapsed",
            in: Self.captiveOrchPath
        )

        XCTAssertTrue(
            restorationHasScopedRetry(in: body),
            "the still-bypassed branch must schedule a retry before returning"
        )
    }

    func testRearmGuardRejectsACallMovedToAnotherSwitchCase() throws {
        let body = try methodBody(
            of: "fn reconcile_captive_full_bypass_authorization",
            in: Self.captiveOrchPath
        )
        let moved = body.replacingOccurrences(
            of:
                """
                            CaptiveFullBypassContinuation::KeepBypass => {
                                self.rearm_captive_approval_expiry_timer(approval.as_ref());
                            }
                            CaptiveFullBypassContinuation::DropApproval => {
                """,
            with:
                """
                            CaptiveFullBypassContinuation::KeepBypass => {
                                return;
                            }
                            CaptiveFullBypassContinuation::DropApproval => {
                                self.rearm_captive_approval_expiry_timer(approval.as_ref());
                """
        )

        XCTAssertNotEqual(moved, body, "The mutation must move the rearm call")
        XCTAssertFalse(keptBypassHasScopedRearm(in: moved))
    }

    private func keptBypassHasScopedRearm(in body: String) -> Bool {
        guard let start = body.range(of: "CaptiveFullBypassContinuation::KeepBypass => {") else {
            return false
        }
        let remainder = body[start.upperBound...]
        guard let end = remainder.range(of: "\n            }") else { return false }
        return remainder[..<end.lowerBound].trimmingCharacters(in: .whitespacesAndNewlines)
            == "self.rearm_captive_approval_expiry_timer(approval.as_ref());"
    }

    func testRearmGuardRejectsAnUnreachableCallInTheKeepBranch() throws {
        let body = try methodBody(
            of: "fn reconcile_captive_full_bypass_authorization",
            in: Self.captiveOrchPath
        )
        let unreachable = body.replacingOccurrences(
            of: "CaptiveFullBypassContinuation::KeepBypass => {",
            with: "CaptiveFullBypassContinuation::KeepBypass => {\n                return;"
        )

        XCTAssertNotEqual(unreachable, body)
        XCTAssertFalse(keptBypassHasScopedRearm(in: unreachable))
    }

    func testRetryGuardRejectsACallMovedOutsideTheStillBypassedBranch() throws {
        let body = try methodBody(
            of: "fn restore_protection_after_approval_lapsed",
            in: Self.captiveOrchPath
        )
        let call = "self.start_captive_approval_expiry_timer(retry_secs);"
        let moved = body.replacingOccurrences(of: call, with: "") + "\n" + call

        XCTAssertTrue(body.contains(call), "The mutation must move an existing retry call")
        XCTAssertFalse(restorationHasScopedRetry(in: moved))
    }

    func testRetryGuardRejectsAnUnreachableCallAndAnInvertedCondition() throws {
        let body = try methodBody(
            of: "fn restore_protection_after_approval_lapsed",
            in: Self.captiveOrchPath
        )
        let unreachable = body.replacingOccurrences(
            of: "            self.start_captive_approval_expiry_timer(retry_secs);",
            with: "            return;\n            self.start_captive_approval_expiry_timer(retry_secs);"
        )
        let inverted = body.replacingOccurrences(
            of: "if after_snap.captive_portal_bypass_enabled {",
            with: "if !after_snap.captive_portal_bypass_enabled {"
        )

        XCTAssertNotEqual(unreachable, body)
        XCTAssertNotEqual(inverted, body)
        XCTAssertFalse(restorationHasScopedRetry(in: unreachable))
        XCTAssertFalse(restorationHasScopedRetry(in: inverted))
    }

    private func restorationHasScopedRetry(in body: String) -> Bool {
        let condition = "if after_snap.captive_portal_bypass_enabled {"
        guard let start = body.range(of: condition) else { return false }
        let remainder = body[start.upperBound...]
        guard let end = remainder.range(of: "\n        }") else { return false }
        let branch = String(remainder[..<end.lowerBound])
        let call = "self.start_captive_approval_expiry_timer(retry_secs);"
        guard let retry = branch.range(of: call) else { return false }
        let beforeRetry = branch[..<retry.lowerBound]
        // Only the replacement-approval early-return block (`if after_snap.has_approval() { ... }`)
        // may return before scheduling retry.
        let strippedApprovalGuard: String
        if let guardEnd = beforeRetry.range(of: "            }") {
            strippedApprovalGuard = String(beforeRetry[guardEnd.upperBound...])
        } else {
            strippedApprovalGuard = String(beforeRetry)
        }
        return strippedApprovalGuard.range(of: #"(?m)^\s*return\b"#, options: .regularExpression) == nil
    }

    /// Runtime state only: a `Codable` approval could be written into
    /// `state.json`, which would outlive both the window and the network.
    func testTheApprovalCannotBeEncodedIntoPersistedState() {
        XCTAssertFalse(
            CaptivePortalFullBypassApproval.self is any Codable.Type,
            "the approval must stay memory-only"
        )
    }

    /// Approval expiry must use wall-clock deadlines and wake must reconcile
    /// both license admission and captive approval so macOS sleep cannot extend
    /// either window past its deadline.
    func testWakeAndApprovalExpiryUseWallClockAndReconcileOnWake() throws {
        let timerBody = try methodBody(
            of: "pub fn start_captive_approval_expiry_timer",
            in: Self.captiveOrchPath
        )
        XCTAssertTrue(
            timerBody.contains("self.clock.now_unix_secs()"),
            "approval expiry timer must schedule against wall-clock time so macOS sleep does not extend the 900s bypass window"
        )
        XCTAssertFalse(
            timerBody.contains("Instant::now()"),
            "approval expiry timer must not use monotonic Instant"
        )

        let wakeBody = try methodBody(
            of: "pub fn system_did_wake",
            in: Self.captiveOrchPath
        )
        XCTAssertTrue(
            wakeBody.contains("self.license_reconcile_after_wake()"),
            "system_did_wake must ask license admission to reconcile deadlines elapsed during sleep"
        )
        XCTAssertTrue(
            wakeBody.contains("CaptiveOrchTask::ReconcileApproval"),
            "system_did_wake must reconcile captive bypass approval expiry on wake"
        )

        let recoveryBody = try methodBody(
            of: "fn complete_verified_direct_doh_recovery",
            in: Self.captiveOrchPath
        )
        XCTAssertTrue(
            recoveryBody.contains("self.reconcile_effective_forwarding_mode("),
            "complete_verified_direct_doh_recovery must reconcile is_in_forwarding_mode when invalidated after disable_forwarding()"
        )
    }

    // MARK: - Helpers

    private func evalAppliesImmediately(
        detectorStatus: String,
        fullBypassActive: Bool
    ) throws -> Bool {
        let op = "approval_activation_applies_immediately"
        let data = try CaptiveOp.run([
            "op": op,
            "detector_status": detectorStatus,
            "full_bypass_active": fullBypassActive,
        ]).get()
        return try CaptiveOp.boolean(data, "applies_immediately", op: op).get()
    }

    private func evalNeedsConstrainedForwarding(detectorStatus: String) throws -> Bool {
        let op = "approval_activation_needs_constrained_forwarding"
        let data = try CaptiveOp.run([
            "op": op,
            "detector_status": detectorStatus,
        ]).get()
        return try CaptiveOp.boolean(data, "needs_constrained_forwarding", op: op).get()
    }

    // MARK: - Source inspection

    private func methodBody(
        of declaration: String,
        in relativePath: String
    ) throws -> String {
        let contents = try source(relativePath)
        let start = try XCTUnwrap(
            contents.range(of: declaration),
            "\(declaration) not found in \(relativePath)"
        )
        let remainder = contents[start.upperBound...]
        guard let end = remainder.range(of: "\n    }") else { return String(remainder) }
        return String(remainder[..<end.lowerBound])
    }

    private func source(
        _ relativePath: String,
        from filePath: String = #filePath
    ) throws -> String {
        var directory = URL(fileURLWithPath: filePath).deletingLastPathComponent()
        while directory.path != "/" {
            let candidate = directory.appendingPathComponent(relativePath)
            if FileManager.default.fileExists(atPath: candidate.path) {
                return try String(contentsOf: candidate, encoding: .utf8)
            }
            directory = directory.deletingLastPathComponent()
        }
        throw XCTSkip("\(relativePath) not found above the test source path")
    }
}
