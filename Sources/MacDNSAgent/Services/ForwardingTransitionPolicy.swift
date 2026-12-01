// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared

struct ForwardingTransitionSnapshot: Equatable {
    let stopGeneration: UInt64
    let transitionGeneration: UInt64
    let resolverRunning: Bool
    let forwardingEnabled: Bool

    var intent: ForwardingTransitionIntent {
        ForwardingTransitionIntent(
            stopGeneration: stopGeneration,
            transitionGeneration: transitionGeneration
        )
    }
}

struct ForwardingTransitionIntent: Equatable {
    let stopGeneration: UInt64
    let transitionGeneration: UInt64
}

enum ForwardingReadinessCommitResult: Equatable {
    case committed(wasBypassing: Bool)
    case stale
    case readinessRejected
}

enum ForwardingFailSafeCommitResult: Equatable {
    case published
    case noLongerNeeded
    case bypassRejected
}

enum DirectDoHRecoveryCompletionResult: Equatable {
    case committed(wasBypassing: Bool)
    case stale
    case disableRejected
    case readinessRejected
}

enum CompatibilityTransitionAction: Equatable {
    case keepScopedForwarding
    case keepApprovedBypass
    case restoreScopedForwardingFromBypass
    case establishScopedForwarding
}

enum CompatibilityTransitionPolicy {
    static func action(
        forwardingEnabled: Bool,
        fullBypassActive: Bool,
        portalCleared: Bool,
        dylib: CoreDylib = .shared
    ) -> CompatibilityTransitionAction {
        let fallback: CompatibilityTransitionAction = .establishScopedForwarding
        let op = "compatibility_transition_action"
        let meta: [String: Any] = [
            "op": op,
            "forwarding_enabled": forwardingEnabled,
            "full_bypass_active": fullBypassActive,
            "portal_cleared": portalCleared,
        ]
        guard
            case .success(let data) = CaptiveOp.run(meta, dylib: dylib),
            case .success(let raw) = CaptiveOp.string(data, "action", op: op)
        else {
            return fallback
        }
        switch raw {
        case "keep_scoped_forwarding":
            return .keepScopedForwarding
        case "keep_approved_bypass":
            return .keepApprovedBypass
        case "restore_scoped_forwarding_from_bypass":
            return .restoreScopedForwardingFromBypass
        case "establish_scoped_forwarding":
            return .establishScopedForwarding
        default:
            return fallback
        }
    }
}

enum ForwardingTransitionPolicy {
    static func nextIntent(
        currentStopGeneration: UInt64,
        currentTransitionGeneration: UInt64,
        currentLifecycleGeneration: UInt64,
        callbackLifecycleGeneration: UInt64,
        acceptingCallbacks: Bool,
        isStopping: Bool,
        resolverRunning: Bool,
        captiveBypassEnabled: Bool,
        dylib: CoreDylib = .shared
    ) -> ForwardingTransitionIntent? {
        let op = "forwarding_next_intent"
        let meta: [String: Any] = [
            "op": op,
            "current_stop_generation": NSNumber(value: currentStopGeneration),
            "current_transition_generation": NSNumber(value: currentTransitionGeneration),
            "current_lifecycle_generation": NSNumber(value: currentLifecycleGeneration),
            "callback_lifecycle_generation": NSNumber(value: callbackLifecycleGeneration),
            "accepting_callbacks": acceptingCallbacks,
            "is_stopping": isStopping,
            "resolver_running": resolverRunning,
            "captive_bypass_enabled": captiveBypassEnabled,
        ]
        guard
            case .success(let data) = CaptiveOp.run(meta, dylib: dylib),
            case .success(let accepted) = CaptiveOp.boolean(data, "accepted", op: op),
            accepted,
            case .success(let stopGeneration) = CaptiveOp.nullableUInt64(data, "stop_generation", op: op),
            case .success(let transitionGeneration) = CaptiveOp.nullableUInt64(
                data, "transition_generation", op: op
            ),
            let stopGeneration,
            let transitionGeneration
        else {
            return nil
        }
        return ForwardingTransitionIntent(
            stopGeneration: stopGeneration,
            transitionGeneration: transitionGeneration
        )
    }

    static func nextApprovalRestorationIntent(
        currentStopGeneration: UInt64,
        currentTransitionGeneration: UInt64,
        currentLifecycleGeneration: UInt64,
        expectedLifecycleGeneration: UInt64,
        isStopping: Bool,
        resolverRunning: Bool,
        captiveBypassEnabled: Bool,
        dylib: CoreDylib = .shared
    ) -> ForwardingTransitionIntent? {
        let op = "forwarding_next_approval_restoration_intent"
        let meta: [String: Any] = [
            "op": op,
            "current_stop_generation": NSNumber(value: currentStopGeneration),
            "current_transition_generation": NSNumber(value: currentTransitionGeneration),
            "current_lifecycle_generation": NSNumber(value: currentLifecycleGeneration),
            "expected_lifecycle_generation": NSNumber(value: expectedLifecycleGeneration),
            "is_stopping": isStopping,
            "resolver_running": resolverRunning,
            "captive_bypass_enabled": captiveBypassEnabled,
        ]
        guard
            case .success(let data) = CaptiveOp.run(meta, dylib: dylib),
            case .success(let accepted) = CaptiveOp.boolean(data, "accepted", op: op),
            accepted,
            case .success(let stopGeneration) = CaptiveOp.nullableUInt64(data, "stop_generation", op: op),
            case .success(let transitionGeneration) = CaptiveOp.nullableUInt64(
                data, "transition_generation", op: op
            ),
            let stopGeneration,
            let transitionGeneration
        else {
            return nil
        }
        return ForwardingTransitionIntent(
            stopGeneration: stopGeneration,
            transitionGeneration: transitionGeneration
        )
    }

    static func isCurrentIntent(
        _ intent: ForwardingTransitionIntent,
        currentStopGeneration: UInt64,
        currentTransitionGeneration: UInt64,
        isStopping: Bool,
        resolverRunning: Bool,
        captiveBypassEnabled: Bool,
        dylib: CoreDylib = .shared
    ) -> Bool {
        let op = "forwarding_is_current_intent"
        let meta: [String: Any] = [
            "op": op,
            "intent_stop_generation": NSNumber(value: intent.stopGeneration),
            "intent_transition_generation": NSNumber(value: intent.transitionGeneration),
            "current_stop_generation": NSNumber(value: currentStopGeneration),
            "current_transition_generation": NSNumber(value: currentTransitionGeneration),
            "is_stopping": isStopping,
            "resolver_running": resolverRunning,
            "captive_bypass_enabled": captiveBypassEnabled,
        ]
        guard
            case .success(let data) = CaptiveOp.run(meta, dylib: dylib),
            case .success(let isCurrent) = CaptiveOp.boolean(data, "is_current", op: op)
        else {
            return false
        }
        return isCurrent
    }

    static func mayPublish(
        captured: ForwardingTransitionSnapshot,
        current: ForwardingTransitionSnapshot,
        dylib: CoreDylib = .shared
    ) -> Bool {
        let op = "forwarding_may_publish"
        let meta: [String: Any] = [
            "op": op,
            "captured_stop_generation": NSNumber(value: captured.stopGeneration),
            "captured_transition_generation": NSNumber(value: captured.transitionGeneration),
            "captured_resolver_running": captured.resolverRunning,
            "captured_forwarding_enabled": captured.forwardingEnabled,
            "current_stop_generation": NSNumber(value: current.stopGeneration),
            "current_transition_generation": NSNumber(value: current.transitionGeneration),
            "current_resolver_running": current.resolverRunning,
            "current_forwarding_enabled": current.forwardingEnabled,
        ]
        guard
            case .success(let data) = CaptiveOp.run(meta, dylib: dylib),
            case .success(let mayPublish) = CaptiveOp.boolean(data, "may_publish", op: op)
        else {
            return false
        }
        return mayPublish
    }

    static func generationAfterFailSafeStateChange(
        expectedGeneration: UInt64,
        currentGeneration: UInt64,
        dylib: CoreDylib = .shared
    ) -> UInt64 {
        let op = "forwarding_generation_after_fail_safe"
        let meta: [String: Any] = [
            "op": op,
            "expected_generation": NSNumber(value: expectedGeneration),
            "current_generation": NSNumber(value: currentGeneration),
        ]
        guard
            case .success(let data) = CaptiveOp.run(meta, dylib: dylib),
            case .success(let nextGeneration) = CaptiveOp.uint64(data, "next_generation", op: op)
        else {
            return currentGeneration &+ 1
        }
        return nextGeneration
    }
}

enum ForwardingTransitionOrchestrator {
    static func restartIfCurrent(
        intent: ForwardingTransitionIntent,
        isCurrent: () -> Bool,
        restart: (UInt64) -> Bool,
        dylib: CoreDylib = .shared
    ) -> Bool {
        let op = "forwarding_orchestrate_restart_step"
        let meta: [String: Any] = [
            "op": op,
            "is_current": isCurrent(),
            "stop_generation": NSNumber(value: intent.stopGeneration),
        ]
        guard
            case .success(let data) = CaptiveOp.run(meta, dylib: dylib),
            case .success(let shouldRestart) = CaptiveOp.boolean(data, "should_restart", op: op),
            shouldRestart,
            case .success(let expectedStopGeneration) = CaptiveOp.nullableUInt64(
                data, "expected_stop_generation", op: op
            ),
            let expectedStopGeneration
        else {
            return false
        }
        return restart(expectedStopGeneration)
    }

    static func commitReadiness(
        captured: ForwardingTransitionSnapshot,
        current: () -> ForwardingTransitionSnapshot,
        setReady: () -> Bool,
        publish: () -> Bool,
        dylib: CoreDylib = .shared
    ) -> ForwardingReadinessCommitResult {
        let op = "forwarding_orchestrate_commit_readiness_step"
        let currentSnap = current()
        let checkMeta: [String: Any] = [
            "op": op,
            "phase": "check_publish",
            "captured_stop_generation": NSNumber(value: captured.stopGeneration),
            "captured_transition_generation": NSNumber(value: captured.transitionGeneration),
            "captured_resolver_running": captured.resolverRunning,
            "captured_forwarding_enabled": captured.forwardingEnabled,
            "current_stop_generation": NSNumber(value: currentSnap.stopGeneration),
            "current_transition_generation": NSNumber(value: currentSnap.transitionGeneration),
            "current_resolver_running": currentSnap.resolverRunning,
            "current_forwarding_enabled": currentSnap.forwardingEnabled,
        ]
        guard
            case .success(let checkData) = CaptiveOp.run(checkMeta, dylib: dylib),
            case .success(let nextAfterCheck) = CaptiveOp.string(checkData, "next_step", op: op)
        else {
            return .readinessRejected
        }
        guard nextAfterCheck == "set_ready" else {
            return .stale
        }

        let readyMeta: [String: Any] = [
            "op": op,
            "phase": "after_set_ready",
            "ready_ok": setReady(),
        ]
        guard
            case .success(let readyData) = CaptiveOp.run(readyMeta, dylib: dylib),
            case .success(let nextAfterReady) = CaptiveOp.string(readyData, "next_step", op: op),
            nextAfterReady == "publish"
        else {
            return .readinessRejected
        }
        return .committed(wasBypassing: publish())
    }

    /// `republishNetworkProfile` runs on commit because the network profile
    /// derived behind a portal, such as a day-long negative NAT64 answer, does
    /// not describe the network once the portal clears.
    static func finishCaptiveResolution(
        commitReadiness: () -> ForwardingReadinessCommitResult,
        enterFailSafe: () -> Void,
        wakeReady: () -> Void,
        republishNetworkProfile: () -> Void,
        dylib: CoreDylib = .shared
    ) -> ForwardingReadinessCommitResult {
        let result = commitReadiness()
        let op = "forwarding_orchestrate_finish_captive_resolution"
        let meta: [String: Any] = [
            "op": op,
            "commit_result": Self.wireReadinessResult(result),
        ]
        if case .success(let data) = CaptiveOp.run(meta, dylib: dylib),
            case .success(let action) = CaptiveOp.string(data, "action", op: op),
            action == "republish_and_wake"
        {
            republishNetworkProfile()
            wakeReady()
            return result
        }
        enterFailSafe()
        if case .committed = result {
            return .readinessRejected
        }
        return result
    }

    /// Runs a fail-safe bypass commit as decide → publish → decide again,
    /// driven by `macdns-captive`.
    static func commitFailSafeBypass(
        decide: () -> ForwardingFailSafeAuthorizationPolicy.Action,
        restoreInterception: () -> Void,
        publishBypass: () -> Bool,
        commit: (_ bypassPublished: Bool) -> (ForwardingFailSafeCommitResult, Bool),
        dylib: CoreDylib = .shared
    ) -> ForwardingFailSafeCommitResult {
        let openingDecision = decide()
        let op = "forwarding_orchestrate_fail_safe_bypass_step"
        let openMeta: [String: Any] = [
            "op": op,
            "phase": "opening_decision",
            "decision": Self.wireFailSafeAction(openingDecision),
        ]
        guard
            case .success(let openData) = CaptiveOp.run(openMeta, dylib: dylib),
            case .success(let openNext) = CaptiveOp.string(openData, "next_step", op: op),
            case .success(let openRestore) = CaptiveOp.boolean(
                openData, "restore_interception", op: op
            )
        else {
            if openingDecision == .keepProtectionClosed {
                restoreInterception()
            }
            return .noLongerNeeded
        }
        if openNext != "publish_and_commit" {
            if openRestore {
                restoreInterception()
            }
            return Self.decodeFailSafeCommitResult(openData["result"] as? String) ?? .noLongerNeeded
        }

        let (commitResult, mustRestoreInterception) = commit(publishBypass())
        let afterMeta: [String: Any] = [
            "op": op,
            "phase": "after_commit",
            "commit_result": Self.wireFailSafeCommitResult(commitResult),
            "must_restore_interception": mustRestoreInterception,
        ]
        guard
            case .success(let afterData) = CaptiveOp.run(afterMeta, dylib: dylib),
            case .success(let afterRestore) = CaptiveOp.boolean(
                afterData, "restore_interception", op: op
            )
        else {
            if mustRestoreInterception {
                restoreInterception()
            }
            return commitResult
        }
        if afterRestore {
            restoreInterception()
        }
        return Self.decodeFailSafeCommitResult(afterData["result"] as? String) ?? commitResult
    }

    @discardableResult
    static func enterFailSafe(
        commitBypass: () -> ForwardingFailSafeCommitResult,
        resolverIsRunning: () -> Bool,
        stopResolver: () -> Void,
        wakeProxy: () -> Void,
        dylib: CoreDylib = .shared
    ) -> ForwardingFailSafeCommitResult {
        let commit = commitBypass()
        let op = "forwarding_orchestrate_enter_fail_safe_step"
        let firstMeta: [String: Any] = [
            "op": op,
            "commit_result": Self.wireFailSafeCommitResult(commit),
            "resolver_running": NSNull(),
        ]
        let finalData: [String: Any]?
        if case .success(let step1) = CaptiveOp.run(firstMeta, dylib: dylib),
            case .success(let nextStep) = CaptiveOp.string(step1, "next_step", op: op)
        {
            if nextStep == "check_resolver_running" {
                let secondMeta: [String: Any] = [
                    "op": op,
                    "commit_result": Self.wireFailSafeCommitResult(commit),
                    "resolver_running": resolverIsRunning(),
                ]
                if case .success(let step2) = CaptiveOp.run(secondMeta, dylib: dylib) {
                    finalData = step2
                } else {
                    finalData = nil
                }
            } else {
                finalData = step1
            }
        } else {
            finalData = nil
        }

        guard let finalData,
            case .success(let shouldStop) = CaptiveOp.boolean(finalData, "stop_resolver", op: op),
            case .success(let shouldWake) = CaptiveOp.boolean(finalData, "wake_proxy", op: op)
        else {
            if commit == .bypassRejected && resolverIsRunning() {
                stopResolver()
            }
            if commit != .noLongerNeeded {
                wakeProxy()
            }
            return commit
        }
        if shouldStop {
            stopResolver()
        }
        if shouldWake {
            wakeProxy()
        }
        return commit
    }

    /// Republishes the network profile on commit for the same reason as
    /// `finishCaptiveResolution`.
    static func completeDirectDoHRecovery(
        isCurrent: () -> Bool,
        disableForwarding: () -> Bool,
        publishReadiness: () -> Bool,
        commitDisabledState: () -> Bool?,
        enterFailSafe: (_ forwardingEnabled: Bool) -> Void,
        republishNetworkProfile: () -> Void,
        dylib: CoreDylib = .shared
    ) -> DirectDoHRecoveryCompletionResult {
        var phase = "before_disable"
        var okValue: Bool? = isCurrent()
        var wasBypassingValue: Bool?
        var forwardingStillEnabled = true

        while true {
            let op = "forwarding_orchestrate_direct_doh_recovery_step"
            let meta: [String: Any] = [
                "op": op,
                "phase": phase,
                "ok": okValue ?? NSNull(),
                "was_bypassing": wasBypassingValue ?? NSNull(),
            ]
            guard
                case .success(let data) = CaptiveOp.run(meta, dylib: dylib),
                case .success(let nextStep) = CaptiveOp.string(data, "next_step", op: op)
            else {
                enterFailSafe(forwardingStillEnabled)
                return .stale
            }
            switch nextStep {
            case "disable_forwarding":
                phase = "after_disable"
                let disabled = disableForwarding()
                if disabled {
                    forwardingStillEnabled = false
                }
                okValue = disabled
                wasBypassingValue = nil
            case "check_current_after_disable":
                phase = "after_disable_current"
                okValue = isCurrent()
                wasBypassingValue = nil
            case "publish_readiness":
                phase = "after_publish_readiness"
                okValue = publishReadiness()
                wasBypassingValue = nil
            case "commit_disabled_state":
                phase = "after_commit"
                okValue = nil
                wasBypassingValue = commitDisabledState()
            case "done":
                let action = data["action"] as? String
                switch action {
                case "enter_fail_safe_forwarding_enabled":
                    enterFailSafe(true)
                case "enter_fail_safe_forwarding_disabled":
                    enterFailSafe(false)
                case "republish_network_profile":
                    republishNetworkProfile()
                default:
                    enterFailSafe(forwardingStillEnabled)
                    return .stale
                }
                switch data["result"] as? String {
                case "committed":
                    let wasBypassing: Bool
                    if case .success(let wb?) = CaptiveOp.nullableBoolean(
                        data, "was_bypassing", op: op
                    ) {
                        wasBypassing = wb
                    } else {
                        wasBypassing = false
                    }
                    return .committed(wasBypassing: wasBypassing)
                case "disable_rejected":
                    return .disableRejected
                case "readiness_rejected":
                    return .readinessRejected
                default:
                    return .stale
                }
            default:
                enterFailSafe(forwardingStillEnabled)
                return .stale
            }
        }
    }

    static func disableAndPublish(
        disableForwarding: () -> Bool,
        publishDisabledState: () -> Bool,
        dylib: CoreDylib = .shared
    ) -> Bool {
        let op = "forwarding_orchestrate_disable_and_publish_step"
        let meta: [String: Any] = [
            "op": op,
            "disable_ok": disableForwarding(),
        ]
        guard
            case .success(let data) = CaptiveOp.run(meta, dylib: dylib),
            case .success(let shouldPublish) = CaptiveOp.boolean(data, "should_publish", op: op),
            shouldPublish
        else {
            return false
        }
        return publishDisabledState()
    }

    private static func wireReadinessResult(_ result: ForwardingReadinessCommitResult) -> String {
        switch result {
        case .committed: return "committed"
        case .stale: return "stale"
        case .readinessRejected: return "readiness_rejected"
        }
    }

    private static func wireFailSafeAction(
        _ action: ForwardingFailSafeAuthorizationPolicy.Action
    ) -> String {
        switch action {
        case .discard: return "discard"
        case .claimFullBypass: return "claim_full_bypass"
        case .keepProtectionClosed: return "keep_protection_closed"
        }
    }

    private static func wireFailSafeCommitResult(_ result: ForwardingFailSafeCommitResult) -> String {
        switch result {
        case .published: return "published"
        case .noLongerNeeded: return "no_longer_needed"
        case .bypassRejected: return "bypass_rejected"
        }
    }

    private static func decodeFailSafeCommitResult(_ raw: String?) -> ForwardingFailSafeCommitResult? {
        switch raw {
        case "published": return .published
        case "no_longer_needed": return .noLongerNeeded
        case "bypass_rejected": return .bypassRejected
        default: return nil
        }
    }
}
