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
        let fallback: CompatibilityTransitionAction =
            forwardingEnabled ? .keepScopedForwarding : .establishScopedForwarding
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
        restart: (UInt64) -> Bool
    ) -> Bool {
        guard isCurrent() else { return false }
        return restart(intent.stopGeneration)
    }

    static func commitReadiness(
        captured: ForwardingTransitionSnapshot,
        current: () -> ForwardingTransitionSnapshot,
        setReady: () -> Bool,
        publish: () -> Bool
    ) -> ForwardingReadinessCommitResult {
        guard
            ForwardingTransitionPolicy.mayPublish(
                captured: captured,
                current: current()
            )
        else {
            return .stale
        }
        guard setReady() else {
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
        republishNetworkProfile: () -> Void
    ) -> ForwardingReadinessCommitResult {
        let result = commitReadiness()
        switch result {
        case .committed:
            republishNetworkProfile()
            wakeReady()
        case .stale, .readinessRejected:
            enterFailSafe()
        }
        return result
    }

    /// Runs a fail-safe bypass commit as decide → publish → decide again.
    ///
    /// Publishing the bypass cannot hold the state lock, so between the two
    /// decisions the approval can lapse and a newer transition can restore
    /// interception. The verdict that commits must be the one taken *after*
    /// the publish. Committing on the opening verdict lets a stale callback
    /// re-establish a bypass nobody authorizes any more.
    ///
    /// `commit` reports whether the caller has to take the published bypass
    /// back. That is true only when it published one and no other transition
    /// owns an active bypass to inherit it.
    static func commitFailSafeBypass(
        decide: () -> ForwardingFailSafeAuthorizationPolicy.Action,
        restoreInterception: () -> Void,
        publishBypass: () -> Bool,
        commit: (_ bypassPublished: Bool) -> (ForwardingFailSafeCommitResult, Bool)
    ) -> ForwardingFailSafeCommitResult {
        switch decide() {
        case .discard:
            return .noLongerNeeded
        case .keepProtectionClosed:
            restoreInterception()
            return .noLongerNeeded
        case .claimFullBypass:
            break
        }

        let (result, mustRestoreInterception) = commit(publishBypass())
        if mustRestoreInterception {
            restoreInterception()
        }
        return result
    }

    @discardableResult
    static func enterFailSafe(
        commitBypass: () -> ForwardingFailSafeCommitResult,
        resolverIsRunning: () -> Bool,
        stopResolver: () -> Void,
        wakeProxy: () -> Void
    ) -> ForwardingFailSafeCommitResult {
        let commit = commitBypass()
        guard commit != .noLongerNeeded else { return commit }

        if commit == .bypassRejected && resolverIsRunning() {
            stopResolver()
        }
        wakeProxy()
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
        republishNetworkProfile: () -> Void
    ) -> DirectDoHRecoveryCompletionResult {
        guard isCurrent() else {
            enterFailSafe(true)
            return .stale
        }
        guard disableForwarding() else {
            enterFailSafe(true)
            return .disableRejected
        }
        guard isCurrent() else {
            enterFailSafe(false)
            return .stale
        }
        guard publishReadiness() else {
            enterFailSafe(false)
            return .readinessRejected
        }
        guard let wasBypassing = commitDisabledState() else {
            enterFailSafe(false)
            return .stale
        }
        republishNetworkProfile()
        return .committed(wasBypassing: wasBypassing)
    }

    static func disableAndPublish(
        disableForwarding: () -> Bool,
        publishDisabledState: () -> Bool
    ) -> Bool {
        disableForwarding() && publishDisabledState()
    }
}
