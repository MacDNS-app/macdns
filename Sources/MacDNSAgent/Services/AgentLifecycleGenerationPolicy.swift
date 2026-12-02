// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation

enum AgentLifecycleGenerationPolicy {
    private struct ShouldReconcileRequest: Encodable {
        let op = "lifecycle_should_reconcile_running_resolver"
        let resolverRunning: Bool
        let acceptingCallbacks: Bool

        enum CodingKeys: String, CodingKey {
            case op
            case resolverRunning = "resolver_running"
            case acceptingCallbacks = "accepting_callbacks"
        }
    }

    private struct GenerationsMatchRequest: Encodable {
        let op = "lifecycle_generations_match"
        let lifecycleGeneration: UInt64
        let stopGeneration: UInt64
        let expectedLifecycleGeneration: UInt64
        let expectedStopGeneration: UInt64

        enum CodingKeys: String, CodingKey {
            case op
            case lifecycleGeneration = "lifecycle_generation"
            case stopGeneration = "stop_generation"
            case expectedLifecycleGeneration = "expected_lifecycle_generation"
            case expectedStopGeneration = "expected_stop_generation"
        }
    }

    private struct CanRestoreRequest: Encodable {
        let op = "lifecycle_can_restore_after_license_check"
        let isEnabledAfterLicenseCheck: Bool
        let currentLifecycleGeneration: UInt64
        let currentStopGeneration: UInt64
        let capturedLifecycleGeneration: UInt64
        let capturedStopGeneration: UInt64
        let transitionInProgress: Bool

        enum CodingKeys: String, CodingKey {
            case op
            case isEnabledAfterLicenseCheck = "is_enabled_after_license_check"
            case currentLifecycleGeneration = "current_lifecycle_generation"
            case currentStopGeneration = "current_stop_generation"
            case capturedLifecycleGeneration = "captured_lifecycle_generation"
            case capturedStopGeneration = "captured_stop_generation"
            case transitionInProgress = "transition_in_progress"
        }
    }

    enum RunningResolverReconciliationDecision: Equatable {
        case reconcile
        case alreadyHealthy
        case unavailable
    }

    static func reconciliationDecision(
        resolverRunning: Bool,
        acceptingCallbacks: Bool
    ) -> RunningResolverReconciliationDecision {
        let req = ShouldReconcileRequest(
            resolverRunning: resolverRunning,
            acceptingCallbacks: acceptingCallbacks
        )
        guard let result = AgentBindings.evalEncodable(req),
            let shouldReconcile = result["should_reconcile"] as? Bool
        else {
            return .unavailable
        }
        return shouldReconcile ? .reconcile : .alreadyHealthy
    }

    static func shouldReconcileRunningResolver(
        resolverRunning: Bool,
        acceptingCallbacks: Bool
    ) -> Bool {
        reconciliationDecision(
            resolverRunning: resolverRunning,
            acceptingCallbacks: acceptingCallbacks
        ) == .reconcile
    }

    static func matches(
        lifecycleGeneration: UInt64,
        stopGeneration: UInt64,
        expectedLifecycleGeneration: UInt64,
        expectedStopGeneration: UInt64
    ) -> Bool {
        let req = GenerationsMatchRequest(
            lifecycleGeneration: lifecycleGeneration,
            stopGeneration: stopGeneration,
            expectedLifecycleGeneration: expectedLifecycleGeneration,
            expectedStopGeneration: expectedStopGeneration
        )
        guard let result = AgentBindings.evalEncodable(req),
            let matched = result["matches"] as? Bool
        else {
            return false
        }
        return matched
    }

    /// Whether a restore may start services after awaiting license validation.
    ///
    /// The await releases every lifecycle lock, so a stop or user disable can
    /// complete meanwhile. Restoring then would resurrect services the user
    /// already turned off.
    static func canRestoreAfterLicenseCheck(
        isEnabledAfterLicenseCheck: Bool,
        currentLifecycleGeneration: UInt64,
        currentStopGeneration: UInt64,
        capturedLifecycleGeneration: UInt64,
        capturedStopGeneration: UInt64,
        transitionInProgress: Bool
    ) -> Bool {
        let req = CanRestoreRequest(
            isEnabledAfterLicenseCheck: isEnabledAfterLicenseCheck,
            currentLifecycleGeneration: currentLifecycleGeneration,
            currentStopGeneration: currentStopGeneration,
            capturedLifecycleGeneration: capturedLifecycleGeneration,
            capturedStopGeneration: capturedStopGeneration,
            transitionInProgress: transitionInProgress
        )
        guard let result = AgentBindings.evalEncodable(req),
            let canRestore = result["can_restore"] as? Bool
        else {
            return false
        }
        return canRestore
    }
}

enum LicenseStatusChangeAction: Equatable {
    case restoreServices
    case stopServices
    case none
}

enum LicenseStatusChangePolicy {
    private struct ActionRequest: Encodable {
        let op = "license_status_change_action"
        let allowed: Bool
        let isRestoringServices: Bool
        let resolverRunning: Bool

        enum CodingKeys: String, CodingKey {
            case op
            case allowed
            case isRestoringServices = "is_restoring_services"
            case resolverRunning = "resolver_running"
        }
    }

    static func action(
        allowed: Bool,
        isRestoringServices: Bool,
        resolverRunning: Bool
    ) -> LicenseStatusChangeAction {
        let req = ActionRequest(
            allowed: allowed,
            isRestoringServices: isRestoringServices,
            resolverRunning: resolverRunning
        )
        guard let result = AgentBindings.evalEncodable(req),
            let action = result["action"] as? String
        else {
            // Fail-closed: never start services without an authoritative verdict,
            // and never skip stopping when disallowed.
            return allowed ? .none : .stopServices
        }
        switch action {
        case "restore_services": return .restoreServices
        case "stop_services": return .stopServices
        case "none": return .none
        default: return allowed ? .none : .stopServices
        }
    }
}
