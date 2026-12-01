// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared

enum CaptiveHTTPProbeEvidence: String, Equatable {
    case normal
    case captive
    case inconclusive
    case error
}

enum DirectDoHProbeEvidence: String, Equatable {
    case notRun
    case success
    case failure

    fileprivate var abiValue: String {
        switch self {
        case .notRun: return "not_run"
        case .success: return "success"
        case .failure: return "failure"
        }
    }
}

/// Whether the resolvers that compatibility forwarding would use answered a
/// fresh query. Probed only when compatibility is the candidate outcome.
enum NetworkDNSProbeEvidence: String, Equatable {
    case notRun
    case answered
    case unanswered

    fileprivate var abiValue: String {
        switch self {
        case .notRun: return "not_run"
        case .answered: return "answered"
        case .unanswered: return "unanswered"
        }
    }
}

enum ResolverProbeAvailability: Equatable {
    case available(warmingUp: Bool)
    case unavailable

    fileprivate var abiValue: String {
        switch self {
        case .unavailable: return "unavailable"
        case .available(warmingUp: true): return "available_warming_up"
        case .available(warmingUp: false): return "available_ready"
        }
    }
}

enum CaptiveConnectivityOutcome: Equatable, CustomStringConvertible {
    case healthy
    case captive
    case compatibilityRequired(portalCleared: Bool)

    var status: CaptivePortalStatus {
        switch self {
        case .healthy:
            return .normal
        case .captive:
            return .captive
        case .compatibilityRequired:
            return .dnsIntercepted
        }
    }

    var description: String {
        switch self {
        case .healthy:
            return "healthy"
        case .captive:
            return "captive"
        case .compatibilityRequired(let portalCleared):
            return "compatibility-required(portal-cleared=\(portalCleared))"
        }
    }

    fileprivate var abiOutcome: String {
        switch self {
        case .healthy: return "healthy"
        case .captive: return "captive"
        case .compatibilityRequired: return "compatibility_required"
        }
    }

    fileprivate var abiPortalCleared: Bool? {
        switch self {
        case .healthy, .captive: return nil
        case .compatibilityRequired(let portalCleared): return portalCleared
        }
    }

    fileprivate static func fromABI(
        outcome: String?,
        portalCleared: Bool?
    ) -> CaptiveConnectivityOutcome? {
        switch outcome {
        case "healthy":
            guard portalCleared == nil else { return nil }
            return .healthy
        case "captive":
            guard portalCleared == nil else { return nil }
            return .captive
        case "compatibility_required":
            guard let portalCleared else { return nil }
            return .compatibilityRequired(portalCleared: portalCleared)
        default:
            return nil
        }
    }
}

enum CaptiveConnectivityDecision: Equatable {
    case candidate(CaptiveConnectivityOutcome)
    case retry
    case prepareResolver

    fileprivate var abiDecision: String {
        switch self {
        case .candidate: return "candidate"
        case .retry: return "retry"
        case .prepareResolver: return "prepare_resolver"
        }
    }

    fileprivate var abiOutcome: CaptiveConnectivityOutcome? {
        switch self {
        case .candidate(let outcome): return outcome
        case .retry, .prepareResolver: return nil
        }
    }
}

enum CaptiveConnectivityConfirmationUpdate: Equatable {
    case pending
    case confirmed(CaptiveConnectivityOutcome, changed: Bool)
    case retry
    case prepareResolver
}

enum CaptiveConnectivityPolicy {
    static func decide(
        http: CaptiveHTTPProbeEvidence,
        directDoH: DirectDoHProbeEvidence,
        networkDNS: NetworkDNSProbeEvidence,
        resolver: ResolverProbeAvailability,
        dylib: CoreDylib = .shared
    ) -> CaptiveConnectivityDecision {
        let op = "connectivity_decide"
        let meta: [String: Any] = [
            "op": op,
            "http": http.rawValue,
            "direct_doh": directDoH.abiValue,
            "network_dns": networkDNS.abiValue,
            "resolver": resolver.abiValue,
        ]
        guard
            case .success(let data) = CaptiveOp.run(meta, dylib: dylib),
            case .success(let decision) = CaptiveOp.string(data, "decision", op: op)
        else {
            return .retry
        }

        switch decision {
        case "retry":
            return .retry
        case "prepare_resolver":
            return .prepareResolver
        case "candidate":
            guard
                case .success(let outcomeName) = CaptiveOp.nullableString(data, "outcome", op: op),
                case .success(let portalCleared) = CaptiveOp.nullableBoolean(data, "portal_cleared", op: op),
                let outcome = CaptiveConnectivityOutcome.fromABI(
                    outcome: outcomeName,
                    portalCleared: portalCleared
                )
            else {
                return .retry
            }
            return .candidate(outcome)
        default:
            return .retry
        }
    }

    /// True when the evidence so far selects compatibility, so the network's
    /// resolvers must be probed before that candidate can count.
    static func needsNetworkDNSProbe(
        http: CaptiveHTTPProbeEvidence,
        directDoH: DirectDoHProbeEvidence,
        resolver: ResolverProbeAvailability,
        dylib: CoreDylib = .shared
    ) -> Bool {
        let op = "connectivity_needs_network_dns_probe"
        let meta: [String: Any] = [
            "op": op,
            "http": http.rawValue,
            "direct_doh": directDoH.abiValue,
            "resolver": resolver.abiValue,
        ]
        guard
            case .success(let data) = CaptiveOp.run(meta, dylib: dylib),
            case .success(let needsProbe) = CaptiveOp.boolean(data, "needs_probe", op: op)
        else {
            return false
        }
        return needsProbe
    }
}

struct CaptiveConnectivityConfirmationTracker {
    let confirmationsRequired: Int
    private let dylib: CoreDylib
    private(set) var confirmedOutcome: CaptiveConnectivityOutcome?
    private var candidate: CaptiveConnectivityOutcome?
    private var candidateCount = 0

    init(confirmationsRequired: Int, dylib: CoreDylib = .shared) {
        precondition(confirmationsRequired > 0)
        self.confirmationsRequired = confirmationsRequired
        self.dylib = dylib
    }

    mutating func consume(
        _ decision: CaptiveConnectivityDecision
    ) -> CaptiveConnectivityConfirmationUpdate {
        let op = "connectivity_tracker_step"
        let decisionOutcome = decision.abiOutcome
        let meta: [String: Any] = [
            "op": op,
            "confirmations_required": confirmationsRequired,
            "confirmed_outcome": Self.jsonOptional(confirmedOutcome?.abiOutcome),
            "confirmed_portal_cleared": Self.jsonOptional(confirmedOutcome?.abiPortalCleared),
            "candidate_outcome": Self.jsonOptional(candidate?.abiOutcome),
            "candidate_portal_cleared": Self.jsonOptional(candidate?.abiPortalCleared),
            "candidate_streak": candidateCount,
            "decision": decision.abiDecision,
            "outcome": Self.jsonOptional(decisionOutcome?.abiOutcome),
            "portal_cleared": Self.jsonOptional(decisionOutcome?.abiPortalCleared),
        ]
        guard
            case .success(let data) = CaptiveOp.run(meta, dylib: dylib),
            case .success(let updateName) = CaptiveOp.string(data, "update", op: op),
            case .success(let confirmedName) = CaptiveOp.nullableString(data, "confirmed_outcome", op: op),
            case .success(let confirmedCleared) = CaptiveOp.nullableBoolean(data, "confirmed_portal_cleared", op: op),
            case .success(let candidateName) = CaptiveOp.nullableString(data, "candidate_outcome", op: op),
            case .success(let candidateCleared) = CaptiveOp.nullableBoolean(data, "candidate_portal_cleared", op: op),
            case .success(let nextStreak) = CaptiveOp.integer(data, "candidate_streak", op: op),
            nextStreak >= 0
        else {
            return .retry
        }

        let nextConfirmed: CaptiveConnectivityOutcome?
        if let confirmedName {
            guard
                let parsed = CaptiveConnectivityOutcome.fromABI(
                    outcome: confirmedName,
                    portalCleared: confirmedCleared
                )
            else {
                return .retry
            }
            nextConfirmed = parsed
        } else {
            guard confirmedCleared == nil else { return .retry }
            nextConfirmed = nil
        }

        let nextCandidate: CaptiveConnectivityOutcome?
        if let candidateName {
            guard
                let parsed = CaptiveConnectivityOutcome.fromABI(
                    outcome: candidateName,
                    portalCleared: candidateCleared
                )
            else {
                return .retry
            }
            nextCandidate = parsed
        } else {
            guard candidateCleared == nil else { return .retry }
            nextCandidate = nil
        }

        let update: CaptiveConnectivityConfirmationUpdate
        switch updateName {
        case "pending":
            update = .pending
        case "retry":
            update = .retry
        case "prepare_resolver":
            update = .prepareResolver
        case "confirmed":
            guard
                case .success(let outcomeName) = CaptiveOp.nullableString(data, "outcome", op: op),
                case .success(let portalCleared) = CaptiveOp.nullableBoolean(data, "portal_cleared", op: op),
                case .success(let changed) = CaptiveOp.nullableBoolean(data, "changed", op: op),
                let changed,
                let outcome = CaptiveConnectivityOutcome.fromABI(
                    outcome: outcomeName,
                    portalCleared: portalCleared
                )
            else {
                return .retry
            }
            update = .confirmed(outcome, changed: changed)
        default:
            return .retry
        }

        confirmedOutcome = nextConfirmed
        candidate = nextCandidate
        candidateCount = nextStreak
        return update
    }

    mutating func resetCandidate() {
        candidate = nil
        candidateCount = 0
    }

    mutating func invalidateNetwork() {
        resetCandidate()
        confirmedOutcome = nil
    }

    private static func jsonOptional(_ value: Any?) -> Any {
        value ?? NSNull()
    }
}
