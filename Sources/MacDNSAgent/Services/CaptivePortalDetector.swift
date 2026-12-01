// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared

// MARK: - Configuration

struct CaptivePortalConfig {
    let confirmationsRequired = 2
    let maxCaptivePollingAttempts = 30
}

// MARK: - Types

enum CaptivePortalStatus: String, Equatable, CustomStringConvertible {
    case unknown
    case normal
    case captive
    case dnsIntercepted

    var description: String { rawValue }
}

enum CaptivePortalRecheckTrigger: String, Equatable {
    case serviceStart = "service-start"
    case wake
    case networkConfiguration = "network-configuration"

    var ffiCode: Int32 {
        switch self {
        case .serviceStart: return 0
        case .wake: return 1
        case .networkConfiguration: return 2
        }
    }
}

/// Attempt budget for the intensive captive-polling phase.
///
/// Re-confirming `.captive` while already polling must reschedule without
/// resetting the budget, otherwise a stable portal never reaches the timeout
/// and polls forever. Once the budget is exhausted the detector stays in
/// health check until a real status change or an explicit recheck.
struct CaptivePollingPhase: Equatable {
    enum Decision: Equatable {
        case enterIntensivePolling
        case continueIntensivePolling
        case remainInHealthCheck
    }

    let maxAttempts: Int
    private let dylib: CoreDylib
    private(set) var attempts = 0
    private(set) var isExhausted = false

    init(maxAttempts: Int, dylib: CoreDylib = .shared) {
        self.maxAttempts = maxAttempts
        self.dylib = dylib
    }

    static func == (lhs: CaptivePollingPhase, rhs: CaptivePollingPhase) -> Bool {
        lhs.maxAttempts == rhs.maxAttempts
            && lhs.attempts == rhs.attempts
            && lhs.isExhausted == rhs.isExhausted
    }

    /// Decides how a confirmed `.captive` status is handled.
    mutating func confirmCaptive(statusChanged: Bool, isPolling: Bool) -> Decision {
        let op = "polling_confirm_captive_step"
        let meta: [String: Any] = [
            "op": op,
            "max_attempts": maxAttempts,
            "attempts": attempts,
            "is_exhausted": isExhausted,
            "status_changed": statusChanged,
            "is_polling": isPolling,
        ]
        guard
            case .success(let data) = CaptiveOp.run(meta, dylib: dylib),
            case .success(let rawDecision) = CaptiveOp.string(data, "decision", op: op),
            case .success(let nextAttempts) = CaptiveOp.integer(data, "attempts", op: op),
            case .success(let nextExhausted) = CaptiveOp.boolean(data, "is_exhausted", op: op)
        else {
            return .remainInHealthCheck
        }

        let decision: Decision
        switch rawDecision {
        case "enter_intensive_polling":
            decision = .enterIntensivePolling
        case "continue_intensive_polling":
            decision = .continueIntensivePolling
        case "remain_in_health_check":
            decision = .remainInHealthCheck
        default:
            return .remainInHealthCheck
        }

        attempts = nextAttempts
        isExhausted = nextExhausted
        return decision
    }

    /// Records one intensive-polling tick. Returns `false` once the budget is
    /// exhausted and the caller must fall back to health check.
    mutating func recordAttempt() -> Bool {
        let op = "polling_record_attempt_step"
        let meta: [String: Any] = [
            "op": op,
            "max_attempts": maxAttempts,
            "attempts": attempts,
            "is_exhausted": isExhausted,
        ]
        guard
            case .success(let data) = CaptiveOp.run(meta, dylib: dylib),
            case .success(let allowed) = CaptiveOp.boolean(data, "allowed", op: op),
            case .success(let nextAttempts) = CaptiveOp.integer(data, "attempts", op: op),
            case .success(let nextExhausted) = CaptiveOp.boolean(data, "is_exhausted", op: op)
        else {
            return false
        }

        attempts = nextAttempts
        isExhausted = nextExhausted
        return allowed
    }

    mutating func reset() {
        attempts = 0
        isExhausted = false
    }
}

protocol CaptivePortalDetectorDelegate: AnyObject {
    func captiveConnectivityOutcomeConfirmed(
        from oldOutcome: CaptiveConnectivityOutcome?,
        to newOutcome: CaptiveConnectivityOutcome,
        callbackLifecycleGeneration: UInt64
    )

    func captivePortalResolverPreparationRequested(
        probeGeneration: UInt64,
        callbackLifecycleGeneration: UInt64
    )
}

// MARK: - Rust Event Trampoline

private let captiveDetectorEventCallback: CaptiveBindings.CaptiveEventCallbackFn = {
    eventKind, oldCode, newCode, probeGen, lifecycleGen, diagnostics in
    let epoch = CaptivePortalDetector.shared.currentDispatchEpoch()
    DispatchQueue.main.async {
        CaptivePortalDetector.shared.handleRustEvent(
            eventKind: eventKind,
            oldCode: oldCode,
            newCode: newCode,
            probeGen: probeGen,
            lifecycleGen: lifecycleGen,
            diagnostics: diagnostics,
            capturedEpoch: epoch
        )
    }
}

private let captiveDetectorDhcpRefreshCallback: CaptiveBindings.CaptiveDHCPRefreshCallbackFn = {
    CaptivePortalDetector.shared.refreshDHCPServersForProbe()
}

// MARK: - CaptivePortalDetector

/// Thin Swift facade over the Rust captive-portal detector runtime in
/// `libmacdns_resolver.dylib` (`macdns_captive::detector` + `captive_ffi`).
class CaptivePortalDetector {
    static let shared = CaptivePortalDetector()

    weak var delegate: CaptivePortalDetectorDelegate?

    /// Optional test override for DHCP DNS discovery; production reads live
    /// `NetworkMonitor.getDHCPDNSServers()`.
    private let dhcpServersProviderLock = NSLock()
    private var dhcpServersProvider: (() -> [String])?

    /// Incremented on every invalidation or recheck so main-queue callbacks
    /// already queued before a transition are dropped instead of publishing
    /// stale outcomes.
    private let dispatchEpochLock = NSLock()
    private var dispatchEpoch: UInt64 = 0
    private var callbacksInstalled = false

    private init() {
        ensureCallbacksRegistered()
    }

    func setDHCPServersProviderForTesting(_ provider: (() -> [String])?) {
        dhcpServersProviderLock.withLock { dhcpServersProvider = provider }
    }

    fileprivate func refreshDHCPServersForProbe() {
        let provider = dhcpServersProviderLock.withLock { dhcpServersProvider }
        let servers = provider?() ?? NetworkMonitor.getDHCPDNSServers()
        _ = CaptiveBindings.setDHCPServers(servers)
    }

    private func ensureCallbacksRegistered() {
        let alreadyInstalled = dispatchEpochLock.withLock { callbacksInstalled }
        guard !alreadyInstalled else { return }
        let eventOK = CaptiveBindings.setEventCallback(captiveDetectorEventCallback)
        let dhcpOK = CaptiveBindings.setDHCPRefreshCallback(captiveDetectorDhcpRefreshCallback)
        if eventOK && dhcpOK {
            dispatchEpochLock.withLock { callbacksInstalled = true }
        }
    }

    fileprivate func currentDispatchEpoch() -> UInt64 {
        dispatchEpochLock.withLock { dispatchEpoch }
    }

    private func advanceDispatchEpoch() {
        dispatchEpochLock.withLock { dispatchEpoch &+= 1 }
    }

    // MARK: - Public API

    func invalidateForNetworkTransition() {
        advanceDispatchEpoch()
        _ = CaptiveBindings.invalidateNetwork()
        advanceDispatchEpoch()
    }

    func getCurrentStatus() -> CaptivePortalStatus {
        switch CaptiveBindings.getStatus() {
        case 1: return .normal
        case 2: return .captive
        case 3: return .dnsIntercepted
        default: return .unknown
        }
    }

    func forceRecheck(
        trigger: CaptivePortalRecheckTrigger,
        callbackLifecycleGeneration: UInt64
    ) {
        ensureCallbacksRegistered()
        advanceDispatchEpoch()
        refreshDHCPServersForProbe()
        _ = CaptiveBindings.forceRecheck(
            trigger: trigger.ffiCode,
            lifecycleGeneration: callbackLifecycleGeneration
        )
    }

    func scheduleRetryAfterResolverPreparationFailure(
        callbackLifecycleGeneration: UInt64,
        failureCount: Int,
        maxFailures: Int
    ) {
        ensureCallbacksRegistered()
        advanceDispatchEpoch()
        _ = CaptiveBindings.schedulePrepRetry(
            lifecycleGeneration: callbackLifecycleGeneration,
            failureCount: Int32(clamping: failureCount),
            maxFailures: Int32(clamping: maxFailures)
        )
    }

    // MARK: - HTTP Probe Classification

    static func classifyHTTPProbe(
        transportErrorKind: String,
        statusCode: Int?,
        body: Data?,
        dylib: CoreDylib = .shared
    ) -> CaptiveHTTPProbeEvidence {
        let op = "http_probe_classify"
        let meta: [String: Any] = [
            "op": op,
            "transport_error_kind": transportErrorKind,
            "status_code": statusCode ?? NSNull(),
            "body_b64": body?.base64EncodedString() ?? NSNull(),
        ]
        guard
            case .success(let data) = CaptiveOp.run(meta, dylib: dylib),
            case .success(let raw) = CaptiveOp.string(data, "evidence", op: op),
            let evidence = CaptiveHTTPProbeEvidence(rawValue: raw)
        else {
            return .error
        }
        return evidence
    }

    // MARK: - Event Dispatch

    fileprivate func handleRustEvent(
        eventKind: Int32,
        oldCode: Int32,
        newCode: Int32,
        probeGen: UInt64,
        lifecycleGen: UInt64,
        diagnostics: UInt64,
        capturedEpoch: UInt64
    ) {
        guard
            currentDispatchEpoch() == capturedEpoch,
            CaptiveBindings.currentProbeGeneration() == probeGen
        else { return }
        switch eventKind {
        case 1:
            guard let newOutcome = Self.decodeOutcome(newCode) else { return }
            let oldOutcome = Self.decodeOutcome(oldCode)
            let http = Self.decodeHTTP(diagnostics & 0x0F)
            let directDoH = Self.decodeDirectDoH((diagnostics >> 4) & 0x0F)
            let networkDNS = Self.decodeNetworkDNS((diagnostics >> 8) & 0x0F)
            let warmingUp = ((diagnostics >> 12) & 0x01) != 0
            let trigger = Self.decodeTrigger((diagnostics >> 13) & 0x0F)
            let announcingPolling = ((diagnostics >> 17) & 0x01) != 0
            let pollingIntervalSecs = Int((diagnostics >> 24) & 0xFFFF)

            AgentLogger.shared.notice(
                "Captive connectivity transition http=\(http.rawValue) direct-doh=\(directDoH.rawValue) network-dns=\(networkDNS.rawValue) warming=\(warmingUp) old=\(oldOutcome?.description ?? "unknown") new=\(newOutcome.description) status=\(newOutcome.status.rawValue) trigger=\(trigger.rawValue) generation=\(probeGen)"
            )
            if announcingPolling {
                AgentLogger.shared.notice("Captive portal detected, polling every \(pollingIntervalSecs)s")
            }

            delegate?.captiveConnectivityOutcomeConfirmed(
                from: oldOutcome,
                to: newOutcome,
                callbackLifecycleGeneration: lifecycleGen
            )
        case 2:
            delegate?.captivePortalResolverPreparationRequested(
                probeGeneration: probeGen,
                callbackLifecycleGeneration: lifecycleGen
            )
        default:
            break
        }
    }

    private static func decodeHTTP(_ code: UInt64) -> CaptiveHTTPProbeEvidence {
        switch code {
        case 0: return .normal
        case 1: return .captive
        case 2: return .inconclusive
        default: return .error
        }
    }

    private static func decodeDirectDoH(_ code: UInt64) -> DirectDoHProbeEvidence {
        switch code {
        case 1: return .success
        case 2: return .failure
        default: return .notRun
        }
    }

    private static func decodeNetworkDNS(_ code: UInt64) -> NetworkDNSProbeEvidence {
        switch code {
        case 1: return .answered
        case 2: return .unanswered
        default: return .notRun
        }
    }

    private static func decodeTrigger(_ code: UInt64) -> CaptivePortalRecheckTrigger {
        switch code {
        case 1: return .wake
        case 2: return .networkConfiguration
        default: return .serviceStart
        }
    }

    private static func decodeOutcome(_ code: Int32) -> CaptiveConnectivityOutcome? {
        switch code {
        case 0: return .healthy
        case 1: return .captive
        case 2: return .compatibilityRequired(portalCleared: false)
        case 3: return .compatibilityRequired(portalCleared: true)
        default: return nil
        }
    }
}
