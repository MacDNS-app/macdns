// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared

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

private let captiveDetectorHttpTransportCallback: CaptiveBindings.PlatformHttpTransportCallbackFn = {
    _, reqPtr, reqLen, replyCtx, replySink in
    let replyData: Data
    if let reqPtr, reqLen > 0 {
        let requestData = Data(bytes: reqPtr, count: reqLen)
        replyData = MacOSURLSessionTransport.perform(requestData: requestData)
    } else {
        replyData = MacOSURLSessionTransport.encodeReply(
            .failure(kind: "invalid_request", message: "Empty HTTP request")
        )
    }
    replyData.withUnsafeBytes { raw in
        guard let base = raw.bindMemory(to: UInt8.self).baseAddress, !replyData.isEmpty else {
            return
        }
        replySink(replyCtx, base, replyData.count)
    }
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

    /// Serializes network invalidations, rechecks, and main-queue event delivery
    /// so a stale outcome from the previous network can never race past
    /// `invalidateForNetworkTransition()` into the delegate.
    private let eventDeliveryLock = NSLock()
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
        let alreadyInstalled = eventDeliveryLock.withLock { callbacksInstalled }
        guard !alreadyInstalled else { return }
        let eventOK = CaptiveBindings.setEventCallback(captiveDetectorEventCallback)
        let dhcpOK = CaptiveBindings.setDHCPRefreshCallback(captiveDetectorDhcpRefreshCallback)
        let httpOK = CaptiveBindings.setHttpTransportCallback(captiveDetectorHttpTransportCallback)
        if eventOK && dhcpOK && httpOK {
            eventDeliveryLock.withLock { callbacksInstalled = true }
        }
    }

    func currentDispatchEpoch() -> UInt64 {
        eventDeliveryLock.withLock { dispatchEpoch }
    }

    // MARK: - Public API

    func invalidateForNetworkTransition() {
        eventDeliveryLock.withLock {
            dispatchEpoch &+= 1
            _ = CaptiveBindings.invalidateNetwork()
            dispatchEpoch &+= 1
        }
    }

    func supersedePendingCallbacks() {
        eventDeliveryLock.withLock {
            dispatchEpoch &+= 1
            _ = CaptiveBindings.supersedePendingProbes()
            dispatchEpoch &+= 1
        }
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
        refreshDHCPServersForProbe()
        eventDeliveryLock.withLock {
            dispatchEpoch &+= 1
            _ = CaptiveBindings.forceRecheck(
                trigger: trigger.ffiCode,
                lifecycleGeneration: callbackLifecycleGeneration
            )
        }
    }

    func scheduleRetryAfterResolverPreparationFailure(
        callbackLifecycleGeneration: UInt64,
        failureCount: Int,
        maxFailures: Int
    ) {
        ensureCallbacksRegistered()
        eventDeliveryLock.withLock {
            dispatchEpoch &+= 1
            _ = CaptiveBindings.schedulePrepRetry(
                lifecycleGeneration: callbackLifecycleGeneration,
                failureCount: Int32(clamping: failureCount),
                maxFailures: Int32(clamping: maxFailures)
            )
        }
    }

    // MARK: - Event Dispatch

    func handleRustEvent(
        eventKind: Int32,
        oldCode: Int32,
        newCode: Int32,
        probeGen: UInt64,
        lifecycleGen: UInt64,
        diagnostics: UInt64,
        capturedEpoch: UInt64
    ) {
        eventDeliveryLock.withLock {
            guard
                dispatchEpoch == capturedEpoch,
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
