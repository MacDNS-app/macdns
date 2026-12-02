// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared

// MARK: - External Dependency Seams for Hermetic Agent Testing

protocol AgentLicenseControlling: AnyObject, Sendable {
    var onStatusChange: ((LicenseStatus, Bool) -> Void)? { get set }
    func cachedServiceAllowed() -> Bool
    func ensureValidLicense() async -> Bool
    func setServicesRunning(_ running: Bool)
    func reconcileAfterWake()
    func getLicenseInfo() async -> LicenseInfo
    func activateLicense(key: String) async -> LicenseActivationResult
    func validateLicense() async -> LicenseInfo
}

extension AgentLicenseControlling {
    func reconcileAfterWake() {}
}

final class LiveAgentLicenseController: AgentLicenseControlling, @unchecked Sendable {
    var onStatusChange: ((LicenseStatus, Bool) -> Void)? {
        get { nil }
        set {}
    }

    func cachedServiceAllowed() -> Bool {
        MacDNSAgent.shared.licenseCachedServiceAllowed()
    }

    func ensureValidLicense() async -> Bool {
        await MacDNSAgent.shared.licenseEnsureValid()
    }

    func setServicesRunning(_ running: Bool) {
        MacDNSAgent.shared.licenseSetServicesRunning(running)
    }

    func reconcileAfterWake() {
        MacDNSAgent.shared.licenseReconcileAfterWake()
    }

    func getLicenseInfo() async -> LicenseInfo {
        await MacDNSAgent.shared.licenseGetInfo()
    }

    func activateLicense(key: String) async -> LicenseActivationResult {
        await MacDNSAgent.shared.licenseActivate(key: key)
    }

    func validateLicense() async -> LicenseInfo {
        await MacDNSAgent.shared.licenseValidate()
    }
}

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

    var wireValue: String {
        switch self {
        case .healthy:
            return "healthy"
        case .captive:
            return "captive"
        case .compatibilityRequired(portalCleared: false):
            return "compatibility_required_not_cleared"
        case .compatibilityRequired(portalCleared: true):
            return "compatibility_required_cleared"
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

protocol AgentCaptivePortalDetecting: AnyObject {
    var delegate: CaptivePortalDetectorDelegate? { get set }
    func invalidateForNetworkTransition()
    func supersedePendingCallbacks()
    func getCurrentStatus() -> CaptivePortalStatus
    func forceRecheck(
        trigger: CaptivePortalRecheckTrigger,
        callbackLifecycleGeneration: UInt64
    )
    func scheduleRetryAfterResolverPreparationFailure(
        callbackLifecycleGeneration: UInt64,
        failureCount: Int,
        maxFailures: Int
    )
}

extension AgentCaptivePortalDetecting {
    func supersedePendingCallbacks() {}
}

/// No-op host seam used by `AgentTestEnvironment.live`: production runs the
/// real Rust `macdns_captive::detector::CaptiveDetectorHandle` directly inside
/// `AgentEngine`.
final class NoopAgentCaptivePortalDetector: AgentCaptivePortalDetecting {
    weak var delegate: CaptivePortalDetectorDelegate?

    func invalidateForNetworkTransition() {}
    func getCurrentStatus() -> CaptivePortalStatus { .unknown }
    func forceRecheck(trigger _: CaptivePortalRecheckTrigger, callbackLifecycleGeneration _: UInt64) {}
    func scheduleRetryAfterResolverPreparationFailure(
        callbackLifecycleGeneration _: UInt64,
        failureCount _: Int,
        maxFailures _: Int
    ) {}
}

protocol AgentProxyControlHandling: AnyObject {
    func ensureSessionInstalled()
    func disconnect()
    func currentProviderStateReport(timeout: TimeInterval) -> ProxyControlStateReport?
    var persistentOutageActive: Bool { get }
}

protocol AgentReadinessNotifying: AnyObject {
    func post(_ notificationName: CFString)
}

protocol AgentNetworkAndWakeMonitoring: AnyObject {
    var networkDelegate: NetworkMonitorDelegate? { get set }
    var wakeDelegate: SystemWakeMonitorDelegate? { get set }
    var isConnected: Bool { get }
    func startNetworkMonitor(callbackLifecycleGeneration: UInt64) -> Bool
    func stopNetworkMonitor()
    func startWakeMonitor(callbackLifecycleGeneration: UInt64)
    func stopWakeMonitor()
    func currentNetworkIdentity() -> String?
    func dhcpDNSServers() -> [String]
}

final class LiveAgentNetworkAndWakeMonitor: AgentNetworkAndWakeMonitoring {
    var networkDelegate: NetworkMonitorDelegate? {
        get { NetworkMonitor.shared.delegate }
        set { NetworkMonitor.shared.delegate = newValue }
    }

    var wakeDelegate: SystemWakeMonitorDelegate? {
        get { SystemWakeMonitor.shared.delegate }
        set { SystemWakeMonitor.shared.delegate = newValue }
    }

    var isConnected: Bool {
        NetworkMonitor.shared.isConnected
    }

    func startNetworkMonitor(callbackLifecycleGeneration: UInt64) -> Bool {
        NetworkMonitor.shared.start(
            callbackLifecycleGeneration: callbackLifecycleGeneration
        )
    }

    func stopNetworkMonitor() {
        NetworkMonitor.shared.stop()
    }

    func startWakeMonitor(callbackLifecycleGeneration: UInt64) {
        SystemWakeMonitor.shared.start(
            callbackLifecycleGeneration: callbackLifecycleGeneration
        )
    }

    func stopWakeMonitor() {
        SystemWakeMonitor.shared.stop()
    }

    func currentNetworkIdentity() -> String? {
        NetworkMonitor.currentNetworkIdentity()
    }

    func dhcpDNSServers() -> [String] {
        NetworkMonitor.getDHCPDNSServers()
    }
}

/// Complete hermetic environment for `MacDNSAgent`.
///
/// Production uses `.live`, which binds every external dependency to the real
/// process singletons and `PathResolver` locations. Tests construct an isolated
/// instance rooted in a temporary directory with stubbed/recorded external
/// dependencies so host `HOME`, port 5335, `SCDynamicStore`, Keygen, Apple
/// captive probe, Sparkle, Mach XPC, and Darwin notifications are never touched.
struct AgentTestEnvironment {
    let isLive: Bool
    let resolverPort: UInt16
    let stateRoot: URL?
    let stateFile: URL
    /// The pre-1D `blocklist_settings.json`, adopted and removed at launch.
    let blocklistSettings: URL
    let blocklistsDir: URL
    let resolverCacheFile: URL
    let queryHistoryDB: URL
    let allowlistDB: URL
    let licenseAdmission: AgentLicenseControlling
    let captivePortalDetector: AgentCaptivePortalDetecting
    let proxyControlClient: AgentProxyControlHandling?
    let updateCheckerEnabled: Bool
    let maintenanceEnabled: Bool
    let armNetworkReadyTimeoutFallback: Bool
    let networkReadyGate: NetworkReadyWorkGate
    let onNetworkReady: (@Sendable (String) async -> Void)?
    let networkProfileProvider: () -> NetworkProfileSnapshot
    let readinessNotifier: AgentReadinessNotifying?
    let ephemeralRoutesProvider: () -> EphemeralSearchDomainRoutes
    let networkAndWakeMonitor: AgentNetworkAndWakeMonitoring
    let blocklistStore: StateFileBlocklistSettingsStore
    let blocklistManager: BlocklistManager
    let allowlistManager: AllowlistManager
    /// The configuration core behind admission and the runtime policy
    /// snapshot. Production uses `CoreDylib.shared`.
    let configCore: CoreDylib
    /// Optional override for the approval-lapsed restoration retry delay in tests.
    let captiveProtectionRestoreRetryInterval: TimeInterval?

    var resolverPaths: ResolverModule.Paths {
        ResolverModule.Paths(
            resolverCacheFile: resolverCacheFile,
            queryHistoryDB: queryHistoryDB,
            stateFile: stateFile,
            blocklistsDir: blocklistsDir
        )
    }

    func ensureDirectoriesExist() throws {
        if isLive {
            try PathResolver.ensureDirectoriesExist()
            return
        }
        let fm = FileManager.default
        if let root = stateRoot, !fm.fileExists(atPath: root.path) {
            try fm.createDirectory(at: root, withIntermediateDirectories: true)
        }
        if !fm.fileExists(atPath: blocklistsDir.path) {
            try fm.createDirectory(at: blocklistsDir, withIntermediateDirectories: true)
        }
    }

    static var live: AgentTestEnvironment {
        AgentTestEnvironment(
            isLive: true,
            resolverPort: 5335,
            stateRoot: nil,
            stateFile: PathResolver.stateFile,
            blocklistSettings: PathResolver.blocklistSettings,
            blocklistsDir: PathResolver.blocklistsDir,
            resolverCacheFile: PathResolver.resolverCacheFile,
            queryHistoryDB: PathResolver.queryHistoryDB,
            allowlistDB: PathResolver.allowlistDB,
            licenseAdmission: LiveAgentLicenseController(),
            captivePortalDetector: NoopAgentCaptivePortalDetector(),
            proxyControlClient: nil,
            updateCheckerEnabled: true,
            maintenanceEnabled: true,
            armNetworkReadyTimeoutFallback: true,
            networkReadyGate: .shared,
            onNetworkReady: nil,
            networkProfileProvider: { NetworkMonitor.currentProfileSnapshot() },
            readinessNotifier: nil,
            ephemeralRoutesProvider: { NetworkMonitor.currentSearchDomainRoutes() },
            networkAndWakeMonitor: LiveAgentNetworkAndWakeMonitor(),
            blocklistStore: StateFileBlocklistSettingsStore.shared,
            blocklistManager: BlocklistManager.shared,
            allowlistManager: AllowlistManager.shared,
            configCore: .shared,
            captiveProtectionRestoreRetryInterval: nil
        )
    }
}
