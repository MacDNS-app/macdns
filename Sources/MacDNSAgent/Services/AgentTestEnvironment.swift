// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared

// MARK: - External Dependency Seams for Hermetic Agent Testing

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
/// instance rooted in a temporary directory with stubbed/recorded macOS
/// dependencies so host `HOME`, port 5335, `SCDynamicStore`, Keygen, Sparkle,
/// Mach XPC, and Darwin notifications are never touched. The engine runs the
/// same Rust paths in both: the Rust captive detector probes only after a
/// forced recheck while the network monitor reports a connection, which the
/// stubs never do unless a test asks for it.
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
    /// In-memory license verdict of a hermetic Agent, sent as the engine's
    /// `test_license_allowed` key (compiled only into the debug dylib), so no
    /// Keygen request and no `license.json` exist. `nil` in production, which
    /// runs the Keygen license manager on `PathResolver.licenseFile`.
    let testLicenseAllowed: Bool?
    let proxyControlClient: AgentProxyControlHandling?
    let updateCheckerEnabled: Bool
    let maintenanceEnabled: Bool
    let armNetworkReadyTimeoutFallback: Bool
    let appcastFeedURL: String?
    let currentBundleVersion: String?
    let networkProfileProvider: () -> NetworkProfileSnapshot
    let readinessNotifier: AgentReadinessNotifying?
    let ephemeralRoutesProvider: () -> EphemeralSearchDomainRoutes
    let networkAndWakeMonitor: AgentNetworkAndWakeMonitoring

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
            testLicenseAllowed: nil,
            proxyControlClient: nil,
            updateCheckerEnabled: true,
            maintenanceEnabled: true,
            armNetworkReadyTimeoutFallback: true,
            appcastFeedURL: nil,
            currentBundleVersion: nil,
            networkProfileProvider: { NetworkMonitor.currentProfileSnapshot() },
            readinessNotifier: nil,
            ephemeralRoutesProvider: { NetworkMonitor.currentSearchDomainRoutes() },
            networkAndWakeMonitor: LiveAgentNetworkAndWakeMonitor()
        )
    }
}
