// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Darwin
import Foundation
import Shared

// MARK: - External Dependency Seams for Hermetic Agent Testing

protocol AgentLicenseControlling: AnyObject, Sendable {
    var onStatusChange: ((LicenseStatus, Bool) -> Void)? { get set }
    func cachedServiceAllowed() -> Bool
    func ensureValidLicense() async -> Bool
    func setServicesRunning(_ running: Bool)
    func getLicenseInfo() async -> LicenseInfo
    func activateLicense(key: String) async -> LicenseActivationResult
    func deactivateLicense() async -> Bool
    func validateLicense() async -> LicenseInfo
}

final class LiveAgentLicenseController: AgentLicenseControlling, @unchecked Sendable {
    var onStatusChange: ((LicenseStatus, Bool) -> Void)? {
        get { LicenseManager.shared.onStatusChange }
        set { LicenseManager.shared.onStatusChange = newValue }
    }

    func cachedServiceAllowed() -> Bool {
        LicenseManager.shared.cachedServiceAllowed()
    }

    func ensureValidLicense() async -> Bool {
        await LicenseManager.shared.ensureValidLicense()
    }

    func setServicesRunning(_ running: Bool) {
        LicenseManager.shared.setServicesRunning(running)
    }

    func getLicenseInfo() async -> LicenseInfo {
        await LicenseManager.shared.getLicenseInfo()
    }

    func activateLicense(key: String) async -> LicenseActivationResult {
        await LicenseManager.shared.activateLicense(key: key)
    }

    func deactivateLicense() async -> Bool {
        await LicenseManager.shared.deactivateLicense()
    }

    func validateLicense() async -> LicenseInfo {
        await LicenseManager.shared.validateLicense()
    }
}

final class StubAgentLicenseController: AgentLicenseControlling, @unchecked Sendable {
    private let lock = NSLock()
    private var allowed: Bool
    private var _servicesRunning = false
    private var _onStatusChange: ((LicenseStatus, Bool) -> Void)?

    init(allowed: Bool = true) {
        self.allowed = allowed
    }

    var onStatusChange: ((LicenseStatus, Bool) -> Void)? {
        get { lock.withLock { _onStatusChange } }
        set { lock.withLock { _onStatusChange = newValue } }
    }

    var servicesRunning: Bool {
        lock.withLock { _servicesRunning }
    }

    func setAllowed(_ allowed: Bool) {
        lock.withLock { self.allowed = allowed }
    }

    func cachedServiceAllowed() -> Bool {
        lock.withLock { allowed }
    }

    func ensureValidLicense() async -> Bool {
        lock.withLock { allowed }
    }

    func setServicesRunning(_ running: Bool) {
        lock.withLock { _servicesRunning = running }
    }

    func getLicenseInfo() async -> LicenseInfo {
        let serviceAllowed = cachedServiceAllowed()
        let state = LicenseState(
            licenseKey: "TEST-LICENSE",
            status: serviceAllowed ? .valid : .expired
        )
        return LicenseInfo(from: state, isServiceAllowed: serviceAllowed)
    }

    func activateLicense(key _: String) async -> LicenseActivationResult {
        cachedServiceAllowed() ? .success(message: "Activated") : .error(message: "Denied")
    }

    func deactivateLicense() async -> Bool {
        true
    }

    func validateLicense() async -> LicenseInfo {
        await getLicenseInfo()
    }
}

protocol AgentCaptivePortalDetecting: AnyObject {
    var delegate: CaptivePortalDetectorDelegate? { get set }
    func invalidateForNetworkTransition()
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

extension CaptivePortalDetector: AgentCaptivePortalDetecting {}

final class StubAgentCaptivePortalDetector: AgentCaptivePortalDetecting {
    private let lock = NSLock()
    weak var delegate: CaptivePortalDetectorDelegate?
    private var status: CaptivePortalStatus = .unknown
    private var _invalidationCount = 0
    private var _recheckTriggers: [CaptivePortalRecheckTrigger] = []

    var invalidationCount: Int {
        lock.withLock { _invalidationCount }
    }

    var recheckTriggers: [CaptivePortalRecheckTrigger] {
        lock.withLock { _recheckTriggers }
    }

    func setStatus(_ status: CaptivePortalStatus) {
        lock.withLock { self.status = status }
    }

    func invalidateForNetworkTransition() {
        lock.withLock {
            _invalidationCount += 1
            status = .unknown
        }
    }

    func getCurrentStatus() -> CaptivePortalStatus {
        lock.withLock { status }
    }

    func forceRecheck(
        trigger: CaptivePortalRecheckTrigger,
        callbackLifecycleGeneration _: UInt64
    ) {
        lock.withLock {
            _recheckTriggers.append(trigger)
        }
    }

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

final class StubAgentProxyControlClient: AgentProxyControlHandling {
    private let lock = NSLock()
    private var _ensureSessionInstalledCount = 0
    private var _disconnectCount = 0
    private var _providerReport: ProxyControlStateReport?
    private var _persistentOutageActive = false

    var ensureSessionInstalledCount: Int {
        lock.withLock { _ensureSessionInstalledCount }
    }

    var disconnectCount: Int {
        lock.withLock { _disconnectCount }
    }

    var persistentOutageActive: Bool {
        lock.withLock { _persistentOutageActive }
    }

    func setProviderReport(_ report: ProxyControlStateReport?) {
        lock.withLock { _providerReport = report }
    }

    func setPersistentOutageActive(_ active: Bool) {
        lock.withLock { _persistentOutageActive = active }
    }

    func ensureSessionInstalled() {
        lock.withLock { _ensureSessionInstalledCount += 1 }
    }

    func disconnect() {
        lock.withLock { _disconnectCount += 1 }
        _ = ResolverModule.shared.clearProxyControl()
    }

    func currentProviderStateReport(timeout _: TimeInterval) -> ProxyControlStateReport? {
        lock.withLock { _providerReport }
    }
}

protocol AgentReadinessNotifying: AnyObject {
    func post(_ notificationName: CFString)
}

final class RecordingAgentReadinessNotifier: AgentReadinessNotifying {
    private let lock = NSLock()
    private var _postedNames: [String] = []

    var postedNames: [String] {
        lock.withLock { _postedNames }
    }

    func post(_ notificationName: CFString) {
        lock.withLock {
            _postedNames.append(notificationName as String)
        }
    }

    func reset() {
        lock.withLock { _postedNames.removeAll() }
    }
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

final class StubAgentNetworkAndWakeMonitor: AgentNetworkAndWakeMonitoring {
    private let lock = NSLock()
    weak var networkDelegate: NetworkMonitorDelegate?
    weak var wakeDelegate: SystemWakeMonitorDelegate?
    private var _isConnected: Bool
    private var _networkStartCount = 0
    private var _networkStopCount = 0
    private var _wakeStartCount = 0
    private var _wakeStopCount = 0
    private var _networkIdentity: String?
    private var _dhcpDNSServers: [String] = []
    private var _onStopNetworkMonitor: (() -> Void)?

    init(
        isConnected: Bool = false,
        networkIdentity: String? = nil,
        dhcpDNSServers: [String] = []
    ) {
        self._isConnected = isConnected
        self._networkIdentity = networkIdentity
        self._dhcpDNSServers = dhcpDNSServers
    }

    var onStopNetworkMonitor: (() -> Void)? {
        get { lock.withLock { _onStopNetworkMonitor } }
        set { lock.withLock { _onStopNetworkMonitor = newValue } }
    }

    var isConnected: Bool {
        lock.withLock { _isConnected }
    }

    var networkStartCount: Int {
        lock.withLock { _networkStartCount }
    }

    var networkStopCount: Int {
        lock.withLock { _networkStopCount }
    }

    var wakeStartCount: Int {
        lock.withLock { _wakeStartCount }
    }

    var wakeStopCount: Int {
        lock.withLock { _wakeStopCount }
    }

    func startNetworkMonitor(callbackLifecycleGeneration _: UInt64) -> Bool {
        lock.withLock { _networkStartCount += 1 }
        return true
    }

    func stopNetworkMonitor() {
        let hook = lock.withLock { () -> (() -> Void)? in
            _networkStopCount += 1
            return _onStopNetworkMonitor
        }
        hook?()
    }

    func startWakeMonitor(callbackLifecycleGeneration _: UInt64) {
        lock.withLock { _wakeStartCount += 1 }
    }

    func stopWakeMonitor() {
        lock.withLock { _wakeStopCount += 1 }
    }

    func currentNetworkIdentity() -> String? {
        lock.withLock { _networkIdentity }
    }

    func dhcpDNSServers() -> [String] {
        lock.withLock { _dhcpDNSServers }
    }
}

/// Controllable network-ready gate for hermetic agent tests. Starts closed so
/// isolated environments never trigger live outbound blocklist or update
/// downloads before a test installs loopback fixtures and opens the gate.
actor IsolatedNetworkReadyGate {
    private var isOpen: Bool
    private var waiters: [CheckedContinuation<Void, Never>] = []

    init(initiallyOpen: Bool = false) {
        self.isOpen = initiallyOpen
    }

    func wait() async {
        if isOpen { return }
        await withCheckedContinuation { cont in
            waiters.append(cont)
        }
    }

    func open() {
        guard !isOpen else { return }
        isOpen = true
        let pending = waiters
        waiters.removeAll()
        for cont in pending {
            cont.resume()
        }
    }

    nonisolated var workGate: NetworkReadyWorkGate {
        NetworkReadyWorkGate {
            await self.wait()
        }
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
    let licenseFile: URL
    let licenseAdmission: AgentLicenseControlling
    let captivePortalDetector: AgentCaptivePortalDetecting
    let proxyControlClient: AgentProxyControlHandling?
    let updateCheckerEnabled: Bool
    let maintenanceEnabled: Bool
    let armNetworkReadyTimeoutFallback: Bool
    let networkReadyGate: NetworkReadyWorkGate
    let isolatedNetworkReadyGate: IsolatedNetworkReadyGate?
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

    var resolverPaths: ResolverModule.Paths {
        ResolverModule.Paths(
            resolverCacheFile: resolverCacheFile,
            queryHistoryDB: queryHistoryDB,
            stateFile: stateFile,
            blocklistsDir: blocklistsDir,
            allowlistDB: allowlistDB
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
            licenseFile: PathResolver.licenseFile,
            licenseAdmission: LiveAgentLicenseController(),
            captivePortalDetector: CaptivePortalDetector.shared,
            proxyControlClient: nil,
            updateCheckerEnabled: true,
            maintenanceEnabled: true,
            armNetworkReadyTimeoutFallback: true,
            networkReadyGate: .shared,
            isolatedNetworkReadyGate: nil,
            onNetworkReady: nil,
            networkProfileProvider: { NetworkMonitor.currentProfileSnapshot() },
            readinessNotifier: nil,
            ephemeralRoutesProvider: { NetworkMonitor.currentSearchDomainRoutes() },
            networkAndWakeMonitor: LiveAgentNetworkAndWakeMonitor(),
            blocklistStore: StateFileBlocklistSettingsStore.shared,
            blocklistManager: BlocklistManager.shared,
            allowlistManager: AllowlistManager.shared,
            configCore: .shared
        )
    }

    static func isolated(
        stateRoot: URL,
        resolverPort: UInt16,
        licenseAdmission: AgentLicenseControlling = StubAgentLicenseController(allowed: true),
        captivePortalDetector: AgentCaptivePortalDetecting = StubAgentCaptivePortalDetector(),
        proxyControlClient: AgentProxyControlHandling = StubAgentProxyControlClient(),
        networkReadyGate: NetworkReadyWorkGate? = nil,
        onNetworkReady: (@Sendable (String) async -> Void)? = { _ in },
        networkProfileProvider: @escaping () -> NetworkProfileSnapshot = { .disconnected },
        readinessNotifier: AgentReadinessNotifying = RecordingAgentReadinessNotifier(),
        ephemeralRoutesProvider: @escaping () -> EphemeralSearchDomainRoutes = { .empty },
        networkAndWakeMonitor: AgentNetworkAndWakeMonitoring = StubAgentNetworkAndWakeMonitor(),
        configCore: CoreDylib = .shared
    ) -> AgentTestEnvironment {
        let defaultGate: IsolatedNetworkReadyGate?
        let resolvedNetworkReadyGate: NetworkReadyWorkGate
        if let networkReadyGate {
            defaultGate = nil
            resolvedNetworkReadyGate = networkReadyGate
        } else {
            let gate = IsolatedNetworkReadyGate(initiallyOpen: false)
            defaultGate = gate
            resolvedNetworkReadyGate = gate.workGate
        }

        let stateFile = stateRoot.appendingPathComponent(
            PathResolver.stateFile.lastPathComponent
        )
        let blocklistSettings = stateRoot.appendingPathComponent(
            PathResolver.blocklistSettings.lastPathComponent
        )
        let blocklistsDir = stateRoot.appendingPathComponent(
            PathResolver.blocklistsDir.lastPathComponent,
            isDirectory: true
        )
        let resolverCacheFile = stateRoot.appendingPathComponent(
            PathResolver.resolverCacheFile.lastPathComponent
        )
        let queryHistoryDB = stateRoot.appendingPathComponent(
            PathResolver.queryHistoryDB.lastPathComponent
        )
        let allowlistDB = blocklistsDir.appendingPathComponent(
            PathResolver.allowlistDB.lastPathComponent
        )
        let licenseFile = stateRoot.appendingPathComponent(
            PathResolver.licenseFile.lastPathComponent
        )
        let store = StateFileBlocklistSettingsStore(
            stateFile: stateFile,
            projectionFile: blocklistSettings,
            blocklistsDir: blocklistsDir.path
        )
        let blocklistManager = BlocklistManager(
            resolver: ResolverModule.shared,
            store: store,
            blocklistsDir: blocklistsDir.path,
            networkReadyGate: resolvedNetworkReadyGate
        )
        let allowlistManager = AllowlistManager(resolver: ResolverModule.shared)

        return AgentTestEnvironment(
            isLive: false,
            resolverPort: resolverPort,
            stateRoot: stateRoot,
            stateFile: stateFile,
            blocklistSettings: blocklistSettings,
            blocklistsDir: blocklistsDir,
            resolverCacheFile: resolverCacheFile,
            queryHistoryDB: queryHistoryDB,
            allowlistDB: allowlistDB,
            licenseFile: licenseFile,
            licenseAdmission: licenseAdmission,
            captivePortalDetector: captivePortalDetector,
            proxyControlClient: proxyControlClient,
            updateCheckerEnabled: false,
            maintenanceEnabled: false,
            armNetworkReadyTimeoutFallback: false,
            networkReadyGate: resolvedNetworkReadyGate,
            isolatedNetworkReadyGate: defaultGate,
            onNetworkReady: onNetworkReady,
            networkProfileProvider: networkProfileProvider,
            readinessNotifier: readinessNotifier,
            ephemeralRoutesProvider: ephemeralRoutesProvider,
            networkAndWakeMonitor: networkAndWakeMonitor,
            blocklistStore: store,
            blocklistManager: blocklistManager,
            allowlistManager: allowlistManager,
            configCore: configCore
        )
    }

    /// Allocates an ephemeral loopback port that is free on both UDP and TCP.
    static func allocateFreeLoopbackPort() throws -> UInt16 {
        for _ in 0..<64 {
            let udp = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
            guard udp >= 0 else { continue }
            defer { Darwin.close(udp) }

            var addr = sockaddr_in()
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_len = __uint8_t(MemoryLayout<sockaddr_in>.size)
            addr.sin_port = 0
            _ = inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr)

            let udpBound = withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.bind(udp, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            guard udpBound == 0 else { continue }

            var boundAddr = sockaddr_in()
            var length = socklen_t(MemoryLayout<sockaddr_in>.size)
            let named = withUnsafeMutablePointer(to: &boundAddr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    getsockname(udp, $0, &length)
                }
            }
            guard named == 0 else { continue }
            let port = UInt16(bigEndian: boundAddr.sin_port)
            guard port > 0 && port != 5335 else { continue }

            let tcp = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
            guard tcp >= 0 else { continue }
            defer { Darwin.close(tcp) }
            var reuse: Int32 = 1
            _ = setsockopt(
                tcp, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size)
            )
            var tcpAddr = boundAddr
            let tcpBound = withUnsafePointer(to: &tcpAddr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.bind(tcp, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            if tcpBound == 0 {
                return port
            }
        }
        throw NSError(
            domain: "AgentTestEnvironment",
            code: 1,
            userInfo: [NSLocalizedDescriptionKey: "Failed to allocate free loopback UDP+TCP port"]
        )
    }
}
