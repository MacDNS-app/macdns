// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Darwin
import Foundation
import Shared

@testable import MacDNSAgent

// Test doubles for the external dependency seams of `AgentTestEnvironment`,
// and the isolated environment built from them.

/// Test-only FFI shim preserving the `ForwardingTransitionPolicy.nextApprovalRestorationIntent`
/// regression check in unmodified `Fatia20CaptiveAcceptanceTests` against the Rust captive core.
struct ForwardingTransitionIntent: Equatable {
    let stopGeneration: UInt64
    let transitionGeneration: UInt64
}

enum ForwardingTransitionPolicy {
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
}

final class StubAgentLicenseController: AgentLicenseControlling, @unchecked Sendable {
    private let lock = NSLock()
    private var allowed: Bool
    private var _servicesRunning = false
    private var _reconcileAfterWakeCount = 0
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

    var reconcileAfterWakeCount: Int {
        lock.withLock { _reconcileAfterWakeCount }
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

    func reconcileAfterWake() {
        lock.withLock { _reconcileAfterWakeCount += 1 }
    }

    func getLicenseInfo() async -> LicenseInfo {
        let serviceAllowed = cachedServiceAllowed()
        return LicenseInfo(
            status: serviceAllowed ? .valid : .expired,
            statusDescription: serviceAllowed ? "Licensed" : "License expired",
            licenseKey: "TEST-LICENSE",
            isServiceAllowed: serviceAllowed
        )
    }

    func activateLicense(key _: String) async -> LicenseActivationResult {
        cachedServiceAllowed() ? .success(message: "Activated") : .error(message: "Denied")
    }

    func validateLicense() async -> LicenseInfo {
        await getLicenseInfo()
    }
}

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

extension AgentTestEnvironment {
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
        configCore: CoreDylib = .shared,
        captiveProtectionRestoreRetryInterval: TimeInterval? = nil
    ) -> AgentTestEnvironment {
        // Closed unless the test passes its own gate, so an isolated agent
        // never starts a live download before the test opens one.
        let resolvedNetworkReadyGate =
            networkReadyGate ?? IsolatedNetworkReadyGate(initiallyOpen: false).workGate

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
        let allowlistManager = AllowlistManager(
            resolver: ResolverModule.shared,
            stateFile: stateFile,
            allowlistDB: allowlistDB
        )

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
            licenseAdmission: licenseAdmission,
            captivePortalDetector: captivePortalDetector,
            proxyControlClient: proxyControlClient,
            updateCheckerEnabled: false,
            maintenanceEnabled: false,
            armNetworkReadyTimeoutFallback: false,
            networkReadyGate: resolvedNetworkReadyGate,
            onNetworkReady: onNetworkReady,
            networkProfileProvider: networkProfileProvider,
            readinessNotifier: readinessNotifier,
            ephemeralRoutesProvider: ephemeralRoutesProvider,
            networkAndWakeMonitor: networkAndWakeMonitor,
            blocklistStore: store,
            blocklistManager: blocklistManager,
            allowlistManager: allowlistManager,
            configCore: configCore,
            captiveProtectionRestoreRetryInterval: captiveProtectionRestoreRetryInterval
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
