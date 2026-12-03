// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Darwin
import Foundation
import Shared

@testable import MacDNSAgent

// Test doubles for the external dependency seams of `AgentTestEnvironment`,
// and the isolated environment built from them.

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

    init(
        isConnected: Bool = false,
        networkIdentity: String? = nil,
        dhcpDNSServers: [String] = []
    ) {
        self._isConnected = isConnected
        self._networkIdentity = networkIdentity
        self._dhcpDNSServers = dhcpDNSServers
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
        lock.withLock { _networkStopCount += 1 }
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

    func setConnected(_ connected: Bool) {
        lock.withLock { _isConnected = connected }
    }

    func setNetworkIdentity(_ identity: String?) {
        lock.withLock { _networkIdentity = identity }
    }

    func setDHCPDNSServers(_ servers: [String]) {
        lock.withLock { _dhcpDNSServers = servers }
    }
}

extension AgentTestEnvironment {
    static func isolated(
        stateRoot: URL,
        resolverPort: UInt16,
        licensed: Bool = true,
        proxyControlClient: AgentProxyControlHandling = StubAgentProxyControlClient(),
        updateCheckerEnabled: Bool = false,
        appcastFeedURL: String? = nil,
        currentBundleVersion: String? = nil,
        networkProfileProvider: @escaping () -> NetworkProfileSnapshot = { .disconnected },
        readinessNotifier: AgentReadinessNotifying = RecordingAgentReadinessNotifier(),
        ephemeralRoutesProvider: @escaping () -> EphemeralSearchDomainRoutes = { .empty },
        networkAndWakeMonitor: AgentNetworkAndWakeMonitoring = StubAgentNetworkAndWakeMonitor()
    ) -> AgentTestEnvironment {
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
            testLicenseAllowed: licensed,
            proxyControlClient: proxyControlClient,
            updateCheckerEnabled: updateCheckerEnabled,
            maintenanceEnabled: false,
            armNetworkReadyTimeoutFallback: false,
            appcastFeedURL: appcastFeedURL,
            currentBundleVersion: currentBundleVersion,
            networkProfileProvider: networkProfileProvider,
            readinessNotifier: readinessNotifier,
            ephemeralRoutesProvider: ephemeralRoutesProvider,
            networkAndWakeMonitor: networkAndWakeMonitor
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
