// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared

/// Locked hand-off for a bounded XPC wait. When the wait times out, a late reply
/// writes the slot concurrently with the caller's read. An unprotected
/// refcounted optional makes that undefined ARC behaviour in the agent process
/// that owns the resolver.
final class ProxyControlStateReportBox: @unchecked Sendable {
    private let lock = NSLock()
    private var report: ProxyControlStateReport?

    func store(_ value: ProxyControlStateReport?) {
        lock.withLock { report = value }
    }

    var value: ProxyControlStateReport? {
        lock.withLock { report }
    }
}

/// What follows the drop of a proxy-control link.
enum ProxyControlDropDecision: Equatable {
    /// The link already belongs to a newer generation.
    case ignore
    /// Tear the link down and do not reconnect.
    case stop
    /// Tear the link down and reconnect after `delay`, claiming `generation`.
    case retry(generation: UInt64, delay: TimeInterval)
}

/// The engine's decisions about the proxy-control link
/// (`macdns-agent/src/proxy_control.rs`): which generation owns it, when a
/// dropped link is retried and when a persistent outage is reported.
protocol ProxyControlLinkAuthority: AnyObject {
    /// The generation a new connection owns, or the next one for the scheduled
    /// retry that carries `retryGeneration`. `nil` when that retry was retired.
    func proxyControlBegin(retryGeneration: UInt64?) -> UInt64?
    func proxyControlIsCurrent(_ generation: UInt64) -> Bool
    /// The resolver accepted the session of the current link. The engine wakes
    /// the provider.
    func proxyControlSessionInstalled()
    func proxyControlDropped(generation: UInt64, hadConnection: Bool) -> ProxyControlDropDecision
}

/// Holds the `NSXPCConnection` to the DNS Proxy and installs the control
/// session it bootstraps into the resolver. Every callback carries the
/// generation its connection was created in and acts only while the engine
/// says it is current.
final class ProxyControlClient: AgentProxyControlHandling {
    static let shared = ProxyControlClient()

    /// Set by the Agent before services start. Without it no link opens, and a
    /// drop still tears the link down.
    weak var authority: ProxyControlLinkAuthority?

    private let lock = NSLock()
    private var connection: NSXPCConnection?
    /// The generation `connection` was created in. Both change together under
    /// `lock`.
    private var connectionGeneration: UInt64?

    func connect() {
        connect(claiming: nil)
    }

    /// Opens a link. A scheduled retry passes the generation it was handed and
    /// connects only while that generation still owns the link.
    private func connect(claiming retryGeneration: UInt64?) {
        lock.lock()
        guard connection == nil, let generation = authority?.proxyControlBegin(retryGeneration: retryGeneration)
        else {
            lock.unlock()
            return
        }
        let conn = NSXPCConnection(machServiceName: proxyControlMachServiceName)
        conn.remoteObjectInterface = NSXPCInterface(with: MacDNSProxyControlProtocol.self)
        conn.setCodeSigningRequirement(proxyControlProviderRequirement)
        conn.invalidationHandler = { [weak self] in
            self?.handleDrop(generation: generation)
        }
        conn.interruptionHandler = { [weak self] in
            self?.handleDrop(generation: generation)
        }
        conn.resume()
        connection = conn
        connectionGeneration = generation
        lock.unlock()

        beginSession(generation: generation)
    }

    /// Ensures the resolver has a control session that matches a live provider
    /// session. Call after every resolver (re)start. A resolver start wipes the
    /// resolver key, so a still-alive XPC connection would otherwise hold a
    /// session the resolver no longer has (permanent bypass). Connects if the
    /// link is down, otherwise re-fetches a fresh session over the live link.
    func ensureSessionInstalled() {
        let liveGeneration = lock.withLock { connection != nil ? connectionGeneration : nil }
        if let liveGeneration {
            beginSession(generation: liveGeneration)
        } else {
            connect()
        }
    }

    /// Tears the link down. The engine retires its generation first, so the
    /// dying connection's handlers and any scheduled retry do nothing.
    func disconnect() {
        let conn = lock.withLock { () -> NSXPCConnection? in
            let conn = connection
            connection = nil
            connectionGeneration = nil
            return conn
        }
        conn?.invalidate()
        _ = ResolverModule.shared.clearProxyControl()
    }

    private func beginSession(generation: UInt64) {
        let proxy = lock.withLock { () -> MacDNSProxyControlProtocol? in
            guard isCurrentLocked(generation) else { return nil }
            return connection?.remoteObjectProxyWithErrorHandler { [weak self] error in
                AgentLogger.shared.warning(
                    "beginControlSession failed: \(error.localizedDescription)")
                self?.handleDrop(generation: generation)
            } as? MacDNSProxyControlProtocol
        }
        proxy?.beginControlSession { [weak self] data in
            self?.installSession(data, generation: generation)
        }
    }

    private func installSession(_ data: Data?, generation: UInt64) {
        guard let data,
            data.count <= proxyControlMaxPayloadBytes,
            var boot = try? JSONDecoder().decode(ProxyControlBootstrap.self, from: data),
            boot.version == proxyControlVersion,
            boot.sessionID.count == 16, boot.hmacKey.count == 32
        else {
            AgentLogger.shared.warning("Invalid control bootstrap; retrying")
            handleDrop(generation: generation)
            return
        }
        // Installed under the lock so a bootstrap that lost the link mid-flight
        // cannot overwrite the session of a newer connection.
        let installed = lock.withLock { () -> Bool? in
            guard isCurrentLocked(generation) else { return nil }
            return ResolverModule.shared.configureProxyControl(
                sessionID: boot.sessionID, key: boot.hmacKey)
        }
        // The resolver owns the key from here on. The agent keeps no copy.
        boot.hmacKey.resetBytes(in: 0..<boot.hmacKey.count)
        guard let installed else { return }
        if installed {
            authority?.proxyControlSessionInstalled()
        } else {
            AgentLogger.shared.error("Failed to install control session into resolver")
            handleDrop(generation: generation)
        }
    }

    /// The current connection still belongs to `generation` and the engine
    /// says it owns the link. Called with `lock` held.
    private func isCurrentLocked(_ generation: UInt64) -> Bool {
        connectionGeneration == generation && authority?.proxyControlIsCurrent(generation) == true
    }

    func currentProviderStateReport(timeout: TimeInterval) -> ProxyControlStateReport? {
        let sem = DispatchSemaphore(value: 0)
        // Signal on the error path too. On a dead or interrupted connection
        // XPC calls the error handler and not the reply, so without this the
        // wait would always burn the full timeout and return nil.
        let proxy = lock.withLock {
            connection?.remoteObjectProxyWithErrorHandler { _ in sem.signal() }
                as? MacDNSProxyControlProtocol
        }
        guard let proxy else { return nil }
        let box = ProxyControlStateReportBox()
        proxy.currentProviderState { data in
            if let data, data.count <= proxyControlMaxPayloadBytes {
                box.store(try? JSONDecoder().decode(ProxyControlStateReport.self, from: data))
            }
            sem.signal()
        }
        _ = sem.wait(timeout: .now() + timeout)
        return box.value
    }

    /// Drops the link owned by `generation`. A callback from a link that was
    /// already replaced or disconnected is ignored, so it cannot clear the
    /// session of the connection that took its place. The current link is
    /// torn down and its resolver session cleared at once, whatever the engine
    /// decides about a retry.
    private func handleDrop(generation: UInt64) {
        lock.lock()
        let conn = connection
        // Without the engine nothing can say the link is stale, so the drop
        // fails closed: tear down and stay down.
        let decision =
            authority?.proxyControlDropped(generation: generation, hadConnection: conn != nil) ?? .stop
        if decision == .ignore {
            lock.unlock()
            return
        }
        connection = nil
        connectionGeneration = nil
        _ = ResolverModule.shared.clearProxyControl()
        lock.unlock()
        // Invalidate outside the lock. Invalidation handlers re-enter
        // handleDrop, which would deadlock a non-recursive lock.
        conn?.invalidate()
        if case .retry(let retryGeneration, let delay) = decision {
            DispatchQueue.global().asyncAfter(deadline: .now() + delay) { [weak self] in
                self?.connect(claiming: retryGeneration)
            }
        }
    }
}
