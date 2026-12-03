// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import SystemConfiguration

protocol NetworkMonitorDelegate: AnyObject {
    /// One batch of `SCDynamicStore` keys that changed while the monitor ran
    /// for `callbackLifecycleGeneration`. The engine decides what it means.
    func networkKeysChanged(changedKeys: [String], callbackLifecycleGeneration: UInt64)
}

/// Copies `SCDynamicStore` values for the engine, which derives every network
/// fact from them (`macdns-agent/src/network_state.rs`).
enum NetworkValuesReader {
    /// The dictionaries the store holds under `keys`, keyed by store key. A
    /// key the store does not hold is absent. Uses its own store, never the
    /// monitor's, so it is safe on any queue outside a configd callback.
    static func copyValues(forKeys keys: [String]) -> [String: Any] {
        guard
            let store = SCDynamicStoreCreate(nil, "app.macdns.network-values" as CFString, nil, nil)
        else {
            AgentLogger.shared.warning("Failed to create SCDynamicStore for network values")
            return [:]
        }
        return SCDynamicStoreCopyMultiple(store, keys as CFArray, nil) as? [String: Any] ?? [:]
    }

    /// `values` in the wire form of the `copy_network_values` reply: each
    /// dictionary as JSON, `CFData` as `{"$data": "<base64>"}`. A field JSON
    /// cannot carry is left out, and so is an entry that is not a dictionary.
    static func wireValues(_ values: [String: Any]) -> [String: Any] {
        values.compactMapValues { ($0 as? [String: Any]).map(wireDictionary) }
    }

    private static func wireDictionary(_ dictionary: [String: Any]) -> [String: Any] {
        dictionary.compactMapValues(wireValue)
    }

    private static func wireValue(_ value: Any) -> Any? {
        switch value {
        case let string as String:
            return string
        case let number as NSNumber:
            return number
        case let data as Data:
            return ["$data": data.base64EncodedString()]
        case let dictionary as [String: Any]:
            return wireDictionary(dictionary)
        case let array as [Any]:
            return array.compactMap(wireValue)
        default:
            return nil
        }
    }
}

/// Weak box handed to the SCDynamicStore callback, so a callback that fires
/// after the monitor is deallocated does nothing instead of crashing.
/// `@unchecked Sendable` because reading a weak reference is thread-safe.
private final class NetworkObserverContext: @unchecked Sendable {
    weak var monitor: NetworkMonitor?

    init(monitor: NetworkMonitor) {
        self.monitor = monitor
    }
}

private final class NetworkCallbackGeneration: @unchecked Sendable {
    private let lock = NSLock()
    private var value: UInt64?

    func load() -> UInt64? {
        lock.withLock { value }
    }

    func store(_ value: UInt64?) {
        lock.withLock { self.value = value }
    }
}

/// Owns the `SCDynamicStore` change registration and forwards each batch of
/// changed keys to the engine.
class NetworkMonitor {
    static let shared = NetworkMonitor()

    weak var delegate: NetworkMonitorDelegate?
    private let queue = DispatchQueue(label: "app.macdns.network-monitor")
    /// Batches reach the engine here, never on `queue`: the engine may call
    /// back into `start` or `stop`, which wait on `queue`.
    private let deliveryQueue = DispatchQueue(label: "app.macdns.network-monitor.delivery")

    private var store: SCDynamicStore?
    private var observerContext: NetworkObserverContext?
    private var isStarted = false
    private let callbackGeneration = NetworkCallbackGeneration()

    init() {}

    /// A started monitor without a live `SCDynamicStore`, so the callback path
    /// can be exercised.
    init(callbackLifecycleGeneration: UInt64) {
        callbackGeneration.store(callbackLifecycleGeneration)
        isStarted = true
    }

    func start(callbackLifecycleGeneration: UInt64) -> Bool {
        dispatchPrecondition(condition: .notOnQueue(queue))
        return queue.sync {
            guard !isStarted else {
                callbackGeneration.store(callbackLifecycleGeneration)
                return true
            }
            callbackGeneration.store(callbackLifecycleGeneration)

            let contextWrapper = NetworkObserverContext(monitor: self)
            self.observerContext = contextWrapper

            // passUnretained is safe because `observerContext` keeps the
            // wrapper alive.
            var context = SCDynamicStoreContext(
                version: 0,
                info: Unmanaged.passUnretained(contextWrapper).toOpaque(),
                retain: nil,
                release: nil,
                copyDescription: nil
            )

            guard
                let store = SCDynamicStoreCreate(
                    nil,
                    "app.macdns.network-monitor" as CFString,
                    { _, changedKeys, info in
                        guard let info = info,
                            let keys = changedKeys as? [String]
                        else { return }
                        let contextWrapper = Unmanaged<NetworkObserverContext>.fromOpaque(info).takeUnretainedValue()
                        // CRITICAL: the callback only copies its arguments and
                        // enqueues. Calling SCDynamicStore functions here can
                        // deadlock or reenter configd.
                        contextWrapper.monitor?.enqueueConfigurationChange(changedKeys: keys)
                    },
                    &context
                )
            else {
                AgentLogger.shared.error("Failed to create SCDynamicStore")
                self.observerContext = nil
                callbackGeneration.store(nil)
                return false
            }

            self.store = store

            // Global keys catch primary-route changes. Service patterns catch
            // DNS and service swaps during a Wi-Fi roam or a
            // captive-portal release where the global IPv4 object may not move.
            let specificKeys =
                [
                    "State:/Network/Global/IPv4",
                    "State:/Network/Global/IPv6",
                    "State:/Network/Global/DNS",
                ] as CFArray
            let patterns =
                [
                    "State:/Network/Service/.*/IPv4",
                    "State:/Network/Service/.*/IPv6",
                    "State:/Network/Service/.*/DNS",
                ] as CFArray

            if !SCDynamicStoreSetNotificationKeys(store, specificKeys, patterns) {
                AgentLogger.shared.error("Failed to set notification keys")
                self.store = nil
                self.observerContext = nil
                callbackGeneration.store(nil)
                return false
            }

            if !SCDynamicStoreSetDispatchQueue(store, queue) {
                AgentLogger.shared.error("Failed to set dispatch queue")
                self.store = nil
                self.observerContext = nil
                callbackGeneration.store(nil)
                return false
            }

            isStarted = true
            AgentLogger.shared.info("NetworkMonitor started")
            return true
        }
    }

    func stop() {
        dispatchPrecondition(condition: .notOnQueue(queue))
        queue.sync {
            guard isStarted else { return }

            // Order matters. Detach the dispatch queue first so no new
            // callbacks arrive, then clear the weak reference so in-flight
            // callbacks become no-ops.
            if let store = store {
                SCDynamicStoreSetDispatchQueue(store, nil)
            }
            observerContext?.monitor = nil

            store = nil
            observerContext = nil
            isStarted = false
            callbackGeneration.store(nil)
            AgentLogger.shared.info("NetworkMonitor stopped")
        }
    }

    /// Entry point for the SCDynamicStore callback. Captures the lifecycle
    /// and hands the batch to a later turn, so the callback returns to configd
    /// without reentering it. The engine drops a batch from a lifecycle that
    /// is no longer current.
    func enqueueConfigurationChange(changedKeys: [String]) {
        guard let capturedGeneration = callbackGeneration.load() else { return }
        deliveryQueue.async { [weak self] in
            self?.delegate?.networkKeysChanged(
                changedKeys: changedKeys,
                callbackLifecycleGeneration: capturedGeneration
            )
        }
    }
}
