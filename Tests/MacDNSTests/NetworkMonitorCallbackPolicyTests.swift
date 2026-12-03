// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import XCTest

@testable import MacDNSAgent

private final class RecordingNetworkMonitorDelegate: NetworkMonitorDelegate {
    struct Change: Equatable {
        let keys: [String]
        let generation: UInt64
        let onCallbackStack: Bool
    }

    private let lock = NSLock()
    private var changes: [Change] = []
    private let callbackMarker: String
    var onChange: (() -> Void)?

    init(callbackMarker: String) {
        self.callbackMarker = callbackMarker
    }

    func networkKeysChanged(changedKeys: [String], callbackLifecycleGeneration: UInt64) {
        let onCallbackStack = Thread.current.threadDictionary[callbackMarker] != nil
        lock.withLock {
            changes.append(
                Change(keys: changedKeys, generation: callbackLifecycleGeneration, onCallbackStack: onCallbackStack)
            )
        }
        onChange?()
    }

    var recorded: [Change] {
        lock.withLock { changes }
    }
}

/// The SCDynamicStore callback only enqueues. A later turn forwards the batch
/// of keys and the lifecycle it was captured in, and Rust decides what it
/// means (`macdns-agent/src/network_monitor.rs`).
final class NetworkMonitorCallbackPolicyTests: XCTestCase {
    private let callbackMarker = "NetworkMonitorCallbackPolicyTests.\(UUID().uuidString)"

    func testTheCallbackForwardsItsKeysOnALaterTurnNeverOnItsOwnStack() {
        let monitor = NetworkMonitor(callbackLifecycleGeneration: 7)
        let delegate = RecordingNetworkMonitorDelegate(callbackMarker: callbackMarker)
        let forwarded = expectation(description: "keys forwarded")
        delegate.onChange = { forwarded.fulfill() }
        monitor.delegate = delegate
        defer { monitor.stop() }

        let keys = ["State:/Network/Global/IPv4", "State:/Network/Interface"]
        do {
            Thread.current.threadDictionary[callbackMarker] = true
            defer { Thread.current.threadDictionary.removeObject(forKey: callbackMarker) }
            monitor.enqueueConfigurationChange(changedKeys: keys)
            XCTAssertEqual(delegate.recorded, [], "nothing is sent on the callback's stack")
        }

        wait(for: [forwarded], timeout: 2.0)
        XCTAssertEqual(delegate.recorded, [.init(keys: keys, generation: 7, onCallbackStack: false)])
    }

    func testAChangeCarriesTheLifecycleItWasCapturedIn() {
        let monitor = NetworkMonitor(callbackLifecycleGeneration: 7)
        let delegate = RecordingNetworkMonitorDelegate(callbackMarker: callbackMarker)
        let forwarded = expectation(description: "both batches forwarded")
        forwarded.expectedFulfillmentCount = 2
        delegate.onChange = { forwarded.fulfill() }
        monitor.delegate = delegate
        defer { monitor.stop() }

        monitor.enqueueConfigurationChange(changedKeys: ["State:/Network/Global/IPv4"])
        XCTAssertTrue(monitor.start(callbackLifecycleGeneration: 8))
        monitor.enqueueConfigurationChange(changedKeys: ["State:/Network/Global/DNS"])

        wait(for: [forwarded], timeout: 2.0)
        XCTAssertEqual(delegate.recorded.map(\.generation), [7, 8])
    }

    func testAStoppedMonitorForwardsNothing() {
        let monitor = NetworkMonitor(callbackLifecycleGeneration: 7)
        let delegate = RecordingNetworkMonitorDelegate(callbackMarker: callbackMarker)
        monitor.delegate = delegate

        monitor.stop()
        monitor.enqueueConfigurationChange(changedKeys: ["State:/Network/Global/IPv4"])

        let drained = expectation(description: "queued work finished")
        DispatchQueue.global().asyncAfter(deadline: .now() + 0.2) { drained.fulfill() }
        wait(for: [drained], timeout: 2.0)
        XCTAssertEqual(delegate.recorded, [])
    }
}
