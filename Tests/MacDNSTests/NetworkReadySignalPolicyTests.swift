// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import XCTest

@testable import MacDNSAgent

private actor ReleasableGate {
    private var released = false
    private var waiters: [CheckedContinuation<Void, Never>] = []

    func wait() async {
        if released { return }
        await withCheckedContinuation { waiters.append($0) }
    }

    func release() {
        released = true
        for waiter in waiters { waiter.resume() }
        waiters.removeAll()
    }
}

private final class CallRecorder: @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0

    var callCount: Int {
        lock.withLock { count }
    }

    func record() {
        lock.withLock { count += 1 }
    }
}

/// Swift `NetworkReadyWorkGate` and `UpdateChecker` network-ready gating.
/// Blocklist refresh gating is tested in `macdns-agent/src/network_ready.rs`.
final class NetworkReadySignalPolicyTests: XCTestCase {
    func testGateParksWorkUntilReleased() {
        let gate = ReleasableGate()
        let workGate = NetworkReadyWorkGate { await gate.wait() }
        let recorder = CallRecorder()
        let finished = expectation(description: "gated work ran")

        Task {
            await workGate.run {
                recorder.record()
                finished.fulfill()
            }
        }

        drainQueues()
        XCTAssertEqual(
            recorder.callCount,
            0,
            "gated work must not start before network-ready releases"
        )

        Task { await gate.release() }
        wait(for: [finished], timeout: 2.0)
        XCTAssertEqual(recorder.callCount, 1)
    }

    func testGateRunsWorkWhenAlreadyReleased() {
        let gate = ReleasableGate()
        let workGate = NetworkReadyWorkGate { await gate.wait() }
        let finished = expectation(description: "gated work ran")

        Task {
            await gate.release()
            await workGate.run { finished.fulfill() }
        }

        wait(for: [finished], timeout: 2.0)
    }

    func testValueReturningGateParksWorkUntilReleased() async {
        let gate = ReleasableGate()
        let workGate = NetworkReadyWorkGate { await gate.wait() }
        let recorder = CallRecorder()

        let gated = Task { () -> Int in
            await workGate.run {
                recorder.record()
                return 7
            }
        }

        try? await Task.sleep(nanoseconds: 200_000_000)
        XCTAssertEqual(
            recorder.callCount,
            0,
            "value-returning gated work must not start before network-ready releases"
        )

        await gate.release()
        let result = await gated.value
        XCTAssertEqual(result, 7, "the gate must hand the caller its result back")
        XCTAssertEqual(recorder.callCount, 1)
    }

    func testScheduledUpdateChecksWaitForNetworkReady() async {
        let gate = ReleasableGate()
        let recorder = CallRecorder()
        let checked = expectation(description: "scheduled check ran")
        let task = Task {
            await UpdateChecker.runScheduledChecks(
                networkReadyGate: NetworkReadyWorkGate { await gate.wait() },
                check: {
                    recorder.record()
                    checked.fulfill()
                }
            )
        }

        try? await Task.sleep(for: .milliseconds(20))
        XCTAssertEqual(recorder.callCount, 0)
        await gate.release()
        await fulfillment(of: [checked], timeout: 2)
        task.cancel()
        await task.value
        XCTAssertEqual(recorder.callCount, 1)
    }

    func testNetworkReadySignalIfStillCurrentBlocksStaleRelease() async {
        let signal = NetworkReadySignal()
        let unblocked = CallRecorder()

        let waiter = Task {
            await signal.wait()
            unblocked.record()
        }
        try? await Task.sleep(nanoseconds: 50_000_000)
        XCTAssertEqual(unblocked.callCount, 0)

        await signal.markReady(reason: "stale-network", ifStillCurrent: { false })
        try? await Task.sleep(nanoseconds: 50_000_000)
        XCTAssertEqual(
            unblocked.callCount,
            0,
            "markReady must not unblock waiters when ifStillCurrent returns false"
        )

        await signal.markReady(reason: "current-network", ifStillCurrent: { true })
        await waiter.value
        XCTAssertEqual(
            unblocked.callCount,
            1,
            "markReady must unblock waiters once ifStillCurrent returns true"
        )
    }

    private func drainQueues(for seconds: TimeInterval = 0.2) {
        let drained = expectation(description: "queues drained")
        DispatchQueue.main.asyncAfter(deadline: .now() + seconds) { drained.fulfill() }
        wait(for: [drained], timeout: seconds + 2.0)
    }
}
