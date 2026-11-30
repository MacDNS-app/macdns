// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared
import XCTest

@testable import MacDNSAgent

/// The tick outcome as the Rust runner reports it through
/// `dns_test_maintenance_set_observer` (`outcome_kind` + `entries`).
private enum CacheSnapshotResult: Equatable {
    case wrote(entries: Int32)
    case timedOut
    case busy
    case failed
}

private enum MaintenanceTickOutcome: Equatable {
    case skippedResolverStopped
    case coalesced
    case snapshot(CacheSnapshotResult)

    init?(outcomeKind: Int32, entries: Int32) {
        switch outcomeKind {
        case 0: self = .skippedResolverStopped
        case 1: self = .coalesced
        case 2: self = .snapshot(.wrote(entries: entries))
        case 3: self = .snapshot(.timedOut)
        case 4: self = .snapshot(.busy)
        case 5: self = .snapshot(.failed)
        default: return nil
        }
    }
}

/// Test-only bindings to the `dns_test_maintenance_*` hooks, compiled only into
/// the debug dylib (`--features test-hooks`).
private enum MaintenanceHooks {
    typealias ObserverFn =
        @convention(c) (Int32, Int32, Int32, Bool, UnsafeMutableRawPointer?) -> Void
    private typealias NoArgFn = @convention(c) () -> Int32
    private typealias ConfigureFn = @convention(c) (Int32, Bool, Int32, Bool) -> Int32
    private typealias SetObserverFn = @convention(c) (ObserverFn?, UnsafeMutableRawPointer?) -> Int32
    private typealias WaitFn = @convention(c) (UInt64) -> Int32

    static let waitMs: UInt64 = 2_000

    private static func call(_ name: String) -> Bool {
        guard let fn: NoArgFn = CoreDylib.shared.symbol(name) else { return false }
        return fn() == 1
    }

    static func reset() -> Bool { call("dns_test_maintenance_reset") }
    static func triggerTick() -> Bool { call("dns_test_maintenance_trigger_tick") }
    static func releaseBarrier() -> Bool { call("dns_test_maintenance_release_barrier") }

    static func configure(running: Bool, rawCode: Int32) -> Bool {
        guard let fn: ConfigureFn = CoreDylib.shared.symbol("dns_test_maintenance_configure") else {
            return false
        }
        return fn(running ? 1 : 0, true, rawCode, true) == 1
    }

    static func setObserver(_ observer: ObserverFn?) -> Bool {
        guard let fn: SetObserverFn = CoreDylib.shared.symbol("dns_test_maintenance_set_observer") else {
            return false
        }
        return fn(observer, nil) == 1
    }

    static func waitBarrierReached() -> Bool {
        guard let fn: WaitFn = CoreDylib.shared.symbol("dns_test_maintenance_wait_barrier_reached") else {
            return false
        }
        return fn(waitMs) == 1
    }
}

/// Every observer event, in arrival order. The Rust callback is a non-capturing
/// C function, so it reaches this process-wide sink instead of a context pointer.
private final class MaintenanceEventLog: @unchecked Sendable {
    struct Event {
        let kind: Int32
        let outcome: MaintenanceTickOutcome?
        let onMainThread: Bool
    }

    static let shared = MaintenanceEventLog()

    private let condition = NSCondition()
    private var events: [Event] = []
    private var onSnapshotEntered: ((Bool) -> Void)?

    static let observer: MaintenanceHooks.ObserverFn = { kind, outcomeKind, entries, onMainThread, _ in
        MaintenanceEventLog.shared.append(
            Event(
                kind: kind,
                outcome: MaintenanceTickOutcome(outcomeKind: outcomeKind, entries: entries),
                onMainThread: onMainThread
            ))
    }

    func clear(onSnapshotEntered: ((Bool) -> Void)?) {
        condition.withLock {
            events.removeAll()
            self.onSnapshotEntered = onSnapshotEntered
        }
    }

    var count: Int { condition.withLock { events.count } }

    func events(from index: Int) -> [Event] {
        condition.withLock { Array(events[index...]) }
    }

    private func append(_ event: Event) {
        let entered = condition.withLock {
            events.append(event)
            condition.broadcast()
            return event.kind == 2 ? onSnapshotEntered : nil
        }
        entered?(event.onMainThread)
    }

    /// The first `Completed` after `index` that is not a coalesced tick. Only
    /// one snapshot is ever in flight, so it belongs to the tick enqueued there.
    func waitForSnapshotCompletion(after index: Int, timeout: TimeInterval) -> MaintenanceTickOutcome? {
        let deadline = Date(timeIntervalSinceNow: timeout)
        condition.lock()
        defer { condition.unlock() }
        while true {
            if let done = events[index...].first(where: { $0.kind == 3 && $0.outcome != .coalesced }) {
                return done.outcome
            }
            guard condition.wait(until: deadline) else { return nil }
        }
    }
}

/// Drives the real Rust runner (`maintenance.rs`) through the debug dylib with
/// the shape of the deleted Swift runner: an `Enqueued` event hands `enqueue` a
/// closure that lets the parked worker through the barrier and waits for its
/// `Completed`, so "running the queued work" keeps meaning what it meant.
private final class DylibMaintenanceRunner {
    private let enqueue: (@escaping () -> Void) -> Void

    init(
        enqueue: @escaping (@escaping () -> Void) -> Void,
        isResolverRunning: Bool,
        snapshotRawCode: Int32,
        onSnapshotEntered: ((Bool) -> Void)? = nil
    ) {
        self.enqueue = enqueue
        MaintenanceEventLog.shared.clear(onSnapshotEntered: onSnapshotEntered)
        XCTAssertTrue(MaintenanceHooks.configure(running: isResolverRunning, rawCode: snapshotRawCode))
    }

    func tick(completion: ((MaintenanceTickOutcome) -> Void)? = nil) {
        let log = MaintenanceEventLog.shared
        let start = log.count
        guard MaintenanceHooks.triggerTick() else {
            return XCTFail("dns_test_maintenance_trigger_tick failed")
        }
        // Enqueued and Coalesced fire on this thread before trigger_tick returns.
        let synchronous = log.events(from: start)
        if synchronous.contains(where: { $0.kind == 3 && $0.outcome == .coalesced }) {
            completion?(.coalesced)
            return
        }
        guard synchronous.contains(where: { $0.kind == 1 }) else {
            return XCTFail("a tick must either enqueue a snapshot or coalesce into one")
        }
        enqueue {
            XCTAssertTrue(MaintenanceHooks.waitBarrierReached(), "the enqueued tick never parked")
            XCTAssertTrue(MaintenanceHooks.releaseBarrier())
            guard
                let outcome = log.waitForSnapshotCompletion(
                    after: start, timeout: TimeInterval(MaintenanceHooks.waitMs) / 1_000)
            else {
                return XCTFail("the enqueued tick did not complete within 2 s")
            }
            completion?(outcome)
        }
    }

    /// Maps a backend return code exactly as a tick does: injected into the
    /// runner in place of `dns_snapshot_cache`'s answer.
    static func cacheSnapshotResult(_ raw: Int32) -> CacheSnapshotResult? {
        var pending: [() -> Void] = []
        var outcome: MaintenanceTickOutcome?
        let runner = DylibMaintenanceRunner(
            enqueue: { pending.append($0) },
            isResolverRunning: true,
            snapshotRawCode: raw
        )
        runner.tick { outcome = $0 }
        pending.forEach { $0() }
        guard case .snapshot(let result) = outcome else { return nil }
        return result
    }
}

private final class SnapshotRecorder: @unchecked Sendable {
    private let lock = NSLock()
    private var calls = 0
    private var sawMainThread = false

    var callCount: Int { lock.withLock { calls } }
    var ranOnMainThread: Bool { lock.withLock { sawMainThread } }

    func record(onMainThread: Bool) {
        lock.withLock {
            calls += 1
            if onMainThread {
                sawMainThread = true
            }
        }
    }
}

final class MaintenanceSchedulingPolicyTests: XCTestCase {

    override func setUp() {
        super.setUp()
        XCTAssertTrue(
            MaintenanceHooks.reset(),
            "the debug dylib must export dns_test_maintenance_* and have no tick in flight"
        )
        XCTAssertTrue(MaintenanceHooks.setObserver(MaintenanceEventLog.observer))
    }

    override func tearDown() {
        XCTAssertTrue(MaintenanceHooks.reset(), "a tick was still in flight after the test")
        super.tearDown()
    }

    func testSnapshotNeverRunsOnTheMainQueue() {
        let recorder = SnapshotRecorder()
        let finished = expectation(description: "tick finished")
        let runner = DylibMaintenanceRunner(
            enqueue: { work in
                DispatchQueue(label: "app.macdns.tests.maintenance").async(execute: work)
            },
            isResolverRunning: true,
            snapshotRawCode: 7,
            onSnapshotEntered: recorder.record(onMainThread:)
        )

        XCTAssertTrue(Thread.isMainThread, "the timer fires on the main queue")
        runner.tick { outcome in
            XCTAssertEqual(outcome, .snapshot(.wrote(entries: 7)))
            finished.fulfill()
        }
        wait(for: [finished], timeout: 2.0)

        XCTAssertEqual(recorder.callCount, 1)
        XCTAssertFalse(
            recorder.ranOnMainThread,
            "the blocking cache snapshot must never stall the agent main queue"
        )
    }

    func testOverlappingTicksCoalesceIntoTheRunningSnapshot() {
        var pending: [() -> Void] = []
        var outcomes: [MaintenanceTickOutcome] = []
        let recorder = SnapshotRecorder()
        let runner = DylibMaintenanceRunner(
            enqueue: { pending.append($0) },
            isResolverRunning: true,
            snapshotRawCode: 1,
            onSnapshotEntered: recorder.record(onMainThread:)
        )

        runner.tick { outcomes.append($0) }
        runner.tick { outcomes.append($0) }

        XCTAssertEqual(pending.count, 1, "a second tick must not queue another blocking snapshot")
        XCTAssertEqual(outcomes, [.coalesced])

        pending.removeFirst()()

        XCTAssertEqual(recorder.callCount, 1)
        XCTAssertEqual(outcomes, [.coalesced, .snapshot(.wrote(entries: 1))])

        runner.tick { outcomes.append($0) }
        XCTAssertEqual(pending.count, 1, "the in-flight guard must release once the snapshot returns")
    }

    func testBackendTimeoutIsSurfacedInsteadOfLookingLikeSuccess() {
        var pending: [() -> Void] = []
        var outcome: MaintenanceTickOutcome?
        let runner = DylibMaintenanceRunner(
            enqueue: { pending.append($0) },
            isResolverRunning: true,
            snapshotRawCode: -2
        )

        runner.tick { outcome = $0 }
        pending.removeFirst()()

        XCTAssertEqual(outcome, .snapshot(.timedOut))
    }

    func testFailedSnapshotStillReleasesTheInFlightGuard() {
        var pending: [() -> Void] = []
        var outcomes: [MaintenanceTickOutcome] = []
        let runner = DylibMaintenanceRunner(
            enqueue: { pending.append($0) },
            isResolverRunning: true,
            snapshotRawCode: -1
        )

        runner.tick { outcomes.append($0) }
        pending.removeFirst()()
        runner.tick { outcomes.append($0) }
        pending.removeFirst()()

        XCTAssertEqual(outcomes, [.snapshot(.failed), .snapshot(.failed)])
    }

    func testStoppedResolverSkipsTheSnapshotEntirely() {
        var pending: [() -> Void] = []
        var outcome: MaintenanceTickOutcome?
        let recorder = SnapshotRecorder()
        let runner = DylibMaintenanceRunner(
            enqueue: { pending.append($0) },
            isResolverRunning: false,
            snapshotRawCode: 0,
            onSnapshotEntered: recorder.record(onMainThread:)
        )

        runner.tick { outcome = $0 }
        pending.removeFirst()()

        XCTAssertEqual(outcome, .skippedResolverStopped)
        XCTAssertEqual(recorder.callCount, 0)
    }

    /// The runner's in-flight guard releases when `dns_snapshot_cache` returns,
    /// so a later tick can reach a resolver whose previous writer is still
    /// running. That answer must arrive as its own state, not as a failure, and
    /// it must not wedge the guard for the ticks after it.
    func testResolverBusySnapshotIsAnOutcomeOfItsOwnAndNotAFailure() {
        var pending: [() -> Void] = []
        var outcomes: [MaintenanceTickOutcome] = []
        let runner = DylibMaintenanceRunner(
            enqueue: { pending.append($0) },
            isResolverRunning: true,
            snapshotRawCode: -3
        )

        runner.tick { outcomes.append($0) }
        pending.removeFirst()()
        runner.tick { outcomes.append($0) }
        pending.removeFirst()()

        XCTAssertEqual(
            outcomes, [.snapshot(.busy), .snapshot(.busy)],
            "a coalesced write is expected state, not a failed snapshot, and it must not wedge the guard"
        )
    }

    func testCacheSnapshotResultMapsBackendReturnCodes() {
        XCTAssertEqual(DylibMaintenanceRunner.cacheSnapshotResult(12), .wrote(entries: 12))
        XCTAssertEqual(DylibMaintenanceRunner.cacheSnapshotResult(0), .wrote(entries: 0))
        XCTAssertEqual(
            DylibMaintenanceRunner.cacheSnapshotResult(-2), .timedOut,
            "the periodic snapshot deadline must stay distinguishable from a plain failure"
        )
        XCTAssertEqual(
            DylibMaintenanceRunner.cacheSnapshotResult(-3), .busy,
            "a coalesced write must not reach the agent as a failure"
        )
        XCTAssertEqual(DylibMaintenanceRunner.cacheSnapshotResult(-1), .failed)
        XCTAssertEqual(DylibMaintenanceRunner.cacheSnapshotResult(-99), .failed)
    }
}
