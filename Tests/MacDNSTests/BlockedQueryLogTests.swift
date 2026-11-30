// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared
import XCTest

@testable import MacDNSAgent

/// The BLOCKED log budget lives in the resolver (`BlockedLogSampler` in
/// `blocklist.rs`). These tests drive the real debug dylib through the
/// `dns_test_blocked_*` hooks under a manual clock. The hooks run the same
/// delivery code as the telemetry consumer, synchronously, and call the
/// callback registered with `dns_set_blocked_sampled_callback`.
private enum BlockedSamplerHooks {
    typealias SampledCallback =
        @convention(c) (UnsafePointer<CChar>, UnsafePointer<CChar>, UnsafePointer<CChar>, UInt64) -> Void
    private typealias SetCallbackFn = @convention(c) (SampledCallback?) -> Int32
    private typealias ConfigureFn = @convention(c) (UInt32, UInt64) -> Int32
    private typealias EmitAtFn =
        @convention(c) (UInt64, UnsafePointer<CChar>, UnsafePointer<CChar>, UnsafePointer<CChar>) -> Int32

    static func setCallback(_ callback: SampledCallback?) {
        let fn: SetCallbackFn? = CoreDylib.shared.symbol("dns_set_blocked_sampled_callback")
        XCTAssertEqual(fn?(callback), 1, "dns_set_blocked_sampled_callback must accept the callback")
    }

    static func configure(limitPerWindow: Int, window: TimeInterval) {
        let fn: ConfigureFn? = CoreDylib.shared.symbol("dns_test_blocked_sampler_configure")
        XCTAssertEqual(
            fn?(UInt32(limitPerWindow), milliseconds(window)), 1,
            "the debug dylib must export dns_test_blocked_sampler_configure")
    }

    static func emit(at now: TimeInterval, domain: String, rule: String, category: String) {
        let fn: EmitAtFn? = CoreDylib.shared.symbol("dns_test_blocked_emit_at")
        let result = domain.withCString { d in
            rule.withCString { r in
                category.withCString { c in fn?(milliseconds(now), d, r, c) }
            }
        }
        XCTAssertEqual(result, 1, "dns_test_blocked_emit_at must run the observation")
    }

    private static func milliseconds(_ seconds: TimeInterval) -> UInt64 {
        UInt64((seconds * 1000).rounded())
    }
}

/// What reached the callback, raw, and what `ResolverModule.writeBlockedLine`
/// wrote to its logger. The callbacks handed to Rust cannot capture, so they
/// write here.
private final class SamplerTap: BlockedLineLogging, @unchecked Sendable {
    enum Logged: Equatable {
        case info(String)
        case dnsBlocked(domain: String, rule: String, category: String)
    }

    static let shared = SamplerTap()

    private let lock = NSLock()
    private var deliveries: [UInt64] = []
    private var logged: [Logged] = []

    func reset() {
        lock.withLock {
            deliveries = []
            logged = []
        }
    }

    func takeDeliveries() -> [UInt64] {
        lock.withLock {
            defer { deliveries = [] }
            return deliveries
        }
    }

    var loggedLines: [Logged] { lock.withLock { logged } }

    func recordDelivery(suppressedBefore: UInt64) {
        lock.withLock { deliveries.append(suppressedBefore) }
    }

    func info(_ message: String) {
        lock.withLock { logged.append(.info(message)) }
    }

    func dnsBlocked(domain: String, rule: String, category: String) {
        lock.withLock { logged.append(.dnsBlocked(domain: domain, rule: rule, category: category)) }
    }

    static let rawCallback: BlockedSamplerHooks.SampledCallback = { _, _, _, suppressedBefore in
        SamplerTap.shared.recordDelivery(suppressedBefore: suppressedBefore)
    }

    static let loggingCallback: BlockedSamplerHooks.SampledCallback = { dPtr, rPtr, cPtr, suppressedBefore in
        ResolverModule.writeBlockedLine(
            domain: String(cString: dPtr),
            rule: String(cString: rPtr),
            category: String(cString: cPtr),
            suppressedBefore: suppressedBefore,
            to: SamplerTap.shared
        )
    }
}

/// Harness with the shape of the deleted Swift sampler: each `admit` is one
/// observation through the dylib's sampler, read back from the callback.
private struct BlockedLogSampler {
    struct Outcome: Equatable {
        let emit: Bool
        let suppressed: Int
    }

    let limitPerWindow: Int
    let window: TimeInterval

    init(limitPerWindow: Int, window: TimeInterval) {
        self.limitPerWindow = limitPerWindow
        self.window = window
        BlockedSamplerHooks.configure(limitPerWindow: limitPerWindow, window: window)
        BlockedSamplerHooks.setCallback(SamplerTap.rawCallback)
    }

    mutating func admit(now: TimeInterval) -> Outcome {
        _ = SamplerTap.shared.takeDeliveries()
        BlockedSamplerHooks.emit(at: now, domain: "sampler.example", rule: "example", category: "ads_tracking")
        let deliveries = SamplerTap.shared.takeDeliveries()
        guard let suppressed = deliveries.first else {
            return Outcome(emit: false, suppressed: 0)
        }
        XCTAssertEqual(deliveries.count, 1, "one observation delivers at most one line")
        return Outcome(emit: true, suppressed: Int(suppressed))
    }
}

/// Harness with the shape of the deleted Swift log: each `record` is one
/// observation at `uptime()` through the dylib, logged by the Agent's real
/// `ResolverModule.writeBlockedLine`, and translated back into `Line`s.
private final class BlockedQueryLog {
    enum Line: Equatable {
        case blocked(domain: String, rule: String, category: String)
        case suppressed(Int)
        case unexpectedInfo(String)
    }

    private let uptime: () -> TimeInterval
    private let write: (Line) -> Void

    init(sampler: BlockedLogSampler, uptime: @escaping () -> TimeInterval, write: @escaping (Line) -> Void) {
        self.uptime = uptime
        self.write = write
        BlockedSamplerHooks.configure(limitPerWindow: sampler.limitPerWindow, window: sampler.window)
        BlockedSamplerHooks.setCallback(SamplerTap.loggingCallback)
    }

    func record(domain: String, rule: String, category: String) {
        let before = SamplerTap.shared.loggedLines.count
        BlockedSamplerHooks.emit(at: uptime(), domain: domain, rule: rule, category: category)
        for logged in SamplerTap.shared.loggedLines.dropFirst(before) {
            write(Self.line(from: logged))
        }
    }

    private static func line(from logged: SamplerTap.Logged) -> Line {
        switch logged {
        case .dnsBlocked(let domain, let rule, let category):
            return .blocked(domain: domain, rule: rule, category: category)
        case .info(let message):
            let prefix = "blocked telemetry: "
            let suffix = " BLOCKED line(s) suppressed by the log budget"
            guard message.hasPrefix(prefix), message.hasSuffix(suffix),
                let count = Int(message.dropFirst(prefix.count).dropLast(suffix.count)),
                message == "\(prefix)\(count)\(suffix)"
            else {
                return .unexpectedInfo(message)
            }
            return .suppressed(count)
        }
    }
}

/// Records what the sampled BLOCKED log would write, against a manual clock.
private final class LineRecorder: @unchecked Sendable {
    private let lock = NSLock()
    private var recorded: [BlockedQueryLog.Line] = []
    private var clock: TimeInterval = 0

    var lines: [BlockedQueryLog.Line] { lock.withLock { recorded } }
    var now: TimeInterval { lock.withLock { clock } }

    func advance(to time: TimeInterval) { lock.withLock { clock = time } }
    func write(_ line: BlockedQueryLog.Line) { lock.withLock { recorded.append(line) } }
}

final class BlockedQueryLogTests: XCTestCase {
    override func setUp() {
        super.setUp()
        SamplerTap.shared.reset()
    }

    override func tearDown() {
        BlockedSamplerHooks.setCallback(nil)
        SamplerTap.shared.reset()
        super.tearDown()
    }

    func testLogSamplerCapsAWindowAndReportsSuppression() {
        var sampler = BlockedLogSampler(limitPerWindow: 3, window: 1)

        XCTAssertEqual(sampler.admit(now: 10), .init(emit: true, suppressed: 0))
        XCTAssertEqual(sampler.admit(now: 10.1), .init(emit: true, suppressed: 0))
        XCTAssertEqual(sampler.admit(now: 10.2), .init(emit: true, suppressed: 0))
        XCTAssertEqual(sampler.admit(now: 10.3), .init(emit: false, suppressed: 0))
        XCTAssertEqual(sampler.admit(now: 10.4), .init(emit: false, suppressed: 0))
        XCTAssertEqual(
            sampler.admit(now: 11.5), .init(emit: true, suppressed: 2),
            "a new window must report what the budget suppressed")
        XCTAssertEqual(sampler.admit(now: 11.6), .init(emit: true, suppressed: 0))
    }

    func testBlockedLinesFollowTheBudgetAndReportWhatWasSuppressed() {
        let recorder = LineRecorder()
        let log = BlockedQueryLog(
            sampler: BlockedLogSampler(limitPerWindow: 2, window: 1),
            uptime: { recorder.now },
            write: { recorder.write($0) }
        )

        recorder.advance(to: 10)
        log.record(domain: "a.example", rule: "example", category: "ads_tracking")
        log.record(domain: "b.example", rule: "example", category: "ads_tracking")
        log.record(domain: "c.example", rule: "example", category: "ads_tracking")
        recorder.advance(to: 11.5)
        log.record(domain: "d.example", rule: "d.example", category: "malware_security")

        XCTAssertEqual(
            recorder.lines,
            [
                .blocked(domain: "a.example", rule: "example", category: "ads_tracking"),
                .blocked(domain: "b.example", rule: "example", category: "ads_tracking"),
                .suppressed(1),
                .blocked(domain: "d.example", rule: "d.example", category: "malware_security"),
            ]
        )
    }

    /// The suppression report is an INFO line on the general channel with
    /// exactly this text and no `[target]` prefix, written before the BLOCKED
    /// line on the DNS channel that carried it.
    func testSuppressionIsLoggedAtInfoWithItsExactTextBeforeTheBlockedLine() {
        BlockedSamplerHooks.configure(limitPerWindow: 2, window: 1)
        BlockedSamplerHooks.setCallback(SamplerTap.loggingCallback)

        for name in ["a", "b", "c", "d", "e"] {
            BlockedSamplerHooks.emit(
                at: 30, domain: "\(name).example", rule: "example", category: "ads_tracking")
        }
        BlockedSamplerHooks.emit(at: 31, domain: "f.example", rule: "f.example", category: "malware_security")

        XCTAssertEqual(
            SamplerTap.shared.loggedLines,
            [
                .dnsBlocked(domain: "a.example", rule: "example", category: "ads_tracking"),
                .dnsBlocked(domain: "b.example", rule: "example", category: "ads_tracking"),
                .info("blocked telemetry: 3 BLOCKED line(s) suppressed by the log budget"),
                .dnsBlocked(domain: "f.example", rule: "f.example", category: "malware_security"),
            ]
        )
    }

    /// `ResolverModule.start()` registers the callback again on every start.
    /// That must keep the window and the suppressed count it carries.
    func testRegisteringTheCallbackAgainKeepsTheCarriedSuppression() {
        BlockedSamplerHooks.configure(limitPerWindow: 3, window: 1)
        BlockedSamplerHooks.setCallback(SamplerTap.rawCallback)

        for _ in 0..<5 {
            BlockedSamplerHooks.emit(at: 40, domain: "r.example", rule: "example", category: "ads_tracking")
        }
        BlockedSamplerHooks.setCallback(nil)
        BlockedSamplerHooks.setCallback(SamplerTap.rawCallback)
        BlockedSamplerHooks.emit(at: 40.5, domain: "r.example", rule: "example", category: "ads_tracking")
        BlockedSamplerHooks.emit(at: 41, domain: "r.example", rule: "example", category: "ads_tracking")

        XCTAssertEqual(
            SamplerTap.shared.takeDeliveries(), [0, 0, 0, 3],
            "three lines, then the two suppressed before the restart and one after")
    }

    /// With no callback the resolver neither delivers nor counts, so a later
    /// registration starts with a clean budget.
    func testObservationsWithoutACallbackAreNotCounted() {
        BlockedSamplerHooks.configure(limitPerWindow: 2, window: 1)
        BlockedSamplerHooks.setCallback(nil)
        for _ in 0..<4 {
            BlockedSamplerHooks.emit(at: 50, domain: "n.example", rule: "example", category: "ads_tracking")
        }

        BlockedSamplerHooks.setCallback(SamplerTap.rawCallback)
        BlockedSamplerHooks.emit(at: 50, domain: "n.example", rule: "example", category: "ads_tracking")
        BlockedSamplerHooks.emit(at: 50, domain: "n.example", rule: "example", category: "ads_tracking")

        XCTAssertEqual(SamplerTap.shared.takeDeliveries(), [0, 0])
    }

    /// Gate 5 for F1A-02, end to end through the Agent: a real resolver started
    /// by the hermetic Enable path, a blocklist built from the loopback server,
    /// and blocked lookups over UDP. The production sampler (50 lines per 1 s
    /// window) caps only the log. Stats and the lookup history count every
    /// blocked lookup, and the next window reports the loss at INFO.
    func testBlockedFloodIsSampledInTheLogAndCountedInFullByStatsAndHistory() throws {
        let tempDir = try makeHermeticTempDir()
        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        defer {
            _ = ResolverModule.shared.stop(force: true)
            TestResolverHooks.resetAll()
            dohServer.stop()
            blocklistServer.stop()
            ResolverModule.shared.configurePaths(.live)
            ResolverModule.resetBlockedLineLoggerToLive()
        }

        // The callback `start()` registers stays in place. Only the logger it
        // writes to is swapped for the tap.
        ResolverModule.setBlockedLineLogger(SamplerTap.shared)

        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()
        let networkReadyGate = IsolatedNetworkReadyGate(initiallyOpen: false)
        let env = AgentTestEnvironment.isolated(
            stateRoot: tempDir,
            resolverPort: port,
            networkReadyGate: networkReadyGate.workGate
        )
        let agent = MacDNSAgent(environment: env)
        XCTAssertTrue(
            ResolverModule.shared.configureHistory(
                QueryHistorySettings(enabled: true, retentionDays: 7, popularCount: 0, popularDays: 7)
            ))

        var blocklistSettings = BlocklistSettings(enabled: true, categories: [], dbBasePath: env.blocklistsDir.path)
        blocklistSettings.setLevel(.normal, for: .adsTracking)
        XCTAssertNotNil(env.blocklistStore.mutate { _ in blocklistSettings })

        let started = expectation(description: "agent started")
        agent.startResolver { ok in
            XCTAssertTrue(ok, "hermetic Enable must succeed")
            started.fulfill()
        }
        wait(for: [started], timeout: 10)
        XCTAssertEqual(ResolverModule.shared.lifecycleState(), .serving)

        let session = ResolverModule.shared.currentSessionGeneration()
        XCTAssertEqual(
            ResolverModule.shared.configureBlocklist(
                stateFile: env.stateFile.path,
                blocklistsDir: env.blocklistsDir.path,
                expectedSession: session
            ),
            .applied
        )
        let gateOpened = DispatchSemaphore(value: 0)
        Task {
            await networkReadyGate.open()
            gateOpened.signal()
        }
        XCTAssertEqual(gateOpened.wait(timeout: .now() + 5), .success)
        let refresh = ResolverModule.shared.forceBlocklistUpdateResult(expectedSession: session)
        XCTAssertTrue(refresh == .changed || refresh == .unchanged, "blocklist refresh failed: \(refresh)")

        // The production sampler lives for the process. One blocked lookup
        // opens a window whose only line carries whatever earlier tests left,
        // and a second one, past that window, opens a clean window. The flood
        // then starts a window of its own with nothing carried.
        guard Self.waitUntil(timeout: 5, { Self.isBlocked(Self.lookup("warmup.blocked-test.example", port: port)) })
        else {
            XCTFail("the loopback blocklist never started blocking blocked-test.example")
            return
        }
        Thread.sleep(forTimeInterval: 1.1)
        XCTAssertTrue(Self.isBlocked(Self.lookup("reset.blocked-test.example", port: port)))
        XCTAssertTrue(
            Self.waitUntil(timeout: 5) { SamplerTap.shared.loggedLines.contains(Self.blockedLine("reset")) },
            "the reset lookup's BLOCKED line must be delivered")
        Thread.sleep(forTimeInterval: 1.1)

        let budget = 50
        let flood = (0..<120).map { "n\($0).flood.blocked-test.example" }
        let linesBefore = SamplerTap.shared.loggedLines.count
        let blockedBefore = try XCTUnwrap(ResolverModule.shared.statsSnapshot()).blocked

        let floodStart = Date()
        for name in flood {
            XCTAssertTrue(Self.isBlocked(Self.lookup(name, port: port)), "\(name) must be answered as blocked")
        }
        let floodSeconds = Date().timeIntervalSince(floodStart)
        XCTAssertLessThan(floodSeconds, 0.5, "the flood must fit inside one 1 s window to test the budget")

        XCTAssertTrue(
            Self.waitUntil(timeout: 5) { SamplerTap.shared.loggedLines.count - linesBefore >= budget },
            "the flood's window must deliver its budget")
        let blockedAfterFlood = try XCTUnwrap(ResolverModule.shared.statsSnapshot()).blocked
        XCTAssertEqual(
            blockedAfterFlood - blockedBefore, UInt64(flood.count),
            "stats must count every blocked lookup, sampled or not")

        // The suppressed count must survive a resolver restart: the next line
        // the new session delivers reports it at INFO first.
        let restartStopped = expectation(description: "agent stopped for restart")
        agent.stopResolverForce(force: false) { ok in
            XCTAssertTrue(ok, "the restart's Stop must confirm Stopped")
            restartStopped.fulfill()
        }
        wait(for: [restartStopped], timeout: 10)
        let restarted = expectation(description: "agent restarted")
        agent.startResolver { ok in
            XCTAssertTrue(ok, "the restart's Enable must succeed")
            restarted.fulfill()
        }
        wait(for: [restarted], timeout: 10)
        let restartedSession = ResolverModule.shared.currentSessionGeneration()
        XCTAssertNotEqual(restartedSession, session, "the probe must run in a new resolver session")
        XCTAssertTrue(
            ResolverModule.shared.configureHistory(
                QueryHistorySettings(enabled: true, retentionDays: 7, popularCount: 0, popularDays: 7)
            ))
        XCTAssertEqual(
            ResolverModule.shared.configureBlocklist(
                stateFile: env.stateFile.path,
                blocklistsDir: env.blocklistsDir.path,
                expectedSession: restartedSession
            ),
            .applied
        )
        Thread.sleep(forTimeInterval: 1.1)

        // Each attempt uses its own name so an answer resolved before the
        // restarted session loaded the blocklist cannot be served from cache.
        var probeLabel = ""
        var attempt = 0
        let probeBlocked = Self.waitUntil(timeout: 5) {
            attempt += 1
            let label = "probe\(attempt)"
            guard Self.isBlocked(Self.lookup("\(label).blocked-test.example", port: port)) else { return false }
            probeLabel = label
            return true
        }
        XCTAssertTrue(probeBlocked, "the restarted session never blocked the probe")
        XCTAssertTrue(
            Self.waitUntil(timeout: 5) { SamplerTap.shared.loggedLines.contains(Self.blockedLine(probeLabel)) },
            "the restarted session must deliver the probe's BLOCKED line")

        let logged = Array(SamplerTap.shared.loggedLines.dropFirst(linesBefore))
        let expectedLines: [SamplerTap.Logged] =
            flood.prefix(budget).map { Self.blockedLine(String($0.dropLast(".blocked-test.example".count))) }
            + [
                .info("blocked telemetry: \(flood.count - budget) BLOCKED line(s) suppressed by the log budget"),
                Self.blockedLine(probeLabel),
            ]
        XCTAssertEqual(
            logged, expectedLines,
            "one window delivers the first \(budget) lines, and after the restart the next line reports the rest at INFO first")

        // History flushes in batches, so wait for the probe's batch too.
        var floodEntries: [QueryHistoryLog.Entry] = []
        var probeEntries: [QueryHistoryLog.Entry] = []
        _ = Self.waitUntil(timeout: 5) {
            floodEntries = Self.blockedHistory(matching: "flood.blocked-test.example")
            probeEntries = Self.blockedHistory(matching: "\(probeLabel).blocked-test.example")
            return floodEntries.count >= flood.count && !probeEntries.isEmpty
        }
        XCTAssertEqual(
            floodEntries.map { Self.trimmed($0.name) }.sorted(), flood.sorted(),
            "history must hold exactly one event per blocked lookup")
        XCTAssertTrue(floodEntries.allSatisfy { $0.route == "blocked" && $0.blockCategory == "ads_tracking" })
        XCTAssertEqual(probeEntries.map { Self.trimmed($0.name) }, ["\(probeLabel).blocked-test.example"])

        let stopped = expectation(description: "agent stopped")
        agent.stopResolverForce(force: false) { ok in
            XCTAssertTrue(ok, "hermetic Stop must confirm Stopped")
            stopped.fulfill()
        }
        wait(for: [stopped], timeout: 10)
    }

    /// The line the loopback blocklist's wildcard rule produces for
    /// `<label>.blocked-test.example`.
    private static func blockedLine(_ label: String) -> SamplerTap.Logged {
        .dnsBlocked(domain: "\(label).blocked-test.example", rule: "blocked-test.example", category: "ads_tracking")
    }

    private static func lookup(_ name: String, port: UInt16) -> [UInt8]? {
        LoopbackDNSQueryClient.sendUDPAQuery(domain: name, port: port)
    }

    /// A blocked A lookup answers NOERROR with `0.0.0.0`, unlike the loopback
    /// DoH upstream's `93.184.216.34`.
    private static func isBlocked(_ reply: [UInt8]?) -> Bool {
        guard let reply, reply[3] & 0x0F == 0 else { return false }
        return LoopbackDNSQueryClient.parseARecords(from: reply) == [[0, 0, 0, 0]]
    }

    private static func blockedHistory(matching query: String) -> [QueryHistoryLog.Entry] {
        guard
            let request = try? QueryHistoryRequest(
                .log(result: .blocked, query: query, limit: QueryHistoryRequest.maxLimit, beforeId: nil)
            ).encoded(),
            case .ok(let page) = try? JSONDecoder().decode(
                QueryHistoryResponse<QueryHistoryLog>.self,
                from: ResolverModule.shared.queryHistory(request))
        else { return [] }
        return page.entries
    }

    private static func trimmed(_ name: String) -> String {
        name.hasSuffix(".") ? String(name.dropLast()) : name
    }

    private static func waitUntil(timeout: TimeInterval, _ condition: () -> Bool) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if condition() { return true }
            Thread.sleep(forTimeInterval: 0.02)
        }
        return condition()
    }
}
