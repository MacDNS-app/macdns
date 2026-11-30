// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Darwin
import Foundation
import XCTest

@testable import MacDNSAgent
@testable import Shared

/// Characterization of `saveFullConfig` end to end: a real resolver dylib,
/// an isolated Agent rooted in a temporary directory, and answers read over
/// loopback UDP. `.example` names are built-in local zones, so nothing leaves
/// the Mac. The blocklist and DoH upstreams are loopback servers.
///
/// A save that changes `dnssecEnabled` while the resolver runs bounces the
/// backend: stop, start the next session, reload the blocklist. Every failure
/// of that sequence must roll back exactly once at the consumed revision and
/// never start a session it cannot vouch for.
///
/// These tests drive the Agent only through its XPC entry points and the test
/// hooks that outlive Fatia 1D (`dns_test_set_history_flush_delay_ms`, the
/// loopback upstreams), so they stay unchanged when the blocklist projection
/// and the session mutation lock go away.
final class SaveFullConfigBounceE2ETests: XCTestCase {
    private static let replyBudget: TimeInterval = 20

    // MARK: - 2A-S9

    /// A save that needs no bounce commits in place: the new override is
    /// answered, LMDB holds the enabled allowlist entries and the session is
    /// the same one.
    func testLiveSaveWithoutBounceServesTheOverrideAndPublishesTheAllowlist() throws {
        let harness = try startAgent(previous: "10.9.0.1")
        let session = ResolverModule.shared.currentSessionGeneration()
        let revision = try harness.revision()

        let allowlist = [
            Self.allowed(1, "kept-b.example.com", enabled: true),
            Self.allowed(2, "disabled.example.com", enabled: false),
            Self.allowed(3, "kept-a.example.com", enabled: true),
        ]
        var payload = Self.policy(hostAddress: "10.9.0.2")
        payload["allowlist"] = allowlist
        let response = try harness.save(payload)

        XCTAssertEqual(response.status, .committed, "\(response)")
        XCTAssertEqual(response.authoritativeRevision, revision + 1)
        XCTAssertEqual(try harness.revision(), revision + 1)
        XCTAssertEqual(ResolverModule.shared.currentSessionGeneration(), session, "no bounce, same session")
        assertHost(answers: "10.9.0.2", port: harness.port, phase: "after committed save")
        XCTAssertEqual(try Self.lmdbAllowlist(), ["kept-a.example.com", "kept-b.example.com"])
    }

    // MARK: - 2A-S10

    /// A DNSSEC toggle bounces to the next session, which serves the
    /// committed policy and the reloaded blocklist.
    func testDNSSECToggleBouncesToTheNextSessionServingTheCommittedState() throws {
        let harness = try startAgent(previous: "10.9.1.1", blocklistEnabled: true)
        try harness.buildBlocklist()
        let session = ResolverModule.shared.currentSessionGeneration()
        let revision = try harness.revision()

        var payload = Self.policy(hostAddress: "10.9.1.2")
        payload["dnssecEnabled"] = false
        let response = try harness.save(payload)

        XCTAssertEqual(response.status, .committed, "\(response)")
        XCTAssertEqual(response.authoritativeRevision, revision + 1)
        XCTAssertEqual(try harness.readState()["dnssecEnabled"] as? Bool, false)
        XCTAssertEqual(ResolverModule.shared.lifecycleState(), .serving)
        XCTAssertGreaterThan(ResolverModule.shared.currentSessionGeneration(), session, "the bounce starts G+1")
        XCTAssertEqual(ResolverModule.shared.boundPort(), harness.port)
        assertHost(answers: "10.9.1.2", port: harness.port, phase: "after bounce")
        XCTAssertTrue(
            Self.isBlocked(
                LoopbackDNSQueryClient.sendUDPAQuery(domain: "s10.blocked-test.example", port: harness.port)),
            "the next session must serve the reloaded blocklist"
        )
    }

    // MARK: - 2A-S11

    /// The bounce's stop is not confirmed: the history writer holds its flush
    /// past the 5 s stop budget, so the resolver stays Draining. The save is
    /// rejected after one rollback, and no session is started.
    func testBounceWhoseStopIsUnconfirmedRollsBackOnceAndStartsNothing() throws {
        let harness = try startAgent(previous: "10.9.2.1", allowlist: [Self.allowed(1, "before.example.com")])
        let session = ResolverModule.shared.currentSessionGeneration()
        let before = try harness.readState()
        let revision = ConfigRevisionPolicy.revision(from: before)
        let startsBefore = harness.monitor.networkStartCount
        let sessionsInstalledBefore = harness.proxy.ensureSessionInstalledCount

        // Longer than the bounce's 5 s stop deadline, so the stop gives up
        // while the writer still owes its acknowledgement.
        XCTAssertTrue(TestResolverHooks.setHistoryFlushDelayMs(7_000))
        var payload = Self.policy(hostAddress: "10.9.2.2")
        payload["dnssecEnabled"] = false
        payload["allowlist"] = [Self.allowed(2, "after.example.com")]
        let response = try harness.save(payload)
        XCTAssertTrue(TestResolverHooks.setHistoryFlushDelayMs(0))

        XCTAssertEqual(response.status, .rejected, "\(response)")
        XCTAssertEqual(response.rejectionReason, .runtimeApplyFailure)
        XCTAssertEqual(response.authoritativeRevision, revision + 1, "the rollback consumes the revision")
        XCTAssertNotEqual(ResolverModule.shared.lifecycleState(), .serving, "an unconfirmed stop starts nothing")
        try harness.assertRolledBack(to: before, revision: revision + 1)
        XCTAssertEqual(try Self.lmdbAllowlist(), ["before.example.com"], "the rollback restores LMDB")

        XCTAssertTrue(ResolverModule.shared.waitUntilStopped(timeoutMs: 10_000), "the drain must still finish")
        XCTAssertTrue(ResolverModule.shared.isStopped())
        XCTAssertEqual(ResolverModule.shared.boundPort(), 0)
        XCTAssertLessThanOrEqual(
            ResolverModule.shared.currentSessionGeneration(), session, "no session after G may start")
        XCTAssertEqual(harness.monitor.networkStartCount, startsBefore, "no start after an unconfirmed stop")
        XCTAssertEqual(harness.proxy.ensureSessionInstalledCount, sessionsInstalledBefore)
        XCTAssertEqual(try harness.revision(), revision + 1, "exactly one rollback write")
    }

    // MARK: - 2A-S12

    /// The bounce's restart fails because a test socket holds the port. The
    /// socket is released before the rollback restart, which restores
    /// `state.json` and LMDB, starts again and serves the restored policy.
    func testBounceWhoseRestartFailsRestoresStateAndLMDBAndServesTheRestoredConfig() throws {
        let squat = RestartPortSquat()
        let harness = try startAgent(
            previous: "10.9.3.1",
            allowlist: [Self.allowed(1, "before.example.com")],
            onStopNetworkMonitor: squat.onStopNetworkMonitor
        )
        let session = ResolverModule.shared.currentSessionGeneration()
        let before = try harness.readState()
        let revision = ConfigRevisionPolicy.revision(from: before)
        let startsBefore = harness.monitor.networkStartCount

        squat.arm(port: harness.port)
        var payload = Self.policy(hostAddress: "10.9.3.2")
        payload["dnssecEnabled"] = false
        payload["allowlist"] = [Self.allowed(2, "after.example.com")]
        let response = try harness.save(payload)

        XCTAssertEqual(squat.outcome, .released, "the port must be taken for the restart and freed after it failed")
        XCTAssertEqual(response.status, .rejected, "\(response)")
        XCTAssertEqual(response.rejectionReason, .runtimeApplyFailure)
        XCTAssertEqual(response.authoritativeRevision, revision + 1)
        try harness.assertRolledBack(to: before, revision: revision + 1)
        XCTAssertEqual(try harness.readState()["dnssecEnabled"] as? Bool ?? true, true)
        XCTAssertEqual(try Self.lmdbAllowlist(), ["before.example.com"], "the rollback restores LMDB")

        XCTAssertEqual(ResolverModule.shared.lifecycleState(), .serving, "the rollback restart serves again")
        XCTAssertEqual(ResolverModule.shared.boundPort(), harness.port)
        XCTAssertGreaterThan(ResolverModule.shared.currentSessionGeneration(), session)
        XCTAssertEqual(harness.monitor.networkStartCount, startsBefore + 1, "only the rollback restart completes")
        assertHost(answers: "10.9.3.1", port: harness.port, phase: "after rollback restart")
    }

    // MARK: - 2A-S13

    /// A Stop that joins the bounce's own stop cancels the bounce: the save is
    /// rolled back and the resolver stays stopped.
    func testBounceRacingStopResolverStartsNothingAndStaysStopped() throws {
        let harness = try startAgent(previous: "10.9.4.1", allowlist: [Self.allowed(1, "before.example.com")])
        let before = try harness.readState()
        let revision = ConfigRevisionPolicy.revision(from: before)
        let startsBefore = harness.monitor.networkStartCount

        // Keeps the bounce's stop Draining long enough for Stop to join it,
        // well inside the 5 s stop deadline so the stop itself confirms.
        XCTAssertTrue(TestResolverHooks.setHistoryFlushDelayMs(1_500))
        var payload = Self.policy(hostAddress: "10.9.4.2")
        payload["dnssecEnabled"] = false
        payload["allowlist"] = [Self.allowed(2, "after.example.com")]
        let saved = harness.saveAsync(payload)

        XCTAssertTrue(waitUntil(timeout: 5) { ResolverModule.shared.lifecycleState() == .draining })
        let stopReply = LockedBox<Bool>()
        let stopped = DispatchSemaphore(value: 0)
        DispatchQueue.global(qos: .userInitiated).async {
            harness.agent.stopResolverForce(force: false) { ok in
                stopReply.set(ok)
                stopped.signal()
            }
        }

        XCTAssertEqual(stopped.wait(timeout: .now() + Self.replyBudget), .success, "Stop must reply")
        let response = try saved.response(within: Self.replyBudget)
        XCTAssertTrue(TestResolverHooks.setHistoryFlushDelayMs(0))

        XCTAssertEqual(stopReply.value, true, "Stop must confirm the resolver stopped")
        XCTAssertEqual(response.status, .rejected, "\(response)")
        XCTAssertEqual(response.rejectionReason, .runtimeApplyFailure)
        XCTAssertEqual(response.authoritativeRevision, revision + 1)
        try harness.assertRolledBack(to: before, revision: revision + 1)
        XCTAssertEqual(try Self.lmdbAllowlist(), ["before.example.com"])
        XCTAssertTrue(ResolverModule.shared.isStopped(), "the resolver stays stopped")
        XCTAssertEqual(ResolverModule.shared.boundPort(), 0)
        XCTAssertEqual(harness.monitor.networkStartCount, startsBefore, "a cancelled bounce starts nothing")
    }

    // MARK: - 2A-S14

    /// R11-H4 baseline. A forced blocklist refresh is downloading when the
    /// save takes `state.json.lock`, and its download completes while the
    /// save holds it. Today the refresh worker takes no `state.json.lock`.
    /// Once it does, the bounce must still finish within the budget: the
    /// worker either completes before the stop or gives up when the stop
    /// retires its generation, and never deadlocks the teardown.
    func testBounceWhileAForcedRefreshIsInFlightFinishesWithinTheBudget() throws {
        let hook = FirstCoreCallHook()
        let harness = try startAgent(previous: "10.9.5.1", blocklistEnabled: true, core: Self.core(hook))
        try harness.buildBlocklist()
        let session = ResolverModule.shared.currentSessionGeneration()
        let revision = try harness.revision()

        harness.blocklistServer.hold()
        let heldBefore = harness.blocklistServer.heldRequests()
        let refreshed = DispatchSemaphore(value: 0)
        harness.agent.forceBlocklistUpdate { _ in refreshed.signal() }
        XCTAssertTrue(
            waitUntil(timeout: 10) { harness.blocklistServer.heldRequests() > heldBefore },
            "the forced refresh must be downloading before the save"
        )

        // Runs on the save's thread inside `state.json.lock`, before anything
        // is written or stopped.
        hook.arm {
            harness.blocklistServer.release()
            // Today the refresh finishes here. A worker that waits on
            // `state.json.lock` cannot, and the bounce must cancel it.
            if refreshed.wait(timeout: .now() + 3) == .success {
                refreshed.signal()
            }
        }
        var payload = Self.policy(hostAddress: "10.9.5.2")
        payload["dnssecEnabled"] = false
        let response = try harness.save(payload, within: Self.replyBudget)

        XCTAssertTrue(hook.fired, "the hook must run inside the save")
        XCTAssertEqual(response.status, .committed, "\(response)")
        XCTAssertEqual(response.authoritativeRevision, revision + 1)
        XCTAssertEqual(
            refreshed.wait(timeout: .now() + Self.replyBudget), .success, "the forced refresh must reply")
        XCTAssertEqual(ResolverModule.shared.lifecycleState(), .serving)
        XCTAssertGreaterThan(ResolverModule.shared.currentSessionGeneration(), session)
        assertHost(answers: "10.9.5.2", port: harness.port, phase: "after bounce with refresh in flight")
        XCTAssertTrue(
            Self.isBlocked(
                LoopbackDNSQueryClient.sendUDPAQuery(domain: "s14.blocked-test.example", port: harness.port)),
            "the next session must serve the blocklist"
        )
    }

    // MARK: - 2A-S15

    /// Lookup history is data: the SQLite file survives disable, re-enable and
    /// a failed bounce, and only Clear History deletes it.
    func testHistoryDatabaseSurvivesLifecycleAndFailedBounceUntilClearHistory() throws {
        let squat = RestartPortSquat()
        let harness = try startAgent(previous: "10.9.6.1", onStopNetworkMonitor: squat.onStopNetworkMonitor)
        let marker = "s15-history-marker.example"
        XCTAssertNotNil(LoopbackDNSQueryClient.sendUDPAQuery(domain: marker, port: harness.port))
        XCTAssertTrue(waitUntil(timeout: 5) { harness.historyNames(matching: marker).contains(marker) })
        let database = try XCTUnwrap(Self.inode(of: harness.env.queryHistoryDB), "history must be on disk")

        let stopped = expectation(description: "disable")
        harness.agent.stopResolverForce(force: false) { ok in
            XCTAssertTrue(ok)
            stopped.fulfill()
        }
        wait(for: [stopped], timeout: Self.replyBudget)
        XCTAssertEqual(Self.inode(of: harness.env.queryHistoryDB), database, "disable keeps the database")

        try harness.start()
        XCTAssertEqual(Self.inode(of: harness.env.queryHistoryDB), database, "re-enable keeps the database")
        XCTAssertTrue(harness.historyNames(matching: marker).contains(marker))

        squat.arm(port: harness.port)
        var payload = Self.policy(hostAddress: "10.9.6.2")
        payload["dnssecEnabled"] = false
        let response = try harness.save(payload)
        XCTAssertEqual(squat.outcome, .released)
        XCTAssertEqual(response.status, .rejected, "\(response)")
        XCTAssertEqual(ResolverModule.shared.lifecycleState(), .serving)
        XCTAssertEqual(Self.inode(of: harness.env.queryHistoryDB), database, "a failed bounce keeps the database")
        XCTAssertTrue(harness.historyNames(matching: marker).contains(marker))

        let cleared = expectation(description: "clear history")
        harness.agent.clearQueryHistory { ok in
            XCTAssertTrue(ok, "Clear History must confirm the deletion")
            cleared.fulfill()
        }
        wait(for: [cleared], timeout: Self.replyBudget)
        XCTAssertNotEqual(Self.inode(of: harness.env.queryHistoryDB), database, "Clear History deletes the database")
        XCTAssertFalse(harness.historyNames(matching: marker).contains(marker))
    }

    // MARK: - Agent

    private func startAgent(
        previous address: String,
        allowlist: [[String: Any]]? = nil,
        blocklistEnabled: Bool = false,
        core: CoreDylib = .shared,
        onStopNetworkMonitor: (() -> Void)? = nil
    ) throws -> BounceHarness {
        guard case .success = CoreDylib.shared.ensureLoaded() else {
            XCTFail("debug libmacdns_resolver.dylib not loadable; run 'make test-swift'")
            throw NSError(domain: "SaveFullConfigBounceE2ETests", code: 1)
        }
        let tempDir = try makeHermeticTempDir()
        let doh = try LocalDoHTestServer(tempDir: tempDir)
        let blocklistServer: HoldableBlocklistServer
        do {
            blocklistServer = try HoldableBlocklistServer(tempDir: tempDir)
        } catch {
            doh.stop()
            throw error
        }
        addTeardownBlock {
            _ = ResolverModule.shared.stop(force: true)
            TestResolverHooks.resetAll()
            doh.stop()
            blocklistServer.stop()
            ResolverModule.shared.configurePaths(.live)
        }
        guard TestResolverHooks.setLocalDoHUpstream(url: doh.url, caPEM: doh.caPEM),
            TestResolverHooks.setBlocklistBaseURL(blocklistServer.baseURL)
        else {
            XCTFail("the loopback upstream hooks must install before the resolver starts")
            throw NSError(domain: "SaveFullConfigBounceE2ETests", code: 2)
        }

        let monitor = StubAgentNetworkAndWakeMonitor()
        monitor.onStopNetworkMonitor = onStopNetworkMonitor
        let proxy = StubAgentProxyControlClient()
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()
        let networkReadyGate = IsolatedNetworkReadyGate(initiallyOpen: false)
        let env = AgentTestEnvironment.isolated(
            stateRoot: tempDir,
            resolverPort: port,
            proxyControlClient: proxy,
            networkReadyGate: networkReadyGate.workGate,
            networkAndWakeMonitor: monitor,
            configCore: core
        )
        var policy = Self.policy(hostAddress: address)
        if let allowlist {
            policy["allowlist"] = allowlist
        }
        if blocklistEnabled {
            policy[BlocklistSettingsTransactionPolicy.stateKey] = Self.adsTrackingFragment
        }
        try Self.writeInitialState(policy, to: env.stateFile)

        let harness = BounceHarness(
            test: self,
            agent: MacDNSAgent(environment: env),
            env: env,
            networkReadyGate: networkReadyGate,
            monitor: monitor,
            proxy: proxy,
            blocklistServer: blocklistServer
        )
        try harness.start()
        assertHost(answers: address, port: port, phase: "after start")
        return harness
    }

    /// The real core, with `hook` run once on the first call after it is
    /// armed.
    private static func core(_ hook: FirstCoreCallHook) -> CoreDylib {
        CoreDylib(
            configAnswer: { meta, doc1, doc2 in
                hook.fireIfArmed()
                return ConfigBindings.validate(meta: meta, doc1: doc1, doc2: doc2)
            },
            storeAnswer: { meta, doc1, doc2 in
                hook.fireIfArmed()
                return ConfigBindings.store(meta: meta, doc1: doc1, doc2: doc2)
            }
        )
    }

    private static func writeInitialState(_ policy: [String: Any], to stateFile: URL) throws {
        var config = FullConfigNormalizationPolicy.defaults()
        // The stop holds in S11 and S13 need a running history writer.
        config[QueryHistorySettings.enabledKey] = true
        config.merge(policy) { _, new in new }
        let data = try JSONSerialization.data(
            withJSONObject: ConfigSchemaPolicy.stamped(config),
            options: [.prettyPrinted, .sortedKeys]
        )
        try FileManager.default.createDirectory(
            at: stateFile.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        // Nothing else writes the file before the Agent is constructed.
        try data.write(to: stateFile, options: .atomic)
    }

    // MARK: - Policy

    /// One enabled category, `ads_tracking` at `multi`, which the loopback
    /// blocklist server answers with `blocked-test.example`.
    private static let adsTrackingFragment: [String: Any] = [
        "enabled": true,
        "categories": [
            [
                "name": "Ads & Tracking Normal",
                "identifier": "ads_tracking",
                "level": "multi",
                "action": "null",
                "enabled": true,
            ] as [String: Any]
        ],
    ]

    private static func policy(hostAddress: String) -> [String: Any] {
        [
            "dnsOverrides": [
                [
                    "id": "0F1D0000-0000-4000-8000-000000000001",
                    "domain": "host.example",
                    "qtype": "A",
                    "value": hostAddress,
                    "enabled": true,
                ] as [String: Any]
            ],
            "customZones": [],
        ]
    }

    private static func allowed(_ index: Int, _ domain: String, enabled: Bool = true) -> [String: Any] {
        [
            "id": String(format: "0F1D0A00-0000-4000-8000-%012ld", index),
            "domain": domain,
            "enabled": enabled,
        ]
    }

    // MARK: - Observations

    fileprivate static func lmdbAllowlist() throws -> [String] {
        switch ResolverModule.shared.listAllowedDomains() {
        case .success(let domains):
            return domains.sorted()
        case .failure(let error):
            XCTFail("dns_allowlist_list failed: \(error)")
            throw error
        }
    }

    /// A blocked A lookup answers NOERROR with `0.0.0.0`.
    fileprivate static func isBlocked(_ reply: [UInt8]?) -> Bool {
        guard let reply, reply[3] & 0x0F == 0 else { return false }
        return LoopbackDNSQueryClient.parseARecords(from: reply) == [[0, 0, 0, 0]]
    }

    private static func inode(of url: URL) -> UInt64? {
        var info = stat()
        guard stat(url.path, &info) == 0 else { return nil }
        return UInt64(info.st_ino)
    }

    /// `host.example` answers NOERROR with exactly the A record `address`.
    fileprivate func assertHost(
        answers address: String,
        port: UInt16,
        phase: String,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        guard let packet = LoopbackDNSQueryClient.sendUDPAQuery(domain: "host.example", port: port) else {
            return XCTFail("\(phase): no UDP answer for host.example", file: file, line: line)
        }
        let expected = address.split(separator: ".").compactMap { UInt8($0) }
        XCTAssertEqual(packet[3] & 0x0F, 0, "\(phase): RCODE", file: file, line: line)
        XCTAssertEqual(
            LoopbackDNSQueryClient.parseARecords(from: packet), [expected], "\(phase): A record",
            file: file, line: line)
    }

    /// Spins the main run loop while it waits: the resolver delivers the
    /// background refresh's completion through the main queue.
    fileprivate func waitUntil(timeout: TimeInterval, _ condition: () -> Bool) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if condition() { return true }
            RunLoop.current.run(until: Date().addingTimeInterval(0.005))
        }
        return condition()
    }
}

/// One isolated Agent and the stubs and servers a test reads back.
private final class BounceHarness {
    let agent: MacDNSAgent
    let env: AgentTestEnvironment
    let networkReadyGate: IsolatedNetworkReadyGate
    let monitor: StubAgentNetworkAndWakeMonitor
    let proxy: StubAgentProxyControlClient
    let blocklistServer: HoldableBlocklistServer
    private unowned let test: SaveFullConfigBounceE2ETests

    var port: UInt16 { env.resolverPort }

    init(
        test: SaveFullConfigBounceE2ETests,
        agent: MacDNSAgent,
        env: AgentTestEnvironment,
        networkReadyGate: IsolatedNetworkReadyGate,
        monitor: StubAgentNetworkAndWakeMonitor,
        proxy: StubAgentProxyControlClient,
        blocklistServer: HoldableBlocklistServer
    ) {
        self.test = test
        self.agent = agent
        self.env = env
        self.networkReadyGate = networkReadyGate
        self.monitor = monitor
        self.proxy = proxy
        self.blocklistServer = blocklistServer
    }

    func start(file: StaticString = #filePath, line: UInt = #line) throws {
        let reply = LockedBox<Bool>()
        let done = DispatchSemaphore(value: 0)
        agent.startResolver { ok in
            reply.set(ok)
            done.signal()
        }
        guard done.wait(timeout: .now() + 15) == .success, reply.value == true else {
            XCTFail("the Agent must start and replay the persisted policy", file: file, line: line)
            throw NSError(domain: "SaveFullConfigBounceE2ETests", code: 3)
        }
    }

    /// Opens the network-ready gate and runs a forced refresh, so the
    /// loopback blocklist is built and live, and waits for the refresh stamp,
    /// so no later write moves the revision a save is sent at.
    func buildBlocklist(file: StaticString = #filePath, line: UInt = #line) throws {
        let opened = DispatchSemaphore(value: 0)
        let gate = networkReadyGate
        Task {
            await gate.open()
            opened.signal()
        }
        XCTAssertEqual(opened.wait(timeout: .now() + 5), .success, file: file, line: line)

        let refreshed = LockedBox<Bool>()
        let done = DispatchSemaphore(value: 0)
        agent.forceBlocklistUpdate { ok in
            refreshed.set(ok)
            done.signal()
        }
        XCTAssertEqual(done.wait(timeout: .now() + 15), .success, "forced refresh", file: file, line: line)
        XCTAssertEqual(refreshed.value, true, "the loopback refresh must succeed", file: file, line: line)
        XCTAssertTrue(
            test.waitUntil(timeout: 5) {
                SaveFullConfigBounceE2ETests.isBlocked(
                    LoopbackDNSQueryClient.sendUDPAQuery(domain: "warmup.blocked-test.example", port: port))
            },
            "the loopback blocklist must be live",
            file: file, line: line
        )
        XCTAssertTrue(
            test.waitUntil(timeout: 5) {
                let fragment = (try? readState())?[BlocklistSettingsTransactionPolicy.stateKey] as? [String: Any]
                return fragment?["last_updated"] != nil
            },
            "the refresh that built the blocklist must stamp last_updated",
            file: file, line: line
        )
    }

    func readState() throws -> [String: Any] {
        try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(contentsOf: env.stateFile)) as? [String: Any])
    }

    func revision() throws -> ConfigRevision {
        ConfigRevisionPolicy.revision(from: try readState())
    }

    /// Saves `payload` through `saveFullConfig` at the persisted revision, as
    /// the App does.
    func save(_ payload: [String: Any], within budget: TimeInterval = 20) throws -> FullConfigSaveResponse {
        try saveAsync(payload).response(within: budget)
    }

    func saveAsync(_ payload: [String: Any]) -> PendingSave {
        var sent = payload
        sent["configRevision"] = (try? revision()) ?? 0
        let pending = PendingSave()
        agent.saveFullConfig(config: sent) { pending.complete($0) }
        return pending
    }

    /// The rollback wrote back the document the save started from, at the
    /// consumed revision.
    func assertRolledBack(
        to before: [String: Any],
        revision: ConfigRevision,
        file: StaticString = #filePath,
        line: UInt = #line
    ) throws {
        let persisted = try readState()
        XCTAssertEqual(ConfigRevisionPolicy.revision(from: persisted), revision, file: file, line: line)
        for key in ["dnsOverrides", "customZones", "allowlist", "dnssecEnabled"] {
            XCTAssertEqual(
                persisted[key].map { $0 as? NSObject } ?? nil,
                before[key].map { $0 as? NSObject } ?? nil,
                "state.json \(key) must be the previous value",
                file: file, line: line
            )
        }
    }

    /// Names of the recorded lookups that match `query`, read through the
    /// Agent.
    func historyNames(matching query: String) -> [String] {
        guard
            let request = try? QueryHistoryRequest(
                .log(result: .all, query: query, limit: QueryHistoryRequest.maxLimit, beforeId: nil)
            ).encoded()
        else { return [] }
        let reply = LockedBox<Data?>()
        let done = DispatchSemaphore(value: 0)
        agent.queryHistory(request: request) { data in
            reply.set(data)
            done.signal()
        }
        guard done.wait(timeout: .now() + 5) == .success,
            let data = reply.value ?? nil,
            case .ok(let page) = try? JSONDecoder().decode(QueryHistoryResponse<QueryHistoryLog>.self, from: data)
        else { return [] }
        return page.entries.map(\.name)
    }
}

/// The reply of a save sent without waiting for it.
private final class PendingSave {
    private let done = DispatchSemaphore(value: 0)
    private let reply = LockedBox<Data?>()

    func complete(_ data: Data?) {
        reply.set(data)
        done.signal()
    }

    func response(within budget: TimeInterval) throws -> FullConfigSaveResponse {
        guard done.wait(timeout: .now() + budget) == .success else {
            XCTFail("saveFullConfig did not reply within \(budget) s")
            throw NSError(domain: "SaveFullConfigBounceE2ETests", code: 4)
        }
        return try XCTUnwrap(FullConfigSaveResponse.decoded(from: reply.value ?? nil), "saveFullConfig must answer")
    }
}

private final class LockedBox<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var _value: Value?

    var value: Value? { lock.withLock { _value } }

    func set(_ value: Value) {
        lock.withLock { _value = value }
    }
}

/// Takes the resolver's port on the first network-monitor stop after `arm`,
/// which is the bounce's stop right after the resolver released the port, so
/// the bounce's restart fails to bind. The next stop, the one the failed start
/// runs, frees it again before the rollback restart.
private final class RestartPortSquat: @unchecked Sendable {
    enum Outcome: Equatable {
        case idle
        case armed
        case holding
        case bindFailed
        case released
    }

    private let lock = NSLock()
    private var port: UInt16 = 0
    private var socket: Int32 = -1
    private var _outcome = Outcome.idle

    var outcome: Outcome { lock.withLock { _outcome } }

    func arm(port: UInt16) {
        lock.withLock {
            self.port = port
            _outcome = .armed
        }
    }

    var onStopNetworkMonitor: () -> Void {
        { [self] in
            lock.withLock {
                switch _outcome {
                case .armed:
                    socket = Self.bindUDP(port: port)
                    _outcome = socket >= 0 ? .holding : .bindFailed
                case .holding:
                    Darwin.close(socket)
                    socket = -1
                    _outcome = .released
                case .idle, .bindFailed, .released:
                    break
                }
            }
        }
    }

    deinit {
        if socket >= 0 { Darwin.close(socket) }
    }

    /// `dns_init` binds UDP `127.0.0.1:port` first and fails when it cannot.
    private static func bindUDP(port: UInt16) -> Int32 {
        let fd = Darwin.socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return -1 }
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_len = __uint8_t(MemoryLayout<sockaddr_in>.size)
        addr.sin_port = port.bigEndian
        _ = inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr)
        let bound = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0 else {
            Darwin.close(fd)
            return -1
        }
        return fd
    }
}

/// Runs an action once, on the first configuration-core call after `arm`.
private final class FirstCoreCallHook: @unchecked Sendable {
    private let lock = NSLock()
    private var action: (() -> Void)?
    private var _fired = false

    var fired: Bool { lock.withLock { _fired } }

    func arm(_ action: @escaping () -> Void) {
        lock.withLock { self.action = action }
    }

    func fireIfArmed() {
        let pending = lock.withLock { () -> (() -> Void)? in
            defer { action = nil }
            if action != nil { _fired = true }
            return action
        }
        pending?()
    }
}

/// Loopback HTTP blocklist server (`bun` or `node`) serving the same RPZ body
/// as `LocalBlocklistTestServer` for every path. While held, a request is
/// logged on arrival and answered only after `release()`.
private final class HoldableBlocklistServer {
    let baseURL: String
    private let requestLogFile: URL
    private let holdFile: URL
    private let process: Process

    init(tempDir: URL) throws {
        let scriptFile = tempDir.appendingPathComponent("holdable-blocklist-server.mjs")
        let readyFile = tempDir.appendingPathComponent("holdable-blocklist-ready.txt")
        requestLogFile = tempDir.appendingPathComponent("holdable-blocklist-requests.log")
        holdFile = tempDir.appendingPathComponent("holdable-blocklist-hold")

        let script = #"""
            import fs from "node:fs";
            import http from "node:http";

            const [readyPath, logPath, holdPath] = process.argv.slice(2);
            const body = Buffer.from([
              "$TTL 300",
              "@ SOA localhost. root.localhost. 1 43200 3600 86400 300",
              "  NS  localhost.",
              "blocked-test.example CNAME .",
              "*.blocked-test.example CNAME .",
              "",
            ].join("\n"), "utf8");

            function respond(res) {
              res.writeHead(200, {
                "content-type": "text/plain; charset=utf-8",
                "content-length": String(body.length),
                etag: '"test-blocklist-v1"',
              });
              res.end(body);
            }

            const server = http.createServer((req, res) => {
              if (!fs.existsSync(holdPath)) {
                fs.appendFileSync(logPath, "served " + (req.url || "/") + "\n");
                respond(res);
                return;
              }
              fs.appendFileSync(logPath, "held " + (req.url || "/") + "\n");
              const timer = setInterval(() => {
                if (!fs.existsSync(holdPath)) {
                  clearInterval(timer);
                  respond(res);
                }
              }, 5);
            });

            server.listen(0, "127.0.0.1", () => {
              fs.writeFileSync(readyPath, String(server.address().port));
            });
            """#
        try Data(script.utf8).write(to: scriptFile)

        let (runtime, prefixArgs) = LocalDoHTestServer.findJSRuntime()
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: runtime)
        proc.arguments = prefixArgs + [scriptFile.path, readyFile.path, requestLogFile.path, holdFile.path]
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = FileHandle.nullDevice
        try proc.run()
        process = proc

        let deadline = Date().addingTimeInterval(5)
        var boundPort: UInt16?
        while Date() < deadline {
            if let text = try? String(contentsOf: readyFile, encoding: .utf8)
                .trimmingCharacters(in: .whitespacesAndNewlines),
                let port = UInt16(text), port > 0
            {
                boundPort = port
                break
            }
            Thread.sleep(forTimeInterval: 0.02)
        }
        guard let port = boundPort else {
            proc.terminate()
            throw NSError(
                domain: "HoldableBlocklistServer",
                code: 1,
                userInfo: [NSLocalizedDescriptionKey: "loopback blocklist server did not bind within 5 s"]
            )
        }
        baseURL = "http://127.0.0.1:\(port)"
    }

    func hold() {
        FileManager.default.createFile(atPath: holdFile.path, contents: Data())
    }

    func release() {
        try? FileManager.default.removeItem(at: holdFile)
    }

    func heldRequests() -> Int {
        guard let text = try? String(contentsOf: requestLogFile, encoding: .utf8) else { return 0 }
        return text.split(separator: "\n").filter { $0.hasPrefix("held ") }.count
    }

    func stop() {
        release()
        if process.isRunning {
            process.terminate()
            process.waitUntilExit()
        }
    }

    deinit {
        stop()
    }
}
