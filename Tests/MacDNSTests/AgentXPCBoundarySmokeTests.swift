// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared
import XCTest

@testable import MacDNSAgent

/// Swift↔Rust boundary tests exercising the live `MacDNSAgent` XPC shell,
/// startup restore across async license admission, live `BlocklistManager`
/// ordering/session-admission paths, and launch `syncAllowlistToLMDB()`.
/// Pure orchestration, bounce, captive, and license semantics live in
/// `macdns-agent`, `macdns-license`, and `macdns-resolver`.
final class AgentXPCBoundarySmokeTests: XCTestCase {
    private static let replyBudget: TimeInterval = 15.0

    func testAgentXPCShellRoundTripsConfigRuntimeAndCaptiveEndpoints() throws {
        guard case .success = CoreDylib.shared.ensureLoaded() else {
            throw XCTSkip("debug libmacdns_resolver.dylib not loadable; run 'make test-swift'")
        }
        let tempDir = try makeHermeticTempDir()
        let env = AgentTestEnvironment.isolated(
            stateRoot: tempDir,
            resolverPort: try AgentTestEnvironment.allocateFreeLoopbackPort()
        )
        let agent = MacDNSAgent(environment: env)

        // 1. Read bootstrapped full config over the XPC reply format.
        let readExp = expectation(description: "readFullConfig replied")
        var readData: Data?
        agent.readFullConfig { data in
            readData = data
            readExp.fulfill()
        }
        wait(for: [readExp], timeout: 10)
        let readResponse = try XCTUnwrap(FullConfigReadResponse.decoded(from: readData))
        XCTAssertEqual(readResponse.status, .loaded)
        let initialRevision = try XCTUnwrap(readResponse.extractedRevision)

        // 2. Commit a stopped-state config save through Rust `AgentEngine`.
        let saveExp = expectation(description: "saveFullConfig replied")
        var saveData: Data?
        agent.saveFullConfig(config: [
            "configRevision": initialRevision,
            "isEnabled": false,
            "prefetchEnabled": false,
        ]) { data in
            saveData = data
            saveExp.fulfill()
        }
        wait(for: [saveExp], timeout: 10)
        let saveResponse = try XCTUnwrap(FullConfigSaveResponse.decoded(from: saveData))
        XCTAssertEqual(saveResponse.status, .committed)
        XCTAssertEqual(saveResponse.authoritativeRevision, initialRevision + 1)

        // 3. Query runtime snapshot and captive status through Swift XPC shell.
        let runtime = try readRuntimeState(agent)
        XCTAssertFalse(runtime.servicesRunning)

        let captiveExp = expectation(description: "getCaptivePortalStatus replied")
        var captiveStatus = ""
        agent.getCaptivePortalStatus { status in
            captiveStatus = status
            captiveExp.fulfill()
        }
        wait(for: [captiveExp], timeout: 10)
        XCTAssertFalse(captiveStatus.isEmpty)

        // 4. Approval with no active portal fails closed.
        let approveExp = expectation(description: "approveCaptivePortalBypass replied")
        var approved = true
        agent.approveCaptivePortalBypass { result in
            approved = result
            approveExp.fulfill()
        }
        wait(for: [approveExp], timeout: 10)
        XCTAssertFalse(approved)
    }

    // MARK: - Startup restore boundary (Swift async license + generation handoff)

    func testRestoreServicesIfEnabledStartsServicesWhenEnabledAndLicensed() async throws {
        guard case .success = CoreDylib.shared.ensureLoaded() else {
            throw XCTSkip("debug libmacdns_resolver.dylib not loadable; run 'make test-swift'")
        }
        let tempDir = try makeHermeticTempDir()
        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()
        let env = AgentTestEnvironment.isolated(
            stateRoot: tempDir,
            resolverPort: port,
            licenseAdmission: StubAgentLicenseController(allowed: true)
        )
        try writeInitialState(["isEnabled": true], to: env.stateFile)
        let agent = MacDNSAgent(environment: env)
        defer {
            forceStopTeardown(agent: agent, dohServer: dohServer, blocklistServer: blocklistServer)
        }

        await agent.restoreServicesIfEnabled()

        let state = try readRuntimeState(agent)
        XCTAssertTrue(state.servicesRunning)
        XCTAssertGreaterThan(state.lifecycleGeneration, 0)
        XCTAssertFalse(state.transitionInProgress)

        let reply = try XCTUnwrap(
            LoopbackDNSQueryClient.sendUDPAQuery(
                domain: "restore-enabled.private.macdns-test.com",
                port: port
            )
        )
        XCTAssertEqual(reply[3] & 0x0F, 0)
        XCTAssertEqual(LoopbackDNSQueryClient.parseARecords(from: reply), [[93, 184, 216, 34]])
    }

    func testRestoreServicesIfEnabledAbortsWhenStopLandsDuringAsyncLicenseCheck() async throws {
        guard case .success = CoreDylib.shared.ensureLoaded() else {
            throw XCTSkip("debug libmacdns_resolver.dylib not loadable; run 'make test-swift'")
        }
        let tempDir = try makeHermeticTempDir()
        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()
        let license = SuspendingLicenseAdmission()
        let env = AgentTestEnvironment.isolated(
            stateRoot: tempDir,
            resolverPort: port,
            licenseAdmission: license
        )
        try writeInitialState(["isEnabled": true], to: env.stateFile)
        let agent = MacDNSAgent(environment: env)
        defer {
            license.resumeIfPending(allowed: false)
            forceStopTeardown(agent: agent, dohServer: dohServer, blocklistServer: blocklistServer)
        }

        let restoreTask = Task {
            await agent.restoreServicesIfEnabled()
        }

        await license.waitUntilEnsureValidLicenseEntered()

        let stopped = stopAgent(agent, force: false)
        XCTAssertTrue(stopped, "concurrent stopResolverForce must succeed cleanly")

        license.resumeIfPending(allowed: true)
        await restoreTask.value

        let state = try readRuntimeState(agent)
        XCTAssertFalse(
            state.servicesRunning,
            "restore must abort when stopResolverForce lands while ensureValidLicense is suspended"
        )
        XCTAssertFalse(ResolverModule.shared.isRunning())
        XCTAssertEqual(ResolverModule.shared.boundPort(), 0)
    }

    // MARK: - Live BlocklistManager & XPC ordering boundary

    func testBlocklistEditWhoseEntryReadsStraddleAStopIsRejected() throws {
        guard case .success = CoreDylib.shared.ensureLoaded() else {
            throw XCTSkip("debug libmacdns_resolver.dylib not loadable; run 'make test-swift'")
        }
        let tempDir = try makeHermeticTempDir()
        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()
        let env = AgentTestEnvironment.isolated(stateRoot: tempDir, resolverPort: port)
        let agent = MacDNSAgent(environment: env)
        let backend = StopBetweenBlocklistAdmissionReadsBackend()
        defer {
            forceStopTeardown(agent: agent, dohServer: dohServer, blocklistServer: blocklistServer)
        }

        var baseline = BlocklistSettings(
            enabled: true,
            categories: [],
            dbBasePath: env.blocklistsDir.path
        )
        baseline.setLevel(.normal, for: .adsTracking)
        XCTAssertNotNil(env.blocklistStore.mutate { _ in baseline })

        startAgent(agent)
        XCTAssertGreaterThan(ResolverModule.shared.currentSessionGeneration(), 0)

        let manager = BlocklistManager(
            resolver: backend,
            store: env.blocklistStore,
            blocklistsDir: env.blocklistsDir.path
        )
        var edited = baseline
        edited.setLevel(.ultimate, for: .adsTracking)

        let updateDone = expectation(description: "updateSettings straddling a stop")
        var updateResult = true
        manager.updateSettings(edited, reloadAfterUpdate: true) { ok in
            updateResult = ok
            updateDone.fulfill()
        }
        wait(for: [updateDone], timeout: 10)
        XCTAssertTrue(backend.stopTriggered, "the stop must land between the entry reads")
        XCTAssertTrue(ResolverModule.shared.waitUntilStopped(timeoutMs: 5_000))
        XCTAssertFalse(updateResult, "an edit whose entry reads straddle a stop must be rejected")

        var persisted = env.blocklistStore.settings()
        var wanted = baseline
        persisted.lastUpdated = nil
        wanted.lastUpdated = nil
        XCTAssertEqual(persisted, wanted, "state.json blocklist selection must remain at baseline")
    }

    func testBlocklistQueuedEnableBehindClosedGateDoesNotOverwriteNewerDisable() throws {
        guard case .success = CoreDylib.shared.ensureLoaded() else {
            throw XCTSkip("debug libmacdns_resolver.dylib not loadable; run 'make test-swift'")
        }
        let tempDir = try makeHermeticTempDir()
        let dohServer = try LocalDoHTestServer(tempDir: tempDir)
        let blocklistServer = try LoopbackHTTPTestServer { _ in
            .reply(
                status: 200,
                headers: ["Content-Type": "text/plain"],
                body: Data("0.0.0.0 queued-enable.example\n".utf8)
            )
        }
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()
        // Keep the startup scheduler's network-ready gate permanently closed so
        // only `BlocklistManager` (and therefore `forceBlocklistUpdate`) can
        // issue HTTP requests when `blocklistGate` opens.
        let schedulerGate = IsolatedNetworkReadyGate(initiallyOpen: false)
        let blocklistGate = IsolatedNetworkReadyGate(initiallyOpen: false)
        let env = AgentTestEnvironment.isolated(
            stateRoot: tempDir,
            resolverPort: port,
            networkReadyGate: schedulerGate.workGate,
            blocklistNetworkReadyGate: blocklistGate.workGate
        )
        defer {
            _ = ResolverModule.shared.stop(force: true)
            TestResolverHooks.resetAll()
            dohServer.stop()
            blocklistServer.stop()
            ResolverModule.shared.configurePaths(.live)
        }
        XCTAssertTrue(TestResolverHooks.setLocalDoHUpstream(url: dohServer.url, caPEM: dohServer.caPEM))
        XCTAssertTrue(TestResolverHooks.setBlocklistBaseURL(blocklistServer.baseURL.absoluteString))

        try writeInitialState(
            [
                BlocklistSettingsTransactionPolicy.stateKey: [
                    "enabled": false,
                    "categories": [] as [[String: Any]],
                ] as [String: Any]
            ],
            to: env.stateFile
        )
        let agent = MacDNSAgent(environment: env)
        defer { _ = stopAgent(agent, force: true) }

        startAgent(agent)
        XCTAssertFalse(try readBlocklistSettings(agent).enabled)

        let enabledSettings = BlocklistSettings(
            enabled: true,
            categories: [
                CategoryConfig(
                    name: "Ads & Tracking Normal",
                    identifier: "ads_tracking",
                    level: "multi"
                )
            ],
            dbBasePath: env.blocklistsDir.path
        )
        let disabledSettings = BlocklistSettings(
            enabled: false,
            categories: [],
            dbBasePath: env.blocklistsDir.path
        )

        let enableReply = SyncBox<Bool?>(nil)
        let enableDone = DispatchSemaphore(value: 0)
        agent.saveBlocklistSettings(settingsData: try JSONCoding.encoder.encode(enabledSettings)) { ok in
            enableReply.set(ok)
            enableDone.signal()
        }

        Thread.sleep(forTimeInterval: 0.15)
        XCTAssertNil(enableReply.get(), "Enable must still be waiting behind the closed gate")
        XCTAssertTrue(try readBlocklistSettings(agent).enabled, "Enable must persist before waiting on the gate")

        let disableReply = SyncBox<Bool?>(nil)
        let disableDone = DispatchSemaphore(value: 0)
        agent.saveBlocklistSettings(settingsData: try JSONCoding.encoder.encode(disabledSettings)) { ok in
            disableReply.set(ok)
            disableDone.signal()
        }
        XCTAssertEqual(disableDone.wait(timeout: .now() + Self.replyBudget), .success)
        XCTAssertEqual(disableReply.get(), true)
        XCTAssertFalse(try readBlocklistSettings(agent).enabled)

        let opened = DispatchSemaphore(value: 0)
        Task {
            await blocklistGate.open()
            opened.signal()
        }
        _ = opened.wait(timeout: .now() + 5)

        XCTAssertEqual(enableDone.wait(timeout: .now() + Self.replyBudget), .success)
        XCTAssertEqual(enableReply.get(), false)
        XCTAssertFalse(
            try readBlocklistSettings(agent).enabled,
            "queued Enable waking after Disable must leave blocklist.enabled == false"
        )
    }

    func testEnablingBlocklistWhileRunningWaitsBehindNetworkReadyGateAndRollsBackOnServerFailure() throws {
        guard case .success = CoreDylib.shared.ensureLoaded() else {
            throw XCTSkip("debug libmacdns_resolver.dylib not loadable; run 'make test-swift'")
        }
        let tempDir = try makeHermeticTempDir()
        let dohServer = try LocalDoHTestServer(tempDir: tempDir)
        let blocklistServer = try LoopbackHTTPTestServer { _ in
            .reply(status: 500, headers: ["Content-Type": "text/plain"], body: Data("boom".utf8))
        }
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()
        // Keep the startup scheduler's network-ready gate permanently closed so
        // only `BlocklistManager` (and therefore `forceBlocklistUpdate`) can
        // issue HTTP requests when `blocklistGate` opens.
        let schedulerGate = IsolatedNetworkReadyGate(initiallyOpen: false)
        let blocklistGate = IsolatedNetworkReadyGate(initiallyOpen: false)
        let env = AgentTestEnvironment.isolated(
            stateRoot: tempDir,
            resolverPort: port,
            networkReadyGate: schedulerGate.workGate,
            blocklistNetworkReadyGate: blocklistGate.workGate
        )
        defer {
            _ = ResolverModule.shared.stop(force: true)
            TestResolverHooks.resetAll()
            dohServer.stop()
            blocklistServer.stop()
            ResolverModule.shared.configurePaths(.live)
        }
        XCTAssertTrue(TestResolverHooks.setLocalDoHUpstream(url: dohServer.url, caPEM: dohServer.caPEM))
        XCTAssertTrue(TestResolverHooks.setBlocklistBaseURL(blocklistServer.baseURL.absoluteString))

        try writeInitialState(
            [
                BlocklistSettingsTransactionPolicy.stateKey: [
                    "enabled": false,
                    "categories": [] as [[String: Any]],
                ] as [String: Any]
            ],
            to: env.stateFile
        )
        let agent = MacDNSAgent(environment: env)
        defer { _ = stopAgent(agent, force: true) }

        startAgent(agent)
        XCTAssertFalse(try readBlocklistSettings(agent).enabled)

        let enabledSettings = BlocklistSettings(
            enabled: true,
            categories: [
                CategoryConfig(
                    name: "Ads & Tracking Normal",
                    identifier: "ads_tracking",
                    level: "multi"
                )
            ],
            dbBasePath: env.blocklistsDir.path
        )

        let enableReply = SyncBox<Bool?>(nil)
        let enableDone = DispatchSemaphore(value: 0)
        agent.saveBlocklistSettings(settingsData: try JSONCoding.encoder.encode(enabledSettings)) { ok in
            enableReply.set(ok)
            enableDone.signal()
        }

        Thread.sleep(forTimeInterval: 0.2)
        XCTAssertNil(enableReply.get(), "first enable must wait behind the closed network-ready gate")
        XCTAssertEqual(
            blocklistServer.recordedRequests().count,
            0,
            "first enable must issue zero HTTP requests while the network-ready gate is closed"
        )

        let opened = DispatchSemaphore(value: 0)
        Task {
            await blocklistGate.open()
            opened.signal()
        }
        _ = opened.wait(timeout: .now() + 5)

        XCTAssertEqual(enableDone.wait(timeout: .now() + Self.replyBudget), .success)
        XCTAssertEqual(enableReply.get(), false, "a failing first-enable download must reply false")
        XCTAssertGreaterThanOrEqual(
            blocklistServer.recordedRequests().count,
            1,
            "opening the gate must allow the download attempt to reach the blocklist server"
        )

        let persisted = try readBlocklistSettings(agent)
        XCTAssertFalse(
            persisted.enabled,
            "a failed first blocklist enable must roll back blocklist.enabled to false on disk"
        )
        let diskRaw = try XCTUnwrap(
            JSONSerialization.jsonObject(with: Data(contentsOf: env.stateFile)) as? [String: Any]
        )
        let diskBlocklist = try XCTUnwrap(
            diskRaw[BlocklistSettingsTransactionPolicy.stateKey] as? [String: Any]
        )
        XCTAssertEqual(diskBlocklist["enabled"] as? Bool, false)
    }

    func testForceBlocklistUpdateWaitsBehindNetworkReadyGateBeforeDownloading() throws {
        guard case .success = CoreDylib.shared.ensureLoaded() else {
            throw XCTSkip("debug libmacdns_resolver.dylib not loadable; run 'make test-swift'")
        }
        let tempDir = try makeHermeticTempDir()
        let dohServer = try LocalDoHTestServer(tempDir: tempDir)
        let rpzBody = """
            $TTL 300
            @ SOA localhost. root.localhost. 1 43200 3600 86400 300
              NS  localhost.
            manual-refresh.example CNAME .
            *.manual-refresh.example CNAME .

            """
        let blocklistServer = try LoopbackHTTPTestServer { _ in
            .reply(
                status: 200,
                headers: ["Content-Type": "text/plain; charset=utf-8"],
                body: Data(rpzBody.utf8)
            )
        }
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()
        // Keep the startup scheduler's network-ready gate permanently closed so
        // only `BlocklistManager` (and therefore `forceBlocklistUpdate`) can
        // issue HTTP requests when `blocklistGate` opens.
        let schedulerGate = IsolatedNetworkReadyGate(initiallyOpen: false)
        let blocklistGate = IsolatedNetworkReadyGate(initiallyOpen: false)
        let env = AgentTestEnvironment.isolated(
            stateRoot: tempDir,
            resolverPort: port,
            networkReadyGate: schedulerGate.workGate,
            blocklistNetworkReadyGate: blocklistGate.workGate
        )
        defer {
            _ = ResolverModule.shared.stop(force: true)
            TestResolverHooks.resetAll()
            dohServer.stop()
            blocklistServer.stop()
            ResolverModule.shared.configurePaths(.live)
        }
        XCTAssertTrue(TestResolverHooks.setLocalDoHUpstream(url: dohServer.url, caPEM: dohServer.caPEM))
        XCTAssertTrue(TestResolverHooks.setBlocklistBaseURL(blocklistServer.baseURL.absoluteString))

        try writeInitialState(
            [
                BlocklistSettingsTransactionPolicy.stateKey: [
                    "enabled": true,
                    "categories": [
                        [
                            "name": "Ads & Tracking Normal",
                            "identifier": "ads_tracking",
                            "level": "multi",
                            "action": "null",
                            "enabled": true,
                        ]
                    ],
                ] as [String: Any]
            ],
            to: env.stateFile
        )
        let agent = MacDNSAgent(environment: env)
        defer { _ = stopAgent(agent, force: true) }

        startAgent(agent)
        XCTAssertEqual(blocklistServer.recordedRequests().count, 0)

        let refreshReply = SyncBox<Bool?>(nil)
        let refreshDone = DispatchSemaphore(value: 0)
        agent.forceBlocklistUpdate { ok in
            refreshReply.set(ok)
            refreshDone.signal()
        }

        Thread.sleep(forTimeInterval: 0.2)
        XCTAssertNil(refreshReply.get(), "forceBlocklistUpdate must park behind the closed network-ready gate")
        XCTAssertEqual(
            blocklistServer.recordedRequests().count,
            0,
            "forceBlocklistUpdate must issue zero HTTP requests before the gate releases"
        )

        let opened = DispatchSemaphore(value: 0)
        Task {
            await blocklistGate.open()
            opened.signal()
        }
        _ = opened.wait(timeout: .now() + 5)

        XCTAssertEqual(refreshDone.wait(timeout: .now() + Self.replyBudget), .success)
        XCTAssertEqual(refreshReply.get(), true, "forceBlocklistUpdate must succeed once the gate releases")
        XCTAssertGreaterThanOrEqual(
            blocklistServer.recordedRequests().count,
            1,
            "forceBlocklistUpdate must download from the blocklist server after the gate releases"
        )
    }

    // MARK: - Launch allowlist sync boundary

    func testStoppedAgentSyncAllowlistToLMDBReplacesStaleEntryWithEnabledStateEntries() throws {
        guard case .success = CoreDylib.shared.ensureLoaded() else {
            throw XCTSkip("debug libmacdns_resolver.dylib not loadable; run 'make test-swift'")
        }
        let tempDir = try makeHermeticTempDir()
        let env = AgentTestEnvironment.isolated(
            stateRoot: tempDir,
            resolverPort: try AgentTestEnvironment.allocateFreeLoopbackPort()
        )
        defer {
            _ = ResolverModule.shared.stop(force: true)
            ResolverModule.shared.configurePaths(.live)
        }

        try writeInitialState(
            [
                "allowlist": [
                    ["id": UUID().uuidString, "domain": "b.example", "enabled": true],
                    ["id": UUID().uuidString, "domain": "off.example", "enabled": false],
                    ["id": UUID().uuidString, "domain": "a.example", "enabled": true],
                ]
            ],
            to: env.stateFile
        )
        let agent = MacDNSAgent(environment: env)
        XCTAssertNotEqual(ResolverModule.shared.lifecycleState(), .serving)

        XCTAssertTrue(ResolverModule.shared.replaceAllowedDomains(["stale.example"]))
        XCTAssertEqual(try listedAllowedDomains(), ["stale.example"])

        agent.syncAllowlistToLMDB()

        XCTAssertEqual(
            try listedAllowedDomains(),
            ["a.example", "b.example"],
            "syncAllowlistToLMDB() must replace stale LMDB entries with exactly the enabled state.json entries"
        )
    }

    // MARK: - Helpers

    private func writeInitialState(_ overrides: [String: Any], to stateFile: URL) throws {
        var doc = ConfigSchemaPolicy.stamped(FullConfigNormalizationPolicy.defaults())
        for (k, v) in overrides {
            doc[k] = v
        }
        let data = try JSONSerialization.data(withJSONObject: doc, options: [.sortedKeys])
        try data.write(to: stateFile, options: .atomic)
    }

    private func readRuntimeState(_ agent: MacDNSAgent) throws -> AgentRuntimeStateSnapshot {
        let box = SyncBox<Data?>(nil)
        let sem = DispatchSemaphore(value: 0)
        agent.getRuntimeState { data in
            box.set(data)
            sem.signal()
        }
        XCTAssertEqual(sem.wait(timeout: .now() + Self.replyBudget), .success)
        return try JSONDecoder().decode(AgentRuntimeStateSnapshot.self, from: try XCTUnwrap(box.get()))
    }

    private func readBlocklistSettings(_ agent: MacDNSAgent) throws -> BlocklistSettings {
        let box = SyncBox<Data?>(nil)
        let sem = DispatchSemaphore(value: 0)
        agent.getBlocklistSettings { data in
            box.set(data)
            sem.signal()
        }
        XCTAssertEqual(sem.wait(timeout: .now() + Self.replyBudget), .success)
        return try JSONCoding.decoder.decode(BlocklistSettings.self, from: try XCTUnwrap(box.get()))
    }

    private func startAgent(_ agent: MacDNSAgent) {
        let ok = SyncBox<Bool>(false)
        let sem = DispatchSemaphore(value: 0)
        agent.startResolver { result in
            ok.set(result)
            sem.signal()
        }
        XCTAssertEqual(sem.wait(timeout: .now() + Self.replyBudget), .success)
        XCTAssertTrue(ok.get())
    }

    @discardableResult
    private func stopAgent(_ agent: MacDNSAgent, force: Bool) -> Bool {
        let ok = SyncBox<Bool>(false)
        let sem = DispatchSemaphore(value: 0)
        agent.stopResolverForce(force: force) { result in
            ok.set(result)
            sem.signal()
        }
        _ = sem.wait(timeout: .now() + Self.replyBudget)
        return ok.get()
    }

    private func forceStopTeardown(
        agent: MacDNSAgent,
        dohServer: LocalDoHTestServer,
        blocklistServer: LocalBlocklistTestServer
    ) {
        _ = stopAgent(agent, force: true)
        _ = ResolverModule.shared.stop(force: true)
        TestResolverHooks.resetAll()
        dohServer.stop()
        blocklistServer.stop()
        ResolverModule.shared.configurePaths(.live)
    }

    private func listedAllowedDomains() throws -> [String] {
        try ResolverModule.shared.listAllowedDomains().get().sorted()
    }
}

private final class SyncBox<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: T

    init(_ initial: T) {
        self.value = initial
    }

    func get() -> T {
        lock.withLock { value }
    }

    func set(_ newValue: T) {
        lock.withLock { value = newValue }
    }
}

private final class SuspendingLicenseAdmission: AgentLicenseControlling, @unchecked Sendable {
    private let lock = NSLock()
    private var entered = false
    private var entryWaiters: [CheckedContinuation<Void, Never>] = []
    private var licenseContinuation: CheckedContinuation<Bool, Never>?
    private var pendingDecision: Bool?
    private var _onStatusChange: ((LicenseStatus, Bool) -> Void)?

    var onStatusChange: ((LicenseStatus, Bool) -> Void)? {
        get { lock.withLock { _onStatusChange } }
        set { lock.withLock { _onStatusChange = newValue } }
    }

    func cachedServiceAllowed() -> Bool { true }
    func setServicesRunning(_: Bool) {}

    func ensureValidLicense() async -> Bool {
        await withCheckedContinuation { continuation in
            let immediate: Bool?
            let waiters: [CheckedContinuation<Void, Never>]
            lock.lock()
            entered = true
            waiters = entryWaiters
            entryWaiters.removeAll()
            if let decision = pendingDecision {
                immediate = decision
            } else {
                immediate = nil
                licenseContinuation = continuation
            }
            lock.unlock()

            for w in waiters { w.resume() }
            if let immediate {
                continuation.resume(returning: immediate)
            }
        }
    }

    func waitUntilEnsureValidLicenseEntered() async {
        await withCheckedContinuation { continuation in
            lock.lock()
            if entered {
                lock.unlock()
                continuation.resume()
            } else {
                entryWaiters.append(continuation)
                lock.unlock()
            }
        }
    }

    func resumeIfPending(allowed: Bool) {
        let cont: CheckedContinuation<Bool, Never>?
        lock.lock()
        pendingDecision = allowed
        cont = licenseContinuation
        licenseContinuation = nil
        lock.unlock()
        cont?.resume(returning: allowed)
    }

    func getLicenseInfo() async -> LicenseInfo {
        LicenseInfo(status: .valid, statusDescription: "Valid", isServiceAllowed: true)
    }

    func activateLicense(key _: String) async -> LicenseActivationResult { .success(message: "Activated") }

    func validateLicense() async -> LicenseInfo {
        LicenseInfo(status: .valid, statusDescription: "Valid", isServiceAllowed: true)
    }
}

private final class StopBetweenBlocklistAdmissionReadsBackend: BlocklistResolverBackend, @unchecked Sendable {
    private let base = ResolverModule.shared
    private let lock = NSLock()
    private var triggered = false

    var stopTriggered: Bool { lock.withLock { triggered } }

    func lifecycleState() -> ResolverLifecycleState {
        let state = base.lifecycleState()
        let first = lock.withLock {
            defer { triggered = true }
            return !triggered
        }
        if first {
            XCTAssertTrue(TestResolverHooks.setHistoryFlushDelayMs(1_000))
            XCTAssertFalse(base.stop(force: true, deadline: .now() + .milliseconds(150)))
            XCTAssertTrue(TestResolverHooks.setHistoryFlushDelayMs(0))
            XCTAssertEqual(base.lifecycleState(), .draining)
        }
        return state
    }

    func currentSessionGeneration() -> UInt64 { base.currentSessionGeneration() }
    func isRunning() -> Bool { base.isRunning() }

    func configureBlocklist(
        stateFile: String,
        blocklistsDir: String?,
        expectedSession: UInt64
    ) -> ResolverModule.SessionBlocklistApplyResult {
        base.configureBlocklist(stateFile: stateFile, blocklistsDir: blocklistsDir, expectedSession: expectedSession)
    }

    func reloadBlocklist(
        stateFile: String?,
        blocklistsDir: String?,
        expectedSession: UInt64
    ) -> ResolverModule.SessionBlocklistApplyResult {
        base.reloadBlocklist(stateFile: stateFile, blocklistsDir: blocklistsDir, expectedSession: expectedSession)
    }

    func forceBlocklistUpdateResult(expectedSession: UInt64) -> ResolverModule.SessionBlocklistUpdateResult {
        base.forceBlocklistUpdateResult(expectedSession: expectedSession)
    }

    func coreAdmissionSession(_ session: UInt64) -> UInt64? {
        XCTAssertTrue(base.waitUntilStopped(timeoutMs: 5_000))
        return base.coreAdmissionSession(session)
    }
}
