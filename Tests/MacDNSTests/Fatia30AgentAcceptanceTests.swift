// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import XCTest

@testable import MacDNSAgent
@testable import Shared

/// End-to-end functional acceptance tests for Slice 3.0 (Wave 3 Agent
/// consolidation).
///
/// Exercises the real `MacDNSAgent`, `ResolverModule`, `BlocklistManager`,
/// `AllowlistManager`, and `UpdateChecker` inside isolated hermetic temporary
/// directories with loopback servers and deterministic stubs. Drives the Agent
/// only through its public/XPC entry points and `AgentTestEnvironment` so the
/// exact same suite runs unmodified across Slices 3A, 3B, 3C, and 3D.
final class Fatia30AgentAcceptanceTests: XCTestCase {
    private static let replyBudget: TimeInterval = 15

    // MARK: - 1. Boot & Bootstrap

    func testBootBootstrapsDefaultsAndDefaultBlocklistWhenStateFileMissing() throws {
        _ = try requireDebugDylib()
        let tempDir = try makeHermeticTempDir()
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()
        let env = AgentTestEnvironment.isolated(stateRoot: tempDir, resolverPort: port)
        defer { cleanupResolverOnly() }

        XCTAssertFalse(FileManager.default.fileExists(atPath: env.stateFile.path))

        let agent = MacDNSAgent(environment: env)

        XCTAssertTrue(FileManager.default.fileExists(atPath: env.stateFile.path))
        let persisted = try readStateJSON(at: env.stateFile)
        XCTAssertEqual(persisted["isEnabled"] as? Bool, false)
        XCTAssertEqual(persisted["schemaVersion"] as? Int, ConfigSchemaPolicy.currentVersion)
        let blocklistFragment = try XCTUnwrap(
            persisted[BlocklistSettingsTransactionPolicy.stateKey] as? [String: Any],
            "boot must persist the default blocklist fragment into state.json"
        )
        XCTAssertEqual(blocklistFragment["enabled"] as? Bool, true)
        let categories = try XCTUnwrap(blocklistFragment["categories"] as? [[String: Any]])
        XCTAssertFalse(categories.isEmpty)

        let readResponse = try readFullConfig(agent)
        XCTAssertEqual(readResponse.status, .loaded)
        let uiJSON = try XCTUnwrap(readResponse.configJSON)
        let uiConfig = try XCTUnwrap(try JSONSerialization.jsonObject(with: uiJSON) as? [String: Any])
        XCTAssertEqual(uiConfig["isEnabled"] as? Bool, false)
        XCTAssertNil(uiConfig[BlocklistSettingsTransactionPolicy.stateKey])

        let blocklist = try readBlocklistSettings(agent)
        XCTAssertTrue(blocklist.enabled)
        XCTAssertFalse(blocklist.categories.isEmpty)
    }

    func testBootQuarantinesMalformedStateFileAndWritesDefaults() throws {
        _ = try requireDebugDylib()
        let tempDir = try makeHermeticTempDir()
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()
        let env = AgentTestEnvironment.isolated(stateRoot: tempDir, resolverPort: port)
        defer { cleanupResolverOnly() }

        let malformedBytes = Data("{not-valid-json".utf8)
        try malformedBytes.write(to: env.stateFile, options: .atomic)

        let agent = MacDNSAgent(environment: env)

        let contents = try FileManager.default.contentsOfDirectory(atPath: tempDir.path)
        let quarantineName = try XCTUnwrap(
            contents.first(where: { $0.hasPrefix("state.json.quarantine-") }),
            "malformed state.json must be quarantined"
        )
        let quarantinedBytes = try Data(contentsOf: tempDir.appendingPathComponent(quarantineName))
        XCTAssertEqual(quarantinedBytes, malformedBytes)

        let persisted = try readStateJSON(at: env.stateFile)
        XCTAssertEqual(persisted["isEnabled"] as? Bool, false)
        XCTAssertEqual(persisted["schemaVersion"] as? Int, ConfigSchemaPolicy.currentVersion)
        XCTAssertNotNil(persisted[BlocklistSettingsTransactionPolicy.stateKey] as? [String: Any])

        let readResponse = try readFullConfig(agent)
        XCTAssertEqual(readResponse.status, .loaded)
    }

    func testBootLeavesSchemaV2StateFileUntouchedAndReadReturnsIncompatibleSchema() throws {
        _ = try requireDebugDylib()
        let tempDir = try makeHermeticTempDir()
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()
        let env = AgentTestEnvironment.isolated(stateRoot: tempDir, resolverPort: port)
        defer { cleanupResolverOnly() }

        let schemaV2Bytes = Data(
            #"{"schemaVersion":2,"isEnabled":true,"futureField":"preserve-me"}"#.utf8
        )
        try schemaV2Bytes.write(to: env.stateFile, options: .atomic)

        let agent = MacDNSAgent(environment: env)

        let afterBootBytes = try Data(contentsOf: env.stateFile)
        XCTAssertEqual(afterBootBytes, schemaV2Bytes, "schema v2 state.json must never be overwritten")

        let contents = try FileManager.default.contentsOfDirectory(atPath: tempDir.path)
        XCTAssertFalse(
            contents.contains(where: { $0.hasPrefix("state.json.quarantine-") }),
            "schema v2 state.json must never be quarantined"
        )

        let readResponse = try readFullConfig(agent)
        XCTAssertEqual(readResponse.status, .incompatibleSchema)
    }

    func testBootSyncAllowlistToLMDBCopiesEnabledEntriesWhileStopped() throws {
        _ = try requireDebugDylib()
        let tempDir = try makeHermeticTempDir()
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()
        let env = AgentTestEnvironment.isolated(stateRoot: tempDir, resolverPort: port)
        defer { cleanupResolverOnly() }

        try writeInitialState(
            [
                "allowlist": [
                    Self.allowed(1, "zebra.example", enabled: true),
                    Self.allowed(2, "disabled.example", enabled: false),
                    Self.allowed(3, "alpha.example", enabled: true),
                ]
            ],
            to: env.stateFile
        )

        let agent = MacDNSAgent(environment: env)
        XCTAssertFalse(ResolverModule.shared.isRunning())
        XCTAssertTrue(ResolverModule.shared.replaceAllowedDomains(["stale.example"]))
        XCTAssertEqual(try listedLMDBAllowlist(), ["stale.example"])

        agent.syncAllowlistToLMDB()

        XCTAssertEqual(try listedLMDBAllowlist(), ["alpha.example", "zebra.example"])
        XCTAssertFalse(ResolverModule.shared.isRunning(), "boot allowlist sync must keep resolver stopped")
    }

    func testRestoreServicesIfEnabledStartsServicesWhenEnabledAndLicensed() async throws {
        _ = try requireDebugDylib()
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
        _ = try requireDebugDylib()
        let tempDir = try makeHermeticTempDir()
        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()
        let license = SuspendingAgentLicenseController()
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

    // MARK: - 2. Lifecycle, RuntimeState & Shutdown

    func testStartResolverPopulatesRuntimeStateAndResolvesLoopbackUDPQuery() throws {
        _ = try requireDebugDylib()
        let tempDir = try makeHermeticTempDir()
        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()

        let proxy = StubAgentProxyControlClient()
        proxy.setProviderReport(
            ProxyControlStateReport(
                state: "intercepting",
                reason: nil,
                providerVersion: "2026.3"
            )
        )
        proxy.setPersistentOutageActive(false)

        let env = AgentTestEnvironment.isolated(
            stateRoot: tempDir,
            resolverPort: port,
            proxyControlClient: proxy
        )
        let agent = MacDNSAgent(environment: env)
        defer {
            forceStopTeardown(agent: agent, dohServer: dohServer, blocklistServer: blocklistServer)
        }

        startAgent(agent)

        let initialState = try readRuntimeState(agent)
        XCTAssertTrue(initialState.servicesRunning)
        XCTAssertGreaterThan(initialState.lifecycleGeneration, 0)
        XCTAssertFalse(initialState.transitionInProgress)
        XCTAssertEqual(initialState.proxyInterceptionState, "intercepting")
        XCTAssertNil(initialState.proxyInterceptionReason)
        XCTAssertEqual(initialState.proxyProviderVersion, "2026.3")
        XCTAssertEqual(initialState.proxyControlUnreachable, false)
        XCTAssertNotNil(initialState.resolverStats)

        let reply = try XCTUnwrap(
            LoopbackDNSQueryClient.sendUDPAQuery(
                domain: "runtime-state-probe.private.macdns-test.com",
                port: port
            )
        )
        XCTAssertEqual(reply[3] & 0x0F, 0)
        XCTAssertEqual(LoopbackDNSQueryClient.parseARecords(from: reply), [[93, 184, 216, 34]])
        XCTAssertTrue(dohServer.queriedNames().contains("runtime-state-probe.private.macdns-test.com"))

        proxy.setProviderReport(
            ProxyControlStateReport(
                state: "bypass",
                reason: ProxyInterceptionReason.probeFailed.rawValue,
                providerVersion: "2026.3"
            )
        )
        proxy.setPersistentOutageActive(true)

        let updatedState = try readRuntimeState(agent)
        XCTAssertEqual(updatedState.proxyInterceptionState, "bypass")
        XCTAssertEqual(updatedState.proxyInterceptionReason, ProxyInterceptionReason.probeFailed.rawValue)
        XCTAssertEqual(updatedState.proxyProviderVersion, "2026.3")
        XCTAssertEqual(updatedState.proxyControlUnreachable, true)
        let stats = try XCTUnwrap(updatedState.resolverStats)
        XCTAssertGreaterThanOrEqual(stats.queriesTotal, 1)

        XCTAssertTrue(stopAgent(agent, force: false))
    }

    func testConcurrentStopResolverForceCallsCoalesceAndReportTrueOnlyWhenStopped() throws {
        _ = try requireDebugDylib()
        let tempDir = try makeHermeticTempDir()
        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()
        let env = AgentTestEnvironment.isolated(stateRoot: tempDir, resolverPort: port)
        try writeInitialState([QueryHistorySettings.enabledKey: true], to: env.stateFile)
        let agent = MacDNSAgent(environment: env)
        defer {
            forceStopTeardown(agent: agent, dohServer: dohServer, blocklistServer: blocklistServer)
        }

        startAgent(agent)
        XCTAssertNotNil(
            LoopbackDNSQueryClient.sendUDPAQuery(
                domain: "coalesce-stop-probe.private.macdns-test.com",
                port: port
            )
        )

        // Hold history flush briefly so both concurrent stops overlap while Draining.
        XCTAssertTrue(TestResolverHooks.setHistoryFlushDelayMs(600))
        defer { _ = TestResolverHooks.setHistoryFlushDelayMs(0) }

        let firstResult = LockedBox<(ok: Bool, stoppedAtReply: Bool)?>(nil)
        let secondResult = LockedBox<(ok: Bool, stoppedAtReply: Bool)?>(nil)
        let firstDone = DispatchSemaphore(value: 0)
        let secondDone = DispatchSemaphore(value: 0)

        DispatchQueue.global(qos: .userInitiated).async {
            agent.stopResolverForce(force: false) { ok in
                firstResult.set((ok, ResolverModule.shared.isStopped()))
                firstDone.signal()
            }
        }

        XCTAssertTrue(
            waitForCondition(timeout: 5.0) { ResolverModule.shared.lifecycleState() == .draining },
            "first stop must enter Draining during the history flush hold"
        )
        XCTAssertNil(firstResult.get(), "first stop must not reply before the resolver is Stopped")

        DispatchQueue.global(qos: .userInitiated).async {
            agent.stopResolverForce(force: false) { ok in
                secondResult.set((ok, ResolverModule.shared.isStopped()))
                secondDone.signal()
            }
        }

        XCTAssertEqual(firstDone.wait(timeout: .now() + Self.replyBudget), .success)
        XCTAssertEqual(secondDone.wait(timeout: .now() + Self.replyBudget), .success)

        let first = try XCTUnwrap(firstResult.get())
        let second = try XCTUnwrap(secondResult.get())
        XCTAssertTrue(first.ok)
        XCTAssertTrue(first.stoppedAtReply, "first stop must observe Stopped when replying true")
        XCTAssertTrue(second.ok)
        XCTAssertTrue(second.stoppedAtReply, "second stop must observe Stopped when replying true")
        XCTAssertTrue(ResolverModule.shared.isStopped())

        let state = try readRuntimeState(agent)
        XCTAssertFalse(state.servicesRunning)
        XCTAssertFalse(state.transitionInProgress)
    }

    func testShutdownServicesStopsWithinBudgetAndTimesOutWhenResolveAgentBlocks() throws {
        _ = try requireDebugDylib()
        let tempDir = try makeHermeticTempDir()
        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()
        let env = AgentTestEnvironment.isolated(stateRoot: tempDir, resolverPort: port)
        let agent = MacDNSAgent(environment: env)
        defer {
            forceStopTeardown(agent: agent, dohServer: dohServer, blocklistServer: blocklistServer)
        }

        startAgent(agent)
        XCTAssertTrue(try readRuntimeState(agent).servicesRunning)

        let stoppedWithinBudget = MacDNSAgent.shutdownServices(
            of: { agent },
            terminationBudget: 10.0
        )
        XCTAssertTrue(stoppedWithinBudget)
        XCTAssertTrue(ResolverModule.shared.isStopped())
        XCTAssertFalse(try readRuntimeState(agent).servicesRunning)

        let unblockResolve = DispatchSemaphore(value: 0)
        let resolveExited = DispatchSemaphore(value: 0)
        defer {
            unblockResolve.signal()
            _ = resolveExited.wait(timeout: .now() + 2.0)
        }

        let start = Date()
        let timedOutResult = MacDNSAgent.shutdownServices(
            of: {
                _ = unblockResolve.wait(timeout: .now() + 5.0)
                resolveExited.signal()
                return agent
            },
            terminationBudget: 0.2
        )
        let elapsed = Date().timeIntervalSince(start)
        XCTAssertFalse(timedOutResult, "shutdownServices must return false when resolveAgent exceeds budget")
        XCTAssertLessThan(elapsed, 2.0, "shutdownServices must return promptly at the termination deadline")
    }

    // MARK: - 3. saveFullConfig Live, Bounce, Rollback & Busy

    func testSaveFullConfigLiveUpdatesOverridesAllowlistAndHistoryWithoutBounce() throws {
        _ = try requireDebugDylib()
        let tempDir = try makeHermeticTempDir()
        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()
        let env = AgentTestEnvironment.isolated(stateRoot: tempDir, resolverPort: port)
        try writeInitialState(
            Self.policy(domain: "live.example", address: "10.30.0.1", extra: [QueryHistorySettings.enabledKey: false]),
            to: env.stateFile
        )
        let agent = MacDNSAgent(environment: env)
        defer {
            forceStopTeardown(agent: agent, dohServer: dohServer, blocklistServer: blocklistServer)
        }

        startAgent(agent)
        let sessionBefore = ResolverModule.shared.currentSessionGeneration()
        let revisionBefore = try readRevision(at: env.stateFile)
        assertDomain("live.example", answers: "10.30.0.1", port: port, phase: "before live save")
        XCTAssertEqual(try listedLMDBAllowlist(), [])

        var payload = Self.policy(domain: "live.example", address: "10.30.0.2")
        payload["allowlist"] = [
            Self.allowed(1, "allow-b.example", enabled: true),
            Self.allowed(2, "allow-off.example", enabled: false),
            Self.allowed(3, "allow-a.example", enabled: true),
        ]
        payload[QueryHistorySettings.enabledKey] = true
        payload["configRevision"] = revisionBefore

        let response = try saveFullConfig(agent, payload: payload)
        XCTAssertEqual(response.status, .committed, "\(response)")
        XCTAssertEqual(response.authoritativeRevision, revisionBefore + 1)
        XCTAssertEqual(
            ResolverModule.shared.currentSessionGeneration(),
            sessionBefore,
            "live save must not bounce the resolver session"
        )
        assertDomain("live.example", answers: "10.30.0.2", port: port, phase: "after live save")
        XCTAssertEqual(try listedLMDBAllowlist(), ["allow-a.example", "allow-b.example"])

        let marker = "live-history-probe.example"
        XCTAssertNotNil(LoopbackDNSQueryClient.sendUDPAQuery(domain: marker, port: port))
        XCTAssertTrue(
            waitForCondition(timeout: 5.0) { self.queryHistoryNames(agent, matching: marker).contains(marker) },
            "enabling queryHistoryEnabled in a live save must record subsequent lookups"
        )
    }

    func testSaveFullConfigDNSSECToggleBouncesSessionAndPreservesBlocklist() throws {
        _ = try requireDebugDylib()
        let tempDir = try makeHermeticTempDir()
        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()
        let readyGate = IsolatedNetworkReadyGate(initiallyOpen: false)
        let env = AgentTestEnvironment.isolated(
            stateRoot: tempDir,
            resolverPort: port,
            networkReadyGate: readyGate.workGate
        )
        try writeInitialState(
            Self.policy(
                domain: "bounce.example",
                address: "10.30.1.1",
                extra: [
                    "dnssecEnabled": true,
                    BlocklistSettingsTransactionPolicy.stateKey: Self.adsTrackingFragment,
                ]
            ),
            to: env.stateFile
        )
        let agent = MacDNSAgent(environment: env)
        defer {
            forceStopTeardown(agent: agent, dohServer: dohServer, blocklistServer: blocklistServer)
        }

        startAgent(agent)
        try openGateAndBuildBlocklist(agent: agent, readyGate: readyGate, stateFile: env.stateFile, port: port)

        let sessionBefore = ResolverModule.shared.currentSessionGeneration()
        let revisionBefore = try readRevision(at: env.stateFile)

        var payload = Self.policy(domain: "bounce.example", address: "10.30.1.2")
        payload["dnssecEnabled"] = false
        payload["configRevision"] = revisionBefore

        let response = try saveFullConfig(agent, payload: payload)
        XCTAssertEqual(response.status, .committed, "\(response)")
        XCTAssertEqual(response.authoritativeRevision, revisionBefore + 1)
        XCTAssertEqual(try readStateJSON(at: env.stateFile)["dnssecEnabled"] as? Bool, false)
        XCTAssertEqual(ResolverModule.shared.lifecycleState(), .serving)
        XCTAssertGreaterThan(
            ResolverModule.shared.currentSessionGeneration(),
            sessionBefore,
            "toggling dnssecEnabled must bounce the resolver to a new session generation"
        )
        assertDomain("bounce.example", answers: "10.30.1.2", port: port, phase: "after DNSSEC bounce")
        XCTAssertTrue(
            Self.isBlocked(
                LoopbackDNSQueryClient.sendUDPAQuery(domain: "f30-bounce.blocked-test.example", port: port)
            ),
            "blocklists must remain active after a DNSSEC bounce"
        )
    }

    func testSaveFullConfigRejectsInvalidSemanticPolicyWithoutMutatingStateLMDBOrResolver() throws {
        _ = try requireDebugDylib()
        let tempDir = try makeHermeticTempDir()
        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()
        let env = AgentTestEnvironment.isolated(stateRoot: tempDir, resolverPort: port)
        try writeInitialState(
            Self.policy(
                domain: "valid.example",
                address: "10.30.2.1",
                extra: ["allowlist": [Self.allowed(1, "kept.example", enabled: true)]]
            ),
            to: env.stateFile
        )
        let agent = MacDNSAgent(environment: env)
        defer {
            forceStopTeardown(agent: agent, dohServer: dohServer, blocklistServer: blocklistServer)
        }

        agent.syncAllowlistToLMDB()
        startAgent(agent)

        let sessionBefore = ResolverModule.shared.currentSessionGeneration()
        let revisionBefore = try readRevision(at: env.stateFile)
        let stateBytesBefore = try Data(contentsOf: env.stateFile)
        assertDomain("valid.example", answers: "10.30.2.1", port: port, phase: "before invalid save")
        XCTAssertEqual(try listedLMDBAllowlist(), ["kept.example"])

        let invalidPayload: [String: Any] = [
            "configRevision": revisionBefore,
            "dnsOverrides": [
                [
                    "id": "0F300000-0000-4000-8000-000000000099",
                    "domain": "valid.example",
                    "qtype": "A",
                    "value": "999.999.999.999",
                    "enabled": true,
                ] as [String: Any]
            ],
            "customZones": [],
            "allowlist": [Self.allowed(2, "must-not-apply.example", enabled: true)],
        ]

        let response = try saveFullConfig(agent, payload: invalidPayload)
        XCTAssertEqual(response.status, .rejected, "\(response)")
        XCTAssertEqual(response.rejectionReason, .invalidConfiguration)
        XCTAssertEqual(try Data(contentsOf: env.stateFile), stateBytesBefore)
        XCTAssertEqual(try listedLMDBAllowlist(), ["kept.example"])
        XCTAssertEqual(ResolverModule.shared.currentSessionGeneration(), sessionBefore)
        assertDomain("valid.example", answers: "10.30.2.1", port: port, phase: "after invalid save")
    }

    func testSaveFullConfigStaleRevisionReturnsConflictWithoutMutatingState() throws {
        _ = try requireDebugDylib()
        let tempDir = try makeHermeticTempDir()
        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()
        let env = AgentTestEnvironment.isolated(stateRoot: tempDir, resolverPort: port)
        try writeInitialState(
            Self.policy(domain: "conflict.example", address: "10.30.3.1"),
            to: env.stateFile
        )
        let agent = MacDNSAgent(environment: env)
        defer {
            forceStopTeardown(agent: agent, dohServer: dohServer, blocklistServer: blocklistServer)
        }

        startAgent(agent)
        let staleRevision = try readRevision(at: env.stateFile)

        var firstPayload = Self.policy(domain: "conflict.example", address: "10.30.3.2")
        firstPayload["configRevision"] = staleRevision
        let firstResponse = try saveFullConfig(agent, payload: firstPayload)
        XCTAssertEqual(firstResponse.status, .committed)
        let authoritativeRevision = try XCTUnwrap(firstResponse.authoritativeRevision)
        XCTAssertEqual(authoritativeRevision, staleRevision + 1)

        let stateBytesAfterFirst = try Data(contentsOf: env.stateFile)

        var stalePayload = Self.policy(domain: "conflict.example", address: "10.30.3.99")
        stalePayload["configRevision"] = staleRevision
        let conflictResponse = try saveFullConfig(agent, payload: stalePayload)
        XCTAssertEqual(conflictResponse.status, .conflict, "\(conflictResponse)")
        XCTAssertEqual(conflictResponse.authoritativeRevision, authoritativeRevision)
        XCTAssertEqual(try Data(contentsOf: env.stateFile), stateBytesAfterFirst)
        assertDomain("conflict.example", answers: "10.30.3.2", port: port, phase: "after conflict")
    }

    // MARK: - 4. BlocklistManager E2E

    func testSaveBlocklistSettingsWhileStoppedPersistsWithoutHTTPDownload() throws {
        _ = try requireDebugDylib()
        let tempDir = try makeHermeticTempDir()
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()
        let blocklistHTTP = try LoopbackHTTPTestServer { _ in
            .reply(status: 500, headers: [:], body: Data("unexpected download".utf8))
        }
        defer {
            blocklistHTTP.stop()
            cleanupResolverOnly()
        }
        guard TestResolverHooks.setBlocklistBaseURL(blocklistHTTP.baseURL.absoluteString) else {
            throw NSError(
                domain: "Fatia30AgentAcceptanceTests",
                code: 1,
                userInfo: [NSLocalizedDescriptionKey: "Failed to set loopback blocklist base URL test hook"]
            )
        }

        let openGate = IsolatedNetworkReadyGate(initiallyOpen: true)
        let env = AgentTestEnvironment.isolated(
            stateRoot: tempDir,
            resolverPort: port,
            networkReadyGate: openGate.workGate
        )
        try writeInitialState(
            [BlocklistSettingsTransactionPolicy.stateKey: Self.disabledBlocklistFragment],
            to: env.stateFile
        )

        let agent = MacDNSAgent(environment: env)
        XCTAssertFalse(ResolverModule.shared.isRunning())

        let updated = BlocklistSettings(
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
        let saved = try saveBlocklistSettings(agent, settings: updated)
        XCTAssertTrue(saved, "saving blocklist settings while stopped must succeed")

        let readBack = try readBlocklistSettings(agent)
        XCTAssertTrue(readBack.enabled)
        XCTAssertEqual(readBack.categories.map(\.identifier), ["ads_tracking"])

        let persisted = try readStateJSON(at: env.stateFile)
        let fragment = try XCTUnwrap(persisted[BlocklistSettingsTransactionPolicy.stateKey] as? [String: Any])
        XCTAssertEqual(fragment["enabled"] as? Bool, true)
        XCTAssertTrue(
            blocklistHTTP.recordedRequests().isEmpty,
            "saving blocklist settings while stopped must not trigger HTTP downloads"
        )
    }

    func testEnablingBlocklistWhileRunningWaitsBehindNetworkReadyGateAndRollsBackOnServerFailure() throws {
        _ = try requireDebugDylib()
        let tempDir = try makeHermeticTempDir()
        let dohServer = try LocalDoHTestServer(tempDir: tempDir)
        let failingBlocklistServer = try LoopbackHTTPTestServer { _ in
            .reply(
                status: 500,
                headers: ["Content-Type": "text/plain"],
                body: Data("server error".utf8)
            )
        }
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()
        let readyGate = IsolatedNetworkReadyGate(initiallyOpen: false)
        let env = AgentTestEnvironment.isolated(
            stateRoot: tempDir,
            resolverPort: port,
            networkReadyGate: readyGate.workGate
        )
        defer {
            _ = ResolverModule.shared.stop(force: true)
            TestResolverHooks.resetAll()
            dohServer.stop()
            failingBlocklistServer.stop()
            ResolverModule.shared.configurePaths(.live)
        }
        guard TestResolverHooks.setLocalDoHUpstream(url: dohServer.url, caPEM: dohServer.caPEM) else {
            throw NSError(
                domain: "Fatia30AgentAcceptanceTests",
                code: 2,
                userInfo: [NSLocalizedDescriptionKey: "Failed to set local DoH upstream test hook"]
            )
        }
        guard TestResolverHooks.setBlocklistBaseURL(failingBlocklistServer.baseURL.absoluteString) else {
            throw NSError(
                domain: "Fatia30AgentAcceptanceTests",
                code: 3,
                userInfo: [NSLocalizedDescriptionKey: "Failed to set loopback blocklist base URL test hook"]
            )
        }

        try writeInitialState(
            [BlocklistSettingsTransactionPolicy.stateKey: Self.disabledBlocklistFragment],
            to: env.stateFile
        )
        let agent = MacDNSAgent(environment: env)
        defer {
            _ = stopAgent(agent, force: true)
        }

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
        let encoded = try JSONCoding.encoder.encode(enabledSettings)

        let replyBox = LockedBox<Bool?>(nil)
        let done = DispatchSemaphore(value: 0)
        agent.saveBlocklistSettings(settingsData: encoded) { ok in
            replyBox.set(ok)
            done.signal()
        }

        // While the NetworkReadyWorkGate is closed, no download starts and the save waits.
        Thread.sleep(forTimeInterval: 0.2)
        XCTAssertNil(replyBox.get(), "enabling blocklist while running must wait behind NetworkReadyWorkGate")
        XCTAssertTrue(
            failingBlocklistServer.recordedRequests().isEmpty,
            "blocklist HTTP requests must not fire before NetworkReadyWorkGate opens"
        )

        openGateSync(readyGate)

        XCTAssertEqual(done.wait(timeout: .now() + Self.replyBudget), .success)
        XCTAssertEqual(
            replyBox.get(),
            false,
            "saveBlocklistSettings must fail when the server cannot supply a required list"
        )
        XCTAssertFalse(
            failingBlocklistServer.recordedRequests().isEmpty,
            "blocklist refresh must contact the loopback server once the gate opens"
        )

        let rolledBack = try readBlocklistSettings(agent)
        XCTAssertFalse(rolledBack.enabled, "failed enable must roll back blocklist.enabled to false")
        let persisted = try readStateJSON(at: env.stateFile)
        let fragment = try XCTUnwrap(persisted[BlocklistSettingsTransactionPolicy.stateKey] as? [String: Any])
        XCTAssertEqual(fragment["enabled"] as? Bool, false)
    }

    func testBlocklistQueuedEnableBehindClosedGateDoesNotOverwriteNewerDisable() throws {
        _ = try requireDebugDylib()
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
        let readyGate = IsolatedNetworkReadyGate(initiallyOpen: false)
        let env = AgentTestEnvironment.isolated(
            stateRoot: tempDir,
            resolverPort: port,
            networkReadyGate: readyGate.workGate
        )
        defer {
            _ = ResolverModule.shared.stop(force: true)
            TestResolverHooks.resetAll()
            dohServer.stop()
            blocklistServer.stop()
            ResolverModule.shared.configurePaths(.live)
        }
        guard TestResolverHooks.setLocalDoHUpstream(url: dohServer.url, caPEM: dohServer.caPEM) else {
            throw NSError(
                domain: "Fatia30AgentAcceptanceTests",
                code: 2,
                userInfo: [NSLocalizedDescriptionKey: "Failed to set local DoH upstream test hook"]
            )
        }
        guard TestResolverHooks.setBlocklistBaseURL(blocklistServer.baseURL.absoluteString) else {
            throw NSError(
                domain: "Fatia30AgentAcceptanceTests",
                code: 3,
                userInfo: [NSLocalizedDescriptionKey: "Failed to set loopback blocklist base URL test hook"]
            )
        }

        try writeInitialState(
            [BlocklistSettingsTransactionPolicy.stateKey: Self.disabledBlocklistFragment],
            to: env.stateFile
        )
        let agent = MacDNSAgent(environment: env)
        defer {
            _ = stopAgent(agent, force: true)
        }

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

        let enableReply = LockedBox<Bool?>(nil)
        let enableDone = DispatchSemaphore(value: 0)
        agent.saveBlocklistSettings(settingsData: try JSONCoding.encoder.encode(enabledSettings)) { ok in
            enableReply.set(ok)
            enableDone.signal()
        }

        // Wait briefly to confirm Enable is staged and parked behind the closed gate.
        Thread.sleep(forTimeInterval: 0.15)
        XCTAssertNil(enableReply.get(), "Enable must still be waiting behind the closed gate")
        XCTAssertTrue(try readBlocklistSettings(agent).enabled, "Enable must persist before waiting on the gate")

        // Submit Disable while Enable is parked behind the closed gate.
        let disableReply = LockedBox<Bool?>(nil)
        let disableDone = DispatchSemaphore(value: 0)
        agent.saveBlocklistSettings(settingsData: try JSONCoding.encoder.encode(disabledSettings)) { ok in
            disableReply.set(ok)
            disableDone.signal()
        }
        XCTAssertEqual(disableDone.wait(timeout: .now() + Self.replyBudget), .success)
        XCTAssertEqual(disableReply.get(), true)
        XCTAssertFalse(try readBlocklistSettings(agent).enabled)

        // Open the gate; the queued Enable must not overwrite Disable.
        openGateSync(readyGate)
        XCTAssertEqual(enableDone.wait(timeout: .now() + Self.replyBudget), .success)
        XCTAssertEqual(enableReply.get(), false)
        XCTAssertFalse(
            try readBlocklistSettings(agent).enabled,
            "queued Enable waking after Disable must leave blocklist.enabled == false"
        )
    }

    func testForceBlocklistUpdateReturnsFalseWhileResolverStopped() throws {
        _ = try requireDebugDylib()
        let tempDir = try makeHermeticTempDir()
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()
        let openGate = IsolatedNetworkReadyGate(initiallyOpen: true)
        let env = AgentTestEnvironment.isolated(
            stateRoot: tempDir,
            resolverPort: port,
            networkReadyGate: openGate.workGate
        )
        defer { cleanupResolverOnly() }

        let agent = MacDNSAgent(environment: env)
        XCTAssertFalse(ResolverModule.shared.isRunning())

        let result = forceBlocklistUpdate(agent)
        XCTAssertFalse(result, "forceBlocklistUpdate must return false while resolver is stopped")
    }

    // MARK: - 5. UpdateChecker E2E (via LoopbackHTTPTestServer)

    func testUpdateCheckerScheduledCheckBlocksBehindGateFetchesAppcastAndNotifiesOnNewerVersion() async throws {
        let appcastXML = Self.makeAppcastXML(shortVersion: "2.5.0", buildVersion: "250")
        let server = try LoopbackHTTPTestServer { _ in
            .reply(
                status: 200,
                headers: ["Content-Type": "application/xml"],
                body: Data(appcastXML.utf8)
            )
        }
        defer { server.stop() }

        let gate = IsolatedNetworkReadyGate(initiallyOpen: false)
        let checker = UpdateChecker(
            feedURL: "\(server.baseURL.absoluteString)/appcast.xml",
            currentVersionProvider: { "2.4.0" }
        )

        let notifyCount = LockedCounter()
        let notified = expectation(description: "onUpdateAvailable fired")
        checker.onUpdateAvailable = {
            if notifyCount.incrementAndGet() == 1 {
                notified.fulfill()
            }
        }

        let scheduledTask = Task {
            await UpdateChecker.runScheduledChecks(
                interval: 3600,
                networkReadyGate: gate.workGate,
                check: {
                    _ = await checker.checkForUpdates()
                }
            )
        }
        defer { scheduledTask.cancel() }

        // While gate is closed, no HTTP request is issued and cache stays empty.
        try await Task.sleep(nanoseconds: 150_000_000)
        XCTAssertTrue(server.recordedRequests().isEmpty)
        let cachedWhileBlocked = await checker.getCachedUpdateInfo()
        XCTAssertNil(cachedWhileBlocked)
        XCTAssertEqual(notifyCount.value, 0)

        await gate.open()
        await fulfillment(of: [notified], timeout: 5.0)

        scheduledTask.cancel()
        await scheduledTask.value

        let requests = server.recordedRequests()
        XCTAssertEqual(requests.count, 1)
        XCTAssertEqual(requests.first?.path, "/appcast.xml")

        let cachedRaw = await checker.getCachedUpdateInfo()
        let cached = try XCTUnwrap(cachedRaw)
        XCTAssertEqual(cached.currentVersion, "2.4.0")
        XCTAssertEqual(cached.latestVersion, "2.5.0")
        XCTAssertTrue(cached.isUpdateAvailable)
        XCTAssertEqual(notifyCount.value, 1)
    }

    func testUpdateCheckerRetriesTransientHTTP500WithinBoundedDelaysAndSucceedsOn200() async throws {
        let attempts = LockedCounter()
        let appcastXML = Self.makeAppcastXML(shortVersion: "3.1.0", buildVersion: "310")
        let server = try LoopbackHTTPTestServer { _ in
            let current = attempts.incrementAndGet()
            if current < 3 {
                return .reply(
                    status: 500,
                    headers: ["Content-Type": "text/plain"],
                    body: Data("temporary failure".utf8)
                )
            }
            return .reply(
                status: 200,
                headers: ["Content-Type": "application/xml"],
                body: Data(appcastXML.utf8)
            )
        }
        defer { server.stop() }

        let checker = UpdateChecker(
            feedURL: "\(server.baseURL.absoluteString)/appcast.xml",
            currentVersionProvider: { "3.0.0" }
        )

        let info = await UpdateChecker.withBoundedRetry(retryDelays: [0.02, 0.02, 0.02]) {
            await checker.checkForUpdates()
        }

        let resolved = try XCTUnwrap(info)
        XCTAssertEqual(resolved.currentVersion, "3.0.0")
        XCTAssertEqual(resolved.latestVersion, "3.1.0")
        XCTAssertTrue(resolved.isUpdateAvailable)
        XCTAssertEqual(server.recordedRequests().count, 3)

        let cachedRaw = await checker.getCachedUpdateInfo()
        let cached = try XCTUnwrap(cachedRaw)
        XCTAssertEqual(cached.latestVersion, "3.1.0")
        XCTAssertTrue(cached.isUpdateAvailable)
    }

    func testUpdateCheckerDoesNotNotifyWhenLatestVersionEqualsCurrentVersion() async throws {
        let appcastXML = Self.makeAppcastXML(shortVersion: "2.4.0", buildVersion: "240")
        let server = try LoopbackHTTPTestServer { _ in
            .reply(
                status: 200,
                headers: ["Content-Type": "application/xml"],
                body: Data(appcastXML.utf8)
            )
        }
        defer { server.stop() }

        let checker = UpdateChecker(
            feedURL: "\(server.baseURL.absoluteString)/appcast.xml",
            currentVersionProvider: { "2.4.0" }
        )

        let notifyCount = LockedCounter()
        checker.onUpdateAvailable = {
            _ = notifyCount.incrementAndGet()
        }

        let checkedInfo = await checker.checkForUpdates()
        let info = try XCTUnwrap(checkedInfo)
        XCTAssertEqual(info.currentVersion, "2.4.0")
        XCTAssertEqual(info.latestVersion, "2.4.0")
        XCTAssertFalse(info.isUpdateAvailable)

        let cachedRaw = await checker.getCachedUpdateInfo()
        let cached = try XCTUnwrap(cachedRaw)
        XCTAssertFalse(cached.isUpdateAvailable)
        XCTAssertEqual(notifyCount.value, 0, "onUpdateAvailable must not fire when already up to date")
    }

    func testUpdateCheckerFollowsHTTPRedirectToAppcastAndNotifies() async throws {
        let appcastXML = Self.makeAppcastXML(shortVersion: "2.9.0", buildVersion: "290")
        let server = try LoopbackHTTPTestServer { req in
            if req.path == "/redirect-appcast.xml" {
                return .reply(
                    status: 302,
                    headers: ["Location": "/final-appcast.xml"],
                    body: Data()
                )
            }
            return .reply(
                status: 200,
                headers: ["Content-Type": "application/xml"],
                body: Data(appcastXML.utf8)
            )
        }
        defer { server.stop() }

        let checker = UpdateChecker(
            feedURL: "\(server.baseURL.absoluteString)/redirect-appcast.xml",
            currentVersionProvider: { "2.8.0" }
        )

        let notified = expectation(description: "onUpdateAvailable fired after following redirect")
        checker.onUpdateAvailable = {
            notified.fulfill()
        }

        let checkedInfo = await checker.checkForUpdates()
        await fulfillment(of: [notified], timeout: 5)

        let info = try XCTUnwrap(checkedInfo)
        XCTAssertEqual(info.currentVersion, "2.8.0")
        XCTAssertEqual(info.latestVersion, "2.9.0")
        XCTAssertTrue(info.isUpdateAvailable)
        XCTAssertEqual(server.recordedRequests().map(\.path), ["/redirect-appcast.xml", "/final-appcast.xml"])
    }

    // MARK: - 6. Captive + Forwarding + Approval + Wake E2E

    func testCaptiveSuspectedWithoutApprovalEntersScopedForwardingOnly() throws {
        _ = try requireDebugDylib()
        let tempDir = try makeHermeticTempDir()
        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()

        let monitor = Fatia30NetworkAndWakeMonitor(
            isConnected: true,
            networkIdentity: "wifi-hotel",
            dhcpDNSServers: ["192.0.2.53"]
        )
        let detector = Fatia30CaptivePortalDetector()
        let notifier = RecordingAgentReadinessNotifier()
        let env = AgentTestEnvironment.isolated(
            stateRoot: tempDir,
            resolverPort: port,
            captivePortalDetector: detector,
            readinessNotifier: notifier,
            networkAndWakeMonitor: monitor
        )
        let agent = MacDNSAgent(environment: env)
        defer {
            forceStopTeardown(agent: agent, dohServer: dohServer, blocklistServer: blocklistServer)
        }

        startAgent(agent)
        XCTAssertTrue(
            waitForCondition { detector.recheckHistory.contains(where: { $0.trigger == .serviceStart }) }
        )
        notifier.reset()

        let generation = monitor.lastNetworkLifecycleGeneration
        detector.deliverOutcome(from: nil, to: .captive, lifecycleGeneration: generation)

        XCTAssertTrue(
            waitForCondition { (try? self.readRuntimeState(agent).forwarding) == true },
            "suspected captive portal without approval must enable scoped forwarding"
        )

        let state = try readRuntimeState(agent)
        XCTAssertTrue(state.servicesRunning)
        XCTAssertTrue(state.forwarding)
        XCTAssertFalse(state.captivePortalDetected)
        XCTAssertEqual(readCaptiveStatus(agent), "captive|forwarding")
        XCTAssertFalse(notifier.postedNames.contains(DarwinNotifications.bypassEnable as String))
    }

    func testCaptiveApprovalTransitionsToFullBypassAndNetworkChangeRevokesIt() throws {
        _ = try requireDebugDylib()
        let tempDir = try makeHermeticTempDir()
        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()

        let monitor = Fatia30NetworkAndWakeMonitor(
            isConnected: true,
            networkIdentity: "wifi-airport",
            dhcpDNSServers: ["192.0.2.53"]
        )
        let detector = Fatia30CaptivePortalDetector()
        let notifier = RecordingAgentReadinessNotifier()
        let env = AgentTestEnvironment.isolated(
            stateRoot: tempDir,
            resolverPort: port,
            captivePortalDetector: detector,
            readinessNotifier: notifier,
            networkAndWakeMonitor: monitor
        )
        let agent = MacDNSAgent(environment: env)
        defer {
            forceStopTeardown(agent: agent, dohServer: dohServer, blocklistServer: blocklistServer)
        }

        startAgent(agent)
        XCTAssertTrue(
            waitForCondition { detector.recheckHistory.contains(where: { $0.trigger == .serviceStart }) }
        )
        let generation = monitor.lastNetworkLifecycleGeneration

        detector.deliverOutcome(from: nil, to: .captive, lifecycleGeneration: generation)
        XCTAssertTrue(
            waitForCondition {
                guard let state = try? self.readRuntimeState(agent) else { return false }
                return state.forwarding && !state.captivePortalDetected
            }
        )

        notifier.reset()
        XCTAssertTrue(approveCaptiveBypass(agent))

        XCTAssertTrue(
            waitForCondition { (try? self.readRuntimeState(agent).captivePortalDetected) == true },
            "granting approval must activate full bypass"
        )

        let bypassed = try readRuntimeState(agent)
        XCTAssertTrue(bypassed.servicesRunning)
        XCTAssertTrue(bypassed.captivePortalDetected)
        XCTAssertEqual(readCaptiveStatus(agent), "captive|bypass")
        XCTAssertTrue(notifier.postedNames.contains(DarwinNotifications.bypassEnable as String))

        monitor.setNetworkIdentity("wifi-office")
        monitor.setDHCPDNSServers(["198.51.100.53"])
        notifier.reset()
        monitor.deliverNetworkConfigurationChanged(isConnected: true, generation: generation)

        XCTAssertTrue(
            waitForCondition {
                guard let state = try? self.readRuntimeState(agent) else { return false }
                return !state.captivePortalDetected && !state.forwarding
            },
            "network change must revoke captive approval and restore DNS protection"
        )

        let restored = try readRuntimeState(agent)
        XCTAssertTrue(restored.servicesRunning)
        XCTAssertFalse(restored.captivePortalDetected)
        XCTAssertFalse(restored.forwarding)
        XCTAssertTrue(notifier.postedNames.contains(DarwinNotifications.bypassDisable as String))
        XCTAssertTrue(notifier.postedNames.contains(DarwinNotifications.captivePortalResolved as String))
        XCTAssertTrue(
            detector.recheckHistory.contains(where: { $0.trigger == .networkConfiguration })
        )
    }

    func testDirectDoHRecoveryFromScopedForwardingDisablesForwardingWithoutBouncingSession() throws {
        _ = try requireDebugDylib()
        let tempDir = try makeHermeticTempDir()
        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()

        let monitor = Fatia30NetworkAndWakeMonitor(
            isConnected: true,
            networkIdentity: "wifi-recovery",
            dhcpDNSServers: ["192.0.2.53"]
        )
        let detector = Fatia30CaptivePortalDetector()
        let readyExp = expectation(description: "onNetworkReady fired on direct DoH recovery")
        let env = AgentTestEnvironment.isolated(
            stateRoot: tempDir,
            resolverPort: port,
            captivePortalDetector: detector,
            onNetworkReady: { _ in readyExp.fulfill() },
            networkAndWakeMonitor: monitor
        )
        let agent = MacDNSAgent(environment: env)
        defer {
            forceStopTeardown(agent: agent, dohServer: dohServer, blocklistServer: blocklistServer)
        }

        startAgent(agent)
        XCTAssertTrue(
            waitForCondition { detector.recheckHistory.contains(where: { $0.trigger == .serviceStart }) }
        )
        let generation = monitor.lastNetworkLifecycleGeneration
        let sessionBefore = ResolverModule.shared.currentSessionGeneration()

        detector.deliverOutcome(
            from: nil,
            to: .compatibilityRequired(portalCleared: true),
            lifecycleGeneration: generation
        )
        XCTAssertTrue(
            waitForCondition { (try? self.readRuntimeState(agent).forwarding) == true }
        )

        detector.deliverOutcome(
            from: .compatibilityRequired(portalCleared: true),
            to: .healthy,
            lifecycleGeneration: generation
        )
        wait(for: [readyExp], timeout: 5.0)
        XCTAssertTrue(
            waitForCondition { (try? self.readRuntimeState(agent).forwarding) == false }
        )

        let state = try readRuntimeState(agent)
        XCTAssertTrue(state.servicesRunning)
        XCTAssertFalse(state.forwarding)
        XCTAssertFalse(state.captivePortalDetected)
        XCTAssertEqual(readCaptiveStatus(agent), "normal|normal")
        XCTAssertEqual(
            ResolverModule.shared.currentSessionGeneration(),
            sessionBefore,
            "direct DoH recovery must disable forwarding without flushing or restarting the session"
        )

        let reply = try XCTUnwrap(
            LoopbackDNSQueryClient.sendUDPAQuery(
                domain: "direct-doh-recovery.private.macdns-test.com",
                port: port
            )
        )
        XCTAssertEqual(reply[3] & 0x0F, 0)
        XCTAssertEqual(LoopbackDNSQueryClient.parseARecords(from: reply), [[93, 184, 216, 34]])
        XCTAssertTrue(dohServer.queriedNames().contains("direct-doh-recovery.private.macdns-test.com"))
    }

    func testWakeRecheckRepublishesNetworkProfileWithoutBouncingSessionOrFlushingCache() throws {
        _ = try requireDebugDylib()
        let tempDir = try makeHermeticTempDir()
        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()

        let monitor = Fatia30NetworkAndWakeMonitor(
            isConnected: true,
            networkIdentity: "wifi-wake",
            dhcpDNSServers: ["192.0.2.53"]
        )
        let detector = Fatia30CaptivePortalDetector()
        let profileCalls = LockedCounter()
        let env = AgentTestEnvironment.isolated(
            stateRoot: tempDir,
            resolverPort: port,
            captivePortalDetector: detector,
            networkProfileProvider: {
                _ = profileCalls.incrementAndGet()
                return .disconnected
            },
            networkAndWakeMonitor: monitor
        )
        let agent = MacDNSAgent(environment: env)
        defer {
            forceStopTeardown(agent: agent, dohServer: dohServer, blocklistServer: blocklistServer)
        }

        startAgent(agent)
        XCTAssertTrue(
            waitForCondition { detector.recheckHistory.contains(where: { $0.trigger == .serviceStart }) }
        )
        let generation = monitor.lastNetworkLifecycleGeneration
        let sessionBefore = ResolverModule.shared.currentSessionGeneration()

        let probeDomain = "wake-preserve-cache.private.macdns-test.com"
        let firstReply = try XCTUnwrap(
            LoopbackDNSQueryClient.sendUDPAQuery(domain: probeDomain, port: port)
        )
        XCTAssertEqual(firstReply[3] & 0x0F, 0)
        XCTAssertEqual(LoopbackDNSQueryClient.parseARecords(from: firstReply), [[93, 184, 216, 34]])

        let profileCallsBefore = profileCalls.value
        let statsBefore = try XCTUnwrap(ResolverModule.shared.statsSnapshot())

        monitor.deliverSystemDidWake(generation: generation)

        XCTAssertTrue(
            waitForCondition {
                detector.recheckHistory.contains(where: {
                    $0.trigger == .wake && $0.generation == generation
                }) && profileCalls.value > profileCallsBefore
            },
            "systemDidWake must republish network profile and schedule a .wake recheck"
        )
        XCTAssertEqual(ResolverModule.shared.currentSessionGeneration(), sessionBefore)

        let secondReply = try XCTUnwrap(
            LoopbackDNSQueryClient.sendUDPAQuery(domain: probeDomain, port: port)
        )
        XCTAssertEqual(secondReply[3] & 0x0F, 0)
        XCTAssertEqual(LoopbackDNSQueryClient.parseARecords(from: secondReply), [[93, 184, 216, 34]])

        let statsAfter = try XCTUnwrap(ResolverModule.shared.statsSnapshot())
        XCTAssertEqual(statsAfter.cacheHits, statsBefore.cacheHits + 1)
        XCTAssertEqual(statsAfter.cacheMisses, statsBefore.cacheMisses)
    }

    // MARK: - Helpers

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

    private static let disabledBlocklistFragment: [String: Any] = [
        "enabled": false,
        "categories": [] as [[String: Any]],
    ]

    private static func policy(
        domain: String,
        address: String,
        extra: [String: Any] = [:]
    ) -> [String: Any] {
        var dict: [String: Any] = [
            "dnsOverrides": [
                [
                    "id": "0F300000-0000-4000-8000-000000000001",
                    "domain": domain,
                    "qtype": "A",
                    "value": address,
                    "enabled": true,
                ] as [String: Any]
            ],
            "customZones": [] as [[String: Any]],
        ]
        for (key, value) in extra {
            dict[key] = value
        }
        return dict
    }

    private static func allowed(_ index: Int, _ domain: String, enabled: Bool) -> [String: Any] {
        [
            "id": String(format: "0F300A00-0000-4000-8000-%012ld", index),
            "domain": domain,
            "enabled": enabled,
        ]
    }

    private static func makeAppcastXML(shortVersion: String, buildVersion: String) -> String {
        """
        <?xml version="1.0" encoding="utf-8"?>
        <rss version="2.0" xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle">
          <channel>
            <title>MacDNS Updates</title>
            <item>
              <title>Version \(shortVersion)</title>
              <sparkle:version>\(buildVersion)</sparkle:version>
              <sparkle:shortVersionString>\(shortVersion)</sparkle:shortVersionString>
            </item>
          </channel>
        </rss>
        """
    }

    private static func isBlocked(_ reply: [UInt8]?) -> Bool {
        guard let reply, reply[3] & 0x0F == 0 else { return false }
        return LoopbackDNSQueryClient.parseARecords(from: reply) == [[0, 0, 0, 0]]
    }

    private func requireDebugDylib() throws -> String {
        guard case .success = CoreDylib.shared.ensureLoaded() else {
            XCTFail("debug libmacdns_resolver.dylib not loadable; run 'make test-swift'")
            throw NSError(domain: "Fatia30AgentAcceptanceTests", code: 1)
        }
        if let path = ProcessInfo.processInfo.environment["MACDNS_TEST_DYLIB_PATH"],
            FileManager.default.fileExists(atPath: path)
        {
            return path
        }
        return URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("rust-resolver/target/debug/libmacdns_resolver.dylib").path
    }

    private func writeInitialState(_ overrides: [String: Any], to stateFile: URL) throws {
        var config = FullConfigNormalizationPolicy.defaults()
        config.merge(overrides) { _, new in new }
        let data = try JSONSerialization.data(
            withJSONObject: ConfigSchemaPolicy.stamped(config),
            options: [.prettyPrinted, .sortedKeys]
        )
        try FileManager.default.createDirectory(
            at: stateFile.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        try data.write(to: stateFile, options: .atomic)
    }

    private func readStateJSON(at stateFile: URL) throws -> [String: Any] {
        try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(contentsOf: stateFile)) as? [String: Any]
        )
    }

    private func readRevision(at stateFile: URL) throws -> ConfigRevision {
        ConfigRevisionPolicy.revision(from: try readStateJSON(at: stateFile))
    }

    private func listedLMDBAllowlist() throws -> [String] {
        try ResolverModule.shared.listAllowedDomains().get().sorted()
    }

    private func startAgent(
        _ agent: MacDNSAgent,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        let sem = DispatchSemaphore(value: 0)
        let started = LockedBox<Bool>(false)
        agent.startResolver { ok in
            started.set(ok)
            sem.signal()
        }
        XCTAssertEqual(
            sem.wait(timeout: .now() + Self.replyBudget),
            .success,
            "startResolver timed out",
            file: file,
            line: line
        )
        XCTAssertTrue(started.get(), "startResolver must succeed", file: file, line: line)
    }

    @discardableResult
    private func stopAgent(
        _ agent: MacDNSAgent,
        force: Bool,
        file: StaticString = #filePath,
        line: UInt = #line
    ) -> Bool {
        let sem = DispatchSemaphore(value: 0)
        let stopped = LockedBox<Bool>(false)
        agent.stopResolverForce(force: force) { ok in
            stopped.set(ok)
            sem.signal()
        }
        XCTAssertEqual(
            sem.wait(timeout: .now() + Self.replyBudget),
            .success,
            "stopResolverForce timed out",
            file: file,
            line: line
        )
        return stopped.get()
    }

    private func cleanupResolverOnly() {
        _ = ResolverModule.shared.stop(force: true)
        TestResolverHooks.resetAll()
        ResolverModule.shared.configurePaths(.live)
    }

    private func forceStopTeardown(
        agent: MacDNSAgent,
        dohServer: LocalDoHTestServer,
        blocklistServer: LocalBlocklistTestServer
    ) {
        let sem = DispatchSemaphore(value: 0)
        agent.stopResolverForce(force: true) { _ in
            sem.signal()
        }
        _ = sem.wait(timeout: .now() + 5)
        _ = ResolverModule.shared.stop(force: true)
        TestResolverHooks.resetAll()
        dohServer.stop()
        blocklistServer.stop()
        ResolverModule.shared.configurePaths(.live)
    }

    private func readRuntimeState(_ agent: MacDNSAgent) throws -> AgentRuntimeStateSnapshot {
        let sem = DispatchSemaphore(value: 0)
        let box = LockedBox<Data?>(nil)
        agent.getRuntimeState { data in
            box.set(data)
            sem.signal()
        }
        guard sem.wait(timeout: .now() + 5) == .success, let data = box.get() else {
            throw NSError(
                domain: "Fatia30AgentAcceptanceTests",
                code: 2,
                userInfo: [NSLocalizedDescriptionKey: "getRuntimeState timed out or returned nil"]
            )
        }
        return try JSONCoding.decoder.decode(AgentRuntimeStateSnapshot.self, from: data)
    }

    private func readFullConfig(_ agent: MacDNSAgent) throws -> FullConfigReadResponse {
        let sem = DispatchSemaphore(value: 0)
        let box = LockedBox<Data?>(nil)
        agent.readFullConfig { data in
            box.set(data)
            sem.signal()
        }
        guard sem.wait(timeout: .now() + 5) == .success else {
            throw NSError(
                domain: "Fatia30AgentAcceptanceTests",
                code: 3,
                userInfo: [NSLocalizedDescriptionKey: "readFullConfig timed out"]
            )
        }
        return try XCTUnwrap(FullConfigReadResponse.decoded(from: box.get()))
    }

    private func saveFullConfig(
        _ agent: MacDNSAgent,
        payload: [String: Any]
    ) throws -> FullConfigSaveResponse {
        let sem = DispatchSemaphore(value: 0)
        let box = LockedBox<Data?>(nil)
        agent.saveFullConfig(config: payload) { data in
            box.set(data)
            sem.signal()
        }
        guard sem.wait(timeout: .now() + Self.replyBudget) == .success else {
            throw NSError(
                domain: "Fatia30AgentAcceptanceTests",
                code: 4,
                userInfo: [NSLocalizedDescriptionKey: "saveFullConfig timed out"]
            )
        }
        return try XCTUnwrap(FullConfigSaveResponse.decoded(from: box.get()))
    }

    private func readBlocklistSettings(_ agent: MacDNSAgent) throws -> BlocklistSettings {
        let sem = DispatchSemaphore(value: 0)
        let box = LockedBox<Data?>(nil)
        agent.getBlocklistSettings { data in
            box.set(data)
            sem.signal()
        }
        guard sem.wait(timeout: .now() + 5) == .success, let data = box.get() else {
            throw NSError(
                domain: "Fatia30AgentAcceptanceTests",
                code: 5,
                userInfo: [NSLocalizedDescriptionKey: "getBlocklistSettings timed out or returned nil"]
            )
        }
        return try JSONCoding.decoder.decode(BlocklistSettings.self, from: data)
    }

    private func saveBlocklistSettings(
        _ agent: MacDNSAgent,
        settings: BlocklistSettings
    ) throws -> Bool {
        let data = try JSONCoding.encoder.encode(settings)
        let sem = DispatchSemaphore(value: 0)
        let box = LockedBox<Bool>(false)
        agent.saveBlocklistSettings(settingsData: data) { ok in
            box.set(ok)
            sem.signal()
        }
        guard sem.wait(timeout: .now() + Self.replyBudget) == .success else {
            throw NSError(
                domain: "Fatia30AgentAcceptanceTests",
                code: 6,
                userInfo: [NSLocalizedDescriptionKey: "saveBlocklistSettings timed out"]
            )
        }
        return box.get()
    }

    private func forceBlocklistUpdate(_ agent: MacDNSAgent) -> Bool {
        let sem = DispatchSemaphore(value: 0)
        let box = LockedBox<Bool>(false)
        agent.forceBlocklistUpdate { ok in
            box.set(ok)
            sem.signal()
        }
        XCTAssertEqual(sem.wait(timeout: .now() + Self.replyBudget), .success)
        return box.get()
    }

    private func openGateSync(_ gate: IsolatedNetworkReadyGate) {
        let sem = DispatchSemaphore(value: 0)
        Task {
            await gate.open()
            sem.signal()
        }
        XCTAssertEqual(sem.wait(timeout: .now() + 5), .success)
    }

    private func openGateAndBuildBlocklist(
        agent: MacDNSAgent,
        readyGate: IsolatedNetworkReadyGate,
        stateFile: URL,
        port: UInt16,
        file: StaticString = #filePath,
        line: UInt = #line
    ) throws {
        openGateSync(readyGate)
        XCTAssertTrue(
            forceBlocklistUpdate(agent),
            "forced loopback blocklist refresh must succeed",
            file: file,
            line: line
        )
        XCTAssertTrue(
            waitForCondition(timeout: 5.0) {
                Self.isBlocked(
                    LoopbackDNSQueryClient.sendUDPAQuery(
                        domain: "warmup.blocked-test.example",
                        port: port
                    )
                )
            },
            "loopback blocklist must be live",
            file: file,
            line: line
        )
        XCTAssertTrue(
            waitForCondition(timeout: 5.0) {
                let fragment =
                    (try? self.readStateJSON(at: stateFile))?[BlocklistSettingsTransactionPolicy.stateKey]
                    as? [String: Any]
                return fragment?["last_updated"] != nil
            },
            "blocklist refresh must stamp last_updated before a subsequent save reads configRevision",
            file: file,
            line: line
        )
    }

    private func queryHistoryNames(_ agent: MacDNSAgent, matching query: String) -> [String] {
        guard
            let request = try? QueryHistoryRequest(
                .log(result: .all, query: query, limit: QueryHistoryRequest.maxLimit, beforeId: nil)
            ).encoded()
        else { return [] }
        let box = LockedBox<Data?>(nil)
        let sem = DispatchSemaphore(value: 0)
        agent.queryHistory(request: request) { data in
            box.set(data)
            sem.signal()
        }
        guard sem.wait(timeout: .now() + 5) == .success,
            let data = box.get(),
            case .ok(let page) = try? JSONDecoder().decode(QueryHistoryResponse<QueryHistoryLog>.self, from: data)
        else { return [] }
        return page.entries.map(\.name)
    }

    private func readCaptiveStatus(_ agent: MacDNSAgent) -> String {
        let sem = DispatchSemaphore(value: 0)
        let box = LockedBox<String>("")
        agent.getCaptivePortalStatus { value in
            box.set(value)
            sem.signal()
        }
        _ = sem.wait(timeout: .now() + 5)
        return box.get()
    }

    private func approveCaptiveBypass(_ agent: MacDNSAgent) -> Bool {
        let sem = DispatchSemaphore(value: 0)
        let box = LockedBox<Bool>(false)
        agent.approveCaptivePortalBypass { granted in
            box.set(granted)
            sem.signal()
        }
        _ = sem.wait(timeout: .now() + 5)
        return box.get()
    }

    private func assertDomain(
        _ domain: String,
        answers address: String,
        port: UInt16,
        phase: String,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        guard let packet = LoopbackDNSQueryClient.sendUDPAQuery(domain: domain, port: port) else {
            return XCTFail("\(phase): no UDP answer for \(domain)", file: file, line: line)
        }
        let expected = address.split(separator: ".").compactMap { UInt8($0) }
        XCTAssertEqual(packet[3] & 0x0F, 0, "\(phase): RCODE", file: file, line: line)
        XCTAssertEqual(
            LoopbackDNSQueryClient.parseARecords(from: packet),
            [expected],
            "\(phase): A record",
            file: file,
            line: line
        )
    }

    private func waitForCondition(
        timeout: TimeInterval = 5.0,
        pollInterval: TimeInterval = 0.01,
        _ predicate: () -> Bool
    ) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if predicate() { return true }
            RunLoop.current.run(until: Date().addingTimeInterval(pollInterval))
        }
        return predicate()
    }
}

// MARK: - Private Test Doubles

private final class SuspendingAgentLicenseController: AgentLicenseControlling, @unchecked Sendable {
    private let lock = NSLock()
    private var _onStatusChange: ((LicenseStatus, Bool) -> Void)?
    private var _entered = false
    private var _enteredWaiters: [CheckedContinuation<Void, Never>] = []
    private var _ensureContinuation: CheckedContinuation<Bool, Never>?
    private var _pendingResume: Bool?
    private var _allowed = true

    var onStatusChange: ((LicenseStatus, Bool) -> Void)? {
        get { lock.withLock { _onStatusChange } }
        set { lock.withLock { _onStatusChange = newValue } }
    }

    func cachedServiceAllowed() -> Bool {
        lock.withLock { _allowed }
    }

    func ensureValidLicense() async -> Bool {
        await withCheckedContinuation { continuation in
            let waitersToResume: [CheckedContinuation<Void, Never>]
            let immediateResult: Bool?
            lock.lock()
            _entered = true
            waitersToResume = _enteredWaiters
            _enteredWaiters.removeAll()
            if let pending = _pendingResume {
                _pendingResume = nil
                _allowed = pending
                immediateResult = pending
            } else {
                _ensureContinuation = continuation
                immediateResult = nil
            }
            lock.unlock()

            for waiter in waitersToResume {
                waiter.resume()
            }
            if let immediateResult {
                continuation.resume(returning: immediateResult)
            }
        }
    }

    func waitUntilEnsureValidLicenseEntered() async {
        await withCheckedContinuation { continuation in
            let alreadyEntered: Bool
            lock.lock()
            alreadyEntered = _entered
            if !alreadyEntered {
                _enteredWaiters.append(continuation)
            }
            lock.unlock()
            if alreadyEntered {
                continuation.resume()
            }
        }
    }

    func resumeIfPending(allowed: Bool) {
        let cont: CheckedContinuation<Bool, Never>?
        lock.lock()
        _allowed = allowed
        if let pending = _ensureContinuation {
            _ensureContinuation = nil
            cont = pending
        } else {
            _pendingResume = allowed
            cont = nil
        }
        lock.unlock()
        cont?.resume(returning: allowed)
    }

    func setServicesRunning(_: Bool) {}

    func getLicenseInfo() async -> LicenseInfo {
        let allowed = cachedServiceAllowed()
        return LicenseInfo(
            status: allowed ? .valid : .expired,
            statusDescription: allowed ? "Licensed" : "Expired",
            licenseKey: "TEST-LICENSE",
            isServiceAllowed: allowed
        )
    }

    func activateLicense(key _: String) async -> LicenseActivationResult {
        .success(message: "Activated")
    }

    func validateLicense() async -> LicenseInfo {
        await getLicenseInfo()
    }
}

private final class Fatia30NetworkAndWakeMonitor: AgentNetworkAndWakeMonitoring {
    private let lock = NSLock()
    weak var networkDelegate: NetworkMonitorDelegate?
    weak var wakeDelegate: SystemWakeMonitorDelegate?

    private var _isConnected: Bool
    private var _networkIdentity: String?
    private var _dhcpDNSServers: [String]
    private var _lastNetworkLifecycleGeneration: UInt64 = 0

    init(
        isConnected: Bool,
        networkIdentity: String?,
        dhcpDNSServers: [String]
    ) {
        self._isConnected = isConnected
        self._networkIdentity = networkIdentity
        self._dhcpDNSServers = dhcpDNSServers
    }

    var isConnected: Bool { lock.withLock { _isConnected } }
    var lastNetworkLifecycleGeneration: UInt64 { lock.withLock { _lastNetworkLifecycleGeneration } }

    func setNetworkIdentity(_ identity: String?) {
        lock.withLock { _networkIdentity = identity }
    }

    func setDHCPDNSServers(_ servers: [String]) {
        lock.withLock { _dhcpDNSServers = servers }
    }

    func startNetworkMonitor(callbackLifecycleGeneration: UInt64) -> Bool {
        lock.withLock { _lastNetworkLifecycleGeneration = callbackLifecycleGeneration }
        return true
    }

    func stopNetworkMonitor() {}
    func startWakeMonitor(callbackLifecycleGeneration _: UInt64) {}
    func stopWakeMonitor() {}
    func currentNetworkIdentity() -> String? { lock.withLock { _networkIdentity } }
    func dhcpDNSServers() -> [String] { lock.withLock { _dhcpDNSServers } }

    func deliverNetworkConfigurationChanged(isConnected: Bool, generation: UInt64) {
        lock.withLock { _isConnected = isConnected }
        networkDelegate?.networkConfigurationChanged(
            isConnected: isConnected,
            callbackLifecycleGeneration: generation
        )
    }

    func deliverSystemDidWake(generation: UInt64) {
        wakeDelegate?.systemDidWake(callbackLifecycleGeneration: generation)
    }
}

private final class Fatia30CaptivePortalDetector: AgentCaptivePortalDetecting {
    struct RecheckRecord: Equatable {
        let trigger: CaptivePortalRecheckTrigger
        let generation: UInt64
    }

    private let lock = NSLock()
    weak var delegate: CaptivePortalDetectorDelegate?
    private var _status: CaptivePortalStatus = .unknown
    private var _recheckHistory: [RecheckRecord] = []

    var recheckHistory: [RecheckRecord] {
        lock.withLock { _recheckHistory }
    }

    func invalidateForNetworkTransition() {
        lock.withLock { _status = .unknown }
    }

    func getCurrentStatus() -> CaptivePortalStatus {
        lock.withLock { _status }
    }

    func forceRecheck(
        trigger: CaptivePortalRecheckTrigger,
        callbackLifecycleGeneration: UInt64
    ) {
        lock.withLock {
            _recheckHistory.append(
                RecheckRecord(trigger: trigger, generation: callbackLifecycleGeneration)
            )
        }
    }

    func scheduleRetryAfterResolverPreparationFailure(
        callbackLifecycleGeneration _: UInt64,
        failureCount _: Int,
        maxFailures _: Int
    ) {}

    func deliverOutcome(
        from oldOutcome: CaptiveConnectivityOutcome?,
        to newOutcome: CaptiveConnectivityOutcome,
        lifecycleGeneration: UInt64
    ) {
        lock.withLock { _status = newOutcome.status }
        delegate?.captiveConnectivityOutcomeConfirmed(
            from: oldOutcome,
            to: newOutcome,
            callbackLifecycleGeneration: lifecycleGeneration
        )
    }
}

private final class LockedCounter: @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0

    var value: Int { lock.withLock { count } }

    @discardableResult
    func incrementAndGet() -> Int {
        lock.withLock {
            count += 1
            return count
        }
    }
}

private final class LockedBox<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var storage: Value

    init(_ initial: Value) {
        self.storage = initial
    }

    func get() -> Value {
        lock.withLock { storage }
    }

    func set(_ newValue: Value) {
        lock.withLock { storage = newValue }
    }
}
