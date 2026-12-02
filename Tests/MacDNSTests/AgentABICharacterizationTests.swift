// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared
import XCTest

@testable import MacDNSAgent

/// Gate 3A characterization of the Wave 3 agent ABI fixtures.
///
/// Each JSON file under `Tests/Fixtures/agent-abi/` pins the `meta` inputs
/// and `baseline` outputs produced by today's Swift implementation. The Rust
/// port will run the exact same fixture files in `cargo test`.
final class AgentABICharacterizationTests: XCTestCase {
    private static let allFixtureFiles = [
        "agent-lifecycle-policies.json",
        "agent-update-checker.json",
        "agent-save-config-matrix.json",
        "agent-blocklist-transaction.json",
        "agent-runtime-state-snapshot.json",
    ]

    private static func fixtureURL(_ filename: String, file: StaticString = #filePath) -> URL {
        URL(fileURLWithPath: "\(file)")
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("Fixtures/agent-abi")
            .appendingPathComponent(filename)
    }

    private static func repoRootURL(file: StaticString = #filePath) -> URL {
        URL(fileURLWithPath: "\(file)")
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
    }

    private static func loadFixture<T: Decodable>(_ filename: String, as type: T.Type) throws -> T {
        let data = try Data(contentsOf: fixtureURL(filename))
        return try JSONDecoder().decode(T.self, from: data)
    }

    private static func loadRawFixture(_ filename: String) throws -> [String: Any] {
        let data = try Data(contentsOf: fixtureURL(filename))
        return try XCTUnwrap(
            try JSONSerialization.jsonObject(with: data) as? [String: Any],
            filename
        )
    }

    // MARK: - Envelope & Structural Invariants

    func testAllFixturesStayWithinEnvelopeDepthFourAndHaveUniqueNames() throws {
        for filename in Self.allFixtureFiles {
            let root = try Self.loadRawFixture(filename)
            XCTAssertEqual(root["baseline_source"] as? String, "swift", filename)
            let vectors = try XCTUnwrap(root["vectors"] as? [[String: Any]], filename)
            XCTAssertFalse(vectors.isEmpty, filename)

            var seenNames: Set<String> = []
            for vector in vectors {
                let name = try XCTUnwrap(vector["name"] as? String, filename)
                XCTAssertTrue(seenNames.insert(name).inserted, "duplicate vector name in \(filename): \(name)")
                let baseline = try XCTUnwrap(vector["baseline"], "\(filename)/\(name)")
                let envelope: [String: Any] = ["ok": true, "data": baseline]
                let depth = Self.jsonContainerDepth(envelope)
                XCTAssertLessThanOrEqual(
                    depth,
                    4,
                    "\(filename)/\(name) response envelope depth \(depth) exceeds 4"
                )
            }
        }
    }

    // MARK: - agent-lifecycle-policies.json

    func testAgentLifecyclePoliciesFixture() throws {
        let fixture = try Self.loadFixture(
            "agent-lifecycle-policies.json",
            as: LifecyclePoliciesFixtureFile.self
        )
        XCTAssertEqual(fixture.baselineSource, "swift")
        XCTAssertFalse(fixture.vectors.isEmpty)

        for vector in fixture.vectors {
            switch vector.meta.op {
            case "lifecycle_should_reconcile_running_resolver":
                let actual = AgentLifecycleGenerationPolicy.shouldReconcileRunningResolver(
                    resolverRunning: try XCTUnwrap(vector.meta.resolverRunning, vector.name),
                    acceptingCallbacks: try XCTUnwrap(vector.meta.acceptingCallbacks, vector.name)
                )
                XCTAssertEqual(actual, vector.baseline.shouldReconcile, vector.name)

            case "lifecycle_generations_match":
                let actual = AgentLifecycleGenerationPolicy.matches(
                    lifecycleGeneration: try XCTUnwrap(vector.meta.lifecycleGeneration, vector.name),
                    stopGeneration: try XCTUnwrap(vector.meta.stopGeneration, vector.name),
                    expectedLifecycleGeneration: try XCTUnwrap(vector.meta.expectedLifecycleGeneration, vector.name),
                    expectedStopGeneration: try XCTUnwrap(vector.meta.expectedStopGeneration, vector.name)
                )
                XCTAssertEqual(actual, vector.baseline.matches, vector.name)

            case "lifecycle_can_restore_after_license_check":
                let actual = AgentLifecycleGenerationPolicy.canRestoreAfterLicenseCheck(
                    isEnabledAfterLicenseCheck: try XCTUnwrap(vector.meta.isEnabledAfterLicenseCheck, vector.name),
                    currentLifecycleGeneration: try XCTUnwrap(vector.meta.currentLifecycleGeneration, vector.name),
                    currentStopGeneration: try XCTUnwrap(vector.meta.currentStopGeneration, vector.name),
                    capturedLifecycleGeneration: try XCTUnwrap(vector.meta.capturedLifecycleGeneration, vector.name),
                    capturedStopGeneration: try XCTUnwrap(vector.meta.capturedStopGeneration, vector.name),
                    transitionInProgress: try XCTUnwrap(vector.meta.transitionInProgress, vector.name)
                )
                XCTAssertEqual(actual, vector.baseline.canRestore, vector.name)

            case "license_status_change_action":
                let actual = LicenseStatusChangePolicy.action(
                    allowed: try XCTUnwrap(vector.meta.allowed, vector.name),
                    isRestoringServices: try XCTUnwrap(vector.meta.isRestoringServices, vector.name),
                    resolverRunning: try XCTUnwrap(vector.meta.resolverRunning, vector.name)
                )
                XCTAssertEqual(encodeLicenseStatusChangeAction(actual), vector.baseline.action, vector.name)

            case "proxy_readiness_actions":
                let event = try XCTUnwrap(vector.meta.event, vector.name)
                let actions: [ProxyReadinessAction]
                switch event {
                case "start":
                    let keep = try XCTUnwrap(vector.meta.keepProxyBypass, vector.name)
                    actions = ProxyReadinessLifecyclePolicy.startActions(keepProxyBypass: keep)
                case "stop":
                    actions = ProxyReadinessLifecyclePolicy.stopActions
                case "captive_portal_bypass":
                    actions = ProxyReadinessLifecyclePolicy.captivePortalBypassActions
                default:
                    XCTFail("Unknown proxy_readiness_actions event \(event) in \(vector.name)")
                    continue
                }
                XCTAssertEqual(actions.map(encodeProxyReadinessAction), vector.baseline.actions, vector.name)

            case "incomplete_rollback_recovery":
                let fullyRestored = try XCTUnwrap(vector.meta.fullyRestored, vector.name)
                let stopSucceeds = try XCTUnwrap(vector.meta.stopSucceeds, vector.name)
                let forcedStopSucceeds = try XCTUnwrap(vector.meta.forcedStopSucceeds, vector.name)
                var steps: [String] = []
                let outcome = IncompleteRollbackRecoveryPolicy.recover(
                    fullyRestored: fullyRestored,
                    stopServices: {
                        steps.append("stop_services")
                        return stopSucceeds
                    },
                    forceStopServices: {
                        steps.append("force_stop_services")
                        return forcedStopSucceeds
                    },
                    failClosedBypass: {
                        steps.append("fail_closed_bypass")
                    }
                )
                XCTAssertEqual(encodeRollbackOutcome(outcome), vector.baseline.outcome, vector.name)
                XCTAssertEqual(steps, vector.baseline.steps, vector.name)

            case "concurrent_stop_sequencer":
                var remainingRounds = try XCTUnwrap(vector.meta.inFlightRounds, vector.name)
                let waitResults = try XCTUnwrap(vector.meta.waitResults, vector.name)
                let resolverStoppedAfter = try XCTUnwrap(vector.meta.resolverStoppedAfter, vector.name)
                var enqueueCalls = 0
                var waitCalls = 0
                let stopped = ConcurrentStopSequencer.awaitInFlightStop(
                    enqueueWaiter: { () -> Int? in
                        enqueueCalls += 1
                        guard remainingRounds > 0 else { return nil }
                        remainingRounds -= 1
                        return enqueueCalls
                    },
                    wait: { _ in
                        let idx = waitCalls
                        waitCalls += 1
                        return idx < waitResults.count ? waitResults[idx] : false
                    },
                    resolverStopped: { resolverStoppedAfter }
                )
                XCTAssertEqual(stopped, vector.baseline.stopped, vector.name)
                XCTAssertEqual(enqueueCalls, vector.baseline.enqueueCalls, vector.name)
                XCTAssertEqual(waitCalls, vector.baseline.waitCalls, vector.name)

            case "network_config_change_orchestrator":
                let isCurrentResults = try XCTUnwrap(vector.meta.isCurrentResults, vector.name)
                let forwardingActive = try XCTUnwrap(vector.meta.forwardingActive, vector.name)
                let isConnected = try XCTUnwrap(vector.meta.isConnected, vector.name)
                let result = try XCTUnwrap(
                    AgentBindings.evalObject([
                        "op": "network_config_change_orchestrator",
                        "is_current_results": isCurrentResults,
                        "forwarding_active": forwardingActive,
                        "is_connected": isConnected,
                    ]),
                    vector.name
                )
                let steps = try XCTUnwrap(result["steps"] as? [String], vector.name)
                let isCurrentCalls = try XCTUnwrap((result["is_current_calls"] as? NSNumber)?.intValue, vector.name)
                XCTAssertEqual(steps, vector.baseline.steps, vector.name)
                XCTAssertEqual(isCurrentCalls, vector.baseline.isCurrentCalls, vector.name)

            default:
                XCTFail("Unknown lifecycle op \(vector.meta.op) in \(vector.name)")
            }
        }
    }

    // MARK: - agent-update-checker.json

    func testAgentUpdateCheckerFixture() throws {
        // Pin that UpdateChecker.swift still carries the exact private regex
        // patterns characterized by appcast_parse_version.
        let updateCheckerSource = try String(
            contentsOf: Self.repoRootURL().appendingPathComponent("Sources/MacDNSAgent/Services/UpdateChecker.swift"),
            encoding: .utf8
        )
        let shortPattern = #"<sparkle:shortVersionString>([^<]+)</sparkle:shortVersionString>"#
        let versionPattern = #"<sparkle:version>([^<]+)</sparkle:version>"#
        let shortRange = try XCTUnwrap(updateCheckerSource.range(of: shortPattern))
        let versionRange = try XCTUnwrap(updateCheckerSource.range(of: versionPattern))
        XCTAssertLessThan(shortRange.lowerBound, versionRange.lowerBound)

        let fixture = try Self.loadFixture(
            "agent-update-checker.json",
            as: UpdateCheckerFixtureFile.self
        )
        XCTAssertEqual(fixture.baselineSource, "swift")
        XCTAssertFalse(fixture.vectors.isEmpty)

        for vector in fixture.vectors {
            switch vector.meta.op {
            case "update_info_compare":
                let current = try XCTUnwrap(vector.meta.currentVersion, vector.name)
                let latest = try XCTUnwrap(vector.meta.latestVersion, vector.name)
                let info = UpdateInfo(currentVersion: current, latestVersion: latest)
                XCTAssertEqual(info.isUpdateAvailable, vector.baseline.isUpdateAvailable, vector.name)

            case "appcast_parse_version":
                let b64 = try XCTUnwrap(vector.meta.xmlB64, vector.name)
                let data = try XCTUnwrap(Data(base64Encoded: b64), "invalid base64 in \(vector.name)")
                let actual = Self.parseAppcastVersionSwiftBaseline(
                    from: data,
                    shortPattern: shortPattern,
                    versionPattern: versionPattern
                )
                XCTAssertEqual(actual, vector.baseline.version, vector.name)

            case "update_retry_schedule":
                XCTAssertEqual(UpdateChecker.initialRetryDelays, vector.baseline.initialRetryDelaysSecs, vector.name)
                XCTAssertEqual(UpdateChecker.checkInterval, vector.baseline.checkIntervalSecs, vector.name)

            default:
                XCTFail("Unknown update checker op \(vector.meta.op) in \(vector.name)")
            }
        }
    }

    // MARK: - agent-save-config-matrix.json

    func testAgentSaveConfigMatrixFixture() throws {
        // Pin that MacDNSAgent.swift still defines the exact private knob diff
        // expressions characterized by provider_knob_differs.
        let agentSource = try String(
            contentsOf: Self.repoRootURL().appendingPathComponent("Sources/MacDNSAgent/MacDNSAgent.swift"),
            encoding: .utf8
        )
        XCTAssertTrue(agentSource.contains(#"(old[key] as? Bool ?? true) != (new[key] as? Bool ?? true)"#))
        XCTAssertTrue(agentSource.contains(#"(old[key] as? [String] ?? []) != (new[key] as? [String] ?? [])"#))
        XCTAssertTrue(
            agentSource.contains(#"resolverKnobDiffers(old: oldConfig, new: fullConfig, key: "dnssecEnabled")"#))
        XCTAssertTrue(
            agentSource.contains(#"resolverArrayKnobDiffers(old: oldConfig, new: fullConfig, key: "dohProviders")"#)
        )

        let root = try Self.loadRawFixture("agent-save-config-matrix.json")
        XCTAssertEqual(root["baseline_source"] as? String, "swift")
        let vectors = try XCTUnwrap(root["vectors"] as? [[String: Any]])
        XCTAssertFalse(vectors.isEmpty)

        for vector in vectors {
            let name = try XCTUnwrap(vector["name"] as? String)
            let meta = try XCTUnwrap(vector["meta"] as? [String: Any], name)
            let baseline = try XCTUnwrap(vector["baseline"] as? [String: Any], name)
            let op = try XCTUnwrap(meta["op"] as? String, name)

            switch op {
            case "resolver_options_from_config":
                let cfg = try XCTUnwrap(meta["config"] as? [String: Any], name)
                let actual = MacDNSAgent.resolverOptions(from: cfg)
                XCTAssertEqual(actual.dnssec, baseline["dnssec"] as? Bool, name)
                XCTAssertEqual(actual.logQueries, baseline["log_queries"] as? Bool, name)
                XCTAssertEqual(actual.logReplies, baseline["log_replies"] as? Bool, name)
                XCTAssertEqual(actual.prefetch, baseline["prefetch"] as? Bool, name)
                XCTAssertEqual(actual.serveExpired, baseline["serve_expired"] as? Bool, name)
                XCTAssertEqual(actual.dohProviders.map(\.rawValue), baseline["doh_providers"] as? [String], name)
                XCTAssertEqual(actual.dohDispatchMode.rawValue, baseline["doh_dispatch_mode"] as? String, name)
                XCTAssertEqual(
                    actual.dnsAnswerRefinementEnabled,
                    baseline["dns_answer_refinement_enabled"] as? Bool,
                    name
                )

            case "provider_knob_differs":
                let oldCfg = try XCTUnwrap(meta["old"] as? [String: Any], name)
                let newCfg = try XCTUnwrap(meta["new"] as? [String: Any], name)
                let dnssecDiffers =
                    (oldCfg["dnssecEnabled"] as? Bool ?? true) != (newCfg["dnssecEnabled"] as? Bool ?? true)
                let providersDiffers =
                    (oldCfg["dohProviders"] as? [String] ?? []) != (newCfg["dohProviders"] as? [String] ?? [])
                XCTAssertEqual(dnssecDiffers || providersDiffers, baseline["differs"] as? Bool, name)

            case "history_settings_outcome":
                let oldCfg = try XCTUnwrap(meta["old"] as? [String: Any], name)
                let newCfg = try XCTUnwrap(meta["new"] as? [String: Any], name)
                let actual = MacDNSAgent.historySettingsOutcome(old: oldCfg, new: newCfg)
                let expectedOutcome = try XCTUnwrap(baseline["outcome"] as? String, name)

                switch actual {
                case .unchanged:
                    XCTAssertEqual("unchanged", expectedOutcome, name)
                    XCTAssertTrue(baseline["enabled"] is NSNull, name)
                    XCTAssertTrue(baseline["retention_days"] is NSNull, name)
                    XCTAssertTrue(baseline["popular_count"] is NSNull, name)
                    XCTAssertTrue(baseline["popular_days"] is NSNull, name)
                    XCTAssertTrue(baseline["reason"] is NSNull, name)

                case .apply(let settings):
                    XCTAssertEqual("apply", expectedOutcome, name)
                    XCTAssertEqual(settings.enabled, baseline["enabled"] as? Bool, name)
                    XCTAssertEqual(settings.retentionDays, baseline["retention_days"] as? Int, name)
                    XCTAssertEqual(settings.popularCount, baseline["popular_count"] as? Int, name)
                    XCTAssertEqual(settings.popularDays, baseline["popular_days"] as? Int, name)
                    XCTAssertTrue(baseline["reason"] is NSNull, name)

                case .rejected(let reason):
                    XCTAssertEqual("rejected", expectedOutcome, name)
                    XCTAssertEqual(reason, baseline["reason"] as? String, name)
                    XCTAssertTrue(baseline["enabled"] is NSNull, name)

                case .unavailable(let reason):
                    XCTAssertEqual("unavailable", expectedOutcome, name)
                    XCTAssertEqual(reason, baseline["reason"] as? String, name)
                    XCTAssertTrue(baseline["enabled"] is NSNull, name)
                }

            default:
                XCTFail("Unknown save config matrix op \(op) in \(name)")
            }
        }
    }

    // MARK: - agent-blocklist-transaction.json

    func testAgentBlocklistTransactionFixture() throws {
        let fixture = try Self.loadFixture(
            "agent-blocklist-transaction.json",
            as: BlocklistTransactionFixtureFile.self
        )
        XCTAssertEqual(fixture.baselineSource, "swift")
        XCTAssertFalse(fixture.vectors.isEmpty)

        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("agent-abi-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        for vector in fixture.vectors {
            switch vector.meta.op {
            case "blocklist_admitted_session":
                let state1 = try parseLifecycleState(XCTUnwrap(vector.meta.state1, vector.name))
                let gen1 = try XCTUnwrap(vector.meta.gen1, vector.name)
                let state2 = try parseLifecycleState(XCTUnwrap(vector.meta.state2, vector.name))
                let gen2 = try XCTUnwrap(vector.meta.gen2, vector.name)

                let resolver = TwoReadBlocklistResolver(
                    states: [state1, state2],
                    generations: [gen1, gen2]
                )
                let store = RecordingBlocklistStore(
                    stateFilePath: tempDir.appendingPathComponent("state.json").path,
                    current: BlocklistSettings(enabled: false, categories: [], dbBasePath: tempDir.path)
                )
                let manager = BlocklistManager(
                    resolver: resolver,
                    store: store,
                    blocklistsDir: tempDir.path,
                    networkReadyGate: NetworkReadyWorkGate {}
                )
                let dummy = BlocklistSettings(enabled: false, categories: [], dbBasePath: tempDir.path)
                _ = manager.rollback(from: dummy, to: dummy, expectedSession: nil)

                XCTAssertEqual(store.lastAdmittedSession, vector.baseline.admittedSession, vector.name)

            case "blocklist_changed_categories":
                let oldEnabled = try XCTUnwrap(vector.meta.oldEnabled, vector.name)
                let newEnabled = try XCTUnwrap(vector.meta.newEnabled, vector.name)
                let oldLevels = try XCTUnwrap(vector.meta.oldLevels, vector.name)
                let newLevels = try XCTUnwrap(vector.meta.newLevels, vector.name)

                let oldSettings = Self.makeBlocklistSettings(
                    enabled: oldEnabled,
                    levelsByIdentifier: oldLevels,
                    dbBasePath: tempDir.path
                )
                let newSettings = Self.makeBlocklistSettings(
                    enabled: newEnabled,
                    levelsByIdentifier: newLevels,
                    dbBasePath: tempDir.path
                )

                let changed = BlocklistCategory.allCases.compactMap { category -> String? in
                    oldSettings.level(for: category) != newSettings.level(for: category) ? category.identifier : nil
                }
                XCTAssertEqual(changed, vector.baseline.changedCategories, vector.name)

                // Also drive real BlocklistManager.updateSettings against a running resolver
                // to verify the refresh branch matches needs_refresh_when_running.
                let resolver = RunningRefreshCountingBlocklistResolver()
                let store = RecordingBlocklistStore(
                    stateFilePath: tempDir.appendingPathComponent("state.json").path,
                    current: oldSettings,
                    acceptMutate: true
                )
                let manager = BlocklistManager(
                    resolver: resolver,
                    store: store,
                    blocklistsDir: tempDir.path,
                    networkReadyGate: NetworkReadyWorkGate {}
                )
                let done = expectation(description: "updateSettings \(vector.name)")
                manager.updateSettings(newSettings, reloadAfterUpdate: false) { success in
                    XCTAssertTrue(success, vector.name)
                    done.fulfill()
                }
                wait(for: [done], timeout: 2.0)
                XCTAssertEqual(
                    resolver.refreshCount > 0,
                    vector.baseline.needsRefreshWhenRunning,
                    vector.name
                )

            case "blocklist_same_configuration_ignoring_last_updated":
                let lhs = BlocklistSettings(
                    enabled: try XCTUnwrap(vector.meta.lhsEnabled, vector.name),
                    categories: try XCTUnwrap(vector.meta.lhsCategories, vector.name).map(\.asCategoryConfig),
                    dbBasePath: try XCTUnwrap(vector.meta.lhsDbBasePath, vector.name),
                    lastUpdated: vector.meta.lhsLastUpdatedRefSecs.map { Date(timeIntervalSinceReferenceDate: $0) }
                )
                let rhs = BlocklistSettings(
                    enabled: try XCTUnwrap(vector.meta.rhsEnabled, vector.name),
                    categories: try XCTUnwrap(vector.meta.rhsCategories, vector.name).map(\.asCategoryConfig),
                    dbBasePath: try XCTUnwrap(vector.meta.rhsDbBasePath, vector.name),
                    lastUpdated: vector.meta.rhsLastUpdatedRefSecs.map { Date(timeIntervalSinceReferenceDate: $0) }
                )

                // Drive real fileprivate BlocklistSettings.hasSameConfiguration(as:)
                // through BlocklistManager.rollback(from: rhs, to: dummy, expectedSession: 1).
                let resolver = RunningRefreshCountingBlocklistResolver()
                let store = RecordingBlocklistStore(
                    stateFilePath: tempDir.appendingPathComponent("state.json").path,
                    current: lhs,
                    acceptMutate: false
                )
                let manager = BlocklistManager(
                    resolver: resolver,
                    store: store,
                    blocklistsDir: tempDir.path,
                    networkReadyGate: NetworkReadyWorkGate {}
                )
                let previous = BlocklistSettings(enabled: false, categories: [], dbBasePath: tempDir.path)
                _ = manager.rollback(from: rhs, to: previous, expectedSession: 1)

                XCTAssertEqual(store.lastTransformAccepted, vector.baseline.sameConfiguration, vector.name)

            default:
                XCTFail("Unknown blocklist transaction op \(vector.meta.op) in \(vector.name)")
            }
        }
    }

    // MARK: - agent-runtime-state-snapshot.json

    func testAgentRuntimeStateSnapshotFixture() throws {
        // Pin that `captive_status_wire_string` in Rust carries the exact
        // wire formatting for status and mode strings, and `MacDNSAgent`
        // delegates `getCaptivePortalStatus` to `engine_get_captive_status`.
        let policiesSource = try String(
            contentsOf: Self.repoRootURL().appendingPathComponent("rust-resolver/crates/macdns-agent/src/policies.rs"),
            encoding: .utf8
        )
        XCTAssertTrue(policiesSource.contains(#"CaptivePortalStatus::DnsIntercepted => "dnsIntercepted""#))
        XCTAssertTrue(policiesSource.contains(#"CaptivePortalCompatibilityMode::ApprovedFullBypass => "bypass""#))
        XCTAssertTrue(policiesSource.contains(#"CaptivePortalCompatibilityMode::ScopedForwarding => "forwarding""#))
        XCTAssertTrue(policiesSource.contains(#"CaptivePortalCompatibilityMode::None => "normal""#))
        XCTAssertTrue(policiesSource.contains(#"format!("{status_str}|{mode_str}")"#))
        let agentSource = try String(
            contentsOf: Self.repoRootURL().appendingPathComponent("Sources/MacDNSAgent/MacDNSAgent.swift"),
            encoding: .utf8
        )
        XCTAssertTrue(agentSource.contains(#""op": "engine_get_captive_status""#))

        let fixture = try Self.loadFixture(
            "agent-runtime-state-snapshot.json",
            as: RuntimeStateSnapshotFixtureFile.self
        )
        XCTAssertEqual(fixture.baselineSource, "swift")
        XCTAssertFalse(fixture.vectors.isEmpty)

        let sortedEncoder = JSONEncoder()
        sortedEncoder.outputFormatting = [.sortedKeys]

        for vector in fixture.vectors {
            switch vector.meta.op {
            case "runtime_state_snapshot_wire_roundtrip":
                let stats = vector.meta.resolverStats.map {
                    ResolverStatsSnapshot(
                        queriesTotal: $0.queriesTotal,
                        cacheHits: $0.cacheHits,
                        cacheMisses: $0.cacheMisses,
                        blocked: $0.blocked,
                        servfail: $0.servfail,
                        prefetchRefills: $0.prefetchRefills,
                        staleServed: $0.staleServed,
                        rebindingFiltered: $0.rebindingFiltered,
                        belowNXDomainHits: $0.belowNxdomainHits,
                        udpOverloadDrops: $0.udpOverloadDrops,
                        tcpOverloadDrops: $0.tcpOverloadDrops
                    )
                }
                let snapshot = AgentRuntimeStateSnapshot(
                    servicesRunning: try XCTUnwrap(vector.meta.servicesRunning, vector.name),
                    captivePortalDetected: try XCTUnwrap(vector.meta.captivePortalDetected, vector.name),
                    forwarding: try XCTUnwrap(vector.meta.forwarding, vector.name),
                    lifecycleGeneration: try XCTUnwrap(vector.meta.lifecycleGeneration, vector.name),
                    transitionInProgress: try XCTUnwrap(vector.meta.transitionInProgress, vector.name),
                    proxyInterceptionState: vector.meta.proxyInterceptionState,
                    proxyInterceptionReason: vector.meta.proxyInterceptionReason,
                    proxyProviderVersion: vector.meta.proxyProviderVersion,
                    proxyControlUnreachable: vector.meta.proxyControlUnreachable,
                    resolverStats: stats
                )

                let encodedData = try sortedEncoder.encode(snapshot)
                let encodedString = try XCTUnwrap(String(data: encodedData, encoding: .utf8), vector.name)
                let expectedWire = try XCTUnwrap(vector.baseline.wireJson, vector.name)
                XCTAssertEqual(encodedString, expectedWire, vector.name)

                let decoded = try JSONCoding.decoder.decode(
                    AgentRuntimeStateSnapshot.self,
                    from: Data(expectedWire.utf8)
                )
                XCTAssertEqual(decoded, snapshot, vector.name)

                let roundTripped = try JSONCoding.decoder.decode(
                    AgentRuntimeStateSnapshot.self,
                    from: JSONCoding.encoder.encode(snapshot)
                )
                XCTAssertEqual(roundTripped, snapshot, vector.name)

            case "captive_status_wire_string":
                let status = try parsePortalStatus(XCTUnwrap(vector.meta.detectorStatus, vector.name))
                let fullBypass = try XCTUnwrap(vector.meta.fullBypassActive, vector.name)
                let forwarding = try XCTUnwrap(vector.meta.forwarding, vector.name)

                let statusString: String
                switch status {
                case .normal: statusString = "normal"
                case .captive: statusString = "captive"
                case .dnsIntercepted: statusString = "dnsIntercepted"
                case .unknown: statusString = "unknown"
                }

                let modeString: String
                switch CaptivePortalCompatibilityMode.from(
                    fullBypassActive: fullBypass,
                    forwarding: forwarding
                ) {
                case .approvedFullBypass: modeString = "bypass"
                case .scopedForwarding: modeString = "forwarding"
                case .none: modeString = "normal"
                }

                XCTAssertEqual("\(statusString)|\(modeString)", vector.baseline.wireString, vector.name)

            default:
                XCTFail("Unknown runtime state snapshot op \(vector.meta.op) in \(vector.name)")
            }
        }
    }

    // MARK: - Helpers

    private static func jsonContainerDepth(_ value: Any) -> Int {
        if let dict = value as? [String: Any] {
            return 1 + (dict.values.map(jsonContainerDepth).max() ?? 0)
        }
        if let array = value as? [Any] {
            return 1 + (array.map(jsonContainerDepth).max() ?? 0)
        }
        return 0
    }

    private static func parseAppcastVersionSwiftBaseline(
        from data: Data,
        shortPattern: String,
        versionPattern: String
    ) -> String? {
        guard let xmlString = String(data: data, encoding: .utf8) else { return nil }

        if let regex = try? NSRegularExpression(pattern: shortPattern),
            let match = regex.firstMatch(in: xmlString, range: NSRange(xmlString.startIndex..., in: xmlString)),
            let versionRange = Range(match.range(at: 1), in: xmlString)
        {
            return String(xmlString[versionRange])
        }

        if let regex = try? NSRegularExpression(pattern: versionPattern),
            let match = regex.firstMatch(in: xmlString, range: NSRange(xmlString.startIndex..., in: xmlString)),
            let versionRange = Range(match.range(at: 1), in: xmlString)
        {
            return String(xmlString[versionRange])
        }

        return nil
    }

    private static func makeBlocklistSettings(
        enabled: Bool,
        levelsByIdentifier: [String: String],
        dbBasePath: String
    ) -> BlocklistSettings {
        let categories = levelsByIdentifier.sorted(by: { $0.key < $1.key }).map { identifier, level in
            CategoryConfig(name: identifier, identifier: identifier, level: level)
        }
        return BlocklistSettings(enabled: enabled, categories: categories, dbBasePath: dbBasePath)
    }

    private func encodeLicenseStatusChangeAction(_ action: LicenseStatusChangeAction) -> String {
        switch action {
        case .restoreServices: return "restore_services"
        case .stopServices: return "stop_services"
        case .none: return "none"
        }
    }

    private func encodeProxyReadinessAction(_ action: ProxyReadinessAction) -> String {
        switch action {
        case .notifyProxyEnable: return "notify_proxy_enable"
        case .notifyProxyDisable: return "notify_proxy_disable"
        case .setBypassRequested(false): return "set_bypass_requested_false"
        case .setBypassRequested(true): return "set_bypass_requested_true"
        case .wakeBypassProbe: return "wake_bypass_probe"
        }
    }

    private func encodeRollbackOutcome(_ outcome: IncompleteRollbackRecoveryPolicy.Outcome) -> String {
        switch outcome {
        case .restored: return "restored"
        case .stopped: return "stopped"
        case .forcedStop: return "forced_stop"
        case .bypassed: return "bypassed"
        }
    }

    private func parseLifecycleState(_ raw: String) throws -> ResolverLifecycleState {
        switch raw {
        case "stopped": return .stopped
        case "serving": return .serving
        case "draining": return .draining
        case "unknown": return .unknown
        default: throw AgentFixtureDecodeError("unknown lifecycle state: \(raw)")
        }
    }

    private func parsePortalStatus(_ raw: String) throws -> CaptivePortalStatus {
        switch raw {
        case "normal": return .normal
        case "captive": return .captive
        case "dns_intercepted": return .dnsIntercepted
        case "unknown": return .unknown
        default: throw AgentFixtureDecodeError("unknown detector_status: \(raw)")
        }
    }
}

// MARK: - Blocklist Test Doubles

private final class TwoReadBlocklistResolver: BlocklistResolverBackend {
    private let states: [ResolverLifecycleState]
    private let generations: [UInt64]
    private var stateIndex = 0
    private var generationIndex = 0

    init(states: [ResolverLifecycleState], generations: [UInt64]) {
        self.states = states
        self.generations = generations
    }

    func isRunning() -> Bool { true }

    func lifecycleState() -> ResolverLifecycleState {
        let value = states[min(stateIndex, states.count - 1)]
        stateIndex += 1
        return value
    }

    func currentSessionGeneration() -> UInt64 {
        let value = generations[min(generationIndex, generations.count - 1)]
        generationIndex += 1
        return value
    }

    func configureBlocklist(
        stateFile _: String,
        blocklistsDir _: String?,
        expectedSession _: UInt64
    ) -> ResolverModule.SessionBlocklistApplyResult {
        .applied
    }

    func reloadBlocklist(
        stateFile _: String?,
        blocklistsDir _: String?,
        expectedSession _: UInt64
    ) -> ResolverModule.SessionBlocklistApplyResult {
        .applied
    }

    func forceBlocklistUpdateResult(expectedSession _: UInt64) -> ResolverModule.SessionBlocklistUpdateResult {
        .unchanged
    }

    func coreAdmissionSession(_ session: UInt64) -> UInt64? { session }
}

private final class RunningRefreshCountingBlocklistResolver: BlocklistResolverBackend, @unchecked Sendable {
    private let lock = NSLock()
    private var _refreshCount = 0

    var refreshCount: Int {
        lock.withLock { _refreshCount }
    }

    func isRunning() -> Bool { true }
    func lifecycleState() -> ResolverLifecycleState { .serving }
    func currentSessionGeneration() -> UInt64 { 1 }

    func configureBlocklist(
        stateFile _: String,
        blocklistsDir _: String?,
        expectedSession _: UInt64
    ) -> ResolverModule.SessionBlocklistApplyResult {
        .applied
    }

    func reloadBlocklist(
        stateFile _: String?,
        blocklistsDir _: String?,
        expectedSession _: UInt64
    ) -> ResolverModule.SessionBlocklistApplyResult {
        .applied
    }

    func forceBlocklistUpdateResult(expectedSession _: UInt64) -> ResolverModule.SessionBlocklistUpdateResult {
        lock.withLock { _refreshCount += 1 }
        return .changed
    }

    func coreAdmissionSession(_ session: UInt64) -> UInt64? { session }
}

private final class RecordingBlocklistStore: BlocklistSettingsStore {
    let stateFilePath: String
    private var current: BlocklistSettings
    private let acceptMutate: Bool
    private(set) var lastAdmittedSession: UInt64?
    private(set) var lastTransformAccepted: Bool?

    init(stateFilePath: String, current: BlocklistSettings, acceptMutate: Bool = false) {
        self.stateFilePath = stateFilePath
        self.current = current
        self.acceptMutate = acceptMutate
    }

    func settings() -> BlocklistSettings { current }

    func mutate(
        expectedSession: UInt64?,
        lastUpdatedPolicy _: StateFileStore.BlocklistLastUpdatedPolicy,
        _ transform: (BlocklistSettings) -> BlocklistSettings?
    ) -> BlocklistSettingsMutation {
        lastAdmittedSession = expectedSession
        let updated = transform(current)
        lastTransformAccepted = updated != nil
        guard acceptMutate, let updated else { return .notWritten }
        let previous = current
        current = updated
        return .replaced(previous)
    }
}

// MARK: - Fixture Models

private struct AgentFixtureDecodeError: Error, CustomStringConvertible {
    let description: String
    init(_ description: String) { self.description = description }
}

private struct LifecyclePoliciesFixtureFile: Decodable {
    let baselineSource: String
    let vectors: [LifecyclePoliciesVector]

    enum CodingKeys: String, CodingKey {
        case baselineSource = "baseline_source"
        case vectors
    }
}

private struct LifecyclePoliciesVector: Decodable {
    let name: String
    let meta: LifecyclePoliciesMeta
    let baseline: LifecyclePoliciesBaseline
}

private struct LifecyclePoliciesMeta: Decodable {
    let op: String
    let resolverRunning: Bool?
    let acceptingCallbacks: Bool?
    let lifecycleGeneration: UInt64?
    let stopGeneration: UInt64?
    let expectedLifecycleGeneration: UInt64?
    let expectedStopGeneration: UInt64?
    let isEnabledAfterLicenseCheck: Bool?
    let currentLifecycleGeneration: UInt64?
    let currentStopGeneration: UInt64?
    let capturedLifecycleGeneration: UInt64?
    let capturedStopGeneration: UInt64?
    let transitionInProgress: Bool?
    let allowed: Bool?
    let isRestoringServices: Bool?
    let event: String?
    let keepProxyBypass: Bool?
    let fullyRestored: Bool?
    let stopSucceeds: Bool?
    let forcedStopSucceeds: Bool?
    let inFlightRounds: Int?
    let waitResults: [Bool]?
    let resolverStoppedAfter: Bool?
    let isCurrentResults: [Bool]?
    let forwardingActive: Bool?
    let isConnected: Bool?

    enum CodingKeys: String, CodingKey {
        case op
        case resolverRunning = "resolver_running"
        case acceptingCallbacks = "accepting_callbacks"
        case lifecycleGeneration = "lifecycle_generation"
        case stopGeneration = "stop_generation"
        case expectedLifecycleGeneration = "expected_lifecycle_generation"
        case expectedStopGeneration = "expected_stop_generation"
        case isEnabledAfterLicenseCheck = "is_enabled_after_license_check"
        case currentLifecycleGeneration = "current_lifecycle_generation"
        case currentStopGeneration = "current_stop_generation"
        case capturedLifecycleGeneration = "captured_lifecycle_generation"
        case capturedStopGeneration = "captured_stop_generation"
        case transitionInProgress = "transition_in_progress"
        case allowed
        case isRestoringServices = "is_restoring_services"
        case event
        case keepProxyBypass = "keep_proxy_bypass"
        case fullyRestored = "fully_restored"
        case stopSucceeds = "stop_succeeds"
        case forcedStopSucceeds = "forced_stop_succeeds"
        case inFlightRounds = "in_flight_rounds"
        case waitResults = "wait_results"
        case resolverStoppedAfter = "resolver_stopped_after"
        case isCurrentResults = "is_current_results"
        case forwardingActive = "forwarding_active"
        case isConnected = "is_connected"
    }
}

private struct LifecyclePoliciesBaseline: Decodable {
    let shouldReconcile: Bool?
    let matches: Bool?
    let canRestore: Bool?
    let action: String?
    let actions: [String]?
    let outcome: String?
    let steps: [String]?
    let stopped: Bool?
    let enqueueCalls: Int?
    let waitCalls: Int?
    let isCurrentCalls: Int?

    enum CodingKeys: String, CodingKey {
        case shouldReconcile = "should_reconcile"
        case matches
        case canRestore = "can_restore"
        case action
        case actions
        case outcome
        case steps
        case stopped
        case enqueueCalls = "enqueue_calls"
        case waitCalls = "wait_calls"
        case isCurrentCalls = "is_current_calls"
    }
}

private struct UpdateCheckerFixtureFile: Decodable {
    let baselineSource: String
    let vectors: [UpdateCheckerVector]

    enum CodingKeys: String, CodingKey {
        case baselineSource = "baseline_source"
        case vectors
    }
}

private struct UpdateCheckerVector: Decodable {
    let name: String
    let meta: UpdateCheckerMeta
    let baseline: UpdateCheckerBaseline
}

private struct UpdateCheckerMeta: Decodable {
    let op: String
    let currentVersion: String?
    let latestVersion: String?
    let xmlB64: String?

    enum CodingKeys: String, CodingKey {
        case op
        case currentVersion = "current_version"
        case latestVersion = "latest_version"
        case xmlB64 = "xml_b64"
    }
}

private struct UpdateCheckerBaseline: Decodable {
    let isUpdateAvailable: Bool?
    let version: String?
    let initialRetryDelaysSecs: [TimeInterval]?
    let checkIntervalSecs: TimeInterval?

    enum CodingKeys: String, CodingKey {
        case isUpdateAvailable = "is_update_available"
        case version
        case initialRetryDelaysSecs = "initial_retry_delays_secs"
        case checkIntervalSecs = "check_interval_secs"
    }
}

private struct BlocklistTransactionFixtureFile: Decodable {
    let baselineSource: String
    let vectors: [BlocklistTransactionVector]

    enum CodingKeys: String, CodingKey {
        case baselineSource = "baseline_source"
        case vectors
    }
}

private struct BlocklistTransactionVector: Decodable {
    let name: String
    let meta: BlocklistTransactionMeta
    let baseline: BlocklistTransactionBaseline
}

private struct FixtureCategoryConfig: Decodable {
    let name: String
    let identifier: String
    let level: String
    let action: String
    let enabled: Bool

    var asCategoryConfig: CategoryConfig {
        CategoryConfig(name: name, identifier: identifier, level: level, action: action, enabled: enabled)
    }
}

private struct BlocklistTransactionMeta: Decodable {
    let op: String
    let state1: String?
    let gen1: UInt64?
    let state2: String?
    let gen2: UInt64?
    let oldEnabled: Bool?
    let newEnabled: Bool?
    let oldLevels: [String: String]?
    let newLevels: [String: String]?
    let lhsEnabled: Bool?
    let lhsDbBasePath: String?
    let lhsLastUpdatedRefSecs: Double?
    let lhsCategories: [FixtureCategoryConfig]?
    let rhsEnabled: Bool?
    let rhsDbBasePath: String?
    let rhsLastUpdatedRefSecs: Double?
    let rhsCategories: [FixtureCategoryConfig]?

    enum CodingKeys: String, CodingKey {
        case op
        case state1
        case gen1
        case state2
        case gen2
        case oldEnabled = "old_enabled"
        case newEnabled = "new_enabled"
        case oldLevels = "old_levels"
        case newLevels = "new_levels"
        case lhsEnabled = "lhs_enabled"
        case lhsDbBasePath = "lhs_db_base_path"
        case lhsLastUpdatedRefSecs = "lhs_last_updated_ref_secs"
        case lhsCategories = "lhs_categories"
        case rhsEnabled = "rhs_enabled"
        case rhsDbBasePath = "rhs_db_base_path"
        case rhsLastUpdatedRefSecs = "rhs_last_updated_ref_secs"
        case rhsCategories = "rhs_categories"
    }
}

private struct BlocklistTransactionBaseline: Decodable {
    let admittedSession: UInt64?
    let changedCategories: [String]?
    let needsRefreshWhenRunning: Bool?
    let sameConfiguration: Bool?

    enum CodingKeys: String, CodingKey {
        case admittedSession = "admitted_session"
        case changedCategories = "changed_categories"
        case needsRefreshWhenRunning = "needs_refresh_when_running"
        case sameConfiguration = "same_configuration"
    }
}

private struct RuntimeStateSnapshotFixtureFile: Decodable {
    let baselineSource: String
    let vectors: [RuntimeStateSnapshotVector]

    enum CodingKeys: String, CodingKey {
        case baselineSource = "baseline_source"
        case vectors
    }
}

private struct RuntimeStateSnapshotVector: Decodable {
    let name: String
    let meta: RuntimeStateSnapshotMeta
    let baseline: RuntimeStateSnapshotBaseline
}

private struct FixtureResolverStats: Decodable {
    let queriesTotal: UInt64
    let cacheHits: UInt64
    let cacheMisses: UInt64
    let blocked: UInt64
    let servfail: UInt64
    let prefetchRefills: UInt64
    let staleServed: UInt64
    let rebindingFiltered: UInt64
    let belowNxdomainHits: UInt64
    let udpOverloadDrops: UInt64
    let tcpOverloadDrops: UInt64

    enum CodingKeys: String, CodingKey {
        case queriesTotal = "queries_total"
        case cacheHits = "cache_hits"
        case cacheMisses = "cache_misses"
        case blocked
        case servfail
        case prefetchRefills = "prefetch_refills"
        case staleServed = "stale_served"
        case rebindingFiltered = "rebinding_filtered"
        case belowNxdomainHits = "below_nxdomain_hits"
        case udpOverloadDrops = "udp_overload_drops"
        case tcpOverloadDrops = "tcp_overload_drops"
    }
}

private struct RuntimeStateSnapshotMeta: Decodable {
    let op: String
    let servicesRunning: Bool?
    let captivePortalDetected: Bool?
    let forwarding: Bool?
    let lifecycleGeneration: UInt64?
    let transitionInProgress: Bool?
    let proxyInterceptionState: String?
    let proxyInterceptionReason: String?
    let proxyProviderVersion: String?
    let proxyControlUnreachable: Bool?
    let resolverStats: FixtureResolverStats?
    let detectorStatus: String?
    let fullBypassActive: Bool?

    enum CodingKeys: String, CodingKey {
        case op
        case servicesRunning = "services_running"
        case captivePortalDetected = "captive_portal_detected"
        case forwarding
        case lifecycleGeneration = "lifecycle_generation"
        case transitionInProgress = "transition_in_progress"
        case proxyInterceptionState = "proxy_interception_state"
        case proxyInterceptionReason = "proxy_interception_reason"
        case proxyProviderVersion = "proxy_provider_version"
        case proxyControlUnreachable = "proxy_control_unreachable"
        case resolverStats = "resolver_stats"
        case detectorStatus = "detector_status"
        case fullBypassActive = "full_bypass_active"
    }
}

private struct RuntimeStateSnapshotBaseline: Decodable {
    let wireJson: String?
    let wireString: String?

    enum CodingKeys: String, CodingKey {
        case wireJson = "wire_json"
        case wireString = "wire_string"
    }
}
