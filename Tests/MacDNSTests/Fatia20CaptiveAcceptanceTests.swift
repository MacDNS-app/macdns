// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared
import XCTest

@testable import MacDNSAgent

/// End-to-end functional acceptance tests for Slice 2.0 (Captive Portal and
/// Forwarding transitions).
///
/// Exercises the real `MacDNSAgent` and `ResolverModule` inside an isolated
/// `AgentTestEnvironment` with loopback DoH/blocklist servers and deterministic
/// controllable detector/network stubs. Designed to run unmodified before and
/// after Slices 2A/2B migrate captive-portal and forwarding logic into Rust.
final class Fatia20CaptiveAcceptanceTests: XCTestCase {

    // MARK: - 1. Healthy network confirms .healthy and releases NetworkReadyWorkGate

    func testHealthyNetworkConfirmsAndReleasesNetworkReadyGate() throws {
        _ = try requireDebugDylibPath()
        let tempDir = try makeHermeticTempDir()
        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()

        let monitor = ControllableNetworkAndWakeMonitor(
            isConnected: true,
            networkIdentity: "wifi-home",
            dhcpDNSServers: ["192.0.2.53"]
        )
        let detector = ControllableCaptivePortalDetector()
        let notifier = RecordingAgentReadinessNotifier()
        let readyGate = IsolatedNetworkReadyGate(initiallyOpen: false)
        let readyReasons = LockedArray<String>()
        let networkReadyExp = expectation(description: "onNetworkReady fired on healthy outcome")

        let env = AgentTestEnvironment.isolated(
            stateRoot: tempDir,
            resolverPort: port,
            captivePortalDetector: detector,
            networkReadyGate: readyGate.workGate,
            onNetworkReady: { reason in
                readyReasons.append(reason)
                await readyGate.open()
                networkReadyExp.fulfill()
            },
            readinessNotifier: notifier,
            networkAndWakeMonitor: monitor
        )
        let agent = MacDNSAgent(environment: env)
        defer {
            forceStopTeardown(agent: agent, dohServer: dohServer, blocklistServer: blocklistServer)
        }

        startAgent(agent)
        XCTAssertTrue(
            waitForCondition { detector.recheckHistory.contains(where: { $0.trigger == .serviceStart }) },
            "starting on a connected network must trigger a .serviceStart captive recheck"
        )
        notifier.reset()

        let generation = monitor.lastNetworkLifecycleGeneration
        XCTAssertGreaterThan(generation, 0)

        detector.deliverOutcome(from: nil, to: .healthy, lifecycleGeneration: generation)
        wait(for: [networkReadyExp], timeout: 5)

        XCTAssertEqual(readyReasons.values, ["direct-doh-healthy"])

        // Confirm NetworkReadyWorkGate is now open and unblocks deferred work.
        let gateWorkExp = expectation(description: "NetworkReadyWorkGate runs work once open")
        Task {
            let ran = await readyGate.workGate.run { true }
            XCTAssertTrue(ran)
            gateWorkExp.fulfill()
        }
        wait(for: [gateWorkExp], timeout: 5)

        let state = try readRuntimeState(agent)
        XCTAssertTrue(state.servicesRunning)
        XCTAssertFalse(state.captivePortalDetected)
        XCTAssertFalse(state.forwarding)
        XCTAssertEqual(readCaptiveStatus(agent), "normal|normal")
        XCTAssertFalse(
            notifier.postedNames.contains(DarwinNotifications.bypassEnable as String),
            "healthy confirmation must never request proxy bypass"
        )
        XCTAssertFalse(
            notifier.postedNames.contains(DarwinNotifications.captivePortalDetected as String)
        )

        // Real UDP query still resolves via the controlled loopback DoH upstream.
        let reply = try XCTUnwrap(
            LoopbackDNSQueryClient.sendUDPAQuery(
                domain: "healthy-check.private.macdns-test.com",
                port: port
            )
        )
        XCTAssertEqual(reply[3] & 0x0F, 0)
        XCTAssertEqual(LoopbackDNSQueryClient.parseARecords(from: reply), [[93, 184, 216, 34]])

        stopAgent(agent)
    }

    // MARK: - 2. Suspected captive portal without approval enters constrained compatibility

    func testSuspectedCaptivePortalWithoutApprovalEntersScopedForwardingOnly() throws {
        _ = try requireDebugDylibPath()
        let tempDir = try makeHermeticTempDir()
        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()

        let monitor = ControllableNetworkAndWakeMonitor(
            isConnected: true,
            networkIdentity: "wifi-hotel",
            dhcpDNSServers: ["192.0.2.53"]
        )
        let detector = ControllableCaptivePortalDetector()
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
            "suspected captive portal without user approval must enable scoped forwarding"
        )

        let state = try readRuntimeState(agent)
        XCTAssertTrue(state.servicesRunning)
        XCTAssertTrue(state.forwarding)
        XCTAssertFalse(state.captivePortalDetected, "full bypass must remain off without user approval")
        XCTAssertEqual(readCaptiveStatus(agent), "captive|forwarding")
        XCTAssertFalse(
            notifier.postedNames.contains(DarwinNotifications.bypassEnable as String),
            "unapproved captive suspicion must never post bypassEnable"
        )
        XCTAssertFalse(
            notifier.postedNames.contains(DarwinNotifications.captivePortalDetected as String),
            "unapproved captive suspicion must never announce full bypass activation"
        )

        stopAgent(agent)
    }

    // MARK: - 3. User-approved 900s full bypass binds to network and revokes on network change

    func testApprovedCaptiveBypassActivatesAndRevokesOnNetworkChange() throws {
        _ = try requireDebugDylibPath()
        let tempDir = try makeHermeticTempDir()
        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()

        let monitor = ControllableNetworkAndWakeMonitor(
            isConnected: true,
            networkIdentity: "wifi-airport",
            dhcpDNSServers: ["192.0.2.53"]
        )
        let detector = ControllableCaptivePortalDetector()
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

        // Enter constrained compatibility first.
        detector.deliverOutcome(from: nil, to: .captive, lifecycleGeneration: generation)
        XCTAssertTrue(
            waitForCondition {
                guard let state = try? self.readRuntimeState(agent) else { return false }
                return state.forwarding && !state.captivePortalDetected
            }
        )

        // Grant the 900s network-bound full bypass approval.
        notifier.reset()
        XCTAssertEqual(CaptivePortalFullBypassApproval.window, 900)
        XCTAssertTrue(approveBypass(agent), "approval must succeed when current network has an identity")

        XCTAssertTrue(
            waitForCondition { (try? self.readRuntimeState(agent).captivePortalDetected) == true },
            "granted approval must activate full bypass while portal is suspected"
        )

        let bypassedState = try readRuntimeState(agent)
        XCTAssertTrue(bypassedState.servicesRunning)
        XCTAssertTrue(bypassedState.captivePortalDetected)
        XCTAssertEqual(readCaptiveStatus(agent), "captive|bypass")
        XCTAssertTrue(notifier.postedNames.contains(DarwinNotifications.bypassEnable as String))
        XCTAssertTrue(notifier.postedNames.contains(DarwinNotifications.captivePortalDetected as String))

        // Move to a different network identity: approval must be revoked and protection restored.
        monitor.setNetworkIdentity("wifi-office")
        monitor.setDHCPDNSServers(["198.51.100.53"])
        notifier.reset()
        monitor.deliverNetworkConfigurationChanged(isConnected: true, generation: generation)

        XCTAssertTrue(
            waitForCondition {
                guard let state = try? self.readRuntimeState(agent) else { return false }
                return !state.captivePortalDetected && !state.forwarding
            },
            "network identity change must revoke full bypass and restore DNS protection"
        )

        let restoredState = try readRuntimeState(agent)
        XCTAssertTrue(restoredState.servicesRunning)
        XCTAssertFalse(restoredState.captivePortalDetected)
        XCTAssertFalse(restoredState.forwarding)
        XCTAssertTrue(notifier.postedNames.contains(DarwinNotifications.bypassDisable as String))
        XCTAssertTrue(notifier.postedNames.contains(DarwinNotifications.captivePortalResolved as String))
        XCTAssertTrue(
            detector.recheckHistory.contains(where: { $0.trigger == .networkConfiguration }),
            "network configuration change must schedule a .networkConfiguration recheck"
        )

        stopAgent(agent)
    }

    func testCaptiveBypassApprovalRefusesNilNetworkIdentityAndDoesNotBypassNormalNetwork() throws {
        _ = try requireDebugDylibPath()
        let tempDir = try makeHermeticTempDir()
        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()

        let monitor = ControllableNetworkAndWakeMonitor(
            isConnected: true,
            networkIdentity: nil,
            dhcpDNSServers: ["192.0.2.53"]
        )
        let detector = ControllableCaptivePortalDetector()
        let notifier = RecordingAgentReadinessNotifier()
        let profileCalls = LockedCounter()
        let healthyExp = expectation(description: "healthy network confirmed")

        let env = AgentTestEnvironment.isolated(
            stateRoot: tempDir,
            resolverPort: port,
            captivePortalDetector: detector,
            onNetworkReady: { _ in healthyExp.fulfill() },
            networkProfileProvider: {
                profileCalls.increment()
                return .disconnected
            },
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

        // Nil network identity must refuse the grant outright.
        XCTAssertFalse(
            approveBypass(agent),
            "approveCaptivePortalBypass must return false when current network identity is nil"
        )
        XCTAssertFalse(try readRuntimeState(agent).captivePortalDetected)

        // Confirm healthy (.normal) network, then assign an identity and grant approval.
        monitor.setNetworkIdentity("wifi-normal")
        detector.deliverOutcome(from: nil, to: .healthy, lifecycleGeneration: generation)
        wait(for: [healthyExp], timeout: 5)
        notifier.reset()

        XCTAssertTrue(
            approveBypass(agent),
            "granting approval on an identified network succeeds even when no portal is suspected"
        )

        // Synchronize captivePortalQueue via a wake barrier to ensure any queued work has settled.
        synchronizeCaptiveQueue(monitor: monitor, generation: generation, profileCalls: profileCalls)

        let state = try readRuntimeState(agent)
        XCTAssertTrue(state.servicesRunning)
        XCTAssertFalse(state.captivePortalDetected, "grant on .normal network must not switch protection off")
        XCTAssertFalse(state.forwarding)
        XCTAssertEqual(readCaptiveStatus(agent), "normal|normal")
        XCTAssertFalse(notifier.postedNames.contains(DarwinNotifications.bypassEnable as String))
        XCTAssertFalse(notifier.postedNames.contains(DarwinNotifications.captivePortalDetected as String))

        stopAgent(agent)
    }

    // MARK: - 4. DoH blocked + DHCP DNS answering (compatibilityRequired portalCleared true/false)

    func testCompatibilityRequiredActivatesScopedForwardingAndRespectsPortalClearedDuringBypass() throws {
        _ = try requireDebugDylibPath()
        let tempDir = try makeHermeticTempDir()
        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()

        let monitor = ControllableNetworkAndWakeMonitor(
            isConnected: true,
            networkIdentity: "wifi-doh-blocked",
            dhcpDNSServers: ["192.0.2.53"]
        )
        let detector = ControllableCaptivePortalDetector()
        let notifier = RecordingAgentReadinessNotifier()
        let profileCalls = LockedCounter()

        let env = AgentTestEnvironment.isolated(
            stateRoot: tempDir,
            resolverPort: port,
            captivePortalDetector: detector,
            networkProfileProvider: {
                profileCalls.increment()
                return .disconnected
            },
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
        notifier.reset()

        // Part A: Without active bypass, compatibilityRequired activates scoped forwarding while bypass stays off.
        detector.deliverOutcome(
            from: nil,
            to: .compatibilityRequired(portalCleared: false),
            lifecycleGeneration: generation
        )
        XCTAssertTrue(
            waitForCondition { (try? self.readRuntimeState(agent).forwarding) == true },
            "compatibilityRequired must enable scoped forwarding"
        )
        let scopedState = try readRuntimeState(agent)
        XCTAssertTrue(scopedState.servicesRunning)
        XCTAssertTrue(scopedState.forwarding)
        XCTAssertFalse(scopedState.captivePortalDetected)
        XCTAssertEqual(readCaptiveStatus(agent), "dnsIntercepted|forwarding")
        XCTAssertFalse(notifier.postedNames.contains(DarwinNotifications.bypassEnable as String))

        // Part B: Activate approved bypass while portal/interception is suspected.
        XCTAssertTrue(approveBypass(agent))
        XCTAssertTrue(
            waitForCondition { (try? self.readRuntimeState(agent).captivePortalDetected) == true },
            "approved bypass must activate on dnsIntercepted network"
        )
        notifier.reset()

        // portalCleared: false preserves approved bypass.
        detector.deliverOutcome(
            from: .captive,
            to: .compatibilityRequired(portalCleared: false),
            lifecycleGeneration: generation
        )
        synchronizeCaptiveQueue(monitor: monitor, generation: generation, profileCalls: profileCalls)

        let preservedBypass = try readRuntimeState(agent)
        XCTAssertTrue(
            preservedBypass.captivePortalDetected,
            "compatibilityRequired(portalCleared: false) must preserve active approved bypass"
        )
        XCTAssertEqual(readCaptiveStatus(agent), "dnsIntercepted|bypass")
        XCTAssertFalse(
            notifier.postedNames.contains(DarwinNotifications.bypassDisable as String),
            "portalCleared: false must not disable bypass"
        )

        // portalCleared: true restores scoped forwarding from bypass.
        notifier.reset()
        detector.deliverOutcome(
            from: .compatibilityRequired(portalCleared: false),
            to: .compatibilityRequired(portalCleared: true),
            lifecycleGeneration: generation
        )
        XCTAssertTrue(
            waitForCondition {
                guard let state = try? self.readRuntimeState(agent) else { return false }
                return !state.captivePortalDetected && state.forwarding
            },
            "compatibilityRequired(portalCleared: true) must restore scoped forwarding from approved bypass"
        )

        let restoredScoped = try readRuntimeState(agent)
        XCTAssertTrue(restoredScoped.servicesRunning)
        XCTAssertFalse(restoredScoped.captivePortalDetected)
        XCTAssertTrue(restoredScoped.forwarding)
        XCTAssertEqual(readCaptiveStatus(agent), "dnsIntercepted|forwarding")
        XCTAssertTrue(notifier.postedNames.contains(DarwinNotifications.bypassDisable as String))
        XCTAssertTrue(notifier.postedNames.contains(DarwinNotifications.captivePortalResolved as String))

        stopAgent(agent)
    }

    // MARK: - 5. Direct DoH recovery from scoped forwarding (.compatibilityRequired -> .healthy)

    func testDirectDoHRecoveryFromScopedForwardingDisablesForwardingAndKeepsResolverRunning() throws {
        _ = try requireDebugDylibPath()
        let tempDir = try makeHermeticTempDir()
        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()

        let monitor = ControllableNetworkAndWakeMonitor(
            isConnected: true,
            networkIdentity: "wifi-recovery",
            dhcpDNSServers: ["192.0.2.53"]
        )
        let detector = ControllableCaptivePortalDetector()
        let readyExp = expectation(description: "onNetworkReady fired after direct DoH recovery")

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

        // Enter scoped forwarding.
        detector.deliverOutcome(
            from: nil,
            to: .compatibilityRequired(portalCleared: true),
            lifecycleGeneration: generation
        )
        XCTAssertTrue(
            waitForCondition { (try? self.readRuntimeState(agent).forwarding) == true }
        )

        // Recover to .healthy.
        detector.deliverOutcome(
            from: .compatibilityRequired(portalCleared: true),
            to: .healthy,
            lifecycleGeneration: generation
        )
        wait(for: [readyExp], timeout: 5)
        XCTAssertTrue(
            waitForCondition { (try? self.readRuntimeState(agent).forwarding) == false },
            "direct DoH recovery must disable scoped forwarding"
        )

        let state = try readRuntimeState(agent)
        XCTAssertTrue(state.servicesRunning)
        XCTAssertFalse(state.forwarding)
        XCTAssertFalse(state.captivePortalDetected)
        XCTAssertEqual(readCaptiveStatus(agent), "normal|normal")
        XCTAssertTrue(ResolverModule.shared.isRunning())
        XCTAssertEqual(
            ResolverModule.shared.currentSessionGeneration(),
            sessionBefore,
            "direct DoH recovery must disable forwarding in-place without restarting the resolver"
        )

        // Verify queries flow through the local DoH upstream again.
        let reply = try XCTUnwrap(
            LoopbackDNSQueryClient.sendUDPAQuery(
                domain: "recovery-check.private.macdns-test.com",
                port: port
            )
        )
        XCTAssertEqual(reply[3] & 0x0F, 0)
        XCTAssertEqual(LoopbackDNSQueryClient.parseARecords(from: reply), [[93, 184, 216, 34]])
        XCTAssertTrue(dohServer.queriedNames().contains("recovery-check.private.macdns-test.com"))

        stopAgent(agent)
    }

    // MARK: - 6. Stale generation / stop race guard

    func testStaleLifecycleGenerationCallbacksAfterStopAndRestartAreIgnored() throws {
        _ = try requireDebugDylibPath()
        let tempDir = try makeHermeticTempDir()
        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()

        let monitor = ControllableNetworkAndWakeMonitor(
            isConnected: true,
            networkIdentity: "wifi-stale-guard",
            dhcpDNSServers: ["192.0.2.53"]
        )
        let detector = ControllableCaptivePortalDetector()
        let notifier = RecordingAgentReadinessNotifier()
        let profileCalls = LockedCounter()

        let env = AgentTestEnvironment.isolated(
            stateRoot: tempDir,
            resolverPort: port,
            captivePortalDetector: detector,
            networkProfileProvider: {
                profileCalls.increment()
                return .disconnected
            },
            readinessNotifier: notifier,
            networkAndWakeMonitor: monitor
        )
        let agent = MacDNSAgent(environment: env)
        defer {
            forceStopTeardown(agent: agent, dohServer: dohServer, blocklistServer: blocklistServer)
        }

        // Generation 1: start then stop.
        startAgent(agent)
        let staleGeneration = monitor.lastNetworkLifecycleGeneration
        XCTAssertGreaterThan(staleGeneration, 0)
        stopAgent(agent)

        // Callback delivered while stopped with stale generation is ignored.
        notifier.reset()
        detector.deliverOutcome(from: nil, to: .captive, lifecycleGeneration: staleGeneration)
        let stoppedState = try readRuntimeState(agent)
        XCTAssertFalse(stoppedState.servicesRunning)
        XCTAssertFalse(stoppedState.forwarding)
        XCTAssertFalse(stoppedState.captivePortalDetected)

        // Generation 2: restart.
        startAgent(agent)
        let activeGeneration = monitor.lastNetworkLifecycleGeneration
        XCTAssertGreaterThan(activeGeneration, staleGeneration)
        XCTAssertTrue(
            waitForCondition {
                detector.recheckHistory.contains(where: {
                    $0.trigger == .serviceStart && $0.generation == activeGeneration
                })
            }
        )

        notifier.reset()
        let invalidationsBefore = detector.invalidationCount

        // Deliver stale generation-1 callbacks across all three delegate surfaces.
        detector.deliverOutcome(from: nil, to: .captive, lifecycleGeneration: staleGeneration)
        detector.deliverOutcome(
            from: nil,
            to: .compatibilityRequired(portalCleared: true),
            lifecycleGeneration: staleGeneration
        )
        monitor.deliverNetworkConfigurationChanged(isConnected: true, generation: staleGeneration)
        monitor.deliverSystemDidWake(generation: staleGeneration)

        // Synchronize captivePortalQueue with a current-generation wake barrier.
        synchronizeCaptiveQueue(monitor: monitor, generation: activeGeneration, profileCalls: profileCalls)

        let state = try readRuntimeState(agent)
        XCTAssertTrue(state.servicesRunning)
        XCTAssertFalse(state.forwarding, "stale generation callbacks must not enable forwarding")
        XCTAssertFalse(state.captivePortalDetected, "stale generation callbacks must not enable bypass")
        XCTAssertEqual(
            detector.invalidationCount,
            invalidationsBefore,
            "stale networkConfigurationChanged must not invalidate the active detector"
        )
        XCTAssertFalse(
            detector.recheckHistory.contains(where: {
                $0.generation == staleGeneration && $0.trigger != .serviceStart
            }),
            "stale wake/config callbacks must not enqueue rechecks"
        )
        XCTAssertFalse(notifier.postedNames.contains(DarwinNotifications.bypassEnable as String))
        XCTAssertFalse(notifier.postedNames.contains(DarwinNotifications.captivePortalDetected as String))

        stopAgent(agent)
    }

    // MARK: - 7. Wake path requests .wake recheck without flushing cache or tearing down network

    func testSystemDidWakeRequestsWakeRecheckWithoutFlushingCacheOrTearingDownNetwork() throws {
        _ = try requireDebugDylibPath()
        let tempDir = try makeHermeticTempDir()
        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()

        let monitor = ControllableNetworkAndWakeMonitor(
            isConnected: true,
            networkIdentity: "wifi-wake",
            dhcpDNSServers: ["192.0.2.53"]
        )
        let detector = ControllableCaptivePortalDetector()
        let profileCalls = LockedCounter()

        let env = AgentTestEnvironment.isolated(
            stateRoot: tempDir,
            resolverPort: port,
            captivePortalDetector: detector,
            networkProfileProvider: {
                profileCalls.increment()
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

        // Populate the resolver cache via a real loopback DoH query.
        // Default config uses hedged/multi-provider dispatch, so a single cold
        // miss may send parallel requests to the overridden local DoH upstream.
        let probeDomain = "wake-cache-check.private.macdns-test.com"
        let firstReply = try XCTUnwrap(
            LoopbackDNSQueryClient.sendUDPAQuery(domain: probeDomain, port: port)
        )
        XCTAssertEqual(firstReply[3] & 0x0F, 0)
        XCTAssertEqual(LoopbackDNSQueryClient.parseARecords(from: firstReply), [[93, 184, 216, 34]])
        XCTAssertTrue(
            dohServer.queriedNames().contains(probeDomain),
            "initial lookup must reach the local DoH upstream"
        )

        let invalidationsBefore = detector.invalidationCount
        let profileCallsBefore = profileCalls.value
        let networkStopsBefore = monitor.networkStopCount
        let statsBeforeWake = try XCTUnwrap(ResolverModule.shared.statsSnapshot())

        // Trigger wake.
        monitor.deliverSystemDidWake(generation: generation)

        XCTAssertTrue(
            waitForCondition {
                detector.recheckHistory.contains(where: {
                    $0.trigger == .wake && $0.generation == generation
                }) && profileCalls.value > profileCallsBefore
            },
            "systemDidWake must republish network profile and request a .wake captive recheck"
        )

        // Network monitor and detector must not be torn down or invalidated.
        XCTAssertEqual(detector.invalidationCount, invalidationsBefore)
        XCTAssertEqual(monitor.networkStopCount, networkStopsBefore)
        XCTAssertTrue(ResolverModule.shared.isRunning())
        XCTAssertEqual(ResolverModule.shared.currentSessionGeneration(), sessionBefore)

        // Cache must still serve the previously resolved record as a cache hit
        // without recording a new miss.
        let secondReply = try XCTUnwrap(
            LoopbackDNSQueryClient.sendUDPAQuery(domain: probeDomain, port: port)
        )
        XCTAssertEqual(secondReply[3] & 0x0F, 0)
        XCTAssertEqual(LoopbackDNSQueryClient.parseARecords(from: secondReply), [[93, 184, 216, 34]])
        let statsAfterWake = try XCTUnwrap(ResolverModule.shared.statsSnapshot())
        XCTAssertEqual(
            statsAfterWake.cacheHits,
            statsBeforeWake.cacheHits + 1,
            "post-wake lookup must be served from cache"
        )
        XCTAssertEqual(
            statsAfterWake.cacheMisses,
            statsBeforeWake.cacheMisses,
            "systemDidWake must not flush the DNS cache"
        )

        stopAgent(agent)
    }

    // MARK: - 8. End-to-end state progression: WAN outage -> captive -> 30 ticks -> health check -> healthy

    func testConnectivityTrackerPolicyAndPollingPhaseEndToEndProgression() {
        let config = CaptivePortalConfig()
        XCTAssertEqual(config.confirmationsRequired, 2)
        XCTAssertEqual(config.maxCaptivePollingAttempts, 30)

        var tracker = CaptiveConnectivityConfirmationTracker(
            confirmationsRequired: config.confirmationsRequired
        )
        var polling = CaptivePollingPhase(maxAttempts: config.maxCaptivePollingAttempts)

        // Phase 1: WAN outage — direct DoH fails and DHCP DNS does not answer.
        // Policy must return .retry and never flip to compatibility forwarding.
        XCTAssertTrue(
            CaptiveConnectivityPolicy.needsNetworkDNSProbe(
                http: .error,
                directDoH: .failure,
                resolver: .available(warmingUp: false)
            )
        )
        for _ in 0..<3 {
            let wanDecision = CaptiveConnectivityPolicy.decide(
                http: .error,
                directDoH: .failure,
                networkDNS: .unanswered,
                resolver: .available(warmingUp: false)
            )
            XCTAssertEqual(wanDecision, .retry)
            XCTAssertEqual(tracker.consume(wanDecision), .retry)
            XCTAssertNil(tracker.confirmedOutcome, "WAN outage must never confirm forwarding")
        }

        // Phase 2: Captive portal detected — confirms after 2 consecutive candidates.
        let captiveDecision = CaptiveConnectivityPolicy.decide(
            http: .captive,
            directDoH: .notRun,
            networkDNS: .notRun,
            resolver: .unavailable
        )
        XCTAssertEqual(captiveDecision, .candidate(.captive))
        XCTAssertEqual(tracker.consume(captiveDecision), .pending)
        XCTAssertNil(tracker.confirmedOutcome)

        XCTAssertEqual(tracker.consume(captiveDecision), .confirmed(.captive, changed: true))
        XCTAssertEqual(tracker.confirmedOutcome, .captive)
        XCTAssertEqual(
            polling.confirmCaptive(statusChanged: true, isPolling: false),
            .enterIntensivePolling
        )

        // Phase 3: 30 intensive polling ticks exhaust without resetting the budget on re-confirmation.
        for tick in 1...config.maxCaptivePollingAttempts {
            XCTAssertTrue(polling.recordAttempt(), "tick \(tick) must remain within polling budget")
            XCTAssertEqual(polling.attempts, tick)
            XCTAssertFalse(polling.isExhausted)

            if tick == 10 {
                // Re-confirming .captive mid-polling continues without resetting attempts.
                XCTAssertEqual(tracker.consume(captiveDecision), .pending)
                XCTAssertEqual(tracker.consume(captiveDecision), .confirmed(.captive, changed: false))
                XCTAssertEqual(
                    polling.confirmCaptive(statusChanged: false, isPolling: true),
                    .continueIntensivePolling
                )
                XCTAssertEqual(polling.attempts, tick)
            }
        }

        // Tick 31 exhausts the polling budget.
        XCTAssertFalse(polling.recordAttempt(), "tick 31 must exhaust the 30-attempt captive polling budget")
        XCTAssertTrue(polling.isExhausted)

        // Phase 4: Subsequent captive re-confirmation stays in health check.
        XCTAssertEqual(tracker.consume(captiveDecision), .pending)
        XCTAssertEqual(tracker.consume(captiveDecision), .confirmed(.captive, changed: false))
        XCTAssertEqual(
            polling.confirmCaptive(statusChanged: false, isPolling: false),
            .remainInHealthCheck
        )

        // Phase 5: Recovers to .healthy after 2 consecutive confirmations.
        XCTAssertFalse(
            CaptiveConnectivityPolicy.needsNetworkDNSProbe(
                http: .normal,
                directDoH: .success,
                resolver: .available(warmingUp: false)
            ),
            "healthy direct DoH must not pay for a network DNS probe"
        )
        let healthyDecision = CaptiveConnectivityPolicy.decide(
            http: .normal,
            directDoH: .success,
            networkDNS: .notRun,
            resolver: .available(warmingUp: false)
        )
        XCTAssertEqual(healthyDecision, .candidate(.healthy))
        XCTAssertEqual(tracker.consume(healthyDecision), .pending)
        XCTAssertEqual(tracker.confirmedOutcome, .captive)

        XCTAssertEqual(tracker.consume(healthyDecision), .confirmed(.healthy, changed: true))
        XCTAssertEqual(tracker.confirmedOutcome, .healthy)
    }

    // MARK: - Private Helpers

    private var repositoryRoot: URL {
        var url = URL(fileURLWithPath: #filePath)
        for _ in 0..<3 {
            url.deleteLastPathComponent()
        }
        return url
    }

    private func requireDebugDylibPath() throws -> String {
        if let envPath = ProcessInfo.processInfo.environment["MACDNS_TEST_DYLIB_PATH"],
            !envPath.isEmpty,
            FileManager.default.fileExists(atPath: envPath)
        {
            return envPath
        }
        let fallback =
            repositoryRoot
            .appendingPathComponent("rust-resolver/target/debug/libmacdns_resolver.dylib").path
        if FileManager.default.fileExists(atPath: fallback) {
            return fallback
        }
        let message =
            "Debug libmacdns_resolver.dylib not found; run 'make test-swift' or set MACDNS_TEST_DYLIB_PATH"
        XCTFail(message)
        throw NSError(
            domain: "Fatia20CaptiveAcceptanceTests",
            code: 1,
            userInfo: [NSLocalizedDescriptionKey: message]
        )
    }

    private func startAgent(
        _ agent: MacDNSAgent,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        let exp = expectation(description: "agent started")
        agent.startResolver { ok in
            XCTAssertTrue(ok, "hermetic startResolver must succeed", file: file, line: line)
            exp.fulfill()
        }
        wait(for: [exp], timeout: 10)
    }

    private func stopAgent(
        _ agent: MacDNSAgent,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        let exp = expectation(description: "agent stopped")
        agent.stopResolverForce(force: false) { ok in
            XCTAssertTrue(ok, "hermetic stopResolverForce must succeed", file: file, line: line)
            exp.fulfill()
        }
        wait(for: [exp], timeout: 10)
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
                domain: "Fatia20CaptiveAcceptanceTests",
                code: 2,
                userInfo: [NSLocalizedDescriptionKey: "getRuntimeState timed out or returned nil"]
            )
        }
        return try JSONCoding.decoder.decode(AgentRuntimeStateSnapshot.self, from: data)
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

    private func approveBypass(_ agent: MacDNSAgent) -> Bool {
        let sem = DispatchSemaphore(value: 0)
        let box = LockedBox<Bool>(false)
        agent.approveCaptivePortalBypass { granted in
            box.set(granted)
            sem.signal()
        }
        _ = sem.wait(timeout: .now() + 5)
        return box.get()
    }

    /// Drains all previously enqueued blocks on `MacDNSAgent.captivePortalQueue`
    /// by delivering a valid-generation wake event and waiting until its
    /// `republishNetworkProfile()` callback completes.
    private func synchronizeCaptiveQueue(
        monitor: ControllableNetworkAndWakeMonitor,
        generation: UInt64,
        profileCalls: LockedCounter
    ) {
        let before = profileCalls.value
        monitor.deliverSystemDidWake(generation: generation)
        XCTAssertTrue(
            waitForCondition { profileCalls.value > before },
            "captivePortalQueue barrier did not complete in time"
        )
    }

    private func waitForCondition(
        timeout: TimeInterval = 5.0,
        pollInterval: TimeInterval = 0.01,
        _ predicate: () -> Bool
    ) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if predicate() {
                return true
            }
            Thread.sleep(forTimeInterval: pollInterval)
        }
        return predicate()
    }
}

// MARK: - Private Controllable Test Doubles

private final class ControllableNetworkAndWakeMonitor: AgentNetworkAndWakeMonitoring {
    private let lock = NSLock()
    weak var networkDelegate: NetworkMonitorDelegate?
    weak var wakeDelegate: SystemWakeMonitorDelegate?

    private var _isConnected: Bool
    private var _networkIdentity: String?
    private var _dhcpDNSServers: [String]
    private var _lastNetworkLifecycleGeneration: UInt64 = 0
    private var _lastWakeLifecycleGeneration: UInt64 = 0
    private var _networkStartCount = 0
    private var _networkStopCount = 0
    private var _wakeStartCount = 0
    private var _wakeStopCount = 0

    init(
        isConnected: Bool,
        networkIdentity: String?,
        dhcpDNSServers: [String]
    ) {
        self._isConnected = isConnected
        self._networkIdentity = networkIdentity
        self._dhcpDNSServers = dhcpDNSServers
    }

    var isConnected: Bool {
        lock.withLock { _isConnected }
    }

    var lastNetworkLifecycleGeneration: UInt64 {
        lock.withLock { _lastNetworkLifecycleGeneration }
    }

    var lastWakeLifecycleGeneration: UInt64 {
        lock.withLock { _lastWakeLifecycleGeneration }
    }

    var networkStopCount: Int {
        lock.withLock { _networkStopCount }
    }

    func setConnected(_ connected: Bool) {
        lock.withLock { _isConnected = connected }
    }

    func setNetworkIdentity(_ identity: String?) {
        lock.withLock { _networkIdentity = identity }
    }

    func setDHCPDNSServers(_ servers: [String]) {
        lock.withLock { _dhcpDNSServers = servers }
    }

    func startNetworkMonitor(callbackLifecycleGeneration: UInt64) -> Bool {
        lock.withLock {
            _networkStartCount += 1
            _lastNetworkLifecycleGeneration = callbackLifecycleGeneration
        }
        return true
    }

    func stopNetworkMonitor() {
        lock.withLock { _networkStopCount += 1 }
    }

    func startWakeMonitor(callbackLifecycleGeneration: UInt64) {
        lock.withLock {
            _wakeStartCount += 1
            _lastWakeLifecycleGeneration = callbackLifecycleGeneration
        }
    }

    func stopWakeMonitor() {
        lock.withLock { _wakeStopCount += 1 }
    }

    func currentNetworkIdentity() -> String? {
        lock.withLock { _networkIdentity }
    }

    func dhcpDNSServers() -> [String] {
        lock.withLock { _dhcpDNSServers }
    }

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

private final class ControllableCaptivePortalDetector: AgentCaptivePortalDetecting {
    struct RecheckRecord: Equatable {
        let trigger: CaptivePortalRecheckTrigger
        let generation: UInt64
    }

    private let lock = NSLock()
    weak var delegate: CaptivePortalDetectorDelegate?
    private var _status: CaptivePortalStatus = .unknown
    private var _invalidationCount = 0
    private var _recheckHistory: [RecheckRecord] = []

    var invalidationCount: Int {
        lock.withLock { _invalidationCount }
    }

    var recheckHistory: [RecheckRecord] {
        lock.withLock { _recheckHistory }
    }

    func invalidateForNetworkTransition() {
        lock.withLock {
            _invalidationCount += 1
            _status = .unknown
        }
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

    var value: Int {
        lock.withLock { count }
    }

    func increment() {
        lock.withLock { count += 1 }
    }
}

private final class LockedArray<Element>: @unchecked Sendable {
    private let lock = NSLock()
    private var items: [Element] = []

    var values: [Element] {
        lock.withLock { items }
    }

    func append(_ element: Element) {
        lock.withLock { items.append(element) }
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
