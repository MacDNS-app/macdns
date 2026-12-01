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

    /// Regression test (Round 4 #2): `ForwardingTransitionPolicy.nextApprovalRestorationIntent`
    /// captures a valid restoration intent through FFI independent of `acceptsNetworkCallbacks`,
    /// while still honoring stop and lifecycle generation guards.
    func testApprovalRestorationIntentIgnoresNetworkMonitorFailureWhileEnforcingGuards() throws {
        _ = try requireDebugDylibPath()
        let allowed = ForwardingTransitionPolicy.nextApprovalRestorationIntent(
            currentStopGeneration: 4,
            currentTransitionGeneration: 9,
            currentLifecycleGeneration: 2,
            expectedLifecycleGeneration: 2,
            isStopping: false,
            resolverRunning: false,
            captiveBypassEnabled: true
        )
        XCTAssertEqual(
            allowed,
            ForwardingTransitionIntent(stopGeneration: 4, transitionGeneration: 10)
        )
        XCTAssertNil(
            ForwardingTransitionPolicy.nextApprovalRestorationIntent(
                currentStopGeneration: 4,
                currentTransitionGeneration: 9,
                currentLifecycleGeneration: 3,
                expectedLifecycleGeneration: 2,
                isStopping: false,
                resolverRunning: false,
                captiveBypassEnabled: true
            )
        )
        XCTAssertNil(
            ForwardingTransitionPolicy.nextApprovalRestorationIntent(
                currentStopGeneration: 4,
                currentTransitionGeneration: 9,
                currentLifecycleGeneration: 2,
                expectedLifecycleGeneration: 2,
                isStopping: true,
                resolverRunning: false,
                captiveBypassEnabled: true
            )
        )
    }

    /// Regression test (Round 4 #5): a network transition occurring after a `.healthy`
    /// outcome is captured (during direct-DoH recovery or before `markReady` runs)
    /// must prevent the stale `.healthy` outcome from releasing `NetworkReadySignal`.
    func testNetworkChangeDuringHealthyRecoverySuppressesNetworkReadySignal() throws {
        _ = try requireDebugDylibPath()
        let tempDir = try makeHermeticTempDir()

        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()

        let monitor = ControllableNetworkAndWakeMonitor(
            isConnected: true,
            networkIdentity: "wifi-old",
            dhcpDNSServers: ["192.0.2.53"]
        )
        let detector = ControllableCaptivePortalDetector()
        let readyGate = IsolatedNetworkReadyGate(initiallyOpen: false)
        let readyCount = AtomicIntBox(0)

        let recoveryEntered = DispatchSemaphore(value: 0)
        let allowProfileReturn = DispatchSemaphore(value: 0)
        let interceptNextProfile = AtomicIntBox(0)

        let env = AgentTestEnvironment.isolated(
            stateRoot: tempDir,
            resolverPort: port,
            captivePortalDetector: detector,
            networkReadyGate: readyGate.workGate,
            onNetworkReady: { _ in
                _ = readyCount.increment()
            },
            networkProfileProvider: {
                if interceptNextProfile.get() == 1 {
                    interceptNextProfile.set(0)
                    recoveryEntered.signal()
                    _ = allowProfileReturn.wait(timeout: .now() + 3.0)
                }
                return .disconnected
            },
            networkAndWakeMonitor: monitor
        )
        let agent = MacDNSAgent(environment: env)
        defer {
            forceStopTeardown(agent: agent, dohServer: dohServer, blocklistServer: blocklistServer)
        }

        startAgent(agent)
        let gen = monitor.lastNetworkLifecycleGeneration

        // Move into scoped forwarding first so `.healthy` enters direct-DoH recovery.
        detector.deliverOutcome(
            from: nil,
            to: .captive,
            lifecycleGeneration: gen
        )
        XCTAssertTrue(
            waitForCondition {
                (try? self.readRuntimeState(agent).forwarding) == true
            },
            "agent must enter scoped forwarding before testing healthy recovery"
        )

        // Pause inside `republishNetworkProfile` during `.healthy` recovery, then
        // simulate a network transition before recovery finishes and before
        // `NetworkReadySignal` could be released.
        interceptNextProfile.set(1)
        detector.deliverOutcome(
            from: .captive,
            to: .healthy,
            lifecycleGeneration: gen
        )
        XCTAssertEqual(
            recoveryEntered.wait(timeout: .now() + 5.0),
            .success,
            "Direct-DoH recovery should reach republishNetworkProfile"
        )

        monitor.deliverNetworkStatusChanged(isConnected: true, generation: gen)
        allowProfileReturn.signal()

        // Allow any queued async tasks to settle and assert onNetworkReady never fired.
        Thread.sleep(forTimeInterval: 0.25)
        XCTAssertEqual(
            readyCount.get(),
            0,
            "Stale .healthy outcome must not release NetworkReadySignal after network transition"
        )
    }

    /// Regression test (Round 4 #5): `NetworkReadySignal.markReady(reason:ifStillCurrent:)`
    /// skips release when the predicate reports the generation stale, and releases once current.
    func testNetworkReadySignalIfStillCurrentBlocksStaleRelease() async {
        let signal = NetworkReadySignal()
        let unblocked = AtomicIntBox(0)

        let waiter = Task {
            await signal.wait()
            _ = unblocked.increment()
        }
        // Let the waiter suspend on `signal.wait()`.
        try? await Task.sleep(nanoseconds: 50_000_000)
        XCTAssertEqual(unblocked.get(), 0)

        // Stale network generation must not release the signal.
        await signal.markReady(reason: "stale-network", ifStillCurrent: { false })
        try? await Task.sleep(nanoseconds: 50_000_000)
        XCTAssertEqual(
            unblocked.get(),
            0,
            "markReady must not unblock waiters when ifStillCurrent returns false"
        )

        // Fresh current generation releases the signal and unblocks waiters.
        await signal.markReady(reason: "current-network", ifStillCurrent: { true })
        await waiter.value
        XCTAssertEqual(
            unblocked.get(),
            1,
            "markReady must unblock waiters once ifStillCurrent returns true"
        )
    }

    /// Regression test (Round 5 #4): `systemDidWake` synchronously supersedes
    /// pre-sleep detector callbacks and advances forwarding/network-ready
    /// generations without invalidating the detector, preventing a pre-sleep
    /// `.healthy` callback from disabling forwarding or releasing
    /// `NetworkReadySignal` after wake.
    func testSystemDidWakeSupersedesPreSleepHealthyOutcomeWithoutInvalidatingDetector() throws {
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
        let readyGate = IsolatedNetworkReadyGate(initiallyOpen: false)
        let readyCount = AtomicIntBox(0)

        let recoveryEntered = DispatchSemaphore(value: 0)
        let allowProfileReturn = DispatchSemaphore(value: 0)
        let interceptNextProfile = AtomicIntBox(0)

        let env = AgentTestEnvironment.isolated(
            stateRoot: tempDir,
            resolverPort: port,
            captivePortalDetector: detector,
            networkReadyGate: readyGate.workGate,
            onNetworkReady: { _ in
                _ = readyCount.increment()
            },
            networkProfileProvider: {
                if interceptNextProfile.get() == 1 {
                    interceptNextProfile.set(0)
                    recoveryEntered.signal()
                    _ = allowProfileReturn.wait(timeout: .now() + 3.0)
                }
                return .disconnected
            },
            networkAndWakeMonitor: monitor
        )
        let agent = MacDNSAgent(environment: env)
        defer {
            forceStopTeardown(agent: agent, dohServer: dohServer, blocklistServer: blocklistServer)
        }

        startAgent(agent)
        let gen = monitor.lastNetworkLifecycleGeneration

        // Move into scoped forwarding so `.healthy` attempts direct-DoH recovery.
        detector.deliverOutcome(
            from: nil,
            to: .captive,
            lifecycleGeneration: gen
        )
        XCTAssertTrue(
            waitForCondition {
                (try? self.readRuntimeState(agent).forwarding) == true
            },
            "agent must enter scoped forwarding before wake test"
        )

        let invalidationsBefore = detector.invalidationCount

        // Hold `captivePortalQueue` inside an earlier profile republish so a
        // pre-sleep `.healthy` outcome is queued behind it when `systemDidWake`
        // fires. Wake must synchronously call `supersedePendingCallbacks()`,
        // advance forwarding and network-ready generations, discard the queued
        // pre-sleep `.healthy` before it can disable forwarding or release
        // `NetworkReadySignal`, and never invalidate the detector.
        interceptNextProfile.set(1)
        monitor.deliverSystemDidWake(generation: gen)
        XCTAssertEqual(
            recoveryEntered.wait(timeout: .now() + 5.0),
            .success,
            "captivePortalQueue should pause inside republishNetworkProfile"
        )

        let supersedesBefore = detector.supersededCount
        let wakeRechecksBefore = detector.recheckHistory.filter { $0.trigger == .wake }.count

        // Queue a pre-sleep `.healthy` callback while the serial queue is busy.
        detector.deliverOutcome(
            from: .captive,
            to: .healthy,
            lifecycleGeneration: gen
        )

        // Fire wake before the queued pre-sleep `.healthy` can execute.
        monitor.deliverSystemDidWake(generation: gen)
        XCTAssertEqual(
            detector.supersededCount,
            supersedesBefore + 1,
            "systemDidWake must synchronously call supersedePendingCallbacks()"
        )
        XCTAssertEqual(
            detector.invalidationCount,
            invalidationsBefore,
            "systemDidWake must not invalidate the detector"
        )

        allowProfileReturn.signal()

        XCTAssertTrue(
            waitForCondition {
                detector.recheckHistory.filter { $0.trigger == .wake && $0.generation == gen }.count
                    >= wakeRechecksBefore + 2
            },
            "systemDidWake must enqueue a fresh .wake recheck"
        )
        Thread.sleep(forTimeInterval: 0.2)

        XCTAssertEqual(
            readyCount.get(),
            0,
            "Pre-sleep .healthy must not release NetworkReadySignal after wake"
        )
        let stateAfterWake = try readRuntimeState(agent)
        XCTAssertTrue(
            stateAfterWake.forwarding,
            "Pre-sleep .healthy must not disable forwarding after wake"
        )
        stopAgent(agent)
    }

    /// Regression test (Round 5 #3): if an approval-lapsed restoration fails
    /// transiently during `startServices` (causing the internal rollback to
    /// clear `captivePortalBypassEnabled` while leaving the resolver stopped),
    /// the agent must preserve the pending restoration retry and recover
    /// protection automatically; an explicit stop must cancel that retry.
    func testApprovalLapsedRestorationRetriesAfterTransientStartFailureAndStopsOnExplicitDisable() throws {
        _ = try requireDebugDylibPath()
        let tempDir = try makeHermeticTempDir()

        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()

        let monitor = ControllableNetworkAndWakeMonitor(
            isConnected: true,
            networkIdentity: "hotel-wifi",
            dhcpDNSServers: ["192.0.2.53"]
        )
        let detector = ControllableCaptivePortalDetector()

        let env = AgentTestEnvironment.isolated(
            stateRoot: tempDir,
            resolverPort: port,
            captivePortalDetector: detector,
            networkAndWakeMonitor: monitor,
            captiveProtectionRestoreRetryInterval: 0.05
        )
        let agent = MacDNSAgent(environment: env)
        defer {
            forceStopTeardown(agent: agent, dohServer: dohServer, blocklistServer: blocklistServer)
        }

        // Persist `isEnabled: true` as the user preference in state.json.
        let rawState = try Data(contentsOf: env.stateFile)
        var stateObj = try XCTUnwrap(
            JSONSerialization.jsonObject(with: rawState) as? [String: Any]
        )
        stateObj["isEnabled"] = true
        let updatedState = try JSONSerialization.data(withJSONObject: stateObj)
        try updatedState.write(to: env.stateFile, options: .atomic)

        startAgent(agent)
        let gen = monitor.lastNetworkLifecycleGeneration

        // Enter approved full bypass on hotel-wifi.
        detector.deliverOutcome(from: nil, to: .captive, lifecycleGeneration: gen)
        XCTAssertTrue(
            waitForCondition { (try? self.readRuntimeState(agent).forwarding) == true }
        )
        XCTAssertTrue(approveBypass(agent))
        XCTAssertTrue(
            waitForCondition { (try? self.readRuntimeState(agent).captivePortalDetected) == true }
        )

        // Simulate the resolver having stopped while approved full bypass stayed active.
        XCTAssertTrue(ResolverModule.shared.stop())
        XCTAssertFalse(ResolverModule.shared.isRunning())

        // Inject one transient network-monitor start failure on the first restoration attempt.
        monitor.setFailNextNetworkMonitorStarts(1)

        // Switching networks revokes the hotel-wifi approval and triggers restoration.
        monitor.setNetworkIdentity("home-wifi")
        monitor.deliverNetworkStatusChanged(isConnected: true, generation: gen)

        // Even though the first restart rolled back and cleared `captivePortalBypassEnabled`,
        // the pending restoration retry must restart the resolver and restore protection.
        XCTAssertTrue(
            waitForCondition(timeout: 5.0) {
                guard let state = try? self.readRuntimeState(agent) else { return false }
                return state.servicesRunning
                    && !state.captivePortalDetected
                    && !state.transitionInProgress
                    && monitor.lastNetworkLifecycleGeneration > gen
            },
            "Protection must recover automatically on retry after a transient approval-lapsed restart failure"
        )
        XCTAssertTrue(ResolverModule.shared.isRunning())

        // Part B: An explicit stop must cancel a pending restoration retry.
        let gen2 = monitor.lastNetworkLifecycleGeneration
        detector.deliverOutcome(from: nil, to: .captive, lifecycleGeneration: gen2)
        XCTAssertTrue(
            waitForCondition { (try? self.readRuntimeState(agent).forwarding) == true }
        )
        XCTAssertTrue(approveBypass(agent))
        XCTAssertTrue(
            waitForCondition { (try? self.readRuntimeState(agent).captivePortalDetected) == true }
        )
        XCTAssertTrue(ResolverModule.shared.stop())

        monitor.setFailNextNetworkMonitorStarts(100)
        monitor.setNetworkIdentity("cafe-wifi")
        monitor.deliverNetworkStatusChanged(isConnected: true, generation: gen2)

        // Wait until at least one failed restoration attempt has run.
        XCTAssertTrue(
            waitForCondition(timeout: 5.0) {
                monitor.networkStartFailureCount >= 2
            },
            "Pending restoration should retry while enabled"
        )

        // Explicit stop clears the pending restore and cancels the retry timer.
        stopAgent(agent)
        monitor.setFailNextNetworkMonitorStarts(0)
        Thread.sleep(forTimeInterval: 0.25)

        XCTAssertFalse(
            ResolverModule.shared.isRunning(),
            "Explicit stop must prevent pending captive restoration from restarting services"
        )
    }

    /// Regression test (Round 6 #5): `systemDidWake` must supersede pre-sleep
    /// detector outcomes without cancelling an already-queued
    /// `networkConfigurationChanged` update (ephemeral routes and forwarding
    /// targets must still be applied).
    func testSystemDidWakePreservesQueuedNetworkConfigurationUpdate() throws {
        _ = try requireDebugDylibPath()
        let tempDir = try makeHermeticTempDir()

        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()

        let monitor = ControllableNetworkAndWakeMonitor(
            isConnected: true,
            networkIdentity: "wifi-corp",
            dhcpDNSServers: ["192.0.2.53"]
        )
        let detector = ControllableCaptivePortalDetector()

        let pauseEntered = DispatchSemaphore(value: 0)
        let allowPauseReturn = DispatchSemaphore(value: 0)
        let interceptNextProfile = AtomicIntBox(0)
        let ephemeralRouteCalls = LockedCounter()

        let env = AgentTestEnvironment.isolated(
            stateRoot: tempDir,
            resolverPort: port,
            captivePortalDetector: detector,
            networkProfileProvider: {
                if interceptNextProfile.get() == 1 {
                    interceptNextProfile.set(0)
                    pauseEntered.signal()
                    _ = allowPauseReturn.wait(timeout: .now() + 3.0)
                }
                return .disconnected
            },
            ephemeralRoutesProvider: {
                ephemeralRouteCalls.increment()
                return .empty
            },
            networkAndWakeMonitor: monitor
        )
        let agent = MacDNSAgent(environment: env)
        defer {
            forceStopTeardown(agent: agent, dohServer: dohServer, blocklistServer: blocklistServer)
        }

        startAgent(agent)
        let gen = monitor.lastNetworkLifecycleGeneration

        // Pause `captivePortalQueue` inside an initial profile republish so a
        // queued `networkConfigurationChanged` sits waiting when `systemDidWake` fires.
        interceptNextProfile.set(1)
        monitor.deliverSystemDidWake(generation: gen)
        XCTAssertEqual(
            pauseEntered.wait(timeout: .now() + 5.0),
            .success,
            "captivePortalQueue should pause inside republishNetworkProfile"
        )

        let ephemeralBefore = ephemeralRouteCalls.value

        monitor.setDHCPDNSServers(["198.51.100.53"])
        monitor.deliverNetworkConfigurationChanged(isConnected: true, generation: gen)

        // Fire wake right after queuing the network configuration change.
        monitor.deliverSystemDidWake(generation: gen)
        allowPauseReturn.signal()

        XCTAssertTrue(
            waitForCondition(timeout: 5.0) {
                ephemeralRouteCalls.value > ephemeralBefore
                    && detector.recheckHistory.contains(where: {
                        $0.trigger == .networkConfiguration && $0.generation == gen
                    })
            },
            "systemDidWake must not cancel an already-queued networkConfigurationChanged update"
        )
        stopAgent(agent)
    }

    /// Regression test (Round 6 #3): a transient `state.json` read failure
    /// during approval-lapsed restoration must not drop the pending retry;
    /// once `state.json` is readable again (`isEnabled: true`), protection
    /// must restart automatically.
    func testApprovalLapsedRestorationPreservesRetryAcrossUnreadableStateFile() throws {
        _ = try requireDebugDylibPath()
        let tempDir = try makeHermeticTempDir()

        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()

        let monitor = ControllableNetworkAndWakeMonitor(
            isConnected: true,
            networkIdentity: "hotel-wifi",
            dhcpDNSServers: ["192.0.2.53"]
        )
        let detector = ControllableCaptivePortalDetector()

        let env = AgentTestEnvironment.isolated(
            stateRoot: tempDir,
            resolverPort: port,
            captivePortalDetector: detector,
            networkAndWakeMonitor: monitor,
            captiveProtectionRestoreRetryInterval: 0.05
        )
        let agent = MacDNSAgent(environment: env)
        defer {
            forceStopTeardown(agent: agent, dohServer: dohServer, blocklistServer: blocklistServer)
        }

        let rawState = try Data(contentsOf: env.stateFile)
        var stateObj = try XCTUnwrap(
            JSONSerialization.jsonObject(with: rawState) as? [String: Any]
        )
        stateObj["isEnabled"] = true
        let validEnabledState = try JSONSerialization.data(withJSONObject: stateObj)
        try validEnabledState.write(to: env.stateFile, options: .atomic)

        startAgent(agent)
        let gen = monitor.lastNetworkLifecycleGeneration

        // Enter approved full bypass, then stop the resolver.
        detector.deliverOutcome(from: nil, to: .captive, lifecycleGeneration: gen)
        XCTAssertTrue(
            waitForCondition { (try? self.readRuntimeState(agent).forwarding) == true }
        )
        XCTAssertTrue(approveBypass(agent))
        XCTAssertTrue(
            waitForCondition { (try? self.readRuntimeState(agent).captivePortalDetected) == true }
        )
        XCTAssertTrue(ResolverModule.shared.stop())

        // Corrupt state.json temporarily while revoking approval so both
        // initial restoration and early retry ticks observe an unreadable file.
        try Data("{corrupt".utf8).write(to: env.stateFile, options: .atomic)
        monitor.setNetworkIdentity("home-wifi")
        monitor.deliverNetworkStatusChanged(isConnected: true, generation: gen)

        // Wait across multiple 50 ms retry ticks while state.json is unreadable.
        Thread.sleep(forTimeInterval: 0.2)
        XCTAssertFalse(
            ResolverModule.shared.isRunning(),
            "Resolver must not start while state.json is unreadable"
        )

        // Restore valid state.json (`isEnabled: true`); the preserved retry must recover.
        try validEnabledState.write(to: env.stateFile, options: .atomic)
        XCTAssertTrue(
            waitForCondition(timeout: 5.0) {
                guard let state = try? self.readRuntimeState(agent) else { return false }
                return state.servicesRunning && !state.captivePortalDetected
            },
            "Preserved restoration retry must restart protection once state.json is readable again"
        )
        stopAgent(agent)
    }

    /// Regression test (Round 8 #2 + Round 7 #3): `systemDidWake` asks the
    /// license engine to reconcile post-sleep deadlines, and reconciling
    /// `MacDNSAgent.isInForwardingMode` after `disableForwarding()` lets a
    /// subsequent captive/compatibility confirmation re-establish DHCP
    /// forwarding targets on the live agent.
    func testWakeNotifiesLicenseAndReconciledForwardingModeReestablishesOnPortal() throws {
        _ = try requireDebugDylibPath()
        let tempDir = try makeHermeticTempDir()

        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()

        let license = StubAgentLicenseController(allowed: true)
        let monitor = ControllableNetworkAndWakeMonitor(
            isConnected: true,
            networkIdentity: "hotel-wifi",
            dhcpDNSServers: ["192.0.2.53"]
        )
        let detector = ControllableCaptivePortalDetector()

        let env = AgentTestEnvironment.isolated(
            stateRoot: tempDir,
            resolverPort: port,
            licenseAdmission: license,
            captivePortalDetector: detector,
            networkAndWakeMonitor: monitor
        )
        let agent = MacDNSAgent(environment: env)
        defer {
            forceStopTeardown(agent: agent, dohServer: dohServer, blocklistServer: blocklistServer)
        }

        startAgent(agent)
        let gen = monitor.lastNetworkLifecycleGeneration

        // 1. Verify wake triggers license deadline reconciliation.
        let wakeLicenseBefore = license.reconcileAfterWakeCount
        monitor.deliverSystemDidWake(generation: gen)
        XCTAssertEqual(
            license.reconcileAfterWakeCount,
            wakeLicenseBefore + 1,
            "systemDidWake must call licenseAdmission.reconcileAfterWake()"
        )

        // 2. Enter scoped forwarding, then simulate disableForwarding() +
        // reconciliation after a stale recovery; the next `.captive` outcome
        // must re-establish forwarding instead of keeping a stale flag.
        detector.deliverOutcome(from: nil, to: .captive, lifecycleGeneration: gen)
        XCTAssertTrue(
            waitForCondition { (try? self.readRuntimeState(agent).forwarding) == true }
        )
        XCTAssertTrue(ResolverModule.shared.disableForwarding())
        agent.reconcileEffectiveForwardingMode(expectedStopGeneration: 0, forwardingEnabled: false)
        XCTAssertFalse(try readRuntimeState(agent).forwarding)

        detector.deliverOutcome(from: nil, to: .captive, lifecycleGeneration: gen)
        XCTAssertTrue(
            waitForCondition { (try? self.readRuntimeState(agent).forwarding) == true },
            "Post-wake captive outcome must re-establish scoped forwarding after reconciliation"
        )
        stopAgent(agent)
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
    private var _networkStartFailureCount = 0
    private var _failNextNetworkMonitorStarts = 0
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

    var networkStartFailureCount: Int {
        lock.withLock { _networkStartFailureCount }
    }

    func setFailNextNetworkMonitorStarts(_ count: Int) {
        lock.withLock { _failNextNetworkMonitorStarts = count }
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
            if _failNextNetworkMonitorStarts > 0 {
                _failNextNetworkMonitorStarts -= 1
                _networkStartFailureCount += 1
                return false
            }
            _lastNetworkLifecycleGeneration = callbackLifecycleGeneration
            return true
        }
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

    func deliverNetworkStatusChanged(isConnected: Bool, generation: UInt64) {
        lock.withLock { _isConnected = isConnected }
        networkDelegate?.networkStatusChanged(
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
    private var _supersededCount = 0
    private var _recheckHistory: [RecheckRecord] = []

    var invalidationCount: Int {
        lock.withLock { _invalidationCount }
    }

    var supersededCount: Int {
        lock.withLock { _supersededCount }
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

    func supersedePendingCallbacks() {
        lock.withLock {
            _supersededCount += 1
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
