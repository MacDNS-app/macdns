// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared

enum AgentUpgradeRecoveryAction: Equatable {
    case none
    case resetConnection
    case replaceAgent
}

struct AgentUpgradeRecoveryPolicy {
    static let replacementMinimumSeconds: TimeInterval = 30

    let reason: PersistedStateUnavailableReason
    let elapsed: TimeInterval
    let agentRegistered: Bool
    let authoritativeStartupCompleted: Bool
    let didResetConnection: Bool
    let didAttemptReplacement: Bool

    /// Only a load the Agent never answered points at the connection or the
    /// Agent. One that answered it could not read `state.json` is retried.
    var action: AgentUpgradeRecoveryAction {
        guard reason != .stateReadFailure,
            !authoritativeStartupCompleted, !didAttemptReplacement
        else {
            return .none
        }
        guard didResetConnection else { return .resetConnection }
        guard agentRegistered,
            elapsed >= Self.replacementMinimumSeconds
        else { return .none }
        return .replaceAgent
    }
}

enum AgentUpdateTrigger: String {
    case binaryMismatch
    case unreachableState
}

/// Registering, restarting and replacing the Agent, and waiting until it answers.
@MainActor
extension AppViewModel {
    private var embeddedAgentPath: String {
        Bundle.main.bundlePath + "/Contents/MacOS/MacDNSAgent"
    }

    func checkAgentAndExtensionStatus() {
        guard !softwareUpdateSuspended else { return }
        guard persistedStateAvailability.allowsLifecycleActions else {
            requestPersistedStateRecoveryIfNeeded()
            updateStatusMessage()
            return
        }

        agentInstalled = agentInstaller.isInstalled()

        if !isEnabled {
            logger.info("Service is disabled (isEnabled=false)")
            statusMessage = "Ready"
            return
        }

        // Case 1: Agent not installed but isEnabled=true. This happens after
        // "Quit and Remove Services", so reinstall and start services.
        if !agentInstalled && agentInstaller.status != .enabled {
            logger.info("Agent not installed but isEnabled=true - installing and starting services...")
            statusMessage = "Starting services..."

            Task {
                enableDNS()  // This installs Agent and starts all services
            }
            return
        }

        // Case 2: Agent registered but not running (isEnabled=true)
        // This happens when agent process crashed or was killed
        if !agentInstalled && agentInstaller.status == .enabled && isEnabled {
            logger.info("Agent registered but not running (isEnabled=true) - attempting restart...")
            statusMessage = "Restarting agent..."
            let lifecycleGeneration = dnsLifecycleGeneration

            Task {
                do {
                    try await registerAgent()  // Will unregister and re-register
                    setAgentPermissionApprovalRequired(false)
                    agentInstalled = true
                    agentResponding = true
                    XPCClient.shared.resetConnection()

                    try await waitForAgentReady()
                    logger.info("Agent restarted successfully")

                    let loadOutcome = await performFreshPersistedStateLoad(
                        expectedLifecycleGeneration: lifecycleGeneration
                    )
                    guard loadOutcome == .loaded,
                        persistedStateAvailability == .loaded,
                        dnsLifecycleGeneration == lifecycleGeneration
                    else {
                        markPostRecoveryReconciliationPending(
                            after: loadOutcome,
                            lifecycleGeneration: lifecycleGeneration
                        )
                        requestPersistedStateRecoveryIfNeeded()
                        updateStatusMessage()
                        return
                    }
                    checkServicesStatus()

                    await ensureExtensionApproved()

                } catch AgentError.requiresApproval {
                    logger.warning("Agent requires approval")
                    setAgentPermissionApprovalRequired(true)
                    statusMessage = "Approval Required"
                } catch {
                    logger.error("Failed to restart agent: \(error.localizedDescription, privacy: .public)")
                    statusMessage = "Agent restart failed"
                }
            }
            return
        }

        // Case 3: Agent is installed and running - just ensure approvals
        let agentRequiresApproval = agentInstaller.requiresApproval()
        setAgentPermissionApprovalRequired(agentRequiresApproval)
        if agentRequiresApproval {
            agentInstaller.openSystemSettings()
        }
        Task {
            await ensureExtensionApproved()
        }
    }

    private func ensureExtensionApproved() async {
        await extensionManager.ensureApproved()
    }

    // MARK: - Agent Ready Check

    /// Waits for the agent to become ready by polling XPC until it responds.
    /// Each probe is capped by the remaining budget so the overall deadline
    /// holds even when a single XPC call never answers.
    func waitForAgentReady(timeout: TimeInterval = 5.0) async throws {
        let startTime = Date()
        let isReady = await AgentReadyWaitPolicy.waitUntilReady(
            policy: AgentReadyWaitPolicy(timeout: timeout, pollInterval: 0.1),
            elapsed: { Date().timeIntervalSince(startTime) },
            probe: { budget in
                switch await XPCClient.shared.getFullConfigAsync(timeout: budget) {
                case .success:
                    return true
                case .failure:
                    return false
                }
            },
            sleep: { seconds in
                try? await Task.sleep(
                    nanoseconds: UInt64(seconds * 1_000_000_000)
                )
            }
        )

        if isReady {
            logger.info("Agent is ready and responding to XPC")
            return
        }

        logger.error("Timeout waiting for agent to become ready")
        throw AgentError.registrationFailed(
            NSError(
                domain: "MacDNS", code: -1,
                userInfo: [NSLocalizedDescriptionKey: "Agent did not become ready in time"]))
    }

    // MARK: - Binary Mismatch Detection

    /// Checks if the running agent binary matches the embedded one.
    /// If there's a mismatch (e.g., after app update or rebuild), restarts the agent.
    func checkBinaryMismatch() async {
        guard !softwareUpdateSuspended else { return }
        guard persistedStateAvailability.allowsLifecycleActions else {
            requestPersistedStateRecoveryIfNeeded()
            return
        }

        guard agentInstaller.isInstalled() else {
            // Agent not running - will be installed separately, not updated
            logger.debug("Agent not installed, skipping binary mismatch check")
            return
        }

        guard let embeddedHash = BinaryHasher.sha256(ofFileAt: embeddedAgentPath) else {
            logger.warning("Failed to calculate embedded agent hash")
            return
        }

        guard let runningHash = await XPCClient.shared.getAgentBinaryHash() else {
            // A running agent (launchctl confirmed) without getAgentBinaryHash is
            // an old build that needs the update.
            logger.warning("Agent doesn't support binary hash check - updating old agent")
            await restartAgentForUpdate(trigger: .binaryMismatch)
            return
        }

        if embeddedHash != runningHash {
            logger.warning(
                "Binary mismatch: embedded=\(embeddedHash.prefix(8), privacy: .public)..., running=\(runningHash.prefix(8), privacy: .public)..."
            )
            await restartAgentForUpdate(trigger: .binaryMismatch)
        }
    }

    private func replaceRegisteredAgent() async throws {
        agentReplacementInProgress = true
        defer { agentReplacementInProgress = false }

        // Joining an install in flight would skip the unregistration, and an
        // Agent that is already running is never registered again.
        while let running = agentInstallSerializer.running {
            _ = try? await running.value
        }
        try await agentInstallSerializer.run { [self] in
            try await agentInstaller.uninstall()
            XPCClient.shared.resetConnection()
            try await agentInstaller.install()
        }
        setAgentPermissionApprovalRequired(false)
        agentInstalled = true
        XPCClient.shared.resetConnection()

        try await waitForAgentReady(timeout: 10)
    }

    /// Replaces the registered agent after a binary mismatch or a bounded
    /// initial-startup failure to load authoritative state.
    func restartAgentForUpdate(trigger: AgentUpdateTrigger) async {
        guard !isUpdatingAgent, !softwareUpdateSuspended else { return }

        switch trigger {
        case .binaryMismatch:
            guard persistedStateAvailability.allowsLifecycleActions else {
                requestPersistedStateRecoveryIfNeeded()
                return
            }
        case .unreachableState:
            guard !didCompleteAuthoritativeStartup,
                persistedStateAvailability.allowsRecoveryRequests,
                agentInstaller.isRegistered()
            else { return }
        }

        logger.info(
            "Restarting agent for update: trigger=\(trigger.rawValue, privacy: .public)"
        )

        isUpdatingAgent = true
        defer {
            isUpdatingAgent = false
            requestPersistedStateRecoveryIfNeeded()
        }
        statusMessage = "Updating agent..."
        let lifecycleGeneration = dnsLifecycleGeneration

        do {
            try await replaceRegisteredAgent()

            // Reload state from the newly registered agent.
            let loadOutcome = await performFreshPersistedStateLoad(
                expectedLifecycleGeneration: lifecycleGeneration
            )
            guard loadOutcome == .loaded,
                persistedStateAvailability == .loaded,
                dnsLifecycleGeneration == lifecycleGeneration
            else {
                markPostRecoveryReconciliationPending(
                    after: loadOutcome,
                    lifecycleGeneration: lifecycleGeneration
                )
                requestPersistedStateRecoveryIfNeeded()
                updateStatusMessage()
                return
            }

            // Restore DNS from the freshly loaded authoritative state.
            if isEnabled {
                guard persistedStateAvailability == .loaded,
                    dnsLifecycleGeneration == lifecycleGeneration
                else { return }

                logger.info("Restoring DNS state after agent update")
                // Start services since agent restored from state.json
                let success: Bool
                switch await XPCClient.shared.startResolverAsync() {
                case .success(let didStart):
                    success = didStart
                case .failure(let error):
                    logger.error(
                        "Failed to restart services after agent update: \(error.localizedDescription, privacy: .public)"
                    )
                    success = false
                }

                guard persistedStateAvailability == .loaded,
                    dnsLifecycleGeneration == lifecycleGeneration
                else {
                    if success {
                        await stopServicesAfterStaleStart(
                            from: lifecycleGeneration,
                            stopWhenPersistedStateUnavailable: true
                        )
                    }
                    return
                }

                if success {
                    logger.info("Services restarted after agent update")
                    servicesRunning = true
                    agentResponding = true
                } else {
                    servicesRunning = false
                }
            }

            logger.info("Agent update completed successfully")
            updateStatusMessage()

        } catch AgentError.requiresApproval {
            logger.warning("Agent replacement requires user approval")
            agentInstalled = false
            servicesRunning = false
            agentResponding = false
            setAgentPermissionApprovalRequired(true)
            statusMessage = "Approval Required"
            agentInstaller.openSystemSettings()

        } catch {
            logger.error("Failed to restart agent: \(error.localizedDescription, privacy: .public)")
            servicesRunning = false
            agentResponding = false
            statusMessage = "Update failed"
        }
    }

    /// The fresh-install path shared by `enableDNS()` and the first-run trial
    /// step. A caller that arrives while a fresh install runs waits for it and
    /// sees the same error. A software update unregisters the Agent before the
    /// bundle is replaced, so no install starts while one is suspended, and the
    /// update waits for a running one. A stop, quit or Uninstall waits for a
    /// running install and then unregisters the Agent, so no install starts
    /// while one runs either.
    func installAgent() async throws {
        if let agentInstallTask {
            return try await agentInstallTask.value
        }
        guard !softwareUpdateSuspended else { throw AgentError.softwareUpdateInProgress }
        guard !isStoppingDNS else { throw AgentError.servicesStopping }
        let task = Task { @MainActor in try await performAgentInstall() }
        agentInstallTask = task
        defer { agentInstallTask = nil }
        try await task.value
    }

    /// Every `AgentInstaller.install()` runs through here, so the fresh install,
    /// the restart of a dead Agent, the restore after a cancelled update and
    /// the Agent replacement never overlap.
    func registerAgent() async throws {
        try await agentInstallSerializer.run { [self] in try await agentInstaller.install() }
    }

    private func performAgentInstall() async throws {
        statusMessage = "Installing agent..."
        try await registerAgent()
        agentInstalled = true
        setAgentPermissionApprovalRequired(false)

        // The new agent needs a fresh connection.
        XPCClient.shared.resetConnection()

        // Wait for agent to become ready (XPC listener registered)
        statusMessage = "Waiting for agent..."
        try await waitForAgentReady()
    }
}
