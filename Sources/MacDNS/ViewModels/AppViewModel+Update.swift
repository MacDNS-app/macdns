// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation

/// Stopping and restoring services around a software update, and the Agent's
/// update cache.
@MainActor
extension AppViewModel {
    func performSoftwareUpdateStop(_ step: SoftwareUpdateLifecycle.StopStep) async -> Bool {
        switch step {
        case .disableDNSProxy:
            guard !isStoppingDNS, !isEnablingDNS, !isAutoStartingServices,
                !isUpdatingAgent, runningAgentInstall == nil, fullConfigSaveCoordinator.isIdle
            else {
                logger.warning("Update installation deferred while a service or configuration change is pending")
                return false
            }
            agentWasRegisteredBeforeSoftwareUpdate = agentInstaller.isRegistered()
            runtimeWasDesiredBeforeSoftwareUpdate = runtimeDNSDesired
            proxyControlBounceTask?.cancel()
            softwareUpdateSuspended = true
            resetRuntimeStateRefreshRetries()
            dnsLifecycleGeneration &+= 1
            runtimeDNSDesired = false
            resumeDNSAfterProxyApproval = false
            cancelPendingContentFilterEnable()
            statusMessage = "Preparing update..."
            logger.info("Preparing software update: releasing DNS traffic before stopping the Agent")
            return await disableDNSProxyForStop()
        case .disableContentFilter:
            return await disableContentFilterForStopIfNeeded()
        case .unregisterAgent:
            do {
                // launchd sends SIGTERM and waits for the Agent's resolver shutdown to finish.
                try await agentInstaller.uninstall()
                XPCClient.shared.resetConnection()
                agentInstalled = false
                agentResponding = false
                servicesRunning = false
                invalidateProviderStateAfterUnreadableRuntimeState()
                logger.info("Software update ready: Agent terminated and XPC connection cleared")
                return true
            } catch {
                logger.error("Update preparation failed: \(error.localizedDescription, privacy: .public)")
                statusMessage = "Update preparation failed"
                return false
            }
        }
    }

    func restoreAfterCancelledSoftwareUpdate() async {
        guard softwareUpdateSuspended else { return }
        defer {
            softwareUpdateSuspended = false
            runtimeDNSDesired = runtimeWasDesiredBeforeSoftwareUpdate
            dnsLifecycleGeneration &+= 1
            requestPersistedStateRecoveryIfNeeded()
            checkAgentAndExtensionStatus()
            checkServicesStatus()
        }
        logger.info("Update did not finish: restoring the previous Agent registration")
        guard agentWasRegisteredBeforeSoftwareUpdate else { return }
        do {
            try await registerAgent()
            XPCClient.shared.resetConnection()
            try await waitForAgentReady(timeout: 10)
            agentInstalled = true
            agentResponding = true
        } catch {
            logger.error(
                "Failed to restore Agent after update cancellation: \(error.localizedDescription, privacy: .public)")
            statusMessage = "Could not restore services after update"
        }
    }

    // MARK: - Update Info

    /// Reads the Agent cache, including updates detected before the App started observing.
    func loadUpdateInfo(presentIfAvailable: Bool = false) {
        updateInfoLoader.refresh(presentIfAvailable: presentIfAvailable)
    }
}
