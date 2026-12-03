// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import AppKit
import Foundation
@preconcurrency import NetworkExtension
import SystemExtensions
@preconcurrency import UserNotifications

/// "Quit and Remove Services" and Uninstall.
@MainActor
extension AppViewModel {
    /// Stops all services, uninstalls the Agent and terminates the app.
    /// An in-flight Agent install finishes before the uninstall.
    /// `servicesRemovalRequested` holds for the whole removal, so closing the
    /// first-run window meanwhile cannot register the Agent again, and an
    /// aborted quit leaves the first-run trial step available.
    func quitCompletely() async {
        guard !isStoppingDNS, !softwareUpdateSuspended else { return }
        servicesRemovalRequested = true
        defer { servicesRemovalRequested = false }

        logger.info("Quitting MacDNS completely...")
        statusMessage = "Shutting down..."
        proxyControlBounceTask?.cancel()
        dnsLifecycleGeneration &+= 1
        runtimeDNSDesired = false
        isStoppingDNS = true
        resumeDNSAfterProxyApproval = false
        defer { isStoppingDNS = false }
        cancelPendingContentFilterEnable()
        _ = try? await runningAgentInstall?.value

        // 1. Disable DNS Proxy FIRST (DNS queries pass through immediately)
        guard await disableDNSProxyForStop() else { return }
        guard await disableContentFilterForStopIfNeeded() else { return }

        // 2. Stop the resolver without changing isEnabled. state.json restores the same ON/OFF preference.
        // Uninstalling the Agent while the resolver still holds port 5335 would
        // strand it, so a failed stop aborts the quit with DNS left fail-open.
        // An unregistered Agent runs no resolver.
        var resolverStopped = false
        if !agentInstaller.isRegistered() {
            resolverStopped = true
        } else if case .success(true) = await XPCClient.shared.stopResolverAsync(force: false) {
            resolverStopped = true
        } else if case .success(true) = await XPCClient.shared.stopResolverAsync(force: true) {
            resolverStopped = true
        }

        guard resolverStopped else {
            logger.error("Quit aborted: resolver could not be stopped")
            statusMessage = "Shutdown failed - DNS Proxy disabled"
            checkServicesStatus()
            return
        }
        servicesRunning = false

        // 3. Unregister and stop Agent
        do {
            try await agentInstaller.uninstall()
            agentInstalled = false
            logger.info("Agent unregistered")
        } catch {
            logger.error("Failed to uninstall agent: \(error.localizedDescription, privacy: .public)")
        }

        // 4. Unregister app from login items
        do {
            try await appLoginItem.unregister()
            logger.info("App unregistered from login items")
        } catch {
            logger.warning(
                "Failed to unregister app from login items: \(error.localizedDescription, privacy: .public)"
            )
        }

        // 5. Reset XPC connection
        XPCClient.shared.resetConnection()

        // 6. Terminate app
        await MainActor.run {
            NSApplication.shared.terminate(nil)
        }
    }

    // MARK: - Cleanup / Uninstall

    /// Uninstall: removes what setup installed and macOS approved (LaunchAgent, Login Item,
    /// DNS Proxy and Content Filter configurations, system extensions) and the app's notifications.
    /// The notification and local network permissions stay, because no API revokes them.
    /// Returns the failure messages, empty when every step succeeded.
    func performFullCleanup() async -> [String] {
        guard !isStoppingDNS else {
            logger.warning("Full cleanup skipped because DNS teardown is already in progress")
            return ["DNS teardown is already in progress"]
        }

        var failures: [String] = []
        var rebootPending = false

        logger.info("Starting full cleanup...")
        servicesRemoved = true
        proxyControlBounceTask?.cancel()
        dnsLifecycleGeneration &+= 1
        runtimeDNSDesired = false
        isStoppingDNS = true
        resumeDNSAfterProxyApproval = false
        cancelPendingContentFilterEnable()
        defer { isStoppingDNS = false }
        // An install that finished after the uninstall would register the Agent again.
        _ = try? await runningAgentInstall?.value

        // 1. Remove the NEDNSProxyManager configuration first, before stopping
        // anything, so the configuration is never orphaned.
        do {
            try await removeDNSProxyConfiguration()
        } catch {
            logger.warning("Failed to remove DNS proxy config: \(error.localizedDescription, privacy: .public)")
            failures.append("Network configuration: \(error.localizedDescription)")
        }

        // 1b. Remove NEFilterManager configuration (Content Filter for DoH/DoT)
        do {
            try await FilterManager.shared.removeFilter()
        } catch {
            logger.warning("Failed to remove Content Filter config: \(error.localizedDescription, privacy: .public)")
            failures.append("Content Filter configuration: \(error.localizedDescription)")
        }

        // 2. Disable DNS Proxy (stops intercepting DNS immediately)
        // Note: This also disables Content Filter via ExtensionManager integration
        do {
            try await extensionManager.disableProxy()
            extensionActive = false
        } catch {
            logger.warning("Failed to disable proxy: \(error.localizedDescription, privacy: .public)")
            failures.append("DNS Proxy disable: \(error.localizedDescription)")
        }

        // 3. Stop the resolver with force=true (skips cache dump, fast shutdown)
        if agentInstalled {
            if case .failure(let error) = await XPCClient.shared.stopResolverAsync(force: true) {
                logger.warning("Cleanup resolver stop failed: \(error.localizedDescription, privacy: .public)")
            }
        }

        // 4. Unregister LaunchAgent (sends SIGTERM to agent)
        do {
            try await agentInstaller.uninstall()
            agentInstalled = false
            logger.info("Agent unregistered")
        } catch {
            if !CleanupOutcome.isExpectedAbsence(error) {
                failures.append("LaunchAgent: \(error.localizedDescription)")
            }
            logger.warning("LaunchAgent unregister failed: \(error.localizedDescription, privacy: .public)")
        }

        // 5. Reset XPC connection (agent is gone)
        XPCClient.shared.resetConnection()

        // 6. Remove Login Item (MacDNS.app)
        do {
            try await appLoginItem.unregister()
            logger.info("Login item removed")
        } catch {
            if !CleanupOutcome.isExpectedAbsence(error) {
                failures.append("Login item: \(error.localizedDescription)")
            }
            logger.debug("Login item removal: \(error.localizedDescription, privacy: .public)")
        }

        // 7. Deactivate System Extensions
        do {
            let result = try await deactivateSystemExtension(identifier: "app.macdns.dnsproxy")
            rebootPending = rebootPending || CleanupOutcome.needsReboot(result)
            logger.info("DNS Proxy deactivation result: \(result.rawValue, privacy: .public)")
        } catch {
            if !CleanupOutcome.isExpectedAbsence(error) {
                failures.append("DNS Proxy extension: \(error.localizedDescription)")
            }
            logger.debug("DNS Proxy extension deactivation: \(error.localizedDescription, privacy: .public)")
        }
        extensionManager.markSystemExtensionDeactivated()

        // 7b. Deactivate Content Filter System Extension
        do {
            let result = try await deactivateSystemExtension(identifier: "app.macdns.contentfilter")
            rebootPending = rebootPending || CleanupOutcome.needsReboot(result)
            logger.info("Content Filter deactivation result: \(result.rawValue, privacy: .public)")
        } catch {
            if !CleanupOutcome.isExpectedAbsence(error) {
                failures.append("Content Filter extension: \(error.localizedDescription)")
            }
            logger.debug("Content Filter extension deactivation: \(error.localizedDescription, privacy: .public)")
        }

        // 8. Remove the notifications MacDNS delivered or scheduled
        let notificationCenter = UNUserNotificationCenter.current()
        notificationCenter.removeAllPendingNotificationRequests()
        notificationCenter.removeAllDeliveredNotifications()

        isEnabled = false
        extensionActive = false
        invalidateProviderStateAfterUnreadableRuntimeState()
        cleanupRequiresRestart = rebootPending
        if rebootPending {
            statusMessage = "Restart your Mac to finish removing extensions"
        } else {
            statusMessage = failures.isEmpty ? "Cleanup complete" : "Some components could not be removed"
        }

        if !failures.isEmpty {
            let failureSummary = failures.joined(separator: ", ")
            let cleanupSummary = "Cleanup completed with \(failures.count) failure(s): \(failureSummary)"
            logger.warning("\(cleanupSummary, privacy: .public)")
        } else if rebootPending {
            logger.info("Cleanup requires a restart to finish extension removal")
        } else {
            logger.info("Cleanup completed successfully")
        }
        return failures
    }

    private func deactivateSystemExtension(identifier: String) async throws -> OSSystemExtensionRequest.Result {
        try await withCheckedThrowingContinuation {
            (continuation: CheckedContinuation<OSSystemExtensionRequest.Result, Error>) in
            let request = OSSystemExtensionRequest.deactivationRequest(
                forExtensionWithIdentifier: identifier,
                queue: .main
            )

            let delegate = SystemExtensionDeactivationDelegate { result in
                switch result {
                case .success(let result):
                    continuation.resume(returning: result)
                case .failure(let error):
                    continuation.resume(throwing: error)
                }
            }

            // Keep delegate alive
            objc_setAssociatedObject(request, "delegate", delegate, .OBJC_ASSOCIATION_RETAIN)

            request.delegate = delegate
            OSSystemExtensionManager.shared.submitRequest(request)
        }
    }

    private func removeDNSProxyConfiguration() async throws {
        let proxyManager = NEDNSProxyManager.shared()

        try await proxyManager.loadFromPreferences()

        guard let proto = proxyManager.providerProtocol,
            proto.providerBundleIdentifier?.contains("macdns") == true
        else {
            logger.info("No MacDNS proxy config found to remove")
            return
        }

        if proxyManager.isEnabled {
            proxyManager.isEnabled = false
            do {
                try await proxyManager.saveToPreferences()
            } catch {
                logger.warning("Failed to disable DNS proxy: \(error.localizedDescription, privacy: .public)")
                // Continue with removal even if disable fails
            }
        }

        do {
            try await proxyManager.removeFromPreferences()
            logger.info("Removed DNS proxy config")
        } catch {
            logger.warning(
                "removeFromPreferences failed: \(error.localizedDescription, privacy: .public), forcing reset..."
            )
            proxyManager.providerProtocol = nil
            try await proxyManager.saveToPreferences()
            logger.info("Forced DNS proxy config reset (protocol = nil)")
        }
    }
}

// MARK: - System Extension Deactivation Delegate

class SystemExtensionDeactivationDelegate: NSObject, OSSystemExtensionRequestDelegate {
    private let completion: (Result<OSSystemExtensionRequest.Result, Error>) -> Void
    private var hasCompleted = false

    init(completion: @escaping (Result<OSSystemExtensionRequest.Result, Error>) -> Void) {
        self.completion = completion
    }

    func request(
        _ request: OSSystemExtensionRequest,
        actionForReplacingExtension existing: OSSystemExtensionProperties,
        withExtension ext: OSSystemExtensionProperties
    ) -> OSSystemExtensionRequest.ReplacementAction {
        return .cancel
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        // For deactivation, this shouldn't happen, but handle it
    }

    func request(
        _ request: OSSystemExtensionRequest,
        didFinishWithResult result: OSSystemExtensionRequest.Result
    ) {
        guard !hasCompleted else { return }
        hasCompleted = true
        completion(.success(result))
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        guard !hasCompleted else { return }
        hasCompleted = true
        completion(.failure(error))
    }
}
