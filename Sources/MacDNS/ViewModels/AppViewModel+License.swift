// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared

/// License state: loading, activation, refresh, and the reaction to the
/// Agent's license-change wake-ups.
@MainActor
extension AppViewModel {
    func scheduleLicenseStatusReconciliation(
        wakeGeneration: UInt64
    ) {
        licenseStatusWakeGeneration = wakeGeneration
        licenseStatusWakePending = true
        logger.info("License status changed notification received")
        guard licenseStatusWakeTask == nil else { return }

        licenseStatusWakeTask = Task { @MainActor [weak self] in
            guard let self else { return }
            defer { licenseStatusWakeTask = nil }

            while licenseStatusWakePending {
                licenseStatusWakePending = false
                let capturedWakeGeneration = licenseStatusWakeGeneration
                let capturedLifecycleGeneration = dnsLifecycleGeneration
                let result = await XPCClient.shared.getLicenseInfoAsync()

                switch result {
                case .success(let info):
                    let policy = licenseStatusWakeResponsePolicy(
                        info: info,
                        capturedWakeGeneration: capturedWakeGeneration,
                        capturedLifecycleGeneration: capturedLifecycleGeneration
                    )
                    guard
                        let responding = policy.agentRespondingUpdate(
                            forXPCSucceeded: true
                        )
                    else { continue }

                    agentResponding = responding
                    licenseInfo = info
                    await applyLicenseStatusWake(
                        policy,
                        capturedWakeGeneration: capturedWakeGeneration
                    )

                case .failure(let error):
                    let policy = licenseStatusWakeResponsePolicy(
                        info: licenseInfo ?? LicenseInfoLoadFailurePolicy.failClosedInfo(),
                        capturedWakeGeneration: capturedWakeGeneration,
                        capturedLifecycleGeneration: capturedLifecycleGeneration
                    )
                    guard
                        let responding = policy.agentRespondingUpdate(
                            forXPCSucceeded: false
                        )
                    else { continue }

                    agentResponding = responding
                    logger.warning(
                        "License status reconciliation failed: \(error.localizedDescription, privacy: .public)"
                    )
                    updateStatusMessage()
                }
            }
        }
    }

    private func licenseStatusWakeResponsePolicy(
        info: LicenseInfo,
        capturedWakeGeneration: UInt64,
        capturedLifecycleGeneration: UInt64
    ) -> LicenseStatusWakeResponsePolicy {
        LicenseStatusWakeResponsePolicy(
            authoritativeInfo: info,
            isEnabled: isEnabled,
            isStoppingDNS: isStoppingDNS || softwareUpdateSuspended,
            capturedWakeGeneration: capturedWakeGeneration,
            currentWakeGeneration: licenseStatusWakeupGate.currentGeneration,
            capturedLifecycleGeneration: capturedLifecycleGeneration,
            currentLifecycleGeneration: dnsLifecycleGeneration,
            persistedStateAvailability: persistedStateAvailability
        )
    }

    private func applyLicenseStatusWake(
        _ policy: LicenseStatusWakeResponsePolicy,
        capturedWakeGeneration: UInt64
    ) async {
        switch policy.lifecycleAction {
        case .none:
            updateStatusMessage()

        case .reconcile:
            if !runtimeDNSDesired {
                dnsLifecycleGeneration &+= 1
            }
            runtimeDNSDesired = true
            logger.info("License valid, reconciling resolver and proxy state")
            checkServicesStatus()
            updateStatusMessage()

        case .disable:
            if runtimeDNSDesired {
                dnsLifecycleGeneration &+= 1
            }
            runtimeDNSDesired = false
            let lifecycleGeneration = dnsLifecycleGeneration
            cancelPendingContentFilterEnable()

            if extensionManager.proxyEnabled {
                logger.warning("License invalid, disabling proxy")
                do {
                    try await extensionManager.disableProxy()
                } catch {
                    guard
                        isCurrentLicenseStatusWake(
                            capturedWakeGeneration,
                            lifecycleGeneration: lifecycleGeneration
                        )
                    else { return }
                    logger.error(
                        "Failed to disable proxy: \(error.localizedDescription, privacy: .public)"
                    )
                }
            }

            guard
                isCurrentLicenseStatusWake(
                    capturedWakeGeneration,
                    lifecycleGeneration: lifecycleGeneration
                )
            else { return }
            servicesRunning = false
            await disableContentFilterForLicenseStatusWake(
                capturedWakeGeneration: capturedWakeGeneration,
                lifecycleGeneration: lifecycleGeneration
            )
            guard
                isCurrentLicenseStatusWake(
                    capturedWakeGeneration,
                    lifecycleGeneration: lifecycleGeneration
                )
            else { return }
            updateStatusMessage()
        }
    }

    private func isCurrentLicenseStatusWake(
        _ wakeGeneration: UInt64,
        lifecycleGeneration: UInt64
    ) -> Bool {
        licenseStatusWakeupGate.currentGeneration == wakeGeneration
            && dnsLifecycleGeneration == lifecycleGeneration
            && !isStoppingDNS
    }

    private func disableContentFilterForLicenseStatusWake(
        capturedWakeGeneration: UInt64,
        lifecycleGeneration: UInt64
    ) async {
        guard
            isCurrentLicenseStatusWake(
                capturedWakeGeneration,
                lifecycleGeneration: lifecycleGeneration
            ),
            shouldDisableContentFilter
        else { return }

        do {
            try await extensionManager.disableContentFilter()
            guard
                isCurrentLicenseStatusWake(
                    capturedWakeGeneration,
                    lifecycleGeneration: lifecycleGeneration
                )
            else { return }
            logger.info("Content Filter disabled because license is not admissible")
            clearExtensionNoticeIfResolved()
        } catch {
            guard
                isCurrentLicenseStatusWake(
                    capturedWakeGeneration,
                    lifecycleGeneration: lifecycleGeneration
                )
            else { return }
            logger.warning(
                "Failed to disable Content Filter for license status: \(error.localizedDescription, privacy: .public)"
            )
        }
    }

    // MARK: - License Management

    func loadLicenseInfo() {
        guard !isLoadingLicense else { return }

        isLoadingLicense = true
        let capturedWakeGeneration = licenseStatusWakeupGate.currentGeneration

        Task { @MainActor [weak self] in
            guard let self else { return }
            defer { isLoadingLicense = false }

            let result = await XPCClient.shared.getLicenseInfoAsync()
            guard
                capturedWakeGeneration
                    == licenseStatusWakeupGate.currentGeneration
            else { return }

            switch result {
            case .success(let info):
                licenseInfo = info
                agentResponding = true

            case .failure(let error):
                agentResponding = false
                let canUseFileFallback = agentInstaller.canUseStateFileFallback()
                licenseInfo = LicenseInfoLoadFailurePolicy.resolve(
                    lastAuthoritativeInfo: licenseInfo,
                    canUseFileFallback: canUseFileFallback
                ) {
                    self.loadLicenseFromFile()
                }
                logger.warning(
                    "License info load failed: \(error.localizedDescription, privacy: .public)"
                )
            }

            updateStatusMessage()
        }
    }

    /// Reads license state directly only when the Agent cannot execute.
    private func loadLicenseFromFile() -> LicenseInfo? {
        let outcome = LicenseInfoFileFallback(
            path: PathResolver.licenseFile
        ).load()
        if let failureDescription = outcome.failureDescription {
            logger.error(
                "License file fallback is fail-closed: \(failureDescription, privacy: .public)"
            )
        }
        return outcome.info
    }

    func activateLicense(key: String) {
        guard !isLoadingLicense else { return }

        Task { @MainActor [weak self] in
            guard let self, await performLicenseActivation(key: key) else { return }
            loadLicenseInfo()
        }
    }

    /// Publishes `licenseActivationFeedback` and returns true when the key is
    /// active on this machine. A timeout reloads the license, because the agent
    /// may still finish the activation.
    func performLicenseActivation(key: String) async -> Bool {
        guard !isLoadingLicense else { return false }
        licenseActivationFeedback = nil

        let outcome: Result<LicenseActivationResult, XPCError>
        do {
            isLoadingLicense = true
            defer { isLoadingLicense = false }
            outcome = await XPCClient.shared.activateLicenseAsync(licenseKey: key)
        }

        let feedback = LicenseActivationFeedback(outcome: outcome)
        licenseActivationFeedback = feedback
        if feedback.reloadsLicense {
            loadLicenseInfo()
        }
        return feedback.isSuccess
    }

    func refreshLicenseStatus() {
        guard !isLoadingLicense else { return }

        isLoadingLicense = true

        Task { @MainActor [weak self] in
            let result = await XPCClient.shared.validateLicenseAsync()
            guard let self = self else { return }

            let info: LicenseInfo?
            switch result {
            case .success(let validated):
                info = validated
            case .failure(let error):
                self.logger.warning("License refresh failed: \(error.localizedDescription, privacy: .public)")
                info = nil
            }

            self.licenseInfo = LicenseInfoLoadFailurePolicy.resolveRefresh(
                refreshed: info,
                lastAuthoritativeInfo: self.licenseInfo,
                canUseFileFallback: self.agentInstaller.canUseStateFileFallback()
            ) {
                self.loadLicenseFromFile()
            }
            self.agentResponding = info != nil
            self.isLoadingLicense = false
            self.updateStatusMessage()
        }
    }
}
