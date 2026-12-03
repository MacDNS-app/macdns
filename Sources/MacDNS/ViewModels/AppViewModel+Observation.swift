// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import AppKit
import Combine
import Foundation
import Shared

/// Observers of the extension managers, app activation and Darwin wake-up
/// hints. Each one only hands work to the reconciliation paths.
@MainActor
extension AppViewModel {
    func observeExtensionStatus() {
        extensionManager.$proxyEnabled
            .receive(on: DispatchQueue.main)
            .sink { [weak self] _ in
                self?.extensionActive = self?.extensionManager.isActive ?? false
                self?.updateStatusMessage()
            }
            .store(in: &cancellables)

        extensionManager.$isActive
            .receive(on: DispatchQueue.main)
            .sink { [weak self] isActive in
                self?.extensionActive = isActive
                self?.updateStatusMessage()
            }
            .store(in: &cancellables)

        extensionManager.$needsUserApproval
            .combineLatest(filterManager.$needsUserApproval)
            .receive(on: DispatchQueue.main)
            .sink { [weak self] proxyNeedsApproval, filterNeedsApproval in
                guard let self = self else { return }
                self.refreshPermissionApprovalState(
                    proxyNeedsApproval: proxyNeedsApproval,
                    filterNeedsApproval: filterNeedsApproval
                )
                self.extensionNotice.applyApprovalStatus(
                    proxyNeedsApproval: proxyNeedsApproval,
                    filterNeedsApproval: filterNeedsApproval
                )
                self.updateStatusMessage()

                let recoveryPolicy = ContentFilterApprovalRecoveryPolicy(
                    proxyNeedsApproval: proxyNeedsApproval,
                    filterNeedsApproval: filterNeedsApproval,
                    shouldEnableContentFilter: self.shouldEnableContentFilter,
                    restartRequired: self.extensionNotice == .restartRequired
                        || self.extensionManager.activationRequiresRestart
                        || self.filterManager.activationRequiresRestart
                )
                if recoveryPolicy.shouldRetryContentFilterEnable {
                    self.enableContentFilterInBackgroundIfNeeded(reason: "Block DoH & DoT")
                }

                let dnsRecoveryPolicy = DNSProxyApprovalRecoveryPolicy(
                    resumeRequested: self.resumeDNSAfterProxyApproval,
                    proxyNeedsApproval: proxyNeedsApproval,
                    restartRequired: self.extensionManager.activationRequiresRestart,
                    runtimeDNSDesired: self.runtimeDNSDesired,
                    protectionActive: self.protectionStatus.protectionActive,
                    isEnablingDNS: self.isEnablingDNS,
                    isStoppingDNS: self.isStoppingDNS
                )
                if dnsRecoveryPolicy.shouldResumeDNS {
                    self.resumeDNSAfterProxyApproval = false
                    self.enableDNS()
                }
            }
            .store(in: &cancellables)

        // A replacement drain disables the Content Filter together with the
        // proxy. Its own outcome is the only deterministic trigger that brings
        // the filter back. A Darwin wake-up may never arrive.
        extensionManager.$lastReplacementDrainOutcome
            .compactMap { $0 }
            .receive(on: DispatchQueue.main)
            .sink { [weak self] outcome in
                guard let self = self else { return }
                let policy = ReplacementDrainReconciliationPolicy(outcome: outcome)
                guard policy.shouldScheduleReconciliation else { return }
                self.scheduleServiceStateReconciliation(reason: policy.reason)
            }
            .store(in: &cancellables)

        let restartFromRecovery =
            $proxyControlRecoveryExhausted
            .combineLatest(extensionManager.$replacementDrainUnconfirmed)
            .map { $0 || $1 }

        extensionManager.$activationRequiresRestart
            .combineLatest(
                filterManager.$activationRequiresRestart, $extensionVersionStale,
                restartFromRecovery
            )
            .receive(on: DispatchQueue.main)
            .sink { [weak self] proxyRequiresRestart, filterRequiresRestart, versionStale, recoveryExhausted in
                guard let self = self else { return }
                if proxyRequiresRestart || filterRequiresRestart || versionStale
                    || recoveryExhausted
                {
                    self.setExtensionNotice(.restartRequired)
                } else {
                    self.extensionNotice.clearRestartRequiredIfResolved(
                        proxyRequiresRestart: proxyRequiresRestart,
                        filterRequiresRestart: filterRequiresRestart,
                        versionStale: versionStale,
                        recoveryExhausted: recoveryExhausted
                    )
                    self.updateStatusMessage()
                }
            }
            .store(in: &cancellables)
    }

    func observeApplicationActivation() {
        NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)
            .receive(on: DispatchQueue.main)
            .sink { [weak self] _ in
                guard let self else { return }
                if persistedStateAvailability != .loaded {
                    requestPersistedStateRecoveryIfNeeded()
                }
                refreshApprovalStateAfterExternalChange()
                updateInfoLoader.retryPendingPresentation()
                checkServicesStatus()
            }
            .store(in: &cancellables)
    }

    private func refreshApprovalStateAfterExternalChange() {
        guard agentNeedsPermissionApproval || needsPermissionApproval else { return }

        let agentWasPending = agentNeedsPermissionApproval
        let agentRequiresApproval = agentInstaller.requiresApproval()
        setAgentPermissionApprovalRequired(agentRequiresApproval)
        extensionNotice.applyApprovalStatus(
            proxyNeedsApproval: extensionManager.needsUserApproval,
            filterNeedsApproval: filterManager.needsUserApproval
        )
        updateStatusMessage()

        guard agentWasPending && !agentRequiresApproval else { return }
        if FreshInstallSetupPolicy.resumesEnableAfterAgentApproval(
            agentSetupRequired: persistedStateAvailability == .agentSetupRequired,
            setupGeneration: freshInstallSetupGeneration,
            currentGeneration: dnsLifecycleGeneration,
            runtimeDNSDesired: runtimeDNSDesired,
            isEnablingDNS: isEnablingDNS,
            isStoppingDNS: isStoppingDNS
        ) {
            enableDNS()
        } else {
            checkAgentAndExtensionStatus()
        }
    }

    func observeServicesStatusChanges() {
        let center = CFNotificationCenterGetDarwinNotifyCenter()
        let observer = Unmanaged.passUnretained(self).toOpaque()

        CFNotificationCenterAddObserver(
            center,
            observer,
            { _, observer, _, _, _ in
                guard let observer = observer else { return }
                let viewModel = Unmanaged<AppViewModel>.fromOpaque(observer).takeUnretainedValue()
                viewModel.signalServiceWakeup()
            },
            DarwinNotifications.proxyEnable,
            nil,
            .deliverImmediately
        )

        CFNotificationCenterAddObserver(
            center,
            observer,
            { _, observer, _, _, _ in
                guard let observer = observer else { return }
                let viewModel = Unmanaged<AppViewModel>.fromOpaque(observer).takeUnretainedValue()
                viewModel.signalServiceWakeup()
            },
            DarwinNotifications.proxyDisable,
            nil,
            .deliverImmediately
        )

        // Register for provider interception-state changes so the UI reflects
        // real interception once the control challenge validates (bypass off).
        CFNotificationCenterAddObserver(
            center,
            observer,
            { _, observer, _, _, _ in
                guard let observer = observer else { return }
                let viewModel = Unmanaged<AppViewModel>.fromOpaque(observer).takeUnretainedValue()
                viewModel.signalServiceWakeup()
            },
            DarwinNotifications.proxyInterceptionChanged,
            nil,
            .deliverImmediately
        )

        // Persistent proxy-control outage reported by the Agent. Wake-up hint
        // only, because recovery decisions read the authenticated runtime snapshot.
        CFNotificationCenterAddObserver(
            center,
            observer,
            { _, observer, _, _, _ in
                guard let observer = observer else { return }
                let viewModel = Unmanaged<AppViewModel>.fromOpaque(observer).takeUnretainedValue()
                viewModel.signalServiceWakeup()
            },
            DarwinNotifications.proxyControlOutageChanged,
            nil,
            .deliverImmediately
        )

        CFNotificationCenterAddObserver(
            center,
            observer,
            { _, observer, _, _, _ in
                guard let observer = observer else { return }
                let viewModel = Unmanaged<AppViewModel>.fromOpaque(observer).takeUnretainedValue()
                viewModel.signalLicenseStatusWakeup()
            },
            DarwinNotifications.licenseStatusChanged,
            nil,
            .deliverImmediately
        )

        CFNotificationCenterAddObserver(
            center,
            observer,
            { _, observer, _, _, _ in
                guard let observer = observer else { return }
                let viewModel = Unmanaged<AppViewModel>.fromOpaque(observer).takeUnretainedValue()
                DispatchQueue.main.async {
                    viewModel.handleUpdateAvailable()
                }
            },
            DarwinNotifications.updateAvailable,
            nil,
            .deliverImmediately
        )
    }

    /// Front-door coalescing for unauthenticated Darwin wake-ups.
    ///
    /// Called directly from the notification callback. The decision to hop to
    /// the main actor is made synchronously under a lock, so a notification
    /// flood cannot build an unbounded main-queue backlog.
    nonisolated func signalServiceWakeup() {
        guard serviceWakeupGate.begin() else { return }

        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            let wakeGeneration = serviceWakeupGate.complete()
            scheduleServiceStateReconciliation(
                reason: "proxy-wakeup",
                wakeGeneration: wakeGeneration
            )
        }
    }

    nonisolated func signalLicenseStatusWakeup() {
        guard licenseStatusWakeupGate.begin() else { return }

        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            let wakeGeneration = licenseStatusWakeupGate.complete()
            scheduleLicenseStatusReconciliation(
                wakeGeneration: wakeGeneration
            )
        }
    }

    private func handleUpdateAvailable() {
        logger.info("Update available notification received")
        loadUpdateInfo(presentIfAvailable: true)
    }

    func observeCaptivePortalNotifications() {
        let observer = Unmanaged.passUnretained(self).toOpaque()
        let center = CFNotificationCenterGetDarwinNotifyCenter()

        // Captive notifications only wake authoritative Agent reconciliation.
        CFNotificationCenterAddObserver(
            center,
            observer,
            { _, observer, _, _, _ in
                guard let observer else { return }
                let viewModel = Unmanaged<AppViewModel>.fromOpaque(observer).takeUnretainedValue()
                viewModel.signalServiceWakeup()
            },
            DarwinNotifications.captivePortalDetected,
            nil,
            .deliverImmediately
        )

        // The notification name never determines runtime state.
        CFNotificationCenterAddObserver(
            center,
            observer,
            { _, observer, _, _, _ in
                guard let observer else { return }
                let viewModel = Unmanaged<AppViewModel>.fromOpaque(observer).takeUnretainedValue()
                viewModel.signalServiceWakeup()
            },
            DarwinNotifications.captivePortalResolved,
            nil,
            .deliverImmediately
        )
    }
}
