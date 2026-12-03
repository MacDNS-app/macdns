// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared

/// Reconciling the App with the Agent's runtime snapshot and the extension
/// managers.
@MainActor
extension AppViewModel {
    func scheduleServiceStateReconciliation(
        reason: String,
        wakeGeneration: UInt64? = nil,
        resetRefreshRetries: Bool = true
    ) {
        guard !isStoppingDNS, !softwareUpdateSuspended else { return }
        guard persistedStateAvailability.allowsLifecycleActions else {
            requestPersistedStateRecoveryIfNeeded()
            updateStatusMessage()
            return
        }

        if resetRefreshRetries { resetRuntimeStateRefreshRetries() }
        serviceWakeGeneration = wakeGeneration ?? serviceWakeupGate.advanceGeneration()
        serviceWakeReconciliationPending = true
        logger.debug("Service state reconciliation requested: \(reason, privacy: .public)")
        guard serviceWakeReconciliationTask == nil else { return }

        serviceWakeReconciliationTask = Task { @MainActor [weak self] in
            guard let self else { return }
            defer { serviceWakeReconciliationTask = nil }

            let transitionRetry = ServiceTransitionRetryPolicy.default
            var transitionRetryCount = 0
            var transitionElapsedNanoseconds: UInt64 = 0

            while serviceWakeReconciliationPending && !Task.isCancelled
                && !isStoppingDNS && !softwareUpdateSuspended
            {
                serviceWakeReconciliationPending = false
                let capturedWakeGeneration = serviceWakeGeneration
                let capturedLifecycleGeneration = dnsLifecycleGeneration
                let result = await XPCClient.shared.getRuntimeStateAsync()
                let generationPolicy = serviceWakeGenerationPolicy(
                    capturedWakeGeneration: capturedWakeGeneration,
                    capturedLifecycleGeneration: capturedLifecycleGeneration
                )
                guard !Task.isCancelled, !isStoppingDNS, !softwareUpdateSuspended else { return }

                switch result {
                case .success(let runtimeState):
                    guard
                        let responding = generationPolicy.agentRespondingUpdate(
                            forXPCSucceeded: true
                        )
                    else { continue }
                    agentResponding = responding

                    if runtimeState.transitionInProgress {
                        switch transitionRetry.decision(
                            retryCount: transitionRetryCount,
                            elapsedNanoseconds: transitionElapsedNanoseconds
                        ) {
                        case .retry(let delayNanoseconds):
                            transitionRetryCount += 1
                            transitionElapsedNanoseconds += delayNanoseconds
                            serviceWakeReconciliationPending = true
                            do {
                                try await Task.sleep(nanoseconds: delayNanoseconds)
                            } catch {
                                return
                            }
                        case .exhausted:
                            logger.warning(
                                "Agent still transitioning after the retry budget; deferring reconciliation"
                            )
                            transitionRetryCount = 0
                            transitionElapsedNanoseconds = 0
                            applyRuntimeStatePresentation(
                                RuntimeStatePresentationPolicy.transitioning
                            )
                            updateStatusMessage()
                            scheduleRuntimeStateRefreshRetry(
                                for: runtimeState,
                                capturedWakeGeneration: capturedWakeGeneration,
                                capturedLifecycleGeneration: capturedLifecycleGeneration
                            )
                        }
                        continue
                    }

                    transitionRetryCount = 0
                    transitionElapsedNanoseconds = 0
                    servicesRunning = runtimeState.servicesRunning
                    captivePortalDetected = runtimeState.captivePortalDetected
                    applyRuntimeStatePresentation(
                        RuntimeStatePresentationPolicy.presentation(for: runtimeState)
                    )
                    scheduleRuntimeStateRefreshRetry(
                        for: runtimeState,
                        capturedWakeGeneration: capturedWakeGeneration,
                        capturedLifecycleGeneration: capturedLifecycleGeneration
                    )
                    updateStatusMessage()

                    let authoritativeProxyEnabled: Bool
                    do {
                        authoritativeProxyEnabled = try await extensionManager.refreshProxyStatus()
                    } catch {
                        guard
                            isCurrentServiceStateRefresh(
                                capturedWakeGeneration: capturedWakeGeneration,
                                capturedLifecycleGeneration: capturedLifecycleGeneration
                            )
                        else { continue }
                        logger.warning(
                            "Failed to refresh DNS Proxy status: \(error.localizedDescription, privacy: .public)"
                        )
                        updateStatusMessage()
                        continue
                    }

                    guard
                        isCurrentServiceStateRefresh(
                            capturedWakeGeneration: capturedWakeGeneration,
                            capturedLifecycleGeneration: capturedLifecycleGeneration
                        )
                    else { continue }

                    let authoritativeFilterEnabled: Bool
                    do {
                        authoritativeFilterEnabled = try await filterManager.refreshStatus()
                    } catch {
                        guard
                            isCurrentServiceStateRefresh(
                                capturedWakeGeneration: capturedWakeGeneration,
                                capturedLifecycleGeneration: capturedLifecycleGeneration
                            )
                        else { continue }
                        logger.warning(
                            "Failed to refresh Content Filter status: \(error.localizedDescription, privacy: .public)"
                        )
                        updateStatusMessage()
                        continue
                    }

                    guard
                        isCurrentServiceStateRefresh(
                            capturedWakeGeneration: capturedWakeGeneration,
                            capturedLifecycleGeneration: capturedLifecycleGeneration
                        )
                    else { continue }

                    await reconcileServiceRuntimeState(
                        runtimeState,
                        capturedWakeGeneration: capturedWakeGeneration,
                        capturedLifecycleGeneration: capturedLifecycleGeneration,
                        authoritativeProxyEnabled: authoritativeProxyEnabled,
                        authoritativeFilterEnabled: authoritativeFilterEnabled
                    )
                case .failure(let error):
                    guard
                        let responding = generationPolicy.agentRespondingUpdate(
                            forXPCSucceeded: false
                        )
                    else { continue }
                    agentResponding = responding
                    invalidateProviderStateAfterUnreadableRuntimeState()
                    scheduleRuntimeStateRefreshRetry(
                        for: nil,
                        capturedWakeGeneration: capturedWakeGeneration,
                        capturedLifecycleGeneration: capturedLifecycleGeneration
                    )
                    logger.warning(
                        "Service state reconciliation failed: \(error.localizedDescription, privacy: .public)"
                    )
                    updateStatusMessage()
                }
            }
        }
    }

    func resetRuntimeStateRefreshRetries() {
        runtimeStateRefreshRetryGeneration &+= 1
        runtimeStateRefreshRetryTask?.cancel()
        runtimeStateRefreshRetryTask = nil
        runtimeStateRefreshRetryPolicy.reset()
    }

    private func scheduleRuntimeStateRefreshRetry(
        for runtimeState: AgentRuntimeState?,
        capturedWakeGeneration: UInt64,
        capturedLifecycleGeneration: UInt64
    ) {
        guard runtimeStateRefreshRetryTask == nil,
            let delay = runtimeStateRefreshRetryPolicy.nextDelay(
                for: runtimeState,
                runtimeDNSDesired: runtimeDNSDesired,
                isStoppingDNS: isStoppingDNS,
                softwareUpdateSuspended: softwareUpdateSuspended,
                generationsAreCurrent: serviceWakeGenerationPolicy(
                    capturedWakeGeneration: capturedWakeGeneration,
                    capturedLifecycleGeneration: capturedLifecycleGeneration
                ).isCurrent
            )
        else { return }

        let retryGeneration = runtimeStateRefreshRetryGeneration
        runtimeStateRefreshRetryTask = Task { @MainActor [weak self] in
            do {
                try await Task.sleep(nanoseconds: delay)
            } catch {
                return
            }
            guard let self, runtimeStateRefreshRetryGeneration == retryGeneration else { return }
            runtimeStateRefreshRetryTask = nil
            guard !Task.isCancelled,
                runtimeDNSDesired,
                isCurrentServiceStateRefresh(
                    capturedWakeGeneration: capturedWakeGeneration,
                    capturedLifecycleGeneration: capturedLifecycleGeneration
                )
            else { return }
            scheduleServiceStateReconciliation(
                reason: "runtime-state-retry",
                resetRefreshRetries: false
            )
        }
    }

    private func isCurrentServiceStateRefresh(
        capturedWakeGeneration: UInt64,
        capturedLifecycleGeneration: UInt64
    ) -> Bool {
        !Task.isCancelled && !isStoppingDNS && !softwareUpdateSuspended
            && serviceWakeGenerationPolicy(
                capturedWakeGeneration: capturedWakeGeneration,
                capturedLifecycleGeneration: capturedLifecycleGeneration
            ).isCurrent
    }

    func applyRuntimeStatePresentation(
        _ presentation: RuntimeStatePresentation
    ) {
        providerReport = presentation.provider
        resolverMode = presentation.resolverModeOverride ?? ProtectionStatusPolicy.resolverMode(for: protectionStatus)
    }

    /// The Agent's runtime snapshot is the only source of provider interception
    /// state. When it cannot be read the provider becomes `unknown`. The
    /// resolver's own state is left to its separate observation path.
    func invalidateProviderStateAfterUnreadableRuntimeState() {
        applyRuntimeStatePresentation(RuntimeStatePresentationPolicy.unavailable)
    }

    private func serviceWakeGenerationPolicy(
        capturedWakeGeneration: UInt64,
        capturedLifecycleGeneration: UInt64
    ) -> ServiceWakeGenerationPolicy {
        ServiceWakeGenerationPolicy(
            capturedWakeGeneration: capturedWakeGeneration,
            currentWakeGeneration: serviceWakeupGate.currentGeneration,
            capturedLifecycleGeneration: capturedLifecycleGeneration,
            currentLifecycleGeneration: dnsLifecycleGeneration
        )
    }

    private func reconcileServiceRuntimeState(
        _ runtimeState: AgentRuntimeState,
        capturedWakeGeneration: UInt64,
        capturedLifecycleGeneration: UInt64,
        authoritativeProxyEnabled: Bool,
        authoritativeFilterEnabled: Bool
    ) async {
        guard
            isCurrentServiceStateRefresh(
                capturedWakeGeneration: capturedWakeGeneration,
                capturedLifecycleGeneration: capturedLifecycleGeneration
            )
        else { return }
        guard persistedStateAvailability.allowsLifecycleActions else {
            requestPersistedStateRecoveryIfNeeded()
            return
        }

        let shouldKeepFilterEnabled = ContentFilterActivationPolicy(
            blockDohDotEnabled: blockDohDotEnabled,
            isEnabled: isEnabled,
            servicesRunning: runtimeState.servicesRunning,
            dnsProxyEnabled: true,
            captiveMode: CaptivePortalCompatibilityMode.from(
                fullBypassActive: runtimeState.captivePortalDetected,
                forwarding: runtimeState.forwarding
            ),
            licenseValid: isLicenseValid
        ).shouldKeepEnabled
        let policy = ServiceWakeReconciliationPolicy(
            runtimeState: runtimeState,
            runtimeDNSDesired: runtimeDNSDesired,
            isStoppingDNS: isStoppingDNS,
            capturedWakeGeneration: capturedWakeGeneration,
            currentWakeGeneration: serviceWakeupGate.currentGeneration,
            capturedLifecycleGeneration: capturedLifecycleGeneration,
            currentLifecycleGeneration: dnsLifecycleGeneration,
            authoritativeProxyEnabled: authoritativeProxyEnabled,
            authoritativeFilterEnabled: authoritativeFilterEnabled,
            shouldKeepContentFilterEnabled: shouldKeepFilterEnabled,
            persistedStateAvailability: persistedStateAvailability
        )
        guard policy.shouldApply else { return }

        if policy.shouldStopUnexpectedResolver {
            stopResolverStartedWithoutEnabledPreference()
            return
        }

        extensionVersionStale =
            ExtensionVersionStalePolicy(
                runningVersion: runtimeState.proxyProviderVersion,
                bundledVersion: extensionManager.bundledExtensionVersion,
                proxyEnabled: authoritativeProxyEnabled,
                activationInProgress: extensionManager.isActivationInProgress
            ).isStale

        if runtimeState.proxyControlUnreachable == false || !runtimeDNSDesired {
            proxyControlBounceAttempts = 0
            proxyControlRecoveryExhausted = false
        }
        let recoveryPolicy = ProxyBounceRecoveryPolicy(
            outageReported: runtimeState.proxyControlUnreachable,
            runtimeDNSDesired: runtimeDNSDesired,
            servicesRunning: runtimeState.servicesRunning,
            proxyEnabled: authoritativeProxyEnabled,
            activationInProgress: extensionManager.isActivationInProgress,
            replacementDrainActive: extensionManager.isReplacementDrainActive,
            drainUnconfirmed: extensionManager.replacementDrainUnconfirmed,
            bounceInProgress: proxyControlBounceInProgress,
            attemptsMade: proxyControlBounceAttempts,
            lastAttemptAt: proxyControlLastBounceAt,
            now: Date()
        )
        switch recoveryPolicy.action {
        case .bounce:
            startProxyControlBounce()
            return
        case .surfaceRestartRequired:
            proxyControlRecoveryExhausted = true
        case .none:
            break
        }
        guard !proxyControlBounceInProgress else { return }

        switch policy.proxyAction {
        case .enable:
            let proxyResult = await enableProxyAndContentFilter(
                for: capturedLifecycleGeneration,
                expectedWakeGeneration: capturedWakeGeneration,
                enableContentFilterAfterProxy: false
            )
            guard persistedStateAvailability == .loaded,
                isCurrentServiceStateRefresh(
                    capturedWakeGeneration: capturedWakeGeneration,
                    capturedLifecycleGeneration: capturedLifecycleGeneration
                )
            else {
                if dnsLifecycleGeneration != capturedLifecycleGeneration {
                    await rollbackStaleProxyEnableIfNeeded(
                        from: capturedLifecycleGeneration
                    )
                }
                return
            }
            captivePortalDetected =
                proxyResult.captivePortalDetectedAfterResolveAttempt
            resolverMode = proxyResult.resolverModeText
            guard proxyResult == .enabled else {
                updateStatusMessage()
                return
            }
        case .disable:
            cancelPendingContentFilterEnable(clearNotice: false)
            await disableDNSProxyAfterServiceStop()
            guard
                isCurrentServiceStateRefresh(
                    capturedWakeGeneration: capturedWakeGeneration,
                    capturedLifecycleGeneration: capturedLifecycleGeneration
                )
            else { return }
        case .none:
            if authoritativeProxyEnabled {
                extensionActive = true
            }
        }

        guard
            isCurrentServiceStateRefresh(
                capturedWakeGeneration: capturedWakeGeneration,
                capturedLifecycleGeneration: capturedLifecycleGeneration
            )
        else { return }

        switch policy.contentFilterAction {
        case .enable:
            enableContentFilterInBackgroundIfNeeded(reason: "service state reconciliation")
        case .disable:
            cancelPendingContentFilterEnable(clearNotice: false)
            do {
                try await extensionManager.disableContentFilter()
            } catch {
                guard
                    isCurrentServiceStateRefresh(
                        capturedWakeGeneration: capturedWakeGeneration,
                        capturedLifecycleGeneration: capturedLifecycleGeneration
                    )
                else { return }
                logger.warning(
                    "Failed to disable Content Filter during service state reconciliation: \(error.localizedDescription, privacy: .public)"
                )
            }
        case .none:
            break
        }

        guard
            isCurrentServiceStateRefresh(
                capturedWakeGeneration: capturedWakeGeneration,
                capturedLifecycleGeneration: capturedLifecycleGeneration
            )
        else { return }
        updateStatusMessage()
    }

    /// Disable → wait for provider exit → enable. Forces launchd to remove and
    /// resubmit the provider job, restoring the proxy-control Mach endpoint
    /// lost in the sysext replacement race. Content Filter re-enable happens on
    /// the follow-up reconciliation.
    private func startProxyControlBounce() {
        proxyControlBounceInProgress = true
        proxyControlBounceAttempts += 1
        proxyControlLastBounceAt = Date()
        logger.warning(
            "Proxy control unreachable; bouncing DNS Proxy configuration (attempt \(self.proxyControlBounceAttempts, privacy: .public))"
        )
        let generation = dnsLifecycleGeneration
        proxyControlBounceTask = Task { @MainActor in
            defer {
                proxyControlBounceTask = nil
                proxyControlBounceInProgress = false
                scheduleServiceStateReconciliation(reason: "proxy-control-bounce-finished")
            }
            do {
                try await ProxyControlBounce.run(
                    isCurrent: { self.isCurrentDNSLifecycle(generation) },
                    disable: { try await self.extensionManager.disableProxy() },
                    waitForExit: {
                        let exited = await DNSProxyProviderProcessInspector.waitForProviderExit(timeout: 30)
                        if !exited {
                            self.logger.warning("Proxy control bounce: provider did not exit within 30s")
                        }
                    },
                    enable: { try await self.extensionManager.enableProxy() },
                    rollbackStaleEnable: {
                        await self.rollbackStaleProxyEnableIfNeeded(from: generation)
                    }
                )
            } catch {
                logger.error("Proxy control bounce failed: \(error.localizedDescription, privacy: .public)")
            }
        }
    }

    /// Refreshes resolver and provider state from the Agent's runtime snapshot.
    /// Never modifies isEnabled, which comes from persisted state only.
    ///
    /// Re-entrant invocations (called in parallel by persisted-state recovery,
    /// `Main.swift onAppear`, and SettingsView) would otherwise fire the whole
    /// chain, including `startResolver` and log lines, twice in a row. A check
    /// excludes others for as long as it runs, and its completion opens a short
    /// cooldown. A legitimate re-check a few seconds later still goes through.
    func checkServicesStatus() {
        guard !softwareUpdateSuspended else { return }
        UpdaterManager.shared.checkForUpdatesIfStale()
        guard persistedStateAvailability.allowsLifecycleActions else {
            requestPersistedStateRecoveryIfNeeded()
            updateStatusMessage()
            return
        }
        guard !isLoading,
            !isEnablingDNS,
            !isStoppingDNS,
            !isAutoStartingServices,
            serviceStatusCheckGate.shouldStart(
                isInFlight: isServiceStatusCheckInFlight,
                lastCompletedAt: serviceStatusCheckCompletedAt,
                now: ProcessInfo.processInfo.systemUptime
            )
        else { return }
        let lifecycleGeneration = dnsLifecycleGeneration
        resetRuntimeStateRefreshRetries()
        let wakeGeneration = serviceWakeupGate.advanceGeneration()
        serviceWakeGeneration = wakeGeneration
        isServiceStatusCheckInFlight = true

        Task { @MainActor [weak self] in
            guard let self else { return }
            defer {
                self.isServiceStatusCheckInFlight = false
                self.serviceStatusCheckCompletedAt =
                    ProcessInfo.processInfo.systemUptime
            }
            await self.extensionManager.updateStatus()
            guard self.persistedStateAvailability.allowsLifecycleActions,
                self.isCurrentServiceStateRefresh(
                    capturedWakeGeneration: wakeGeneration,
                    capturedLifecycleGeneration: lifecycleGeneration
                )
            else { return }

            let runtimeResult = await XPCClient.shared.getRuntimeStateAsync()
            guard self.persistedStateAvailability.allowsLifecycleActions,
                !self.isLoading,
                self.isCurrentServiceStateRefresh(
                    capturedWakeGeneration: wakeGeneration,
                    capturedLifecycleGeneration: lifecycleGeneration
                )
            else { return }

            let running: Bool
            switch runtimeResult {
            case .success(let runtimeState):
                self.agentResponding = true
                self.scheduleRuntimeStateRefreshRetry(
                    for: runtimeState,
                    capturedWakeGeneration: wakeGeneration,
                    capturedLifecycleGeneration: lifecycleGeneration
                )
                guard !runtimeState.transitionInProgress else {
                    self.applyRuntimeStatePresentation(RuntimeStatePresentationPolicy.transitioning)
                    self.updateStatusMessage()
                    return
                }
                running = runtimeState.servicesRunning
                self.captivePortalDetected = runtimeState.captivePortalDetected
                self.applyRuntimeStatePresentation(
                    RuntimeStatePresentationPolicy.presentation(for: runtimeState)
                )
                self.extensionVersionStale =
                    ExtensionVersionStalePolicy(
                        runningVersion: runtimeState.proxyProviderVersion,
                        bundledVersion: self.extensionManager.bundledExtensionVersion,
                        proxyEnabled: self.extensionManager.proxyEnabled,
                        activationInProgress: self.extensionManager.isActivationInProgress
                    ).isStale
            case .failure(let error):
                self.agentResponding = false
                self.invalidateProviderStateAfterUnreadableRuntimeState()
                self.scheduleRuntimeStateRefreshRetry(
                    for: nil,
                    capturedWakeGeneration: wakeGeneration,
                    capturedLifecycleGeneration: lifecycleGeneration
                )
                self.logger.warning(
                    "Failed to check runtime state: \(error.localizedDescription, privacy: .public)"
                )
                self.updateStatusMessage()
                return
            }

            if running {
                guard self.isEnabled || self.isEnablingDNS else {
                    self.logger.warning("Resolver is running while DNS preference is disabled; stopping it")
                    self.stopResolverStartedWithoutEnabledPreference()
                    return
                }

                self.agentResponding = true
                self.servicesRunning = true
                self.updateStatusMessage()

                if !self.captivePortalDetected && !self.extensionManager.proxyEnabled {
                    Task { @MainActor in
                        guard self.persistedStateAvailability.allowsLifecycleActions,
                            !self.isStoppingDNS,
                            self.dnsLifecycleGeneration == lifecycleGeneration
                        else { return }
                        _ = await self.enableProxyAndContentFilter(for: lifecycleGeneration)
                        guard self.persistedStateAvailability.allowsLifecycleActions,
                            self.isCurrentDNSLifecycle(lifecycleGeneration)
                        else { return }
                        self.updateStatusMessage()
                    }
                } else if self.shouldEnableContentFilter {
                    self.enableContentFilterInBackgroundIfNeeded(reason: "Block DoH & DoT")
                }

                self.loadLicenseInfo()
            } else {
                self.agentResponding = true
                self.servicesRunning = false
                self.updateStatusMessage()
                self.cancelPendingContentFilterEnable(clearNotice: false)
                Task { @MainActor in
                    guard self.persistedStateAvailability.allowsLifecycleActions,
                        self.dnsLifecycleGeneration == lifecycleGeneration
                    else { return }
                    await self.disableContentFilterIfNotNeeded()
                }

                let recoveryPolicy = ServiceRecoveryProxyPolicy(
                    isEnabled: self.isEnabled,
                    isUpdatingAgent: self.isUpdatingAgent,
                    isStoppingServices: self.isStoppingDNS,
                    dnsProxyEnabled: self.extensionManager.proxyEnabled,
                    persistedStateAvailability: self.persistedStateAvailability
                )

                // No immediate recovery will run, so disable the proxy and let DNS pass through.
                if recoveryPolicy.shouldDisableProxyBeforeAutoStart {
                    Task { @MainActor in
                        guard self.persistedStateAvailability.allowsLifecycleActions,
                            self.dnsLifecycleGeneration == lifecycleGeneration
                        else { return }
                        await self.disableDNSProxyAfterServiceStop()
                    }
                }

                if recoveryPolicy.shouldAttemptAutoStart && !self.isAutoStartingServices {
                    self.isAutoStartingServices = true
                    self.logger.info("Services not running but isEnabled=true, attempting to start...")
                    Task { @MainActor in
                        defer { self.isAutoStartingServices = false }
                        guard self.persistedStateAvailability.allowsLifecycleActions,
                            self.isCurrentDNSLifecycle(lifecycleGeneration)
                        else { return }

                        let success: Bool
                        switch await XPCClient.shared.startResolverAsync() {
                        case .success(let didStart):
                            success = didStart
                        case .failure(let error):
                            self.logger.error(
                                "Failed to auto-start services: \(error.localizedDescription, privacy: .public)"
                            )
                            success = false
                        }

                        guard self.persistedStateAvailability.allowsLifecycleActions,
                            self.isCurrentDNSLifecycle(lifecycleGeneration)
                        else {
                            if success {
                                await self.stopServicesAfterStaleStart(
                                    from: lifecycleGeneration,
                                    stopWhenPersistedStateUnavailable: true
                                )
                            }
                            return
                        }

                        if success {
                            self.logger.info("Services started successfully")
                            self.servicesRunning = true
                            self.agentResponding = true
                            if !self.extensionManager.proxyEnabled {
                                _ = await self.enableProxyAndContentFilter(for: lifecycleGeneration)
                                guard self.persistedStateAvailability.allowsLifecycleActions,
                                    self.isCurrentDNSLifecycle(lifecycleGeneration)
                                else {
                                    await self.stopServicesAfterStaleStart(
                                        from: lifecycleGeneration,
                                        stopWhenPersistedStateUnavailable: true
                                    )
                                    return
                                }
                                self.updateStatusMessage()
                            } else if self.shouldEnableContentFilter {
                                self.enableContentFilterInBackgroundIfNeeded(reason: "Block DoH & DoT")
                            }
                        } else {
                            self.logger.debug("Failed to auto-start services (license may be blocked)")
                            if recoveryPolicy.shouldDisableProxyAfterAutoStartFailure {
                                await self.disableDNSProxyAfterServiceStop()
                                self.updateStatusMessage()
                            }
                        }
                        self.updateStatusMessage()
                    }
                }

                self.loadLicenseInfo()
            }
        }
    }
}
