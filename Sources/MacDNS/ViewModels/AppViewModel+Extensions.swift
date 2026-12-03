// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation

/// The DNS Proxy and Content Filter configurations: enabling, disabling and
/// rolling back, in the order the lifecycle requires.
@MainActor
extension AppViewModel {
    // MARK: - Proxy & Content Filter Control

    /// `setupGeneration` is the fresh install setup's attempt, whose DNS
    /// Proxy registration waits for Continue on "Allow DNS filtering".
    func ensureDNSProxyConfigured(setupGeneration: UInt64? = nil) async throws {
        await extensionManager.updateStatus()

        if !extensionManager.isActive {
            logger.info("Activating extension...")
            try await extensionManager.activate(beforeRegistering: { [weak self] in
                guard let self, let setupGeneration else { return }
                await awaitFirstRunContinue(
                    on: .dnsFilter,
                    stepDone: extensionManager.isActive,
                    generation: setupGeneration
                )
                guard persistedStateAvailability == .loaded,
                    isCurrentDNSLifecycle(setupGeneration)
                else { throw CancellationError() }
            })
            await extensionManager.updateStatus()
        }

        extensionActive = extensionManager.isActive

        guard extensionManager.isActive else {
            throw ExtensionError.activationFailed("DNS Proxy did not become configured")
        }

        refreshPermissionApprovalState()
    }

    func disableDNSProxyBeforeResolverStartIfNeeded() async throws {
        let startOrderPolicy = DNSProxyStartOrderPolicy(
            dnsProxyEnabledBeforeResolverStart: extensionManager.proxyEnabled
        )
        guard startOrderPolicy.shouldDisableProxyBeforeResolverStart else { return }

        try await extensionManager.disableProxy()
    }

    /// Enables the DNS Proxy, and the Content Filter when Block DoH & DoT is on.
    /// Use this instead of calling extensionManager.enableProxy() directly.
    private func ensureDNSProxyEnabled() async throws {
        try await ensureDNSProxyConfigured()

        if !extensionManager.proxyEnabled {
            try await extensionManager.enableProxy()
        }

        extensionActive = extensionManager.isActive

        guard extensionManager.proxyEnabled else {
            throw ExtensionError.activationFailed("DNS Proxy did not become enabled")
        }

        refreshPermissionApprovalState()
    }

    @discardableResult
    func enableProxyAndContentFilter(
        for lifecycleGeneration: UInt64,
        expectedWakeGeneration: UInt64? = nil,
        enableContentFilterAfterProxy: Bool = true
    ) async -> ProxyEnableResult {
        guard isCurrentDNSLifecycle(lifecycleGeneration),
            isCurrentServiceWake(expectedWakeGeneration)
        else { return .inactive }

        guard !captivePortalDetected else {
            logger.info("Skipping proxy enable while captive portal bypass is active")
            return .captivePortalBypass
        }

        // Capture the Agent's generation before the await so a resolver
        // stop/start during activation can be detected afterwards.
        let preEnableRuntimeState: AgentRuntimeState?
        if case .success(let preState) = await XPCClient.shared.getRuntimeStateAsync() {
            preEnableRuntimeState = preState
        } else {
            preEnableRuntimeState = nil
        }

        guard
            ProxyEnableRuntimeValidationPolicy.canStartProxyEnable(
                preEnableRuntimeState: preEnableRuntimeState,
                appLifecycleIsCurrent: isCurrentDNSLifecycle(lifecycleGeneration)
                    && isCurrentServiceWake(expectedWakeGeneration),
                runtimeDNSDesired: runtimeDNSDesired,
                isStopping: isStoppingDNS
            ),
            let expectedAgentGeneration = preEnableRuntimeState?.lifecycleGeneration
        else {
            logger.warning("Skipping proxy enable without healthy authoritative runtime state")
            scheduleServiceStateReconciliation(reason: "proxy-enable-admission")
            return .inactive
        }

        do {
            try await ensureDNSProxyEnabled()
            guard isCurrentDNSLifecycle(lifecycleGeneration) else {
                await rollbackStaleProxyEnableIfNeeded(from: lifecycleGeneration)
                return .inactive
            }
            guard isCurrentServiceWake(expectedWakeGeneration) else { return .inactive }

            if await disableProxyIfCaptivePortalBypassBecameActive() {
                return .captivePortalBypass
            }

            guard
                await proxyEnableSurvivesRuntimeRevalidation(
                    lifecycleGeneration: lifecycleGeneration,
                    expectedWakeGeneration: expectedWakeGeneration,
                    expectedAgentGeneration: expectedAgentGeneration
                )
            else {
                guard isCurrentServiceWake(expectedWakeGeneration) else { return .inactive }
                await rollbackRejectedProxyEnable(from: lifecycleGeneration)
                scheduleServiceStateReconciliation(reason: "proxy-enable-revalidation")
                return .inactive
            }

            if enableContentFilterAfterProxy {
                enableContentFilterInBackgroundIfNeeded(reason: "Block DoH & DoT")
            }
            return .enabled
        } catch {
            guard isCurrentDNSLifecycle(lifecycleGeneration) else {
                await rollbackStaleProxyEnableIfNeeded(from: lifecycleGeneration)
                return .inactive
            }
            guard isCurrentServiceWake(expectedWakeGeneration) else { return .inactive }
            // An enable deferred by a replacement drain is not a failure. The
            // drain replays it once the extension swap completes.
            if !extensionManager.isReplacementDrainActive {
                logger.error("Failed to enable proxy: \(error.localizedDescription, privacy: .public)")
            }
            refreshPermissionApprovalState()
            if case ExtensionError.activationRequiresReboot = error {
                setExtensionNotice(.restartRequired)
            } else if extensionManager.needsUserApproval {
                resumeDNSAfterProxyApproval = true
            }
            return .inactive
        }
    }

    /// Revalidates the Agent's runtime state after the proxy activation await.
    ///
    /// Returns false when the Agent restarted, is transitioning, stopped the
    /// resolver, entered captive bypass, or its state cannot be read.
    private func proxyEnableSurvivesRuntimeRevalidation(
        lifecycleGeneration: UInt64,
        expectedWakeGeneration: UInt64?,
        expectedAgentGeneration: UInt64
    ) async -> Bool {
        var postState: AgentRuntimeState?
        if case .success(let state) = await XPCClient.shared.getRuntimeStateAsync() {
            postState = state
        }

        return ProxyEnableRuntimeValidationPolicy.shouldKeepProxyEnabled(
            postEnableRuntimeState: postState,
            expectedAgentLifecycleGeneration: expectedAgentGeneration,
            appLifecycleIsCurrent: isCurrentDNSLifecycle(lifecycleGeneration)
                && isCurrentServiceWake(expectedWakeGeneration),
            runtimeDNSDesired: runtimeDNSDesired,
            isStopping: isStoppingDNS
        )
    }

    private func disableProxyIfCaptivePortalBypassBecameActive() async -> Bool {
        guard captivePortalDetected else { return false }

        cancelPendingContentFilterEnable(clearNotice: false)

        if extensionManager.proxyEnabled {
            do {
                try await extensionManager.disableProxy()
            } catch {
                logger.error(
                    "Failed to disable proxy for captive portal bypass: \(error.localizedDescription, privacy: .public)"
                )
            }
        }

        applyRuntimeStatePresentation(RuntimeStatePresentationPolicy.captiveBypass)
        updateStatusMessage()
        return true
    }

    /// Coalesces concurrent enable requests. `FilterManager` serializes the
    /// underlying preference transaction with disable and removal requests.
    func enableContentFilterInBackgroundIfNeeded(reason: String) {
        guard blockDohDotEnabled, runtimeDNSDesired, !isStoppingDNS else { return }
        guard contentFilterEnableTask == nil else { return }

        if filterManager.filterEnabled {
            clearExtensionNoticeIfResolved()
            return
        }

        contentFilterEnableGeneration += 1
        let generation = contentFilterEnableGeneration

        contentFilterEnableTask = Task { @MainActor [weak self] in
            guard let self = self else { return }
            defer {
                if self.contentFilterEnableGeneration == generation {
                    self.contentFilterEnableTask = nil
                }
            }

            do {
                try Task.checkCancellation()
                guard self.shouldKeepContentFilterEnabled else { return }

                try await self.extensionManager.enableContentFilter()

                try Task.checkCancellation()
                if !self.shouldKeepContentFilterEnabled {
                    try await self.extensionManager.disableContentFilter()
                    return
                }

                self.logger.info("Content Filter enabled (\(reason, privacy: .public))")
                self.clearExtensionNoticeIfResolved()
            } catch is CancellationError {
                await self.disableContentFilterAfterCancelledEnableIfNeeded()
            } catch {
                guard self.contentFilterEnableGeneration == generation,
                    self.shouldKeepContentFilterEnabled
                else { return }
                self.handleContentFilterEnableFailure(error)
            }
        }
    }

    func cancelPendingContentFilterEnable(clearNotice: Bool = true) {
        contentFilterEnableGeneration += 1
        contentFilterEnableTask?.cancel()
        contentFilterEnableTask = nil

        if clearNotice && extensionNotice != .none {
            setExtensionNotice(.none)
        }
    }

    private func disableContentFilterAfterCancelledEnableIfNeeded() async {
        guard !shouldKeepContentFilterEnabled else { return }

        do {
            try await extensionManager.disableContentFilter()
            logger.info("Content Filter disabled after cancelled enable")
        } catch {
            logger.warning(
                "Failed to disable Content Filter after cancelled enable: \(error.localizedDescription, privacy: .public)"
            )
        }
    }

    func disableContentFilterIfNotNeeded() async {
        guard shouldDisableContentFilter else { return }

        do {
            try await extensionManager.disableContentFilter()
            logger.info("Content Filter disabled because DNS protection is inactive")
            clearExtensionNoticeIfResolved()
        } catch {
            logger.warning(
                "Failed to disable Content Filter while DNS protection is inactive: \(error.localizedDescription, privacy: .public)"
            )
        }
    }

    func disableContentFilterForStopIfNeeded() async -> Bool {
        do {
            let contentFilterEnabled = try await filterManager.refreshStatus()
            let stopPolicy = DNSStopFlowPolicy(contentFilterEnabled: contentFilterEnabled)
            guard stopPolicy.shouldDisableContentFilter else { return true }

            try await extensionManager.disableContentFilter()
            let contentFilterStillEnabled = try await filterManager.refreshStatus()
            guard !contentFilterStillEnabled else {
                logger.error("Content Filter remained enabled after disable request")
                statusMessage = "Failed to disable Content Filter"
                return false
            }
            logger.info("Content Filter disabled during DNS stop")
            clearExtensionNoticeIfResolved()
            return true
        } catch {
            logger.warning(
                "Failed to disable Content Filter during DNS stop: \(error.localizedDescription, privacy: .public)"
            )
            statusMessage = "Failed to disable Content Filter"
            return false
        }
    }

    func rollbackStaleProxyEnableIfNeeded(from staleGeneration: UInt64) async {
        let cleanupGeneration = dnsLifecycleGeneration
        guard staleGeneration != cleanupGeneration,
            !runtimeDNSDesired,
            !isStoppingUnexpectedResolver
        else { return }

        _ = await disableProxyForStoppedLifecycle(
            expectedGeneration: cleanupGeneration
        )
    }

    private func rollbackRejectedProxyEnable(from attemptGeneration: UInt64) async {
        guard
            ProxyEnableRuntimeValidationPolicy.shouldRollbackRejectedEnable(
                attemptLifecycleGeneration: attemptGeneration,
                currentLifecycleGeneration: dnsLifecycleGeneration
            )
        else { return }

        await disableDNSProxyAfterServiceStop()

        let currentGeneration = dnsLifecycleGeneration
        guard currentGeneration != attemptGeneration,
            servicesRunning,
            isCurrentDNSLifecycle(currentGeneration)
        else { return }
        _ = await enableProxyAndContentFilter(for: currentGeneration)
    }

    func stopServicesAfterStaleStart(
        from staleGeneration: UInt64,
        stopWhenPersistedStateUnavailable: Bool = false
    ) async {
        let cleanupGeneration = dnsLifecycleGeneration
        if stopWhenPersistedStateUnavailable,
            persistedStateAvailability != .loaded,
            staleGeneration == cleanupGeneration
        {
            let outcome = await stopServicesInOrder { [weak self] in
                guard let self else { return false }
                return await self.stopAgentResolverForCleanup()
            }
            if outcome.agentStopped {
                servicesRunning = false
            }
            return
        }

        guard staleGeneration != cleanupGeneration,
            !runtimeDNSDesired,
            !isStoppingUnexpectedResolver
        else { return }

        _ = await AppServiceStopOrderPolicy.execute { [weak self] step in
            guard let self else { return false }
            switch step {
            case .stopAgentServices:
                guard self.dnsLifecycleGeneration == cleanupGeneration,
                    !self.runtimeDNSDesired,
                    !self.isStoppingDNS,
                    !self.isStoppingUnexpectedResolver
                else { return false }
                return await self.stopAgentResolverForCleanup()
            case .disableDNSProxy:
                return await self.disableProxyForStoppedLifecycle(
                    expectedGeneration: cleanupGeneration
                )
            }
        }
    }

    private func disableProxyForStoppedLifecycle(
        expectedGeneration: UInt64
    ) async -> Bool {
        guard dnsLifecycleGeneration == expectedGeneration, !runtimeDNSDesired else {
            return false
        }
        let proxyDisabled = await disableDNSProxyAfterServiceStop()

        let currentGeneration = dnsLifecycleGeneration
        guard currentGeneration != expectedGeneration || runtimeDNSDesired else {
            return proxyDisabled
        }
        guard servicesRunning, isCurrentDNSLifecycle(currentGeneration) else {
            return proxyDisabled
        }
        _ = await enableProxyAndContentFilter(for: currentGeneration)
        return proxyDisabled
    }

    func stopResolverStartedWithoutEnabledPreference() {
        guard persistedStateAvailability.allowsLifecycleActions,
            !isStoppingDNS,
            !isStoppingUnexpectedResolver
        else { return }
        proxyControlBounceTask?.cancel()
        dnsLifecycleGeneration &+= 1
        runtimeDNSDesired = false
        isStoppingUnexpectedResolver = true

        Task { @MainActor [self] in
            defer { isStoppingUnexpectedResolver = false }
            _ = await stopServicesInOrder { [weak self] in
                guard let self else { return false }
                return await self.stopAgentResolverForCleanup()
            }
            servicesRunning = false
            updateStatusMessage()
        }
    }

    private func handleContentFilterEnableFailure(_ error: Error) {
        logger.warning("Failed to enable Content Filter: \(error.localizedDescription, privacy: .public)")
        refreshPermissionApprovalState()

        if case FilterError.activationRequiresReboot = error {
            setExtensionNotice(.restartRequired)
        } else if anyExtensionNeedsUserApproval {
            setExtensionNotice(.filterApprovalRequired)
        }
    }

    func clearExtensionNoticeIfResolved() {
        refreshPermissionApprovalState()
        extensionNotice.clearRestartRequiredIfResolved(
            proxyRequiresRestart: extensionManager.activationRequiresRestart,
            filterRequiresRestart: filterManager.activationRequiresRestart,
            versionStale: extensionVersionStale,
            recoveryExhausted: proxyControlRecoveryExhausted
                || extensionManager.replacementDrainUnconfirmed
        )
        extensionNotice.applyApprovalStatus(
            proxyNeedsApproval: extensionManager.needsUserApproval,
            filterNeedsApproval: filterManager.needsUserApproval
        )
        updateStatusMessage()
    }

    func setExtensionNotice(_ notice: ExtensionNotice) {
        extensionNotice = notice
        if notice == .restartRequired {
            sendNotificationOnce(
                id: "extension-restart-required",
                title: "Restart Required",
                body: "Restart your Mac to finish updating MacDNS protection.")
        }
        updateStatusMessage()
    }

    func disableDNSProxyForStop() async -> Bool {
        do {
            try await extensionManager.disableProxy()
            extensionActive = false
            return true
        } catch {
            logger.warning("Failed to disable proxy: \(error.localizedDescription, privacy: .public)")
            statusMessage = "Failed to disable DNS Proxy"
            return false
        }
    }

    @discardableResult
    func disableDNSProxyAfterServiceStop() async -> Bool {
        do {
            try await extensionManager.disableProxy()
            return true
        } catch {
            logger.error("Failed to disable proxy: \(error.localizedDescription, privacy: .public)")
            return false
        }
    }

    /// Every App-side cleanup path shares this order: stop the Agent, then
    /// reconcile the DNS Proxy manager to disabled.
    private func stopServicesInOrder(
        stopAgentServices: @escaping () async -> Bool
    ) async -> AppServiceStopOutcome {
        await AppServiceStopOrderPolicy.execute { step in
            switch step {
            case .stopAgentServices:
                return await stopAgentServices()
            case .disableDNSProxy:
                return await self.disableDNSProxyAfterServiceStop()
            }
        }
    }

    private func stopAgentResolverForCleanup() async -> Bool {
        if case .success(true) =
            await XPCClient.shared.stopResolverAsync(force: false)
        {
            return true
        }
        return false
    }

    private func isCurrentServiceWake(_ expectedGeneration: UInt64?) -> Bool {
        guard let expectedGeneration else { return true }
        return serviceWakeupGate.currentGeneration == expectedGeneration
    }

    private var anyExtensionNeedsUserApproval: Bool {
        extensionManager.needsUserApproval || filterManager.needsUserApproval
    }

    // MARK: - DoH/DoT Block Control

    /// Applies the runtime side effect the Block DoH & DoT toggle decided on.
    /// The suppression decision belongs to the property observer, not here.
    func applyBlockDohDotSideEffect(
        _ sideEffect: BlockDohDotSideEffect
    ) async {
        switch sideEffect {
        case .none:
            return

        case .enableContentFilter:
            if extensionManager.proxyEnabled {
                enableContentFilterInBackgroundIfNeeded(reason: "Block DoH & DoT")
            }

        case .disableContentFilter:
            guard !shouldKeepContentFilterEnabled else {
                enableContentFilterInBackgroundIfNeeded(reason: "Block DoH & DoT")
                return
            }
            cancelPendingContentFilterEnable()

            do {
                try await extensionManager.disableContentFilter()
                guard !shouldKeepContentFilterEnabled else {
                    enableContentFilterInBackgroundIfNeeded(reason: "Block DoH & DoT")
                    return
                }
                logger.info("Content Filter disabled (Block DoH & DoT)")
            } catch {
                guard !shouldKeepContentFilterEnabled else {
                    enableContentFilterInBackgroundIfNeeded(reason: "Block DoH & DoT")
                    return
                }
                logger.error("Failed to disable Content Filter: \(error.localizedDescription, privacy: .public)")
            }
        }
    }
}
