// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared

/// Loading `state.json` from the Agent or the file fallback, applying it, and
/// saving configuration changes.
@MainActor
extension AppViewModel {
    func requestPersistedStateRecoveryIfNeeded() {
        guard !agentReplacementInProgress else { return }
        guard persistedStateAvailability.allowsRecoveryRequests else { return }
        persistedStateRecoveryCoordinator.requestEarlierRetry()
    }

    func markPostRecoveryReconciliationPending(
        after outcome: PersistedStateLoadOutcome,
        lifecycleGeneration: UInt64
    ) {
        guard didCompleteAuthoritativeStartup,
            case .unavailable = outcome,
            dnsLifecycleGeneration == lifecycleGeneration
        else { return }

        postRecoveryReconciliation.markPending(
            lifecycleGeneration: lifecycleGeneration
        )
    }

    func performFreshPersistedStateLoad(
        expectedLifecycleGeneration: UInt64? = nil
    ) async -> PersistedStateLoadOutcome {
        guard persistedStateAvailability != .invalidConfiguration else {
            return .invalidConfiguration
        }
        guard
            expectedLifecycleGeneration == nil
                || dnsLifecycleGeneration == expectedLifecycleGeneration
        else { return .superseded }

        persistedStateLoadGeneration &+= 1
        return await persistedStateRecoveryCoordinator.loadFresh()
    }

    func performPersistedStateLoadAttempt(
        attempt: Int,
        expectedLoadGeneration: UInt64,
        expectedLifecycleGeneration: UInt64? = nil
    ) async -> PersistedStateLoadOutcome {
        guard !agentReplacementInProgress else { return .superseded }

        let mutationGenerationAtStart = persistedStateMutationGeneration
        let lifecycleGenerationAtStart =
            expectedLifecycleGeneration ?? dnsLifecycleGeneration
        if authoritativeStateRecoveryStartedAt == nil {
            authoritativeStateRecoveryStartedAt = ProcessInfo.processInfo.systemUptime
        }
        if attempt > 1 {
            logger.info(
                "Retrying authoritative state load: attempt=\(attempt, privacy: .public)"
            )
        }

        isLoading = true
        persistedStateAvailability = .loading
        defer { isLoading = false }

        let loadResult = await XPCClient.shared.readAuthoritativeConfigAsync()

        guard !agentReplacementInProgress else { return .superseded }
        guard persistedStateLoadGeneration == expectedLoadGeneration else {
            return .superseded
        }
        guard dnsLifecycleGeneration == lifecycleGenerationAtStart else {
            return .superseded
        }

        guard
            PersistedStateResponsePolicy.canApply(
                requestGeneration: mutationGenerationAtStart,
                currentGeneration: persistedStateMutationGeneration,
                coordinatorIsIdle: fullConfigSaveCoordinator.isIdle
            )
        else {
            logger.info(
                "Ignoring stale persisted state after a newer local configuration change"
            )
            return .superseded
        }

        switch loadResult {
        case .success(let authoritative):
            agentResponding = true
            return applyLoadedPersistedConfig(
                authoritative.displayConfig,
                agentResponding: true,
                sourceDescription: "Authoritative state loaded",
                provenance: authoritative.provenance
            )

        case .failure(let error):
            let decision = PersistedStateLoadPolicy.decision(
                for: error,
                canUseStateFileFallback: agentInstaller.canUseStateFileFallback()
            )
            switch decision {
            case .retry(let reason):
                return markPersistedStateUnavailable(reason)

            case .useStateFileFallback(let unavailableReason):
                agentResponding = false
                let fileRead = readStateFileFallback()
                let outcome = StateFileFallbackPolicy.outcome(
                    stateFile: fileRead.outcome,
                    supportDirectoryExists: FileManager.default.fileExists(
                        atPath: PathResolver.applicationSupportDir.path
                    )
                )
                switch (outcome, fileRead.outcome) {
                case (.agentSetupRequired, _):
                    persistedStateAvailability = .agentSetupRequired
                    return .agentSetupRequired
                case (.applyFile, .valid(let config)):
                    return applyLoadedPersistedConfig(
                        config,
                        agentResponding: false,
                        sourceDescription: "State loaded from file (agent service unavailable)",
                        provenance: fileRead.authoritative?.provenance ?? .inMemoryDictionary
                    )
                case (.invalidConfiguration, _):
                    persistedStateAvailability = .invalidConfiguration
                    return .invalidConfiguration
                case (.applyFile, _), (.unavailable, _):
                    return markPersistedStateUnavailable(unavailableReason)
                }

            case .invalidConfiguration:
                agentResponding = true
                persistedStateAvailability = .invalidConfiguration
                logger.error(
                    "Authoritative state rejected: \(error.localizedDescription, privacy: .public)"
                )
                return .invalidConfiguration
            }
        }
    }

    func applyLoadedPersistedConfig(
        _ config: [String: Any],
        agentResponding: Bool,
        sourceDescription: String,
        provenance: AuthoritativeConfig.Provenance = .inMemoryDictionary
    ) -> PersistedStateLoadOutcome {
        switch applyPersistedConfig(config) {
        case nil:
            break
        case .rejected:
            persistedStateAvailability = .invalidConfiguration
            return .invalidConfiguration
        case .unavailable:
            return markPersistedStateUnavailable(.stateReadFailure)
        }

        fullConfigSaveCoordinator.adopt(loaded: config, provenance: provenance)
        persistedStateAvailability = .loaded
        self.agentResponding = agentResponding
        logger.info("\(sourceDescription, privacy: .public)")
        return .loaded
    }

    private func markPersistedStateUnavailable(
        _ reason: PersistedStateUnavailableReason
    ) -> PersistedStateLoadOutcome {
        persistedStateAvailability = .unavailable
        agentResponding = false
        return .unavailable(reason)
    }

    func handlePersistedStateLoadCompletion(
        _ outcome: PersistedStateLoadOutcome,
        attempt: Int
    ) {
        switch outcome {
        case .loaded:
            if didLogAuthoritativeStateUnavailable,
                let startedAt = authoritativeStateRecoveryStartedAt
            {
                let elapsed =
                    ProcessInfo.processInfo.systemUptime - startedAt
                let elapsedDescription = String(format: "%.1f", elapsed)
                logger.info(
                    "Authoritative state recovered after \(elapsedDescription, privacy: .public)s"
                )
            }
            authoritativeStateRecoveryStartedAt = nil
            didLogAuthoritativeStateUnavailable = false
            didResetConnectionForUnreachableAgent = false
            updateInfoLoader.retryPendingPresentation()
            completeAuthoritativeStartupIfPossible()
            reconcilePostRecoveryIfNeeded(after: outcome)
            if !blocklistSettingsLoaded && !isLoadingBlocklist {
                loadBlocklistSettings()
            }
            updateStatusMessage()

        case .unavailable(let reason):
            if !didLogAuthoritativeStateUnavailable {
                let reasonDescription: String
                switch reason {
                case .timeout:
                    reasonDescription = "timeout"
                case .agentNotResponding:
                    reasonDescription = "agent not responding"
                case .connectionInterrupted:
                    reasonDescription = "connection interrupted"
                case .stateReadFailure:
                    reasonDescription = "agent could not read state.json"
                }
                logger.warning(
                    "Authoritative state unavailable: \(reasonDescription, privacy: .public); preserving runtime state"
                )
                didLogAuthoritativeStateUnavailable = true
            }

            let startedAt =
                authoritativeStateRecoveryStartedAt
                ?? ProcessInfo.processInfo.systemUptime
            let recoveryPolicy = AgentUpgradeRecoveryPolicy(
                reason: reason,
                elapsed: ProcessInfo.processInfo.systemUptime - startedAt,
                agentRegistered: agentInstaller.isRegistered(),
                authoritativeStartupCompleted: didCompleteAuthoritativeStartup,
                didResetConnection: didResetConnectionForUnreachableAgent,
                didAttemptReplacement:
                    didAttemptAgentReplacementForUnreachableState
            )
            switch recoveryPolicy.action {
            case .resetConnection:
                didResetConnectionForUnreachableAgent = true
                logger.warning(
                    "Agent unreachable during startup; resetting XPC connection"
                )
                XPCClient.shared.resetConnection()
                requestPersistedStateRecoveryIfNeeded()

            case .replaceAgent:
                didAttemptAgentReplacementForUnreachableState = true
                logger.warning(
                    "Agent unreachable during startup for 30s; replacing bundled agent"
                )
                Task { @MainActor [weak self] in
                    await self?.restartAgentForUpdate(
                        trigger: .unreachableState
                    )
                }

            case .none:
                break
            }
            updateStatusMessage()

        case .invalidConfiguration:
            authoritativeStateRecoveryStartedAt = nil
            didLogAuthoritativeStateUnavailable = false
            didResetConnectionForUnreachableAgent = false
            reconcilePostRecoveryIfNeeded(after: outcome)
            updateStatusMessage()

        case .agentSetupRequired:
            authoritativeStateRecoveryStartedAt = nil
            didLogAuthoritativeStateUnavailable = false
            didResetConnectionForUnreachableAgent = false
            logger.notice(
                "Agent not installed and no saved configuration: waiting for the user to enable protection"
            )
            updateStatusMessage()

        case .superseded:
            logger.debug(
                "Authoritative state load superseded: attempt=\(attempt, privacy: .public)"
            )
            updateStatusMessage()
        }
    }

    private func reconcilePostRecoveryIfNeeded(
        after outcome: PersistedStateLoadOutcome
    ) {
        guard
            postRecoveryReconciliation.consumeIfCurrent(
                outcome: outcome,
                currentLifecycleGeneration: dnsLifecycleGeneration
            )
        else { return }
        guard didCompleteAuthoritativeStartup,
            persistedStateAvailability == .loaded
        else { return }

        checkAgentAndExtensionStatus()
        checkServicesStatus()
    }

    func completeAuthoritativeStartupIfPossible() {
        guard startupAuxiliaryLoadsStarted,
            persistedStateAvailability == .loaded,
            !didCompleteAuthoritativeStartup
        else { return }

        didCompleteAuthoritativeStartup = true
        checkAgentAndExtensionStatus()
        checkServicesStatus()
        Task { @MainActor [weak self] in
            await self?.checkBinaryMismatch()
        }
    }

    /// Applies a configuration returned by `FullConfigSaveCoordinator` when a
    /// save was rejected or conflicted, keeping the status text aligned with
    /// the reverted toggle outside an active enable/disable transition.
    func applyAuthoritativeConfigFromSave(_ config: [String: Any]) -> Bool {
        guard applyPersistedConfig(config) == nil else { return false }
        if !isStoppingDNS && !isEnablingDNS {
            updateStatusMessage()
        }
        return true
    }

    /// The structural failure that kept `config` from being applied, or nil.
    func applyPersistedConfig(_ config: [String: Any]) -> DNSPolicyStructuralFailure? {
        let validated: ValidatedDNSPolicyConfig
        switch DNSPolicyStructuralPolicy.validate(config) {
        case .success(let result):
            validated = result
        case .failure(let failure):
            switch failure {
            case .rejected:
                logger.error("Persisted state rejected: malformed customZones or dnsOverrides")
            case .unavailable(let reason):
                logger.error("Persisted state not validated: \(reason, privacy: .public)")
            }
            return failure
        }

        isApplyingPersistedState = true
        defer { isApplyingPersistedState = false }
        applyConfig(validated.normalizedConfig, dnsPolicy: validated)
        return nil
    }

    private func applyConfig(
        _ config: [String: Any],
        dnsPolicy: ValidatedDNSPolicyConfig
    ) {
        isEnabled = config["isEnabled"] as? Bool ?? false
        dnssecEnabled = config["dnssecEnabled"] as? Bool ?? true
        logQueriesEnabled = config["logQueriesEnabled"] as? Bool ?? false
        logRepliesEnabled = config["logRepliesEnabled"] as? Bool ?? false
        prefetchEnabled = config["prefetchEnabled"] as? Bool ?? true
        serveExpiredEnabled = config["serveExpiredEnabled"] as? Bool ?? true
        queryHistorySettings = QueryHistorySettings.persisted(in: config)
        let rawProviders =
            config["dohProviders"] as? [String] ?? DoHProviderID.defaultProviders.map(\.rawValue)
        dohProviders = Set(DoHProviderID.canonicalized(rawProviders))

        let rawMode = config["dohDispatchMode"] as? String
        dohDispatchMode = rawMode.flatMap(DoHDispatchMode.init(rawValue:)) ?? .defaultMode
        dnsAnswerRefinementEnabled = config["dnsAnswerRefinementEnabled"] as? Bool ?? true
        blockDohDotEnabled = config["blockDohDotEnabled"] as? Bool ?? false
        rebindingProtectionEnabled =
            config["rebindingProtectionEnabled"] as? Bool ?? PolicyMetadata.current.rebindingDefaultEnabled
        if let rawRanges = config["rebindingBlockedRanges"] as? [String] {
            rebindingBlockedRanges = Set(rawRanges.compactMap(RebindingRangeID.init(rawValue:)))
        } else {
            rebindingBlockedRanges = Set(RebindingRangeID.defaultBlockedRanges)
        }
        if let rebindingDomainsData = config["rebindingAllowedDomains"] as? [[String: Any]] {
            rebindingAllowedDomains = AllowedDomain.parseArray(rebindingDomainsData)
        } else {
            rebindingAllowedDomains = []
        }

        customZones = dnsPolicy.customZones
        dnsOverrides = dnsPolicy.dnsOverrides

        if let allowlistData = config["allowlist"] as? [[String: Any]] {
            allowedDomains = AllowedDomain.parseArray(allowlistData)
        }

        if !isEnablingDNS && !isStoppingDNS && !softwareUpdateSuspended {
            runtimeDNSDesired = isEnabled
        }
    }

    func buildFullConfigSnapshot() -> [String: Any] {
        FullConfigSnapshotBuilder.build(
            isEnabled: isEnabled,
            dnssecEnabled: dnssecEnabled,
            logQueriesEnabled: logQueriesEnabled,
            logRepliesEnabled: logRepliesEnabled,
            prefetchEnabled: prefetchEnabled,
            serveExpiredEnabled: serveExpiredEnabled,
            dohProviders: dohProviders,
            dohDispatchMode: dohDispatchMode,
            dnsAnswerRefinementEnabled: dnsAnswerRefinementEnabled,
            blockDohDotEnabled: blockDohDotEnabled,
            rebindingProtectionEnabled: rebindingProtectionEnabled,
            rebindingBlockedRanges: rebindingBlockedRanges,
            rebindingAllowedDomains: rebindingAllowedDomains,
            queryHistory: queryHistorySettings,
            customZones: customZones,
            dnsOverrides: dnsOverrides,
            allowedDomains: allowedDomains
        )
    }

    func saveFullConfigToDaemon() {
        FullConfigSaveBoundary.performIfAllowed(
            availability: persistedStateAvailability,
            isApplyingPersistedState: isApplyingPersistedState
        ) {
            persistedStateMutationGeneration &+= 1
            fullConfigSaveCoordinator.enqueue(buildFullConfigSnapshot())
        }
    }

    /// A save that never lands must be visible: the reverted row alone does not
    /// tell the user the Agent refused or never confirmed the change.
    func handleConfigSaveOutcome(_ outcome: FullConfigSaveOutcome) {
        configSaveFailureMessage = outcome.failureMessage

        switch outcome {
        case .committed:
            break
        case .stalled:
            logger.warning("Configuration save stalled without an agent reply")
        case .rejected(let reason):
            logger.error(
                "Agent rejected the configuration save: \(reason?.rawValue ?? "unspecified", privacy: .public)"
            )
        case .recovered:
            logger.info("Stalled configuration save accounted for after reload")
        case .conflict:
            logger.warning(
                "Configuration save dropped: the configuration changed elsewhere"
            )
        }
    }

    /// Fallback when the agent is unavailable. A refusal is logged once, by
    /// `RevisionAwareConfigFileStore` or `ConfigOp`, where its cause is known.
    func saveStateToFile(
        _ config: [String: Any],
        expectedRevision: ConfigRevision
    ) -> ConfigRevision? {
        let persistedRevision = RevisionAwareConfigFileStore.save(
            snapshot: config,
            expectedRevision: expectedRevision,
            stateFile: PathResolver.stateFile
        )
        if persistedRevision != nil {
            logger.info("State saved to file (fallback)")
        }
        return persistedRevision
    }

    /// Reads state.json directly when the agent service cannot execute.
    func readStateFileFallback() -> StateFileFallbackRead {
        StateFileFallbackRead.read(
            stateFile: PathResolver.stateFile,
            dbBasePath: PathResolver.blocklistsDir.path
        )
    }

    /// The configuration in `state.json`, without the Agent-owned blocklist
    /// settings, which reach the App over their own XPC calls.
    func loadStateFromFile() -> [String: Any]? {
        guard case .valid(let config) = readStateFileFallback().outcome else {
            return nil
        }
        return config
    }

    /// Reads blocklist settings from `state.json` (fallback when the agent is
    /// not responding).
    func loadBlocklistSettingsFromFile() -> BlocklistSettings? {
        guard case .valid(let document) = readStateFileFallback() else {
            return nil
        }
        switch document.blocklistSettings {
        case .valid(let settings):
            return settings
        case .missing:
            return nil
        case .malformed:
            logger.error("Blocklist settings in state.json are malformed")
            return nil
        }
    }
}
