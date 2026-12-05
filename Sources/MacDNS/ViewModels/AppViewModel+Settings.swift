// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared

/// Settings actions: DNS policy edits, Local Records, blocklist, allowlist,
/// lookup history and captive portal approval.
@MainActor
extension AppViewModel {
    func toggleDoHProvider(_ provider: DoHProviderID) {
        let selected = DoHProviderID.allCases.filter { dohProviders.contains($0) }
        let result = DoHProviderPolicyBridge.toggle(
            selected: selected,
            provider: provider,
            dylib: policyCore
        )
        guard result.changed else { return }
        dohProviders = Set(result.providers)
    }

    func canDeselectDoHProvider(_ provider: DoHProviderID) -> Bool {
        guard dohProviders.contains(provider) else { return false }
        let selected = DoHProviderID.allCases.filter { dohProviders.contains($0) }
        return DoHProviderPolicyBridge.toggle(
            selected: selected,
            provider: provider,
            dylib: policyCore
        ).changed
    }

    var dohProviderSummary: String {
        let selected = DoHProviderID.allCases.filter { dohProviders.contains($0) }
        if selected.count == DoHProviderID.allCases.count { return "All" }
        if selected.count == 1 { return selected[0].displayName }
        return "\(selected.count) Selected"
    }

    // MARK: - DNSSEC Control
    func setDNSSEC(enabled: Bool) {
        dnssecEnabled = enabled
        // The didSet saves the change through saveFullConfigToDaemon().
    }

    // MARK: - Captive Portal Status

    /// Grants the agent's full-bypass approval for the attached network. This is
    /// the only writer: a probe result can neither create nor renew it.
    ///
    /// The agent applies the grant to a portal it already suspects, so this only
    /// has to refresh what the UI displays. A recheck cannot do it: the detector
    /// reports status changes, and a portal that keeps confirming `.captive`
    /// produces none.
    func approveCaptivePortalBypass() {
        XPCClient.shared.approveCaptivePortalBypass { [weak self] approved in
            guard let self = self else { return }
            guard approved else {
                self.logger.warning("Captive portal bypass approval refused by the agent")
                return
            }
            self.scheduleServiceStateReconciliation(reason: "captive-bypass-approved")
        }
    }

    // MARK: - Blocklist Management

    func loadBlocklistSettings() {
        blocklistSettingsLoadGeneration &+= 1
        let generation = blocklistSettingsLoadGeneration
        isLoadingBlocklist = true

        XPCClient.shared.getBlocklistSettings { [weak self] settings in
            DispatchQueue.main.async {
                guard let self = self, self.blocklistSettingsLoadGeneration == generation else { return }

                defer { self.isLoadingBlocklist = false }

                let resolution = BlocklistSettingsLoadResolution.resolve(
                    agentSettings: settings,
                    fileSettings: { self.loadBlocklistSettingsFromFile() }
                )

                guard case .apply(let settings) = resolution else {
                    self.logger.warning("Failed to load blocklist settings from agent and file")
                    return
                }

                self.blocklistSettings = settings
                self.blocklistEnabled = settings.enabled
                self.blocklistSettingsLoaded = true
                self.blocklistSettingsVersion += 1
            }
        }
    }

    func saveBlocklistSettings() {
        guard blocklistSettingsLoaded && !isLoading && !isLoadingBlocklist else { return }

        blocklistSettings.enabled = blocklistEnabled
        XPCClient.shared.saveBlocklistSettings(
            settings: blocklistSettings,
            onLateReply: { [weak self] _ in self?.loadBlocklistSettings() },
            completion: { [weak self] result in
                guard let self = self else { return }
                if result.shouldFallbackToFile(agentAllowsFallback: self.agentInstaller.canUseStateFileFallback()) {
                    self.logger.warning("XPC save blocklist failed, falling back to file save")
                    self.saveBlocklistSettingsToFile()
                } else if result == .agentUnavailable || result == .timedOut {
                    self.statusMessage = "Blocklist changes could not be confirmed."
                    self.loadBlocklistSettings()
                } else if result == .rejectedByAgent {
                    self.logger.warning("Agent rejected blocklist settings; reloading rollback from agent")
                    self.loadBlocklistSettings()
                } else if result == .encodingFailed {
                    self.logger.error("Failed to encode blocklist settings; not saving fallback")
                }
            }
        )
    }

    /// Saves blocklist settings to `state.json` (fallback when the agent is not
    /// responding). The write is the same revision-guarded compare-and-swap the
    /// rest of the configuration uses, so a stale App loses instead of
    /// overwriting a newer document. The Agent and the Rust scheduler read the
    /// same `blocklist` fragment when the Agent returns.
    private func saveBlocklistSettingsToFile() {
        let snapshot = BlocklistSettingsTransactionPolicy.config(
            buildFullConfigSnapshot(),
            settings: blocklistSettings
        )
        guard
            let persistedRevision = saveStateToFile(
                snapshot,
                expectedRevision: fullConfigSaveCoordinator.revision
            )
        else {
            loadBlocklistSettings()
            return
        }
        fullConfigSaveCoordinator.adoptRevision(
            from: ["configRevision": persistedRevision]
        )
        logger.info("Blocklist settings saved to state.json (fallback)")
    }

    func forceBlocklistUpdate() {
        guard !isUpdatingBlocklist else { return }
        isUpdatingBlocklist = true
        XPCClient.shared.forceBlocklistUpdate { [weak self] success in
            DispatchQueue.main.async {
                self?.isUpdatingBlocklist = false
                if success {
                    // Reload settings to get updated timestamps
                    self?.loadBlocklistSettings()
                }
            }
        }
    }

    // Called from the UI's onAppear.
    func refreshBlocklistSettings() {
        loadBlocklistSettings()
    }

    func getCategoryLevel(_ category: BlocklistCategory) -> CategoryLevel {
        return blocklistSettings.level(for: category)
    }

    func setCategoryLevel(_ category: BlocklistCategory, level: CategoryLevel) {
        guard !isLoadingBlocklist else { return }

        blocklistSettings.setLevel(level, for: category)
        blocklistSettingsVersion += 1
        saveBlocklistSettings()
    }

    var blocklistLastUpdated: Date? {
        return blocklistSettings.lastUpdated
    }

    // MARK: - Cache Management

    func flushDNSCache(completion: @escaping (Bool) -> Void) {
        XPCClient.shared.flushCache { success in
            completion(success)
        }
    }

    // MARK: - Blocklist Statistics

    func loadBlocklistStats() {
        Task { [weak self] in
            await self?.refreshBlocklistStats(isAutomatic: false)
        }
    }

    func refreshBlocklistStats(isAutomatic: Bool) async {
        guard let generation = activityStatsRefresh.begin(isAutomatic: isAutomatic) else { return }
        if isLoadingStats != activityStatsRefresh.isLoading {
            isLoadingStats = activityStatsRefresh.isLoading
        }
        let range = activityRange
        let category = activityCategory
        let result = await XPCClient.shared.queryHistory(
            QueryHistoryRequest(
                .topBlocked(
                    range: .last(range),
                    category: category?.identifier,
                    limit: PolicyMetadata.current.historyTopBlockedLimit
                )
            ),
            as: QueryHistoryTopBlocked.self
        )
        // A range switch starts a newer load, and an older answer must not replace it.
        let load = QueryHistoryLoad(result).map(\.blockedDomains)
        let domainsChanged = activityStatsRefresh.finish(load, for: generation)
        if domainsChanged {
            blocklistStats = activityStatsRefresh.domains
        }
        if blocklistStatsIssue != activityStatsRefresh.issue {
            blocklistStatsIssue = activityStatsRefresh.issue
        }
        if isLoadingStats != activityStatsRefresh.isLoading {
            isLoadingStats = activityStatsRefresh.isLoading
        }
    }

    // MARK: - Lookup History

    func setQueryHistoryRetentionDays(_ days: Int) {
        queryHistorySettings = queryHistorySettings.withRetentionDays(days)
    }

    func loadQueryHistoryStatus() {
        Task { [weak self] in
            let result = await XPCClient.shared.queryHistory(
                QueryHistoryRequest(.status),
                as: QueryHistoryStatus.self
            )
            self?.queryHistoryStatus = QueryHistoryLoad(result)
        }
    }

    /// Deletes every stored lookup. Pages watch `queryHistoryClear.finishedCount`
    /// to reload, and show `failureMessage` when the agent did not confirm.
    func clearQueryHistory() {
        guard queryHistoryClear.begin() else { return }
        Task { [weak self] in
            let result = await XPCClient.shared.clearQueryHistory()
            guard let self else { return }
            if case .success(true) = result {
                self.logger.info("Lookup history cleared")
            } else {
                self.logger.error("Lookup history clear failed")
            }
            self.queryHistoryClear.finish(result)
        }
    }

    func dismissQueryHistoryClearFailure() {
        queryHistoryClear.dismissFailure()
    }

    // MARK: - DNS Policy Edits

    /// The only way an edit changes `customZones` or `dnsOverrides`. The
    /// complete proposed lists (`nil` keeps the current one) must pass the
    /// semantic gate the save runs, or nothing changes: an edit the save
    /// refuses would otherwise show as done and then be lost. Returns nil when
    /// the edit is applied, or the gate's reason, which is also the reason
    /// when the configuration core cannot run.
    ///
    /// The editors' own checks run first and give field-specific messages.
    /// This is the final check, so a mutation site no editor check covers
    /// cannot reach the save. Loading persisted state does not come here.
    @discardableResult
    func applyPolicyEdit(zones: [ForwardZone]? = nil, overrides: [DNSOverride]? = nil) -> String? {
        let zones = zones ?? customZones
        let overrides = overrides ?? dnsOverrides
        guard zones != customZones || overrides != dnsOverrides else { return nil }
        if let failure = DNSPolicySemanticPolicy.failure(zones: zones, overrides: overrides, dylib: policyCore) {
            logger.debug("DNS policy edit refused: \(failure.reason, privacy: .public)")
            return failure.reason
        }
        customZones = zones
        dnsOverrides = overrides
        return nil
    }

    // MARK: - Local Record Shortcuts

    @discardableResult
    func blockWithLocalRecords(host: String) -> Bool {
        guard let blocked = LocalRecordShortcut.blocking(host, in: dnsOverrides) else { return false }
        return applyPolicyEditIfAllowed(overrides: blocked)
    }

    @discardableResult
    func unblockLocalRecords(host: String) -> Bool {
        guard let unblocked = LocalRecordShortcut.unblocking(host, in: dnsOverrides) else { return false }
        return applyPolicyEditIfAllowed(overrides: unblocked)
    }

    @discardableResult
    func addLocalRecord(host: String, qtype: String, value: String) -> Bool {
        guard let added = LocalRecordShortcut.adding(host: host, qtype: qtype, value: value, to: dnsOverrides) else {
            return false
        }
        return applyPolicyEditIfAllowed(overrides: added)
    }

    /// True only when the configuration may change and the edit was applied.
    private func applyPolicyEditIfAllowed(overrides: [DNSOverride]) -> Bool {
        var applied = false
        ConfigurationMutationBoundary.performIfAllowed(availability: persistedStateAvailability) {
            applied = applyPolicyEdit(overrides: overrides) == nil
        }
        return applied
    }

    // MARK: - Allowlist Management

    func allowlistStatus(for domain: String) -> AllowlistPolicyBridge.DomainStatus {
        AllowlistPolicyBridge.domainStatus(
            domain: domain,
            entries: allowedDomains,
            dylib: policyCore
        )
    }

    @discardableResult
    func addToAllowlist(domain: String) -> Bool {
        let status = allowlistStatus(for: domain)
        guard status.valid else { return false }
        var applied = false
        ConfigurationMutationBoundary.performIfAllowed(
            availability: persistedStateAvailability
        ) {
            if let existingIndex = status.matchingEntryIndex,
                allowedDomains.indices.contains(existingIndex)
            {
                if !allowedDomains[existingIndex].enabled {
                    allowedDomains[existingIndex].enabled = true
                    saveFullConfigToDaemon()
                }
                applied = true
                return
            }
            allowedDomains.append(AllowedDomain(domain: domain, enabled: true))
            saveFullConfigToDaemon()
            applied = true
        }
        return applied
    }

    func removeFromAllowlist(id: UUID) {
        ConfigurationMutationBoundary.performIfAllowed(
            availability: persistedStateAvailability
        ) {
            allowedDomains.removeAll { $0.id == id }
            saveFullConfigToDaemon()
        }
    }

    func toggleAllowlistDomain(id: UUID) {
        ConfigurationMutationBoundary.performIfAllowed(
            availability: persistedStateAvailability
        ) {
            guard let index = allowedDomains.firstIndex(where: { $0.id == id }) else { return }
            allowedDomains[index].enabled.toggle()
            saveFullConfigToDaemon()
        }
    }

    func refreshAllowlist() {
        guard !isLoadingAllowlist else { return }
        let mutationGenerationAtStart = persistedStateMutationGeneration
        isLoadingAllowlist = true

        Task { @MainActor [weak self] in
            guard let self else { return }
            defer { self.isLoadingAllowlist = false }

            let loadResult = await XPCClient.shared.readAuthoritativeConfigAsync()
            guard
                PersistedStateResponsePolicy.canApply(
                    requestGeneration: mutationGenerationAtStart,
                    currentGeneration: self.persistedStateMutationGeneration,
                    coordinatorIsIdle: self.fullConfigSaveCoordinator.isIdle
                )
            else {
                self.logger.info(
                    "Ignoring stale allowlist refresh after a newer local change"
                )
                return
            }

            let config: [String: Any]?
            switch loadResult {
            case .success(let authoritative):
                config = authoritative.displayConfig
            case .failure(let error):
                let decision = PersistedStateLoadPolicy.decision(
                    for: error,
                    canUseStateFileFallback: self.agentInstaller.canUseStateFileFallback()
                )
                if case .useStateFileFallback = decision,
                    case .valid(let fileConfig) = self.readStateFileFallback().outcome
                {
                    config = fileConfig
                } else {
                    config = nil
                }
            }

            guard let config else { return }
            self.allowedDomains = (config["allowlist"] as? [[String: Any]]).map(AllowedDomain.parseArray) ?? []
        }
    }

    // MARK: - DNS Rebinding Protection Management

    func isRebindingRangeBlocked(_ range: RebindingRangeID) -> Bool {
        rebindingBlockedRanges.contains(range)
    }

    func setRebindingRange(_ range: RebindingRangeID, blocked: Bool) {
        if blocked {
            rebindingBlockedRanges.insert(range)
        } else {
            rebindingBlockedRanges.remove(range)
        }
    }

    func rebindingAllowStatus(for domain: String, blockRule: String = "") -> RebindingPolicyBridge.DomainStatus {
        RebindingPolicyBridge.domainStatus(
            domain: domain,
            blockRule: blockRule,
            entries: rebindingAllowedDomains,
            dylib: policyCore
        )
    }

    @discardableResult
    func addRebindingAllowedDomain(domain: String) -> Bool {
        let status = RebindingPolicyBridge.domainStatus(
            domain: domain,
            entries: rebindingAllowedDomains,
            dylib: policyCore
        )
        guard status.valid else { return false }
        var applied = false
        ConfigurationMutationBoundary.performIfAllowed(
            availability: persistedStateAvailability
        ) {
            if let existingIndex = status.matchingEntryIndex,
                rebindingAllowedDomains.indices.contains(existingIndex)
            {
                if !rebindingAllowedDomains[existingIndex].enabled {
                    rebindingAllowedDomains[existingIndex].enabled = true
                    saveFullConfigToDaemon()
                }
                applied = true
                return
            }
            rebindingAllowedDomains.append(AllowedDomain(domain: domain, enabled: true))
            saveFullConfigToDaemon()
            applied = true
        }
        return applied
    }

    func removeRebindingAllowedDomain(id: UUID) {
        ConfigurationMutationBoundary.performIfAllowed(
            availability: persistedStateAvailability
        ) {
            rebindingAllowedDomains.removeAll { $0.id == id }
            saveFullConfigToDaemon()
        }
    }

    func toggleRebindingAllowedDomain(id: UUID) {
        ConfigurationMutationBoundary.performIfAllowed(
            availability: persistedStateAvailability
        ) {
            guard let index = rebindingAllowedDomains.firstIndex(where: { $0.id == id }) else { return }
            rebindingAllowedDomains[index].enabled.toggle()
            saveFullConfigToDaemon()
        }
    }
}
