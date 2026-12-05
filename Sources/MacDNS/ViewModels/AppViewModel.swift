// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Combine
import Foundation
import ServiceManagement
import Shared

/// The object the views observe. Its state lives in this file and its behavior
/// in the `AppViewModel+<Area>.swift` extensions, so members another area
/// uses are internal rather than private.
@MainActor
class AppViewModel: ObservableObject {
    let logger = AppLogger.shared.viewModel

    // MARK: - Services
    let agentInstaller = AgentInstaller.shared
    // Lazy so the test-only init never touches the extension singletons.
    // `init()` reaches both at once through `observeExtensionStatus()`.
    lazy var extensionManager = ExtensionManager.shared
    lazy var filterManager = FilterManager.shared
    let appLoginItem = SMAppService.mainApp

    // MARK: - Agent & Extension State
    @Published var agentInstalled: Bool = false
    @Published var agentResponding: Bool = false
    @Published var servicesRunning: Bool = false  // True if the resolver is actually running
    @Published var extensionActive: Bool = false
    @Published var needsPermissionApproval: Bool = false
    @Published var persistedStateAvailability: PersistedStateAvailability = .loading
    @Published var firstRunPreparing = false
    @Published var firstRunTrialEnded = false
    /// True once the trial step finished in this launch.
    @Published var firstRunTrialStepFinished = false
    /// Notification authorization is no longer `.notDetermined`.
    @Published var notificationsDecided = false
    @Published var firstRunNotificationsSkipped = false
    /// The step whose Continue gate is open, nil otherwise and while macOS
    /// shows the step's request.
    @Published var firstRunAwaitingContinue: FirstRunSetupStep?
    /// Set by the first-run window controller to the step the click that
    /// starts setup answers, so its gate does not wait.
    var firstRunApprovedStep: FirstRunSetupStep?
    @Published private(set) var freshInstallSetupRunning = false
    /// How the last fresh install setup attempt ended, nil while one runs.
    @Published var freshInstallSetupOutcome: FreshInstallSetupOutcome?
    /// The status message from when the setup attempt failed, as in the failure alert.
    @Published var freshInstallSetupFailureMessage: String?
    /// Set by the first-run window controller. While open, the window shows
    /// the setup outcome instead of an alert.
    var firstRunWindowOpen = false {
        didSet { updateLateProviderRegistrationDeferral() }
    }
    var firstRunNotificationWait: FirstRunNotificationWait?
    var firstRunContinueGate: FirstRunContinueGate?
    /// Set while "Quit and Remove Services" runs, so the first-run trial step
    /// never registers the Agent it is removing.
    var servicesRemovalRequested = false
    /// Set by Uninstall for the rest of the process. The first-run window can
    /// stay open through it before setup starts, and its exit must not
    /// register the Agent again.
    var servicesRemoved = false

    var cancellables = Set<AnyCancellable>()
    @Published private(set) var agentNeedsPermissionApproval: Bool = false
    var extensionNotice: ExtensionNotice = .none
    var contentFilterEnableTask: Task<Void, Never>?
    var agentInstallTask: Task<Void, Error>?
    let agentInstallSerializer = AgentInstallSerializer()
    /// The fresh install in flight, or a restart or restore of the registration.
    var runningAgentInstall: Task<Void, Error>? {
        agentInstallTask ?? agentInstallSerializer.running
    }
    var contentFilterEnableGeneration = 0
    @Published private(set) var isEnablingDNS = false
    var isStoppingDNS = false
    @Published var softwareUpdateSuspended = false
    var agentWasRegisteredBeforeSoftwareUpdate = false
    var runtimeWasDesiredBeforeSoftwareUpdate = false
    var isStoppingUnexpectedResolver = false
    var resumeDNSAfterProxyApproval = false
    /// A change supersedes the running attempt. Ending the first-run waits
    /// lets an attempt suspended on one see it and stop.
    var dnsLifecycleGeneration: UInt64 = 0 {
        didSet {
            endFirstRunWaits()
            updateLateProviderRegistrationDeferral()
        }
    }
    var runtimeDNSDesired = false
    var persistedStateMutationGeneration: UInt64 = 0
    var persistedStateLoadGeneration: UInt64 = 0
    var postRecoveryReconciliation =
        PersistedStatePostRecoveryReconciliation()
    /// The DNS lifecycle generation the fresh install setup belongs to, nil
    /// when no setup is in progress.
    var freshInstallSetupGeneration: UInt64? {
        didSet {
            freshInstallSetupRunning = freshInstallSetupGeneration != nil
            updateLateProviderRegistrationDeferral()
        }
    }
    var isApplyingPersistedState = false
    var isAutoStartingServices = false
    var serviceWakeReconciliationTask: Task<Void, Never>?
    var serviceWakeReconciliationPending = false
    var runtimeStateRefreshRetryTask: Task<Void, Never>?
    var runtimeStateRefreshRetryPolicy = RuntimeStateRefreshRetryPolicy()
    var runtimeStateRefreshRetryGeneration: UInt64 = 0
    var serviceWakeGeneration: UInt64 = 0
    var licenseStatusWakeTask: Task<Void, Never>?
    var licenseStatusWakePending = false
    var licenseStatusWakeGeneration: UInt64 = 0
    var startupAuxiliaryLoadsStarted = false
    var didCompleteAuthoritativeStartup = false
    var authoritativeStateRecoveryStartedAt: TimeInterval?
    var didLogAuthoritativeStateUnavailable = false
    var didResetConnectionForUnreachableAgent = false
    var didAttemptAgentReplacementForUnreachableState = false
    var agentReplacementInProgress = false

    nonisolated let serviceWakeupGate = ServiceWakeupGate()
    nonisolated let licenseStatusWakeupGate = ServiceWakeupGate()
    private(set) lazy var fullConfigSaveCoordinator = FullConfigSaveCoordinator(
        revision: 0,
        saveToAgent: { config in
            await XPCClient.shared.saveFullConfigAsync(config: config)
        },
        loadAuthoritativeConfig: { [weak self] in
            switch await XPCClient.shared.readAuthoritativeConfigAsync() {
            case .success(let authoritative):
                return authoritative
            case .failure(.agentNotResponding),
                .failure(.connectionInterrupted):
                guard
                    let self,
                    self.agentInstaller.canUseStateFileFallback()
                else {
                    return nil
                }
                return self.readStateFileFallback().authoritative
            case .failure:
                return nil
            }
        },
        shouldUseFallback: { [weak self] in
            guard let self else { return false }
            return self.agentInstaller.canUseStateFileFallback()
        },
        saveFallback: { [weak self] snapshot, expectedRevision in
            guard
                let self,
                self.agentInstaller.canUseStateFileFallback()
            else {
                self?.logger.warning(
                    "Fallback state save skipped because the agent service can still execute"
                )
                return nil
            }
            return self.saveStateToFile(
                snapshot,
                expectedRevision: expectedRevision
            )
        },
        applyAuthoritative: { [weak self] config in
            self?.applyAuthoritativeConfigFromSave(config) ?? false
        },
        publishOutcome: { [weak self] outcome in
            self?.handleConfigSaveOutcome(outcome)
        }
    )
    lazy var persistedStateRecoveryCoordinator =
        PersistedStateRecoveryCoordinator(
            loadAttempt: { [weak self] attempt in
                guard let self else { return .superseded }
                let loadGeneration = self.persistedStateLoadGeneration
                return await self.performPersistedStateLoadAttempt(
                    attempt: attempt,
                    expectedLoadGeneration: loadGeneration
                )
            },
            attemptCompletion: { [weak self] outcome, attempt in
                self?.handlePersistedStateLoadCompletion(
                    outcome,
                    attempt: attempt
                )
            }
        )

    /// The core's protection status for what the App knows now. The answer is
    /// kept for its input, so redrawing the UI asks the core only after a fact
    /// changed.
    var protectionStatus: ProtectionStatus {
        let input = ProtectionStatusInput(
            isEnabled: isEnabled,
            dnsProxyEnabled: extensionManager.proxyEnabled,
            extensionActive: extensionActive,
            availability: persistedStateAvailability.protectionStatusAvailability,
            servicesRunning: servicesRunning,
            captivePortalDetected: captivePortalDetected,
            provider: providerReport
        )
        if let cached = protectionStatusCache, cached.input == input {
            return cached.status
        }
        let status = ProtectionStatus.evaluate(input)
        protectionStatusCache = (input, status)
        return status
    }
    private var protectionStatusCache: (input: ProtectionStatusInput, status: ProtectionStatus)?

    var permissionApprovalMessage: String? {
        extensionNotice.permissionBannerMessage(
            isProtectionActive: protectionStatus.protectionActive,
            fallbackNeedsApproval: needsPermissionApproval
        )
    }

    func refreshPermissionApprovalState(proxyNeedsApproval: Bool? = nil, filterNeedsApproval: Bool? = nil) {
        needsPermissionApproval =
            PermissionApprovalStatePolicy(
                agentNeedsApproval: agentNeedsPermissionApproval,
                proxyNeedsApproval: proxyNeedsApproval ?? extensionManager.needsUserApproval,
                filterNeedsApproval: filterNeedsApproval ?? filterManager.needsUserApproval
            )
            .needsPermissionApproval
    }

    func setAgentPermissionApprovalRequired(_ needsApproval: Bool) {
        agentNeedsPermissionApproval = needsApproval
        refreshPermissionApprovalState()
    }

    /// Derived only from the agent's runtime flags: `captivePortalDetected`
    /// means an approved full bypass is active, `forwarding` means the
    /// constrained captive compatibility mode is active.
    private var captiveCompatibilityMode: CaptivePortalCompatibilityMode {
        CaptivePortalCompatibilityMode.from(
            fullBypassActive: captivePortalDetected,
            forwarding: providerReport.forwarding
        )
    }

    /// True while the agent runs the constrained compatibility mode: protection
    /// is still on and only a deliberate user action may widen it to a full
    /// bypass for the attached network.
    var showsCaptiveBypassApproval: Bool {
        agentInstalled && captiveCompatibilityMode == .scopedForwarding
    }

    var shouldKeepContentFilterEnabled: Bool {
        runtimeDNSDesired && !isStoppingDNS && !softwareUpdateSuspended
            && ContentFilterActivationPolicy(
                blockDohDotEnabled: blockDohDotEnabled,
                isEnabled: isEnabled,
                servicesRunning: servicesRunning,
                dnsProxyEnabled: extensionManager.proxyEnabled,
                captiveMode: captiveCompatibilityMode,
                licenseValid: isLicenseValid
            ).shouldKeepEnabled
    }

    var shouldDisableContentFilter: Bool {
        filterManager.filterEnabled && !shouldKeepContentFilterEnabled
    }

    var shouldEnableContentFilter: Bool {
        !filterManager.filterEnabled && shouldKeepContentFilterEnabled
    }

    // MARK: - Persisted State (Daemon is the Single Source of Truth)
    @Published var isEnabled: Bool = PolicyMetadata.current.configDefaults.isEnabled {
        didSet {
            guard oldValue != isEnabled else { return }
            saveFullConfigToDaemon()
        }
    }

    @Published var dnssecEnabled: Bool = PolicyMetadata.current.configDefaults.dnssecEnabled {
        didSet {
            guard oldValue != dnssecEnabled else { return }
            saveFullConfigToDaemon()
        }
    }

    @Published var logQueriesEnabled: Bool = PolicyMetadata.current.configDefaults.logQueriesEnabled {
        didSet {
            guard oldValue != logQueriesEnabled else { return }
            saveFullConfigToDaemon()
        }
    }

    @Published var logRepliesEnabled: Bool = PolicyMetadata.current.configDefaults.logRepliesEnabled {
        didSet {
            guard oldValue != logRepliesEnabled else { return }
            saveFullConfigToDaemon()
        }
    }

    @Published var prefetchEnabled: Bool = PolicyMetadata.current.configDefaults.prefetchEnabled {
        didSet {
            guard oldValue != prefetchEnabled else { return }
            saveFullConfigToDaemon()
        }
    }

    @Published var serveExpiredEnabled: Bool = PolicyMetadata.current.configDefaults.serveExpiredEnabled {
        didSet {
            guard oldValue != serveExpiredEnabled else { return }
            saveFullConfigToDaemon()
        }
    }

    /// The four lookup-history keys, kept together so a retention change that
    /// also shortens the look-back is one save.
    @Published var queryHistorySettings: QueryHistorySettings = .default {
        didSet {
            guard oldValue != queryHistorySettings else { return }
            saveFullConfigToDaemon()
        }
    }

    @Published var dohProviders: Set<DoHProviderID> = Set(DoHProviderID.defaultProviders) {
        didSet {
            guard oldValue != dohProviders else { return }
            if dohProviders.isEmpty {
                dohProviders = oldValue.isEmpty ? Set(DoHProviderID.defaultProviders) : oldValue
                return
            }
            saveFullConfigToDaemon()
        }
    }

    @Published var dohDispatchMode: DoHDispatchMode = .defaultMode {
        didSet {
            guard oldValue != dohDispatchMode else { return }
            saveFullConfigToDaemon()
        }
    }

    @Published var dnsAnswerRefinementEnabled: Bool = PolicyMetadata.current.configDefaults.dnsAnswerRefinementEnabled {
        didSet {
            guard oldValue != dnsAnswerRefinementEnabled else { return }
            saveFullConfigToDaemon()
        }
    }

    @Published var blockDohDotEnabled: Bool = PolicyMetadata.current.configDefaults.blockDohDotEnabled {
        didSet {
            let sideEffect = PersistedStateSideEffectPolicy.blockDohDotSideEffect(
                oldValue: oldValue,
                newValue: blockDohDotEnabled,
                isApplyingPersistedState: isApplyingPersistedState
            )
            guard sideEffect != .none else { return }
            saveFullConfigToDaemon()
            Task { @MainActor in
                await applyBlockDohDotSideEffect(sideEffect)
            }
        }
    }

    @Published var rebindingProtectionEnabled: Bool = PolicyMetadata.current.rebindingDefaultEnabled {
        didSet {
            guard oldValue != rebindingProtectionEnabled else { return }
            saveFullConfigToDaemon()
        }
    }

    @Published var rebindingBlockedRanges: Set<RebindingRangeID> = Set(RebindingRangeID.defaultBlockedRanges) {
        didSet {
            guard oldValue != rebindingBlockedRanges else { return }
            saveFullConfigToDaemon()
        }
    }

    @Published var rebindingAllowedDomains: [AllowedDomain] = []

    // MARK: - Captive Portal State (Read-only)
    @Published var resolverMode: String = ProtectionStatusPolicy.encryptedModeMessage
    @Published var captivePortalDetected: Bool = false
    // Interception state from the Agent's runtime snapshot only, as reported.
    @Published var providerReport: ProtectionStatusInput.ProviderReport = .unreadable
    // True when the live provider runs an older build than the bundled extension
    // (update lands on restart). Drives the restart-required notice.
    @Published var extensionVersionStale: Bool = false
    /// Layer-3 signal: proxy-control bounces were exhausted without recovery,
    /// and only a restart can resubmit the provider job. Drives .restartRequired.
    @Published var proxyControlRecoveryExhausted = false
    var proxyControlBounceTask: Task<Void, Never>?
    var proxyControlBounceInProgress = false
    var proxyControlBounceAttempts = 0
    var proxyControlLastBounceAt: Date?

    /// Written only by `applyPolicyEdit` and by loading persisted state.
    @Published var customZones: [ForwardZone] = [] {
        didSet {
            guard oldValue != customZones else { return }
            saveFullConfigToDaemon()
        }
    }

    /// Written only by `applyPolicyEdit` and by loading persisted state.
    @Published var dnsOverrides: [DNSOverride] = [] {
        didSet {
            guard oldValue != dnsOverrides else { return }
            saveFullConfigToDaemon()
        }
    }

    /// The configuration core `applyPolicyEdit` asks. Replaced only by tests.
    var policyCore: CoreDylib = .shared

    @Published var statusMessage: String = "Ready"
    @Published var cleanupRequiresRestart = false

    /// Last configuration-save failure, shown until a later save succeeds.
    @Published var configSaveFailureMessage: String?

    // MARK: - Blocklist State
    @Published var blocklistEnabled: Bool = false {
        didSet {
            guard !isLoadingBlocklist else { return }
            saveBlocklistSettings()
        }
    }

    /// Blocklist settings persist inside `state.json` and travel over their own
    /// XPC calls. Mutation stays blocked until this subsystem's own load
    /// succeeds, so defaults never overwrite the user's saved categories.
    @Published var blocklistSettingsLoaded: Bool = false

    // Internal storage for blocklist settings (in Rust format)
    var blocklistSettings: BlocklistSettings = BlocklistSettings()
    var blocklistSettingsLoadGeneration: UInt64 = 0

    // Bumped on every change to the unpublished blocklistSettings, so views refresh.
    @Published var blocklistSettingsVersion: Int = 0
    @Published var isUpdatingBlocklist: Bool = false

    // MARK: - Blocklist Statistics
    @Published var blocklistStats: [BlockedDomain] = []
    @Published var isLoadingStats: Bool = false
    /// Set when the history could not give Activity its list.
    @Published var blocklistStatsIssue: QueryHistoryLoad<[BlockedDomain]>?
    @Published var activityRange: QueryHistoryRange = .day
    @Published var activityCategory: BlockedCategory? = nil
    var activityStatsRefresh = ActivityStatsRefreshState()

    // MARK: - Lookup History
    @Published var queryHistoryClear = QueryHistoryClearState()
    @Published var queryHistoryStatus: QueryHistoryLoad<QueryHistoryStatus>?
    /// Kept for the app run only, never saved.
    @Published var queriesRefreshInterval = QueriesAutoRefresh.defaultInterval

    // MARK: - Allowlist State
    @Published var allowedDomains: [AllowedDomain] = []

    // MARK: - Agent Update State
    @Published var isUpdatingAgent: Bool = false

    // MARK: - License State
    @Published var licenseInfo: LicenseInfo? {
        didSet {
            if oldValue?.expiresAt != licenseInfo?.expiresAt
                || oldValue?.status != licenseInfo?.status
            {
                scheduleExpirationNotifications()
            }
        }
    }

    var isLicenseValid: Bool {
        licenseInfo?.isServiceAllowed ?? true
    }
    @Published var isLoadingLicense: Bool = false
    @Published var licenseActivationFeedback: LicenseActivationFeedback?

    // MARK: - Update State
    @Published var updateInfo: UpdateInfo?

    lazy var updateInfoLoader = UpdateInfoLoader(
        load: { await XPCClient.shared.getUpdateInfo() },
        didLoad: { [weak self] in self?.updateInfo = $0 },
        present: { await UpdaterManager.shared.showUpdateIfAvailable($0) }
    )

    var isLoading: Bool = false
    var isLoadingBlocklist: Bool = false
    var isLoadingAllowlist: Bool = false
    var isServiceStatusCheckInFlight: Bool = false
    var serviceStatusCheckCompletedAt: TimeInterval?
    let serviceStatusCheckGate = ServiceStatusCheckGatePolicy.default

    // MARK: - Initialization
    init() {
        logger.info("AppViewModel initializing")

        // Set first so didSet observers stay quiet during init.
        isLoading = true

        // These observers do not depend on loaded state.
        observeExtensionStatus()
        observeServicesStatusChanges()
        observeCaptivePortalNotifications()
        observeApplicationActivation()
        UpdaterManager.shared.onUpdateCycleFinished = { [weak self] in
            self?.updateInfoLoader.retryPendingPresentation()
        }
        UpdaterManager.shared.installationLifecycle = SoftwareUpdateLifecycle(
            stop: { [weak self] step in
                await self?.performSoftwareUpdateStop(step) ?? false
            },
            restore: { [weak self] in
                await self?.restoreAfterCancelledSoftwareUpdate()
            }
        )

        Task { @MainActor [weak self] in
            guard let self else { return }
            startupAuxiliaryLoadsStarted = true
            persistedStateRecoveryCoordinator.start()
            loadBlocklistSettings()
            loadLicenseInfo()
            loadUpdateInfo(presentIfAvailable: true)
            completeAuthoritativeStartupIfPossible()
        }
    }

    #if DEBUG
        /// Test seam: no observers and no startup loads, so a test drives the
        /// persisted-state paths without XPC, the extensions or Sparkle.
        init(withoutStartupForTesting: Void) {}

        /// The same seam with the saves going to `fullConfigSaveCoordinator`
        /// and DNS policy edits checked by `policyCore`, so a test can edit a
        /// loaded configuration without reaching the Agent.
        init(
            withoutStartupForTesting: Void,
            fullConfigSaveCoordinator: FullConfigSaveCoordinator,
            policyCore: CoreDylib = .shared
        ) {
            self.fullConfigSaveCoordinator = fullConfigSaveCoordinator
            self.policyCore = policyCore
        }
    #endif

    isolated deinit {
        persistedStateRecoveryCoordinator.cancel()
        updateInfoLoader.cancel()
        runtimeStateRefreshRetryTask?.cancel()

        let center = CFNotificationCenterGetDarwinNotifyCenter()
        let observer = Unmanaged.passUnretained(self).toOpaque()

        CFNotificationCenterRemoveObserver(center, observer, CFNotificationName(DarwinNotifications.proxyEnable), nil)
        CFNotificationCenterRemoveObserver(center, observer, CFNotificationName(DarwinNotifications.proxyDisable), nil)
        CFNotificationCenterRemoveObserver(
            center, observer, CFNotificationName(DarwinNotifications.proxyInterceptionChanged), nil)
        CFNotificationCenterRemoveObserver(
            center, observer, CFNotificationName(DarwinNotifications.captivePortalDetected), nil)
        CFNotificationCenterRemoveObserver(
            center, observer, CFNotificationName(DarwinNotifications.captivePortalResolved), nil)
        CFNotificationCenterRemoveObserver(
            center, observer, CFNotificationName(DarwinNotifications.licenseStatusChanged), nil)
        CFNotificationCenterRemoveObserver(
            center, observer, CFNotificationName(DarwinNotifications.updateAvailable), nil)
    }

    // MARK: - DNS Control
    func toggleDNS() {
        guard persistedStateAvailability.allowsUserEnable else {
            requestPersistedStateRecoveryIfNeeded()
            updateStatusMessage()
            return
        }
        if isEnabled {
            disableDNS()
        } else {
            enableDNS()
        }
    }

    /// Returns true only when an Enable attempt started. `asFreshInstallSetup`
    /// starts the fresh install setup, whose outcome gets one alert.
    @discardableResult
    func enableDNS(asFreshInstallSetup: Bool = false) -> Bool {
        guard !isEnablingDNS, !isStoppingDNS, !softwareUpdateSuspended else {
            logger.info("DNS enable already in progress")
            return false
        }
        guard persistedStateAvailability.allowsUserEnable else {
            requestPersistedStateRecoveryIfNeeded()
            updateStatusMessage()
            return false
        }

        if LicenseDecisions.blocksEnable(licenseInfo, agentInstalled: agentInstalled),
            let info = licenseInfo
        {
            runtimeDNSDesired = false
            resumeDNSAfterProxyApproval = false
            logger.warning("Cannot enable service: \(info.statusDescription, privacy: .public)")
            statusMessage = info.statusDescription
            return false
        }

        logger.info("Enabling DNS protection")
        statusMessage = "Starting services..."
        let continuesSetup = FreshInstallSetupPolicy.continuesSetup(
            startedAsFreshInstall: asFreshInstallSetup,
            setupGeneration: freshInstallSetupGeneration,
            currentGeneration: dnsLifecycleGeneration
        )
        dnsLifecycleGeneration &+= 1
        let lifecycleGeneration = dnsLifecycleGeneration
        freshInstallSetupGeneration = continuesSetup ? lifecycleGeneration : nil
        if continuesSetup {
            freshInstallSetupOutcome = nil
            freshInstallSetupFailureMessage = nil
        }
        runtimeDNSDesired = true
        isEnablingDNS = true
        resumeDNSAfterProxyApproval = false

        Task { @MainActor in
            defer { reportFreshInstallSetupOutcome(for: lifecycleGeneration) }
            defer { isEnablingDNS = false }
            defer { firstRunApprovedStep = nil }
            do {
                // 1. Install agent if needed
                if !agentInstalled {
                    try await installAgent()
                }

                guard persistedStateAvailability.allowsUserEnable,
                    isCurrentDNSLifecycle(lifecycleGeneration)
                else { return }

                // 2. Load existing configuration before changing runtime state.
                let loadOutcome = await performFreshPersistedStateLoad(
                    expectedLifecycleGeneration: lifecycleGeneration
                )
                guard loadOutcome == .loaded,
                    persistedStateAvailability == .loaded,
                    isCurrentDNSLifecycle(lifecycleGeneration)
                else {
                    requestPersistedStateRecoveryIfNeeded()
                    updateStatusMessage()
                    return
                }

                // 3. Configure System Extension before starting resolver. DNS Proxy enables after resolver start.
                if continuesSetup {
                    await awaitFirstRunContinue(
                        on: .networkExtension,
                        stepDone: extensionManager.systemExtensionActivated || extensionManager.isActive,
                        generation: lifecycleGeneration
                    )
                    guard persistedStateAvailability == .loaded,
                        isCurrentDNSLifecycle(lifecycleGeneration)
                    else { return }
                }
                statusMessage = "Activating extension..."
                try await ensureDNSProxyConfigured(setupGeneration: continuesSetup ? lifecycleGeneration : nil)
                guard persistedStateAvailability == .loaded,
                    isCurrentDNSLifecycle(lifecycleGeneration)
                else { return }
                try await disableDNSProxyBeforeResolverStartIfNeeded()
                guard persistedStateAvailability == .loaded,
                    isCurrentDNSLifecycle(lifecycleGeneration)
                else { return }

                // The setup asks for notifications before the resolver starts,
                // which can raise the local network request.
                var notificationsHandled = false
                if continuesSetup {
                    await refreshNotificationAuthorization()
                    await awaitFirstRunContinue(
                        on: .notifications,
                        stepDone: notificationsDecided || firstRunNotificationsSkipped,
                        generation: lifecycleGeneration
                    )
                    guard persistedStateAvailability == .loaded,
                        isCurrentDNSLifecycle(lifecycleGeneration)
                    else { return }
                    notificationsHandled = await awaitFirstRunNotificationAnswer(generation: lifecycleGeneration)
                    guard persistedStateAvailability == .loaded,
                        isCurrentDNSLifecycle(lifecycleGeneration)
                    else { return }
                }

                // 4. Start the resolver
                let startSuccess: Bool
                switch await XPCClient.shared.startResolverAsync() {
                case .success(let success):
                    startSuccess = success
                case .failure(let error):
                    logger.error("Failed to start services: \(error.localizedDescription, privacy: .public)")
                    startSuccess = false
                }

                guard persistedStateAvailability == .loaded,
                    isCurrentDNSLifecycle(lifecycleGeneration)
                else {
                    if startSuccess {
                        await stopServicesAfterStaleStart(
                            from: lifecycleGeneration,
                            stopWhenPersistedStateUnavailable: true
                        )
                    }
                    return
                }

                if startSuccess {
                    let proxyResult = await enableProxyAndContentFilter(for: lifecycleGeneration)
                    guard persistedStateAvailability == .loaded,
                        isCurrentDNSLifecycle(lifecycleGeneration)
                    else {
                        await stopServicesAfterStaleStart(
                            from: lifecycleGeneration,
                            stopWhenPersistedStateUnavailable: true
                        )
                        return
                    }
                    resolverMode = proxyResult.resolverModeText
                    guard proxyResult != .inactive else {
                        logger.error("Resolver started but DNS Proxy is not enabled")
                        servicesRunning = false
                        agentResponding = true
                        _ = await XPCClient.shared.stopResolverAsync(force: false)
                        runtimeDNSDesired = resumeDNSAfterProxyApproval
                        statusMessage = proxyResult.resolverModeText
                        return
                    }

                    logger.info("DNS protection enabled successfully")
                    resumeDNSAfterProxyApproval = false
                    isEnabled = true
                    servicesRunning = true
                    agentResponding = true

                    updateStatusMessage()
                    // Asked only once protection runs, so a fresh install sees no macOS
                    // prompt before Turn On. Later calls return the stored answer silently.
                    // A setup that waited already asked before the resolver started,
                    // and one the user skipped asks at a later launch.
                    if !notificationsHandled {
                        requestNotificationPermission()
                    }

                    // 5. Register app to launch at login. `SMAppService.register()` validates
                    // code signatures through Security on the calling thread, so keep it off main.
                    do {
                        try await Task.detached { try SMAppService.mainApp.register() }.value
                        logger.info("App registered as login item")
                    } catch {
                        logger.warning(
                            "Failed to register app as login item: \(error.localizedDescription, privacy: .public)"
                        )
                    }
                } else {
                    logger.error("Failed to start services")
                    runtimeDNSDesired = false
                    resumeDNSAfterProxyApproval = false
                    isEnabled = false
                    servicesRunning = false

                    // Get license info to show specific error. The lookup must stay
                    // bounded: an unresponsive Agent would otherwise suspend this task
                    // forever and leave `isEnablingDNS` raised for the whole session.
                    // A failed lookup means unknown, never fail-closed. A fail-closed
                    // info here would make the guard above reject every later attempt.
                    switch await XPCClient.shared.getLicenseInfoAsync() {
                    case .success(let info):
                        licenseInfo = info
                        agentResponding = true
                    case .failure(let error):
                        logger.warning(
                            "License info unavailable: \(error.localizedDescription, privacy: .public)"
                        )
                        licenseInfo = nil
                        agentResponding = false
                    }
                    updateStatusMessage()
                }

            } catch AgentError.requiresApproval {
                guard isCurrentDNSLifecycle(lifecycleGeneration) else { return }
                resumeDNSAfterProxyApproval = false
                logger.warning("Agent requires user approval")
                statusMessage = "Approval Required"
                setAgentPermissionApprovalRequired(true)
                agentInstaller.openSystemSettings()

            } catch is CancellationError {
                logger.info("DNS enable stopped before saving the DNS Proxy configuration")

            } catch {
                guard isCurrentDNSLifecycle(lifecycleGeneration) else { return }
                logger.error("Failed to enable DNS: \(error.localizedDescription, privacy: .public)")
                refreshPermissionApprovalState()
                if case ExtensionError.activationRequiresReboot = error {
                    resumeDNSAfterProxyApproval = false
                    setExtensionNotice(.restartRequired)
                } else if needsPermissionApproval {
                    resumeDNSAfterProxyApproval = extensionManager.needsUserApproval
                    extensionNotice.applyApprovalStatus(
                        proxyNeedsApproval: extensionManager.needsUserApproval,
                        filterNeedsApproval: filterManager.needsUserApproval
                    )
                    updateStatusMessage()
                } else {
                    resumeDNSAfterProxyApproval = false
                    statusMessage = "Failed: \(error.localizedDescription)"
                }
            }
        }
        return true
    }

    func disableDNS() {
        guard !isStoppingDNS, !softwareUpdateSuspended else { return }

        logger.info("Disabling DNS protection")
        statusMessage = "Stopping..."
        proxyControlBounceTask?.cancel()
        dnsLifecycleGeneration &+= 1
        runtimeDNSDesired = false
        isStoppingDNS = true
        resumeDNSAfterProxyApproval = false
        cancelPendingContentFilterEnable()

        Task { @MainActor in
            defer { isStoppingDNS = false }

            let teardown = await DNSDisableIntentPolicy.execute { step in
                switch step {
                case .persistDisabledIntent:
                    self.isEnabled = false
                    return true
                case .disableDNSProxy:
                    return await self.disableDNSProxyForStop()
                case .disableContentFilter:
                    return await self.disableContentFilterForStopIfNeeded()
                }
            }
            guard teardown == .completed else { return }
            // The snapshot is refreshed only while protection is wanted, so drop it now.
            self.invalidateProviderStateAfterUnreadableRuntimeState()

            // Let the enqueued `isEnabled = false` save (and any revision-conflict
            // rebase) finish before stopping the resolver, avoiding a concurrent
            // save vs. stop race on the Agent.
            await self.fullConfigSaveCoordinator.waitForCurrentSaveAttempt()

            var resolverStopped = false
            switch await XPCClient.shared.stopResolverAsync(force: false) {
            case .success(let success):
                resolverStopped = success
                logger.info("Services stopped: \(success, privacy: .public)")
            case .failure(let error):
                logger.warning(
                    "Resolver stop did not complete: \(error.localizedDescription, privacy: .public)"
                )
            }

            await MainActor.run {
                if resolverStopped {
                    self.servicesRunning = false
                    self.updateStatusMessage()
                } else {
                    self.statusMessage = "Stopping DNS failed - retrying"
                }
            }

            guard !resolverStopped else { return }
            await reconcileAfterFailedResolverStop()
        }
    }

    /// Retries a failed resolver stop once, then reconciles against the
    /// Agent's authoritative runtime state rather than assuming success.
    private func reconcileAfterFailedResolverStop() async {
        if case .success(true) = await XPCClient.shared.stopResolverAsync(force: true) {
            await MainActor.run {
                self.servicesRunning = false
                self.updateStatusMessage()
            }
            return
        }

        logger.error("Resolver stop failed after forced retry")
        checkServicesStatus()
    }

    func isCurrentDNSLifecycle(_ generation: UInt64) -> Bool {
        runtimeDNSDesired && !isStoppingDNS && !softwareUpdateSuspended && dnsLifecycleGeneration == generation
    }

    // MARK: - Status Management

    func updateStatusMessage() {
        if let statusOverride = persistedStateAvailability.statusMessageOverride {
            statusMessage = statusOverride
            return
        }

        // Priority order for status:
        // 1. Agent not responding
        // 2. License issues
        // 3. Extension approval / restart notices
        // 4. Protection status, from the same ProtectionStatus that produces
        //    the headline

        if !agentResponding && agentInstalled {
            statusMessage = "Agent not responding"
            return
        }

        if let info = licenseInfo {
            if !info.isServiceAllowed {
                statusMessage = info.statusDescription
                return
            }
        }

        if let noticeStatus = extensionNotice.statusMessageOverride(
            isProtectionActive: protectionStatus.protectionActive,
            fallbackNeedsApproval: needsPermissionApproval
        ) {
            statusMessage = noticeStatus
            return
        }

        statusMessage = ProtectionStatusPolicy.statusMessage(for: protectionStatus)
    }

}
