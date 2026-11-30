// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared

class MacDNSAgent: NSObject, MacDNSXPCProtocol, NetworkMonitorDelegate,
    CaptivePortalDetectorDelegate, SystemWakeMonitorDelegate
{
    static let shared = MacDNSAgent()

    let environment: AgentTestEnvironment
    private let stateFile: URL
    private let stateFilePath: String
    private let networkReadyGate: NetworkReadyWorkGate

    /// Computed once at startup.
    private let binaryHash: String? = BinaryHasher.currentExecutableHash()

    private var scheduledUpdateTask: Task<Void, Never>?

    // Guards the flags that keep startServices() and stopAllServices() from
    // overlapping.
    private let lifecycleLock = NSLock()
    private var isStartingServices = false
    private var isStoppingServices = false
    private var isRestoringServices = false
    private var captivePortalBypassEnabled = false
    private var isInForwardingMode = false
    /// User-granted authorization to bypass interception, bound to one network
    /// identity and one short window. A captive-portal probe result can never
    /// create or extend it.
    private var captiveFullBypassApproval: CaptivePortalFullBypassApproval?
    private var lifecycleTransitionWaiters: [DispatchSemaphore] = []
    private let configSaveQueue = DispatchQueue(label: "app.macdns.agent.config-save", qos: .userInitiated)
    /// Lookup-history reads and the clear (which waits up to 5 s for the
    /// resolver's writer) run here so they never hold the XPC thread.
    private let historyQueue = DispatchQueue(label: "app.macdns.agent.history", qos: .userInitiated)
    /// One-shot deadline for the granted approval. Nothing else observes the
    /// window. `CaptivePortalDetector` only reports confirmed outcome changes, so a
    /// portal that keeps confirming `.captive` never triggers another
    /// authorization check.
    private var captiveApprovalExpiryTimer: DispatchSourceTimer?
    /// Serializes captive portal and forwarding mode transitions, so delegate
    /// callbacks, network change handlers and recovery tests run in order
    /// without overlap. reloadConfig blocks up to 30 s.
    private let captivePortalQueue = DispatchQueue(label: "app.macdns.agent.captive", qos: .userInitiated)
    /// Incremented on every stopAllServices() entry. startServices() captures
    /// it at entry and aborts if it changes, which catches a stop that started
    /// AND finished between checkpoints.
    private var stopGeneration: UInt64 = 0
    private var lifecycleGeneration: UInt64 = 0
    private var forwardingTransitionGeneration: UInt64 = 0
    private var acceptsNetworkCallbacks = false
    private var isPreparingCaptiveResolver = false
    private var captiveResolverPreparationGeneration: UInt64?
    private var captiveResolverPreparationFailures = 0
    /// Non-blocking bridge for the license XPC handlers. XPC serializes calls to
    /// an exported object, so a blocking license handler stalls every other
    /// request on the same connection.
    private let licenseDispatch: LicenseXPCDispatch

    convenience override init() {
        self.init(environment: .live)
    }

    init(environment: AgentTestEnvironment) {
        self.environment = environment
        self.stateFile = environment.stateFile
        self.stateFilePath = environment.stateFile.path
        self.networkReadyGate = environment.networkReadyGate
        if environment.isLive {
            self.licenseDispatch = .live
        } else {
            let license = environment.licenseAdmission
            self.licenseDispatch = LicenseXPCDispatch(
                validate: { await license.ensureValidLicense() },
                info: { await license.getLicenseInfo() }
            )
        }
        super.init()

        ResolverModule.shared.configurePaths(environment.resolverPaths)

        bootstrapRequiredFiles()

        // Register the allowlist LMDB path before any XPC or Preferences
        // consumer calls into AllowlistManager. The Rust side lazy-opens the
        // env on first use, so the allowlist works while the resolver is
        // stopped as long as the path was captured up front.
        if !ResolverModule.shared.setAllowlistPath(environment.allowlistDB) {
            AgentLogger.shared.error(
                "resolver: setAllowlistPath failed for \(environment.allowlistDB.path) — allowlist FFI disabled, UI will show empty list"
            )
        }
        Self.configureHistoryAtLaunch(
            config: loadFullConfig(),
            configure: ResolverModule.shared.configureHistory
        )

        environment.networkAndWakeMonitor.networkDelegate = self
        environment.captivePortalDetector.delegate = self
        environment.networkAndWakeMonitor.wakeDelegate = self

        environment.licenseAdmission.onStatusChange = { [weak self] _, allowed in
            guard let self else { return }
            defer { self.notifyLicenseStatusChanged() }

            let action = LicenseStatusChangePolicy.action(
                allowed: allowed,
                isRestoringServices: self.lifecycleLock.withLock {
                    self.isRestoringServices
                },
                resolverRunning: ResolverModule.shared.isRunning()
            )
            switch action {
            case .restoreServices:
                Task {
                    await self.restoreServicesIfEnabled()
                }
            case .stopServices:
                self.stopAllServices()
            case .none:
                break
            }
        }

        if environment.updateCheckerEnabled {
            UpdateChecker.shared.onUpdateAvailable = { [weak self] in
                self?.notifyUpdateAvailable()
            }

            scheduledUpdateTask = Task {
                AgentLogger.shared.info("Scheduled update checks deferred until network-ready")
                await UpdateChecker.runScheduledChecks()
            }
        }

        // When services do not start at boot (isEnabled=false, license
        // failure, resolver start failure) the captive-portal probe never
        // runs, so this timeout is the only release path. 30 s also covers
        // Content Filter activation when services do start, so firing the
        // fallback there is harmless.
        if environment.armNetworkReadyTimeoutFallback {
            Task { await NetworkReadySignal.shared.armTimeoutFallback(seconds: 30) }
        }

        if environment.maintenanceEnabled {
            ResolverModule.shared.startMaintenanceTimer()
        }
    }

    private func bootstrapRequiredFiles() {
        do {
            try environment.ensureDirectoriesExist()
        } catch {
            AgentLogger.shared.error("Failed to create required directories: \(error)")
        }

        let recovery: PersistedStateRecovery?
        do {
            recovery = try Self.recoverStateFile(stateFile, dylib: environment.configCore)
        } catch {
            AgentLogger.shared.error("Failed to bootstrap state.json: \(error)")
            recovery = nil
        }

        // Settle the blocklist fragment, adopting a pre-1D
        // blocklist_settings.json over a malformed one, only once the core
        // confirmed a usable state.json. Without its answer the bootstrap
        // would create a file without the defaults, so nothing is written and
        // a later launch bootstraps both.
        switch recovery {
        case .useExisting, .createDefaults, .quarantineThenCreateDefaults:
            environment.blocklistStore.bootstrapSettings()
        case .refuseIncompatible, .refuseUnreadable, nil:
            break
        }
    }

    /// Recovers `stateFile` through the configuration core, which reads,
    /// decides and acts under one hold of `state.json.lock`
    /// (`PersistedStateRecoveryPolicy.bootstrap`). `onDefaultsWritten` runs
    /// when the core wrote the defaults. A core that cannot run changes
    /// nothing on disk: the file stays as it is until a later launch, and the
    /// answer is `nil`.
    @discardableResult
    static func recoverStateFile(
        _ stateFile: URL,
        dylib: CoreDylib,
        onDefaultsWritten: () -> Void = {}
    ) throws -> PersistedStateRecovery? {
        let recovery: PersistedStateRecovery
        switch PersistedStateRecoveryPolicy.bootstrap(
            stateFile: stateFile,
            timestamp: Date().timeIntervalSinceReferenceDate,
            dylib: dylib
        ) {
        case .success(let result):
            recovery = result
        case .failure(.protocolError(let error)):
            // The request is built here, so the core refusing it is a bug.
            throw error
        case .failure(.core):
            // `ConfigOp` logged why the core gave no answer.
            return nil
        case .failure(let error):
            AgentLogger.shared.error("state.json bootstrap gave no usable answer: \(error.localizedDescription)")
            return nil
        }
        switch recovery {
        case .useExisting:
            break
        case .createDefaults:
            onDefaultsWritten()
            AgentLogger.shared.info("Created default state.json")
        case .quarantineThenCreateDefaults(let quarantineName, let reason):
            onDefaultsWritten()
            AgentLogger.shared.error(
                "Quarantined unusable state.json as \(quarantineName) (\(reason)) and recreated defaults"
            )
        case .refuseIncompatible(let version):
            AgentLogger.shared.error(
                "Keeping state.json untouched: schema v\(version) was written by a newer MacDNS (this build supports v\(ConfigSchemaPolicy.currentVersion))"
            )
        case .refuseUnreadable(let reason):
            AgentLogger.shared.error(
                "Refusing to replace unreadable state.json: \(reason)"
            )
        }
        return recovery
    }

    // MARK: - MacDNSXPCProtocol

    func startResolver(withReply reply: @escaping (Bool) -> Void) {
        licenseDispatch.ensureValidLicense { [weak self] allowed in
            guard let self else {
                reply(false)
                return
            }
            guard allowed else {
                AgentLogger.shared.debug("Cannot start: license not valid")
                reply(false)
                return
            }
            reply(self.startServices(skipLicenseCheck: true))
        }
    }

    /// A missing value counts as `true`, the default loadResolverOptions uses
    /// for `dnssecEnabled`.
    private func resolverKnobDiffers(
        old: [String: Any], new: [String: Any], key: String
    ) -> Bool {
        (old[key] as? Bool ?? true) != (new[key] as? Bool ?? true)
    }

    private func resolverArrayKnobDiffers(
        old: [String: Any], new: [String: Any], key: String
    ) -> Bool {
        (old[key] as? [String] ?? []) != (new[key] as? [String] ?? [])
    }

    /// Missing or unknown state.json keys fall back to defaults matching
    /// hickory-dns behavior.
    private func loadResolverOptions(from config: [String: Any]? = nil) -> ResolverModule.ResolverOptions {
        Self.resolverOptions(from: config ?? loadFullConfig())
    }

    static func resolverOptions(from cfg: [String: Any]) -> ResolverModule.ResolverOptions {
        let providers = DoHProviderID.canonicalized(
            cfg["dohProviders"] as? [String] ?? DoHProviderID.defaultProviders.map(\.rawValue)
        )
        let mode = (cfg["dohDispatchMode"] as? String).flatMap(DoHDispatchMode.init(rawValue:)) ?? .defaultMode
        return ResolverModule.ResolverOptions(
            dnssec: cfg["dnssecEnabled"] as? Bool ?? true,
            logQueries: cfg["logQueriesEnabled"] as? Bool ?? false,
            logReplies: cfg["logRepliesEnabled"] as? Bool ?? false,
            prefetch: cfg["prefetchEnabled"] as? Bool ?? true,
            serveExpired: cfg["serveExpiredEnabled"] as? Bool ?? true,
            dohProviders: providers,
            dohDispatchMode: mode,
            dnsAnswerRefinementEnabled: cfg["dnsAnswerRefinementEnabled"] as? Bool ?? true
        )
    }

    /// Lookup history works while the resolver is stopped, so the agent
    /// configures it once at launch, like the allowlist path. A persisted value
    /// outside the allowed set is never adjusted: history stays off (the
    /// resolver's default) and neither the agent nor protection is blocked.
    @discardableResult
    static func configureHistoryAtLaunch(
        config: [String: Any],
        configure: (QueryHistorySettings) -> Bool
    ) -> Bool {
        let settings: QueryHistorySettings
        do {
            settings = try QueryHistorySettings(persisted: config)
        } catch {
            AgentLogger.shared.error("Lookup history stays off: \(error.localizedDescription)")
            return false
        }
        guard configure(settings) else { return false }
        return true
    }

    enum HistorySettingsOutcome: Equatable {
        case unchanged
        case apply(QueryHistorySettings)
        /// The core rejected the settings the save would write.
        case rejected(reason: String)
        /// The core gave no verdict on either document. The settings may be
        /// valid, so this is an internal fault, never "unchanged": a save that
        /// reported success without applying `queryHistoryEnabled: false`
        /// would keep recording.
        case unavailable(reason: String)
    }

    /// The history settings a save of the merged document `new` over the
    /// persisted `old` must apply. Both are read as persisted documents, so a
    /// number counts by its value. The payload's own float rule ran at
    /// admission (`fullConfigAdmissionFailure`). A previous value the core
    /// rejects counts as a change, because history stayed off at launch.
    static func historySettingsOutcome(
        old: [String: Any],
        new: [String: Any],
        dylib: CoreDylib = .shared
    ) -> HistorySettingsOutcome {
        let pending: QueryHistorySettings
        do {
            pending = try QueryHistorySettings(persisted: new, dylib: dylib)
        } catch QueryHistorySettings.ValidationError.unavailable(let reason) {
            return .unavailable(reason: reason)
        } catch {
            return .rejected(reason: error.localizedDescription)
        }
        let previous: QueryHistorySettings?
        do {
            previous = try QueryHistorySettings(persisted: old, dylib: dylib)
        } catch QueryHistorySettings.ValidationError.unavailable(let reason) {
            return .unavailable(reason: "previous settings: \(reason)")
        } catch {
            previous = nil
        }
        return previous == pending ? .unchanged : .apply(pending)
    }

    /// The settings to apply, `nil` when nothing changes or the core gives
    /// no usable verdict. Kept for the frozen history tests until 1D.
    static func historySettingsChange(
        old: [String: Any],
        new: [String: Any]
    ) -> QueryHistorySettings? {
        guard case .apply(let settings) = historySettingsOutcome(old: old, new: new) else { return nil }
        return settings
    }

    /// Replay current state.json overrides and forward zones into the Rust
    /// module. Called on start and whenever the module is running and state
    /// changes.
    private func applyOverridesAndZonesToModule(from config: [String: Any]? = nil) -> Bool {
        Self.replayPolicy(config ?? loadFullConfig(), dylib: environment.configCore) {
            ResolverModule.shared.applyPolicySnapshot($0)
        }
    }

    /// Publishes a snapshot the save transaction built before it wrote
    /// `state.json`, so this step needs no core answer.
    private func applyOverridesAndZonesToModule(from snapshot: Data) -> Bool {
        Self.publishPolicySnapshot(snapshot) { ResolverModule.shared.applyPolicySnapshot($0) }
    }

    /// Builds the runtime snapshot of `candidate` in the configuration core
    /// and hands its bytes to `publish`. The conversion from `dnsOverrides`
    /// and `customZones` lives only in `policy_build_runtime_snapshot`.
    static func replayPolicy(
        _ candidate: [String: Any],
        dylib: CoreDylib = .shared,
        publish: (Data) -> PolicySnapshotApplyResult
    ) -> Bool {
        switch DNSPolicyStructuralPolicy.runtimeSnapshot(candidate, dylib: dylib) {
        case .success(let snapshot):
            return publishPolicySnapshot(snapshot, publish: publish)
        case .failure(let failure):
            AgentLogger.shared.error(
                "resolver: overrides/zones candidate not applied — previous overrides and zones retained: \(failure.reason)"
            )
            return false
        }
    }

    /// Hands a snapshot the core already built to `publish`.
    static func publishPolicySnapshot(
        _ snapshot: Data,
        publish: (Data) -> PolicySnapshotApplyResult
    ) -> Bool {
        // Published as one unit: a rejected record leaves the previous policy
        // fully active instead of a half-applied mix.
        if let rejection = publish(snapshot).rejection {
            AgentLogger.shared.error(
                "resolver: policy snapshot rejected — previous overrides and zones retained: \(rejection)"
            )
            return false
        }
        return true
    }

    /// Starts the resolver, network monitor and captive portal detector, then
    /// publishes resolver readiness and sends reconciliation wake-up hints.
    /// - Parameter skipLicenseCheck: Set by the async caller that already
    ///   validated the license.
    private func startServices(
        skipLicenseCheck: Bool = false,
        expectedLifecycleGeneration: UInt64? = nil,
        expectedStopGeneration: UInt64? = nil,
        keepProxyBypass: Bool = false
    ) -> Bool {
        var generationAtEntry: UInt64 = 0
        var reconcileRunningResolver = false

        while true {
            lifecycleLock.lock()
            let lifecycleChanged =
                expectedLifecycleGeneration.map {
                    lifecycleGeneration != $0
                } ?? false
            let stopChanged =
                expectedStopGeneration.map {
                    stopGeneration != $0
                } ?? false
            if lifecycleChanged || stopChanged {
                lifecycleLock.unlock()
                AgentLogger.shared.info(
                    "Service start cancelled by a concurrent lifecycle request"
                )
                return false
            }

            if isStartingServices || isStoppingServices {
                let waiter = DispatchSemaphore(value: 0)
                lifecycleTransitionWaiters.append(waiter)
                lifecycleLock.unlock()
                AgentLogger.shared.debug("Waiting for in-progress service transition")
                waiter.wait()
                continue
            }

            let resolverRunning = ResolverModule.shared.isRunning()
            if resolverRunning {
                guard
                    AgentLifecycleGenerationPolicy.shouldReconcileRunningResolver(
                        resolverRunning: true,
                        acceptingCallbacks: acceptsNetworkCallbacks
                    )
                else {
                    // Published under the lock, so a stop that follows always clears it.
                    environment.licenseAdmission.setServicesRunning(true)
                    lifecycleLock.unlock()
                    return true
                }
                reconcileRunningResolver = true
            }

            isStartingServices = true
            lifecycleGeneration &+= 1
            acceptsNetworkCallbacks = false
            generationAtEntry = stopGeneration
            lifecycleLock.unlock()
            break
        }

        defer {
            finishLifecycleTransition { isStartingServices = false }
        }

        // Reads the cached admission. It never blocks on the license actor or
        // creates a trial.
        if !skipLicenseCheck {
            guard environment.licenseAdmission.cachedServiceAllowed() else {
                AgentLogger.shared.debug("Cannot start: license not valid")
                stopAllServices(
                    preserveApprovedCaptiveBypass: keepProxyBypass
                )
                return false
            }
        }

        guard let startupConfig = loadFullConfigForMutation() else {
            AgentLogger.shared.error(
                "Cannot start: state.json is invalid or unreadable"
            )
            stopAllServices(
                preserveApprovedCaptiveBypass: keepProxyBypass
            )
            return false
        }

        if let rejection = Self.fullConfigAdmissionRejection(for: startupConfig) {
            AgentLogger.shared.error(
                "Cannot start: persisted DNS policy is invalid — \(rejection)"
            )
            stopAllServices(
                preserveApprovedCaptiveBypass: keepProxyBypass
            )
            return false
        }

        if reconcileRunningResolver {
            guard ResolverModule.shared.disableForwarding() else {
                AgentLogger.shared.error(
                    "Cannot reconcile running resolver after failed stop"
                )
                stopAllServices(
                    preserveApprovedCaptiveBypass: keepProxyBypass
                )
                return false
            }
        } else {
            do {
                try ResolverModule.shared.start(
                    port: environment.resolverPort,
                    options: loadResolverOptions(from: startupConfig)
                )
            } catch {
                AgentLogger.shared.error("Error starting resolver module: \(error)")
                stopAllServices(
                    preserveApprovedCaptiveBypass: keepProxyBypass
                )
                return false
            }
        }
        let sessionGeneration = ResolverModule.shared.currentSessionGeneration()
        let blocklistConfigResult = ResolverModule.shared.configureBlocklist(
            stateFile: environment.stateFile.path,
            blocklistsDir: environment.blocklistsDir.path,
            expectedSession: sessionGeneration
        )
        if !blocklistConfigResult.isApplied {
            AgentLogger.shared.error("Stopping services: the resolver rejected the blocklist configuration")
            stopAllServices(
                preserveApprovedCaptiveBypass: keepProxyBypass
            )
            return false
        }

        // The boot blocklist refresh downloads over reqwest. Starting before
        // the NetworkExtension stack settles kills connections mid-flight and
        // stalls them on a 60 s timeout, so the scheduler waits behind the same
        // gate as the update check.
        let networkReadyGate = self.networkReadyGate
        Task {
            await networkReadyGate.run {
                _ = ResolverModule.shared.startBlocklistScheduler(
                    expectedSession: sessionGeneration
                )
            }
        }

        guard applyOverridesAndZonesToModule(from: startupConfig) else {
            stopAllServices(
                preserveApprovedCaptiveBypass: keepProxyBypass
            )
            return false
        }

        republishEphemeralRoutes()
        republishNetworkProfile()

        lifecycleLock.lock()
        guard stopGeneration == generationAtEntry, !isStoppingServices else {
            lifecycleLock.unlock()
            AgentLogger.shared.info("Stop occurred during start — aborting")
            stopAllServices(
                preserveApprovedCaptiveBypass: keepProxyBypass
            )
            return false
        }
        let callbackLifecycleGeneration = lifecycleGeneration
        lifecycleLock.unlock()

        guard
            environment.networkAndWakeMonitor.startNetworkMonitor(
                callbackLifecycleGeneration: callbackLifecycleGeneration
            )
        else {
            AgentLogger.shared.error("Cannot start network monitor")
            stopAllServices(
                preserveApprovedCaptiveBypass: keepProxyBypass
            )
            return false
        }
        environment.networkAndWakeMonitor.startWakeMonitor(
            callbackLifecycleGeneration: callbackLifecycleGeneration
        )

        let monitorsStillCurrent: Bool = lifecycleLock.withLock {
            stopGeneration == generationAtEntry
                && lifecycleGeneration == callbackLifecycleGeneration
                && !isStoppingServices
        }
        guard monitorsStillCurrent else {
            environment.networkAndWakeMonitor.stopWakeMonitor()
            environment.networkAndWakeMonitor.stopNetworkMonitor()
            AgentLogger.shared.info("Stop occurred during start — aborting")
            stopAllServices(
                preserveApprovedCaptiveBypass: keepProxyBypass
            )
            return false
        }

        guard
            applyProxyReadinessActions(
                ProxyReadinessLifecyclePolicy.startActions(
                    keepProxyBypass: keepProxyBypass
                )
            )
        else {
            AgentLogger.shared.error(
                "Resolver readiness publication failed — stopping services"
            )
            stopAllServices(
                preserveApprovedCaptiveBypass: keepProxyBypass
            )
            return false
        }

        // `dns_init` cleared any prior control key. Install a fresh session now,
        // even under keepProxyBypass so the key is present when bypass lifts,
        // whether the XPC link is new or still alive from a previous start.
        if let proxyControl = environment.proxyControlClient {
            proxyControl.ensureSessionInstalled()
        } else {
            ProxyControlClient.shared.ensureSessionInstalled()
        }

        guard
            lifecycleLock.withLock({ () -> Bool in
                guard stopGeneration == generationAtEntry else { return false }
                guard lifecycleGeneration == callbackLifecycleGeneration else { return false }
                guard !isStoppingServices else { return false }
                acceptsNetworkCallbacks = true
                // Published under the lock, so a stop that follows always clears it.
                environment.licenseAdmission.setServicesRunning(true)
                return true
            })
        else {
            AgentLogger.shared.info("Stop occurred during start — cleaning up")
            stopAllServices(
                preserveApprovedCaptiveBypass: keepProxyBypass
            )
            return false
        }

        if environment.networkAndWakeMonitor.isConnected {
            enqueueCaptivePortalRecheck(
                trigger: .serviceStart,
                callbackLifecycleGeneration: callbackLifecycleGeneration
            )
        }

        return true
    }

    /// Stops all MacDNS services (resolver, network monitor, captive portal).
    /// Publishes bypass readiness and sends reconciliation wake-up hints.
    ///
    /// Returns `true` only when the resolver is confirmed `Stopped (0)`. A
    /// concurrent stop caller waits for the in-flight stop (bounded by
    /// `deadline`) and then reports the resolver's actual state, instead of
    /// grading a teardown still in progress.
    @discardableResult
    private func stopAllServices(
        force: Bool = false,
        preserveApprovedCaptiveBypass: Bool = false,
        deadline: DispatchTime? = nil
    ) -> Bool {
        // XPC and SIGTERM can both call this at the same time.
        lifecycleLock.lock()
        environment.licenseAdmission.setServicesRunning(false)
        stopGeneration &+= 1
        acceptsNetworkCallbacks = false
        if isStoppingServices {
            let joinedLifecycleGeneration = lifecycleGeneration
            lifecycleLock.unlock()

            let resolverStopped = awaitInFlightStop(deadline: deadline)

            lifecycleLock.lock()
            if lifecycleGeneration != joinedLifecycleGeneration {
                // A newer lifecycle request owns the resolver now. Leave it alone
                // and report only what this stop can confirm: an Enable bumps the
                // generation before dns_init, so the resolver may still be Draining.
                lifecycleLock.unlock()
                return ResolverModule.shared.isStopped()
            }
            if isStoppingServices {
                lifecycleLock.unlock()
                return ResolverModule.shared.isStopped()
            }
            let captiveBypassStillActive =
                captivePortalBypassEnabled || captiveFullBypassApproval != nil
            let needsRetry =
                !resolverStopped || (!preserveApprovedCaptiveBypass && captiveBypassStillActive)
            guard needsRetry else {
                lifecycleLock.unlock()
                return resolverStopped
            }
            if let deadline, DispatchTime.now() >= deadline {
                lifecycleLock.unlock()
                return ResolverModule.shared.isStopped()
            }
            // Retry directly under this same lock hold so no newer Enable can
            // slip in between the generation check and claiming the stop.
            environment.licenseAdmission.setServicesRunning(false)
            stopGeneration &+= 1
            acceptsNetworkCallbacks = false
        }
        let preserveCaptiveState =
            preserveApprovedCaptiveBypass
            && captivePortalBypassEnabled
            && captiveFullBypassApproval != nil
        isStoppingServices = true
        if !preserveCaptiveState {
            captivePortalBypassEnabled = false
            captiveFullBypassApproval = nil
        }
        isInForwardingMode = false
        lifecycleGeneration &+= 1
        forwardingTransitionGeneration &+= 1
        let stopGenerationAtEntry = stopGeneration
        let callbackLifecycleGeneration = lifecycleGeneration
        lifecycleLock.unlock()

        if !preserveCaptiveState {
            stopCaptiveApprovalExpiryTimer()
        }
        environment.networkAndWakeMonitor.stopWakeMonitor()
        environment.captivePortalDetector.invalidateForNetworkTransition()

        defer {
            finishLifecycleTransition { isStoppingServices = false }
        }

        // Request bypass and wake the Extension before resolver teardown.
        _ = applyProxyReadinessActions(
            ProxyReadinessLifecyclePolicy.stopActions
        )

        if let proxyControl = environment.proxyControlClient {
            proxyControl.disconnect()
        } else {
            ProxyControlClient.shared.disconnect()
        }

        var resolverStopped = true
        if !ResolverModule.shared.isStopped() {
            resolverStopped = ResolverModule.shared.stop(force: force, deadline: deadline)
        }
        if !resolverStopped, ResolverModule.shared.isRunning() {
            // The resolver still serves queries, so periodic validation must keep running.
            lifecycleLock.withLock { _ = environment.licenseAdmission.setServicesRunning(true) }
        }
        environment.networkAndWakeMonitor.stopNetworkMonitor()
        if preserveCaptiveState {
            let shouldRestoreMonitoring: Bool = lifecycleLock.withLock {
                stopGeneration == stopGenerationAtEntry
                    && lifecycleGeneration == callbackLifecycleGeneration
                    && captivePortalBypassEnabled
                    && captiveFullBypassApproval != nil
            }
            if shouldRestoreMonitoring {
                let monitoringRestored = environment.networkAndWakeMonitor.startNetworkMonitor(
                    callbackLifecycleGeneration: callbackLifecycleGeneration
                )
                if monitoringRestored {
                    environment.networkAndWakeMonitor.startWakeMonitor(
                        callbackLifecycleGeneration: callbackLifecycleGeneration
                    )
                    let committed: Bool = lifecycleLock.withLock {
                        guard stopGeneration == stopGenerationAtEntry,
                            lifecycleGeneration == callbackLifecycleGeneration,
                            captivePortalBypassEnabled,
                            captiveFullBypassApproval != nil
                        else {
                            return false
                        }
                        acceptsNetworkCallbacks = true
                        return true
                    }
                    if !committed {
                        environment.networkAndWakeMonitor.stopWakeMonitor()
                        environment.networkAndWakeMonitor.stopNetworkMonitor()
                    }
                } else {
                    AgentLogger.shared.error(
                        "Approved captive bypass remains active without network monitoring"
                    )
                }
            }
        }
        return resolverStopped
    }

    /// Blocks until the stop already in flight completes, then reports whether
    /// the resolver is confirmed `Stopped (0)`. Bounded by `deadline` (or
    /// `inFlightStopWaitSeconds`) so a wedged teardown degrades to the
    /// observed state instead of hanging the caller's XPC reply or exceeding
    /// the termination budget.
    private func awaitInFlightStop(deadline: DispatchTime? = nil) -> Bool {
        let waitDeadline = deadline ?? (.now() + Self.inFlightStopWaitSeconds)
        return ConcurrentStopSequencer.awaitInFlightStop(
            enqueueWaiter: { () -> DispatchSemaphore? in
                lifecycleLock.withLock {
                    guard isStoppingServices else { return nil }
                    let waiter = DispatchSemaphore(value: 0)
                    lifecycleTransitionWaiters.append(waiter)
                    return waiter
                }
            },
            wait: { waiter in
                guard
                    waiter.wait(
                        timeout: waitDeadline
                    ) == .success
                else {
                    AgentLogger.shared.warning(
                        "Timed out waiting for an in-flight stop; reporting the observed resolver state"
                    )
                    return false
                }
                return true
            },
            resolverStopped: { ResolverModule.shared.isStopped() }
        )
    }

    private static let inFlightStopWaitSeconds: Double = 15
    private static let maxCaptiveResolverPreparationFailures = 5

    private func finishLifecycleTransition(_ updateFlag: () -> Void) {
        lifecycleLock.lock()
        updateFlag()
        let waiters = lifecycleTransitionWaiters
        lifecycleTransitionWaiters.removeAll()
        lifecycleLock.unlock()

        waiters.forEach { $0.signal() }
    }

    /// Graceful shutdown for the SIGTERM and SIGINT handlers. Also stops
    /// the hourly cache snapshot timer. Enforces one absolute monotonic deadline across the
    /// entire teardown — including `lifecycleLock` contention, in-flight stop
    /// waits, monitor teardown, maintenance stop, and final drain confirmation.
    /// Returns `true` only when teardown completes before `deadline` and the
    /// resolver is confirmed `Stopped (0)`.
    @discardableResult
    func shutdownServices(terminationBudget: TimeInterval = 15) -> Bool {
        Self.shutdownServices(of: { self }, terminationBudget: terminationBudget)
    }

    /// Resolves the agent inside the termination budget, so a signal that
    /// arrives while `MacDNSAgent.shared` is still being constructed (for
    /// example blocked on `state.json.lock` in `bootstrapRequiredFiles()`)
    /// still returns `false` at the deadline instead of hanging.
    static func shutdownServices(
        of resolveAgent: @escaping () -> MacDNSAgent,
        terminationBudget: TimeInterval
    ) -> Bool {
        let deadline = DispatchTime.now() + max(terminationBudget, 0)

        let done = DispatchSemaphore(value: 0)
        final class TeardownResultBox: @unchecked Sendable {
            private let lock = NSLock()
            private var value = false

            func store(_ newValue: Bool) {
                lock.withLock { value = newValue }
            }

            func load() -> Bool {
                lock.withLock { value }
            }
        }
        let resultBox = TeardownResultBox()

        let teardownQueue = DispatchQueue(
            label: "app.macdns.agent.shutdown",
            qos: .userInitiated
        )
        teardownQueue.async {
            defer { done.signal() }
            let agent = resolveAgent()
            agent.scheduledUpdateTask?.cancel()
            let stopped = agent.stopAllServices(deadline: deadline)
            if agent.environment.maintenanceEnabled {
                ResolverModule.shared.stopMaintenanceTimer()
            }
            let confirmedStopped: Bool
            if stopped && ResolverModule.shared.isStopped() {
                confirmedStopped = true
            } else {
                let remainingMs = ResolverModule.remainingMilliseconds(until: deadline)
                if remainingMs > 0 {
                    confirmedStopped = ResolverModule.shared.waitUntilStopped(timeoutMs: remainingMs)
                } else {
                    confirmedStopped = ResolverModule.shared.isStopped()
                }
            }
            resultBox.store(confirmedStopped)
        }

        guard done.wait(timeout: deadline) == .success else {
            AgentLogger.shared.warning(
                "Shutdown exceeded termination budget (\(terminationBudget)s)"
            )
            return false
        }
        return resultBox.load() && ResolverModule.shared.isStopped()
    }

    @discardableResult
    private func applyProxyReadinessActions(
        _ actions: [ProxyReadinessAction]
    ) -> Bool {
        var succeeded = true
        for action in actions {
            switch action {
            case .setBypassRequested(let requested):
                if !ResolverModule.shared.setProxyBypassRequested(requested) {
                    succeeded = false
                    AgentLogger.shared.error(
                        "Resolver rejected proxy bypass readiness=\(requested)"
                    )
                }
            case .notifyProxyEnable:
                notifyProxyEnable()
            case .notifyProxyDisable:
                notifyProxyDisable()
            case .wakeBypassProbe:
                if ResolverModule.shared.isRunning() {
                    if actions.contains(.setBypassRequested(true)) {
                        notifyBypassEnable()
                    } else {
                        notifyBypassDisable()
                    }
                } else {
                    notifyBypassEnable()
                }
            }
        }
        return succeeded
    }

    private func postDarwinNotification(_ name: CFString) {
        if let notifier = environment.readinessNotifier {
            notifier.post(name)
            return
        }
        CFNotificationCenterPostNotification(
            CFNotificationCenterGetDarwinNotifyCenter(),
            CFNotificationName(name),
            nil,
            nil,
            true
        )
    }

    /// Wakes the App to reconcile authenticated runtime state while the resolver is running.
    private func notifyProxyEnable() {
        postDarwinNotification(DarwinNotifications.proxyEnable)
    }

    /// Wakes the App to reconcile authenticated runtime state while the resolver is stopping or stopped.
    func notifyProxyDisable() {
        postDarwinNotification(DarwinNotifications.proxyDisable)
    }

    private func notifyLicenseStatusChanged() {
        postDarwinNotification(DarwinNotifications.licenseStatusChanged)
    }

    /// Wakes the Extension to re-evaluate authenticated resolver bypass readiness.
    private func notifyBypassEnable() {
        postDarwinNotification(DarwinNotifications.bypassEnable)
    }

    /// Wakes the Extension to re-evaluate authenticated resolver bypass readiness.
    private func notifyBypassDisable() {
        postDarwinNotification(DarwinNotifications.bypassDisable)
    }

    private func notifyUpdateAvailable() {
        postDarwinNotification(DarwinNotifications.updateAvailable)
    }

    /// Replies `true` only when the resolver is confirmed stopped. The reply
    /// reports resolver teardown. The DNS Proxy extension has no
    /// acknowledgement channel and is never implied by this result.
    func stopResolver(withReply reply: @escaping (Bool) -> Void) {
        reply(stopAllServices(force: false))
    }

    func stopResolverForce(force: Bool, withReply reply: @escaping (Bool) -> Void) {
        reply(stopAllServices(force: force))
    }

    func isServicesRunning(withReply reply: @escaping (Bool) -> Void) {
        reply(ResolverModule.shared.isRunning())
    }

    func getRuntimeState(withReply reply: @escaping (Data?) -> Void) {
        let base = lifecycleLock.withLock { () -> (Bool, Bool, Bool, UInt64, Bool) in
            let transitionInProgress = isStartingServices || isStoppingServices
            let running = ResolverModule.shared.isRunning()
            return (
                running, captivePortalBypassEnabled, isInForwardingMode,
                lifecycleGeneration, transitionInProgress
            )
        }
        // Short timeout so getRuntimeState never hangs. A missing or malformed
        // report is nil, which the App shows as "unknown".
        let report: ProxyControlStateReport?
        let persistentOutageActive: Bool
        if let proxyControl = environment.proxyControlClient {
            report = proxyControl.currentProviderStateReport(timeout: 0.5)
            persistentOutageActive = proxyControl.persistentOutageActive
        } else {
            report = ProxyControlClient.shared.currentProviderStateReport(timeout: 0.5)
            persistentOutageActive = ProxyControlClient.shared.persistentOutageActive
        }
        let snapshot = AgentRuntimeStateSnapshot(
            servicesRunning: base.0,
            captivePortalDetected: base.1,
            forwarding: base.2,
            lifecycleGeneration: base.3,
            transitionInProgress: base.4,
            proxyInterceptionState: report?.state,
            proxyInterceptionReason: report?.reason,
            proxyProviderVersion: report?.providerVersion,
            proxyControlUnreachable: persistentOutageActive,
            resolverStats: ResolverModule.shared.statsSnapshot()
        )
        reply(try? JSONCoding.encoder.encode(snapshot))
    }

    // MARK: - Binary Hash Management

    func getAgentBinaryHash(withReply reply: @escaping (String?) -> Void) {
        reply(binaryHash)
    }

    // MARK: - Full Configuration Management

    func getFullConfig(withReply reply: @escaping ([String: Any]?) -> Void) {
        configSaveQueue.async { [weak self] in
            // Blocklist settings travel over their own XPC calls and are owned
            // by the agent. Like `schemaVersion` they stay out of the payload
            // the App compares and echoes back.
            reply(
                self?.loadFullConfigForMutation().map(
                    BlocklistSettingsTransactionPolicy.configWithoutSettings
                )
            )
        }
    }

    func readFullConfig(withReply reply: @escaping (Data?) -> Void) {
        configSaveQueue.async { [weak self] in
            guard let self else {
                reply(nil)
                return
            }
            reply(try? Self.fullConfigReadResponse(stateFile: self.stateFile).encoded())
        }
    }

    /// The `readFullConfig` reply for `stateFile`, built by the core's
    /// `build_full_config_read_response` from the file's bytes under
    /// `state.json.lock`: Foundation never decodes the document, so every
    /// number reaches the App as the file wrote it, a file above 16 MiB is an
    /// I/O failure and nothing on disk changes. A core that gives no answer is
    /// an I/O failure too: the file may be valid, so the App waits and
    /// retries instead of showing it as invalid.
    static func fullConfigReadResponse(
        stateFile: URL,
        dylib: CoreDylib = .shared
    ) -> FullConfigReadResponse {
        let op = "build_full_config_read_response"
        let answer = ConfigOp.store(["op": op, "state_path": stateFile.path], dylib: dylib)
        guard case .success(let data) = answer else {
            // `ConfigOp` logged why.
            return FullConfigReadResponse(status: .ioFailure)
        }
        let status = data["status"] as? String
        if status != "loaded" {
            let reason = data["reason"] as? String ?? "schema version \(data["version"] ?? "unknown")"
            AgentLogger.shared.error(
                "Configuration not served to the App: \(status ?? "no status"): \(reason)"
            )
        }
        switch status {
        case "loaded":
            guard
                let revision = data["extracted_revision"] as? NSNumber,
                let ui = data["ui_document_b64"] as? String,
                let configJSON = Data(base64Encoded: ui),
                let canonical = data["canonical_document_b64"] as? String
            else {
                AgentLogger.shared.error("\(ConfigOpError.malformedExchange(op: op).localizedDescription)")
                return FullConfigReadResponse(status: .ioFailure)
            }
            return FullConfigReadResponse(
                status: .loaded,
                configJSON: configJSON,
                extractedRevision: revision.int64Value,
                canonicalDocumentBase64: canonical
            )
        case "incompatible_schema":
            return FullConfigReadResponse(status: .incompatibleSchema)
        case "invalid":
            return FullConfigReadResponse(status: .invalid)
        default:
            return FullConfigReadResponse(status: .ioFailure)
        }
    }

    /// Classifies a document Foundation already decoded, the way
    /// `loadFullConfigForMutation` does. Such a document carries no exact
    /// numbers, so the answer has no exact metadata either.
    static func fullConfigReadResponse(
        for load: StateFileLoadResult,
        dylib: CoreDylib = .shared
    ) -> FullConfigReadResponse {
        let config: [String: Any]
        switch load {
        case .missing:
            config = FullConfigNormalizationPolicy.defaults()
        case .valid(let state):
            if case .incompatible = ConfigSchemaPolicy.compatibility(of: state) {
                return FullConfigReadResponse(status: .incompatibleSchema)
            }
            switch FullConfigNormalizationPolicy.normalization(state, dylib: dylib) {
            case .success(let normalized):
                config = normalized
            case .failure(.rejected):
                return FullConfigReadResponse(status: .invalid)
            case .failure(.unavailable):
                // The file may be valid. The App waits and retries, as for
                // a file it cannot read, instead of showing it as invalid.
                return FullConfigReadResponse(status: .ioFailure)
            }
        case .invalid:
            return FullConfigReadResponse(status: .invalid)
        case .ioFailure:
            return FullConfigReadResponse(status: .ioFailure)
        }
        return FullConfigReadResponse.loaded(
            BlocklistSettingsTransactionPolicy.configWithoutSettings(config)
        ) ?? FullConfigReadResponse(status: .invalid)
    }

    func saveFullConfig(config: [String: Any], withReply reply: @escaping (Data?) -> Void) {
        configSaveQueue.async { [weak self] in
            guard let self = self else {
                reply(
                    try? FullConfigSaveResponse(
                        status: .rejected,
                        rejectionReason: .persistenceFailure
                    ).encoded()
                )
                return
            }
            reply(try? self.saveFullConfigTransaction(config: config).encoded())
        }
    }

    private func saveFullConfigTransaction(
        config: [String: Any]
    ) -> FullConfigSaveResponse {
        do {
            return try ConfigBindings.withStateFileLock(stateFile: stateFile) {
                saveFullConfigTransactionLocked(config: config)
            }
        } catch {
            AgentLogger.shared.error(
                "Configuration save rejected: state lock failed: \(error)"
            )
            return FullConfigSaveResponse(
                status: .rejected,
                rejectionReason: .persistenceFailure
            )
        }
    }

    /// Write-path admission checks a mutation must clear before it is
    /// classified against the persisted revision.
    ///
    /// A payload `JSONSerialization` cannot encode raises an Objective-C
    /// `NSInvalidArgumentException` inside `writeFullConfigAtomically` that no
    /// Swift `catch` can intercept, killing the agent with SIGABRT. A policy the
    /// resolver would refuse commits permanently while the resolver is stopped,
    /// because the runtime apply that would have rejected it is skipped.
    static func fullConfigAdmissionRejection(for config: [String: Any]) -> String? {
        fullConfigAdmissionFailure(for: config)?.reason
    }

    /// `.unavailable` when the configuration core gave no structural or
    /// semantic verdict. That is an internal fault, not a caller error: the
    /// payload may be valid. The semantic check runs only after the same core
    /// answered the structural one.
    static func fullConfigAdmissionFailure(
        for config: [String: Any],
        dylib: CoreDylib = .shared
    ) -> DNSPolicyStructuralFailure? {
        guard FullConfigPayloadPolicy.isValidPayload(config) else {
            return .rejected(reason: "payload is not JSON-serializable")
        }
        if let key = FullConfigPayloadPolicy.historyIntegerWrittenAsFloat(in: config) {
            return .rejected(reason: QueryHistorySettings.ValidationError.wrongType(key: key).localizedDescription)
        }
        let validated: ValidatedDNSPolicyConfig
        switch DNSPolicyStructuralPolicy.validate(config, dylib: dylib) {
        case .success(let result):
            validated = result
        case .failure(.rejected):
            return .rejected(reason: "malformed customZones or dnsOverrides")
        case .failure(.unavailable(let reason)):
            return .unavailable(reason: "DNS policy not validated: \(reason)")
        }
        switch DNSPolicySemanticPolicy.failure(
            zones: validated.customZones,
            overrides: validated.dnsOverrides,
            dylib: dylib
        ) {
        case nil:
            return nil
        case .rejected(let reason):
            return .rejected(reason: reason)
        case .unavailable(let reason):
            return .unavailable(reason: "DNS policy not validated: \(reason)")
        }
    }

    /// Checks that need the merged document: a payload that sends only some of
    /// the history keys is judged together with the persisted ones.
    static func normalizedConfigRejection(for fullConfig: [String: Any]) -> String? {
        do {
            _ = try QueryHistorySettings(config: fullConfig)
            return nil
        } catch {
            return error.localizedDescription
        }
    }

    /// Runs inside `state.json.lock`. The client payload is admitted here,
    /// at the XPC boundary. The core then merges it over the bytes on disk,
    /// classifies it and holds both documents it may write
    /// (`prepare_full_config_save`), so every value the payload does not
    /// replace is written back exactly as it was.
    private func saveFullConfigTransactionLocked(
        config: [String: Any]
    ) -> FullConfigSaveResponse {
        switch Self.fullConfigAdmissionFailure(for: config, dylib: environment.configCore) {
        case nil:
            break
        case .rejected(let reason):
            AgentLogger.shared.warning("Configuration save rejected: \(reason)")
            return rejected(.invalidConfiguration)
        case .unavailable(let reason):
            AgentLogger.shared.error("Configuration save refused: \(reason)")
            return rejected(.persistenceFailure)
        }
        guard let payload = ConfigOp.storeDocument(config) else {
            AgentLogger.shared.warning("Configuration save rejected: payload is not JSON-serializable")
            return rejected(.invalidConfiguration)
        }
        let prepared: StateFileStore.PreparedSave
        switch StateFileStore.prepareFullConfigSave(stateFile: stateFile, payload: payload) {
        case .success(let answer):
            prepared = answer
        case .failure(let error):
            AgentLogger.shared.error("Configuration save refused: not prepared: \(error.localizedDescription)")
            return rejected(.persistenceFailure)
        }
        if let transactionID = prepared.transactionID {
            defer { StateFileStore.discardTransaction(transactionID) }
            return saveFullConfigPrepared(prepared, transactionID: transactionID)
        }
        switch prepared.status {
        case .alreadyCommitted:
            return FullConfigSaveResponse(
                status: .alreadyCommitted,
                authoritativeRevision: prepared.authoritativeRevision
            )
        case .conflict:
            AgentLogger.shared.warning(
                "Configuration save rejected: expected revision \(ConfigRevisionPolicy.revision(from: config)), current \(prepared.authoritativeRevision.map(String.init) ?? "unknown")"
            )
            return FullConfigSaveResponse(
                status: .conflict,
                authoritativeRevision: prepared.authoritativeRevision
            )
        case .invalidConfiguration:
            AgentLogger.shared.warning("Configuration save rejected: the merged configuration is invalid")
            return rejected(.invalidConfiguration)
        case .persistenceFailure, .accepted:
            AgentLogger.shared.error(
                "Configuration save rejected: state.json is invalid, unreadable or over its size limits (\(prepared.detail ?? "unreadable"))"
            )
            return FullConfigSaveResponse(
                status: .rejected,
                authoritativeRevision: prepared.authoritativeRevision,
                rejectionReason: .persistenceFailure
            )
        }
    }

    /// An accepted save: the documents the core prepared, applied and then
    /// written through its transaction.
    private func saveFullConfigPrepared(
        _ prepared: StateFileStore.PreparedSave,
        transactionID: String
    ) -> FullConfigSaveResponse {
        guard let nextRevision = prepared.nextRevision,
            let persistedRevision = prepared.authoritativeRevision,
            let fullConfig = prepared.acceptedDocument,
            var oldConfig = prepared.rollbackDocument
        else {
            AgentLogger.shared.error("Configuration save refused: the accepted save is incomplete")
            return rejected(.persistenceFailure)
        }
        // The rollback document is the persisted one at the consumed
        // revision. Until something is written, the persisted revision is
        // the one a busy or refused save reports.
        oldConfig["configRevision"] = persistedRevision
        // Both allowlists are classified before state.json changes, like
        // the policy snapshots: a core that gives no verdict refuses the
        // save with nothing written, and the rollback restores LMDB from the
        // previous list without asking the core again. A missing or invalid
        // list still fails its sync after the write.
        let candidateAllowlist = AgentAllowlistConfigPolicy.classify(fullConfig, dylib: environment.configCore)
        let previousAllowlist = AgentAllowlistConfigPolicy.classify(oldConfig, dylib: environment.configCore)
        for (side, classification) in [("candidate", candidateAllowlist), ("persisted", previousAllowlist)] {
            if case .unavailable(let reason) = classification {
                AgentLogger.shared.error("Configuration save refused: \(side) allowlist not validated: \(reason)")
                return rejected(.persistenceFailure, config: oldConfig)
            }
        }
        return Self.performFullConfigTransaction(
            classification: .accept(nextRevision: nextRevision),
            persistedRevision: persistedRevision,
            oldConfig: oldConfig,
            fullConfig: fullConfig,
            prepareAccepted: { acceptedConfig in
                self.prepareFullConfigTransaction(
                    oldConfig: oldConfig,
                    fullConfig: acceptedConfig,
                    previousAllowlist: previousAllowlist,
                    transactionID: transactionID
                )
            },
            buildPolicySnapshot: { config in
                DNSPolicyStructuralPolicy.runtimeSnapshot(config, dylib: self.environment.configCore)
            },
            writeFile: { acceptedConfig in
                do {
                    try self.writeTransactionDocument(.accepted, transactionID: transactionID)
                } catch {
                    AgentLogger.shared.error(
                        "Error saving/applying full configuration: \(error)"
                    )
                    throw error
                }
            },
            // `fullConfig` differs from the accepted document only by its
            // revision, so its allowlist is the one being saved.
            syncAllowlist: { _ in self.syncAllowlistStrict(candidateAllowlist) },
            applyZonesAndOverrides: applyOverridesAndZonesToModule(from:),
            reloadBlocklist: {
                let reloaded = ResolverModule.shared.reloadBlocklist()
                if !reloaded {
                    AgentLogger.shared.error(
                        "resolver: reloadBlocklist failed after full configuration save"
                    )
                }
                return reloaded
            }
        )
    }

    enum AcceptedFullConfigOptionsResult {
        case applied
        case response(FullConfigSaveResponse)
    }

    struct FullConfigTransactionContext {
        let resolverRunning: Bool
        let backendBounceRequired: Bool
        let applyOptions: () -> AcceptedFullConfigOptionsResult
        let performBackendBounce: (_ rollback: () -> Bool) -> Bool
        /// Runs last, after every step that can fail, because the rollback
        /// does not reapply the previous history settings.
        let applyHistory: () -> Bool
        /// Restores `state.json`, the allowlist and, while the resolver runs,
        /// its options and the previous policy snapshot. `nil` when the core
        /// rejected the persisted policy, which leaves nothing to republish.
        let rollback: (_ config: [String: Any], _ previousPolicy: Data?) -> Bool
        let didCommit: () -> Void
    }

    enum FullConfigTransactionPreparation {
        case ready(FullConfigTransactionContext)
        case response(FullConfigSaveResponse)
    }

    static func performFullConfigTransaction(
        classification: ConfigSaveRequestClassification,
        persistedRevision: ConfigRevision,
        oldConfig: [String: Any],
        fullConfig: [String: Any],
        prepareAccepted: ([String: Any]) -> FullConfigTransactionPreparation,
        buildPolicySnapshot: ([String: Any]) -> Result<Data, DNSPolicyStructuralFailure>,
        writeFile: ([String: Any]) throws -> Void,
        syncAllowlist: ([String: Any]) -> Bool,
        applyZonesAndOverrides: (Data) -> Bool,
        reloadBlocklist: () -> Bool
    ) -> FullConfigSaveResponse {
        let transactionRevision: ConfigRevision
        var acceptedConfig = fullConfig
        switch classification {
        case .idempotentSuccess:
            return FullConfigSaveResponse(
                status: .alreadyCommitted,
                authoritativeRevision: persistedRevision
            )
        case .conflict:
            AgentLogger.shared.warning(
                "Configuration save rejected: expected revision \(ConfigRevisionPolicy.revision(from: fullConfig)), current \(persistedRevision)"
            )
            return FullConfigSaveResponse(
                status: .conflict,
                authoritativeRevision: persistedRevision
            )
        case .accept(let nextRevision):
            transactionRevision = nextRevision
            acceptedConfig["configRevision"] = nextRevision
        }

        let context: FullConfigTransactionContext
        switch prepareAccepted(acceptedConfig) {
        case .ready(let preparedContext):
            context = preparedContext
        case .response(let response):
            return response
        }

        let refusedWithoutWrite = FullConfigSaveResponse(
            status: .rejected,
            authoritativeRevision: persistedRevision,
            rejectionReason: .persistenceFailure
        )
        // Both snapshots are built before state.json changes. A core that
        // gives no verdict refuses the save with nothing written and the live
        // policy untouched, and the rollback republishes the previous bytes
        // without asking the core again.
        let previousPolicy: Data?
        switch buildPolicySnapshot(oldConfig) {
        case .success(let snapshot):
            previousPolicy = snapshot
        case .failure(.rejected(let reason)):
            AgentLogger.shared.error("Persisted overrides/zones have no runtime snapshot: \(reason)")
            previousPolicy = nil
        case .failure(.unavailable(let reason)):
            AgentLogger.shared.error("Configuration save refused: persisted DNS policy not built: \(reason)")
            return refusedWithoutWrite
        }
        // A rejected candidate keeps the rejection at apply time: it fails
        // the save only while the resolver runs.
        let candidatePolicy: Data?
        switch buildPolicySnapshot(acceptedConfig) {
        case .success(let snapshot):
            candidatePolicy = snapshot
        case .failure(.rejected(let reason)):
            AgentLogger.shared.error(
                "resolver: overrides/zones candidate rejected — previous overrides and zones retained: \(reason)"
            )
            candidatePolicy = nil
        case .failure(.unavailable(let reason)):
            AgentLogger.shared.error("Configuration save refused: DNS policy snapshot not built: \(reason)")
            return refusedWithoutWrite
        }

        do {
            try writeFile(acceptedConfig)
        } catch {
            return refusedWithoutWrite
        }

        let rollbackConfig = AgentConfigRevisionPolicy.rollbackConfig(
            restoring: oldConfig,
            consumedRevision: transactionRevision
        )
        var rollbackResult: Bool?

        func rollbackOnce() -> Bool {
            if let rollbackResult {
                return rollbackResult
            }
            let result = context.rollback(rollbackConfig, previousPolicy)
            rollbackResult = result
            return result
        }

        func rejected(
            _ reason: FullConfigSaveResponse.RejectionReason
        ) -> FullConfigSaveResponse {
            _ = rollbackOnce()
            return FullConfigSaveResponse(
                status: .rejected,
                authoritativeRevision: transactionRevision,
                rejectionReason: reason
            )
        }

        if context.resolverRunning && !context.backendBounceRequired {
            switch context.applyOptions() {
            case .applied:
                break
            case .response(let response):
                _ = rollbackOnce()
                return FullConfigSaveResponse(
                    status: response.status,
                    authoritativeRevision: transactionRevision,
                    rejectionReason: response.rejectionReason
                )
            }
        }

        guard syncAllowlist(acceptedConfig) else {
            return rejected(.runtimeApplyFailure)
        }

        if context.backendBounceRequired {
            guard context.performBackendBounce(rollbackOnce) else {
                return rejected(.runtimeApplyFailure)
            }
        } else if context.resolverRunning {
            guard let candidatePolicy, applyZonesAndOverrides(candidatePolicy) else {
                return rejected(.runtimeApplyFailure)
            }
            guard reloadBlocklist() else {
                return rejected(.runtimeApplyFailure)
            }
        }

        guard context.applyHistory() else {
            return rejected(.runtimeApplyFailure)
        }

        if !context.backendBounceRequired {
            context.didCommit()
        }
        return FullConfigSaveResponse(
            status: .committed,
            authoritativeRevision: transactionRevision
        )
    }

    private func prepareFullConfigTransaction(
        oldConfig: [String: Any],
        fullConfig: [String: Any],
        previousAllowlist: AgentAllowlistConfigClassification,
        transactionID: String
    ) -> FullConfigTransactionPreparation {
        let lifecycleSnapshot = lifecycleLock.withLock {
            (
                generation: lifecycleGeneration,
                stopGeneration: stopGeneration,
                transitionInProgress: isStartingServices || isStoppingServices,
                resolverRunning: ResolverModule.shared.isRunning()
            )
        }
        guard !lifecycleSnapshot.transitionInProgress else {
            AgentLogger.shared.warning("Configuration save rejected: lifecycle transition in progress")
            return .response(busy(config: oldConfig))
        }

        let oldOptions = loadResolverOptions(from: oldConfig)
        let pendingOptions = loadResolverOptions(from: fullConfig)
        // Judged before anything is written, like the allowlists and the
        // policy snapshots.
        let historyChange: QueryHistorySettings?
        switch Self.historySettingsOutcome(old: oldConfig, new: fullConfig, dylib: environment.configCore) {
        case .unchanged:
            historyChange = nil
        case .apply(let settings):
            historyChange = settings
        case .rejected(let reason):
            AgentLogger.shared.warning("Configuration save rejected: \(reason)")
            return .response(rejected(.invalidConfiguration, config: oldConfig))
        case .unavailable(let reason):
            AgentLogger.shared.error("Configuration save refused: lookup history settings not validated: \(reason)")
            return .response(rejected(.persistenceFailure, config: oldConfig))
        }
        let providerKnobChanged =
            resolverKnobDiffers(old: oldConfig, new: fullConfig, key: "dnssecEnabled")
            || resolverArrayKnobDiffers(old: oldConfig, new: fullConfig, key: "dohProviders")

        guard ResolverModule.shared.canApplyResolverOptions(pendingOptions) else {
            AgentLogger.shared.error("Configuration save rejected: resolver dylib cannot apply requested options")
            return .response(rejected(.invalidConfiguration, config: oldConfig))
        }

        guard
            lifecycleLock.withLock({
                AgentLifecycleGenerationPolicy.matches(
                    lifecycleGeneration: lifecycleGeneration,
                    stopGeneration: stopGeneration,
                    expectedLifecycleGeneration: lifecycleSnapshot.generation,
                    expectedStopGeneration: lifecycleSnapshot.stopGeneration
                )
            })
        else {
            AgentLogger.shared.warning("Configuration save rejected: lifecycle changed before apply")
            return .response(busy(config: oldConfig))
        }

        return .ready(
            FullConfigTransactionContext(
                resolverRunning: lifecycleSnapshot.resolverRunning,
                backendBounceRequired: lifecycleSnapshot.resolverRunning && providerKnobChanged,
                applyOptions: {
                    guard ResolverModule.shared.updateResolverOptions(pendingOptions) else {
                        AgentLogger.shared.error(
                            "Configuration save rejected: live resolver option apply failed"
                        )
                        return .response(self.rejected(.runtimeApplyFailure, config: oldConfig))
                    }
                    guard
                        self.lifecycleLock.withLock({
                            self.lifecycleGeneration == lifecycleSnapshot.generation
                                && self.stopGeneration == lifecycleSnapshot.stopGeneration
                        })
                    else {
                        AgentLogger.shared.warning(
                            "Configuration save rejected: lifecycle changed after live apply"
                        )
                        if ResolverModule.shared.isRunning() {
                            _ = ResolverModule.shared.updateResolverOptions(oldOptions)
                        }
                        return .response(self.busy(config: oldConfig))
                    }
                    return .applied
                },
                performBackendBounce: { rollback in
                    self.saveFullConfigWithBounce(
                        expectedLifecycleGeneration: lifecycleSnapshot.generation,
                        expectedStopGeneration: lifecycleSnapshot.stopGeneration,
                        rollback: rollback
                    )
                },
                applyHistory: {
                    guard let historyChange else { return true }
                    guard ResolverModule.shared.configureHistory(historyChange) else {
                        AgentLogger.shared.error(
                            "Configuration save rejected: lookup history settings apply failed"
                        )
                        return false
                    }
                    return true
                },
                rollback: { rollbackConfig, previousPolicy in
                    self.rollbackFullConfig(
                        rollbackConfig: rollbackConfig,
                        transactionID: transactionID,
                        previousPolicy: previousPolicy,
                        previousAllowlist: previousAllowlist,
                        oldOptions: oldOptions
                    )
                },
                didCommit: {
                    if !self.lifecycleLock.withLock({
                        self.lifecycleGeneration == lifecycleSnapshot.generation
                            && self.stopGeneration == lifecycleSnapshot.stopGeneration
                    }) {
                        AgentLogger.shared.warning(
                            "Configuration save accepted on disk; lifecycle changed before reply"
                        )
                    }
                }
            )
        )
    }

    /// Retryable contention. The payload was rolled back, so the returned
    /// revision is the one the client must rebase onto.
    private func busy(config: [String: Any]) -> FullConfigSaveResponse {
        FullConfigSaveResponse(
            status: .lifecycleBusy,
            authoritativeRevision: ConfigRevisionPolicy.revision(from: config)
        )
    }

    private func rejected(
        _ reason: FullConfigSaveResponse.RejectionReason,
        config: [String: Any]? = nil
    ) -> FullConfigSaveResponse {
        FullConfigSaveResponse(
            status: .rejected,
            authoritativeRevision: config.map {
                ConfigRevisionPolicy.revision(from: $0)
            },
            rejectionReason: reason
        )
    }

    private func saveFullConfigWithBounce(
        expectedLifecycleGeneration: UInt64,
        expectedStopGeneration: UInt64,
        rollback: () -> Bool
    ) -> Bool {
        guard
            lifecycleLock.withLock({
                AgentLifecycleGenerationPolicy.matches(
                    lifecycleGeneration: lifecycleGeneration,
                    stopGeneration: stopGeneration,
                    expectedLifecycleGeneration: expectedLifecycleGeneration,
                    expectedStopGeneration: expectedStopGeneration
                )
            })
        else {
            AgentLogger.shared.error("Backend bounce aborted: lifecycle changed before stop — rolling back")
            _ = rollback()
            return false
        }

        AgentLogger.shared.info("Backend bounce required (DNSSEC/provider policy changed)")
        stopAllServices()
        guard ResolverModule.shared.isStopped() else {
            AgentLogger.shared.error("Backend bounce failed: resolver did not stop")
            _ = rollback()
            return false
        }
        let generationsAfterStop = lifecycleLock.withLock {
            (
                lifecycle: lifecycleGeneration,
                stop: stopGeneration
            )
        }
        guard
            generationsAfterStop.lifecycle == expectedLifecycleGeneration &+ 1,
            generationsAfterStop.stop == expectedStopGeneration &+ 1
        else {
            AgentLogger.shared.error(
                "Backend bounce cancelled by a concurrent stop request"
            )
            _ = rollback()
            return false
        }

        guard
            startServices(
                skipLicenseCheck: true,
                expectedLifecycleGeneration: generationsAfterStop.lifecycle,
                expectedStopGeneration: generationsAfterStop.stop
            )
        else {
            AgentLogger.shared.error("Backend bounce restart failed; attempting restored config restart")
            attemptRollbackRestart(
                rollback: rollback,
                expectedLifecycleGeneration: generationsAfterStop.lifecycle &+ 2,
                expectedStopGeneration: generationsAfterStop.stop &+ 1
            )
            return false
        }
        let generationsAfterStart = lifecycleLock.withLock {
            (
                lifecycle: lifecycleGeneration,
                stop: stopGeneration
            )
        }
        guard generationsAfterStart.stop == generationsAfterStop.stop else {
            AgentLogger.shared.error(
                "Backend bounce restart cancelled by a concurrent stop request"
            )
            _ = rollback()
            stopAllServices()
            return false
        }
        guard generationsAfterStart.lifecycle == generationsAfterStop.lifecycle &+ 1 else {
            AgentLogger.shared.error(
                "Backend bounce restart cancelled by a concurrent lifecycle request"
            )
            _ = rollback()
            stopAllServices()
            return false
        }

        guard ResolverModule.shared.reloadBlocklist() else {
            AgentLogger.shared.error("Backend bounce failed: blocklist reload rejected after restart")
            attemptRollbackRestart(
                rollback: rollback,
                expectedLifecycleGeneration: generationsAfterStart.lifecycle,
                expectedStopGeneration: generationsAfterStart.stop
            )
            return false
        }

        return true
    }

    @discardableResult
    private func rollbackFullConfig(
        rollbackConfig: [String: Any],
        transactionID: String,
        previousPolicy: Data?,
        previousAllowlist: AgentAllowlistConfigClassification,
        oldOptions: ResolverModule.ResolverOptions
    ) -> Bool {
        var fullyRestored = true
        do {
            // The rollback document is the persisted one the save validated
            // before it wrote, held by the transaction, so restoring it never
            // asks the core for a verdict.
            try writeTransactionDocument(.rollback, transactionID: transactionID)
        } catch {
            AgentLogger.shared.error("Rollback failed writing state.json: \(error)")
            fullyRestored = false
        }
        if ResolverModule.shared.isRunning() {
            if !ResolverModule.shared.updateResolverOptions(oldOptions) {
                AgentLogger.shared.error("Rollback failed restoring resolver options")
                fullyRestored = false
            }
            // The previous snapshot was built before the save wrote anything,
            // so restoring the live policy never depends on a core answer.
            if !(previousPolicy.map(applyOverridesAndZonesToModule(from:)) ?? false) {
                AgentLogger.shared.error("Rollback failed restoring overrides/zones")
                fullyRestored = false
            }
            if !ResolverModule.shared.reloadBlocklist() {
                AgentLogger.shared.error("Rollback failed reloading blocklist")
                fullyRestored = false
            }
        }
        // Read before the save wrote anything, so restoring LMDB never
        // depends on a core answer either.
        if !syncAllowlistStrict(previousAllowlist) {
            AgentLogger.shared.error("Rollback failed restoring allowlist LMDB")
            fullyRestored = false
        }
        if !fullyRestored {
            AgentLogger.shared.error(
                "Rollback incomplete; stopping DNS to avoid divergent policy"
            )
        }
        switch IncompleteRollbackRecoveryPolicy.recover(
            fullyRestored: fullyRestored,
            stopServices: { self.stopAllServices() },
            forceStopServices: { self.stopAllServices(force: true) },
            failClosedBypass: { self.requestFailClosedBypass() }
        ) {
        case .restored, .stopped:
            break
        case .forcedStop:
            AgentLogger.shared.error(
                "Rollback teardown was not confirmed; interception bypassed and DNS force-stopped"
            )
        case .bypassed:
            AgentLogger.shared.error(
                "Rollback teardown could not be confirmed even forced; interception stays bypassed"
            )
        }
        return fullyRestored
    }

    /// Stops interception without waiting for teardown: the provider leaves
    /// every flow to the system resolver instead of answering from policy the
    /// agent can no longer describe.
    private func requestFailClosedBypass() {
        if !applyProxyReadinessActions(
            ProxyReadinessLifecyclePolicy.captivePortalBypassActions
        ) {
            AgentLogger.shared.error("Resolver rejected the fail-closed bypass request")
        }
    }

    private func attemptRollbackRestart(
        rollback: () -> Bool,
        expectedLifecycleGeneration: UInt64,
        expectedStopGeneration: UInt64
    ) {
        guard
            lifecycleLock.withLock({
                AgentLifecycleGenerationPolicy.matches(
                    lifecycleGeneration: lifecycleGeneration,
                    stopGeneration: stopGeneration,
                    expectedLifecycleGeneration: expectedLifecycleGeneration,
                    expectedStopGeneration: expectedStopGeneration
                )
            })
        else {
            AgentLogger.shared.error(
                "DNS remains stopped: rollback restart cancelled by a concurrent lifecycle request"
            )
            _ = rollback()
            stopAllServices()
            return
        }

        stopAllServices()
        guard ResolverModule.shared.isStopped() else {
            AgentLogger.shared.error(
                "DNS remains stopped: rollback restart aborted because resolver did not confirm Stopped"
            )
            _ = rollback()
            return
        }
        let stoppedLifecycleGeneration = expectedLifecycleGeneration &+ 1
        let rollbackStopGeneration = expectedStopGeneration &+ 1
        guard
            lifecycleLock.withLock({
                AgentLifecycleGenerationPolicy.matches(
                    lifecycleGeneration: lifecycleGeneration,
                    stopGeneration: stopGeneration,
                    expectedLifecycleGeneration: stoppedLifecycleGeneration,
                    expectedStopGeneration: rollbackStopGeneration
                )
            })
        else {
            AgentLogger.shared.error(
                "DNS remains stopped: rollback restart cancelled while stopping"
            )
            _ = rollback()
            return
        }

        let persistedRestored = rollback()
        guard persistedRestored else {
            AgentLogger.shared.error(
                "DNS remains stopped: rollback failed restoring state.json or allowlist LMDB; refusing to restart with divergent persisted state"
            )
            return
        }
        guard
            lifecycleLock.withLock({
                AgentLifecycleGenerationPolicy.matches(
                    lifecycleGeneration: lifecycleGeneration,
                    stopGeneration: stopGeneration,
                    expectedLifecycleGeneration: stoppedLifecycleGeneration,
                    expectedStopGeneration: rollbackStopGeneration
                )
            })
        else {
            AgentLogger.shared.error(
                "DNS remains stopped: rollback restart cancelled before start"
            )
            return
        }
        guard
            startServices(
                skipLicenseCheck: true,
                expectedLifecycleGeneration: stoppedLifecycleGeneration,
                expectedStopGeneration: rollbackStopGeneration
            )
        else {
            AgentLogger.shared.error("DNS remains stopped: rollback restart failed after bounce error")
            return
        }
        guard
            lifecycleLock.withLock({
                AgentLifecycleGenerationPolicy.matches(
                    lifecycleGeneration: lifecycleGeneration,
                    stopGeneration: stopGeneration,
                    expectedLifecycleGeneration: stoppedLifecycleGeneration &+ 1,
                    expectedStopGeneration: rollbackStopGeneration
                )
            })
        else {
            AgentLogger.shared.error(
                "DNS remains stopped: concurrent lifecycle request interrupted rollback restart"
            )
            stopAllServices()
            return
        }
    }

    /// Only a list the core accepted reaches LMDB.
    private func syncAllowlistStrict(_ classification: AgentAllowlistConfigClassification) -> Bool {
        guard case .valid(_, let allowedDomains) = classification else {
            return false
        }
        return environment.allowlistManager.syncToLMDBStrict(domains: allowedDomains).success
    }

    /// Writes one document of the prepared save.
    private func writeTransactionDocument(
        _ which: StateFileStore.TransactionDocument,
        transactionID: String
    ) throws {
        try StateFileStore.write(
            which,
            transactionID: transactionID,
            timestamp: Date().timeIntervalSinceReferenceDate
        )
    }

    // MARK: - State Management

    private func loadFullConfig() -> [String: Any] {
        switch loadRawFullConfig() {
        case .missing:
            AgentLogger.shared.warning(
                "state.json missing at \(stateFilePath), using defaults"
            )
            return FullConfigNormalizationPolicy.defaults()
        case .valid(let state):
            if case .incompatible(let version) = ConfigSchemaPolicy.compatibility(of: state) {
                AgentLogger.shared.error(
                    "state.json at \(stateFilePath) uses schema v\(version), newer than the supported v\(ConfigSchemaPolicy.currentVersion): using defaults without touching the file"
                )
                return FullConfigNormalizationPolicy.defaults()
            }
            switch FullConfigNormalizationPolicy.normalization(state) {
            case .success(let normalized):
                return normalized
            case .failure(.rejected):
                AgentLogger.shared.error(
                    "Invalid state.json at \(stateFilePath): malformed overrides/zones"
                )
            case .failure(.unavailable(let reason)):
                AgentLogger.shared.error(
                    "state.json at \(stateFilePath) not validated, using defaults without touching the file: \(reason)"
                )
            }
            return FullConfigNormalizationPolicy.defaults()
        case .invalid(let reason):
            AgentLogger.shared.error(
                "Invalid state.json at \(stateFilePath): \(reason)"
            )
            return FullConfigNormalizationPolicy.defaults()
        case .ioFailure(let reason):
            AgentLogger.shared.error(
                "Failed to load state.json at \(stateFilePath): \(reason)"
            )
            return FullConfigNormalizationPolicy.defaults()
        }
    }

    private func loadFullConfigForMutation() -> [String: Any]? {
        switch loadRawFullConfig() {
        case .missing:
            return FullConfigNormalizationPolicy.defaults()
        case .valid(let state):
            if case .incompatible(let version) = ConfigSchemaPolicy.compatibility(of: state) {
                AgentLogger.shared.error(
                    "Refusing to modify state.json: schema v\(version) was written by a newer MacDNS (this build supports v\(ConfigSchemaPolicy.currentVersion))"
                )
                return nil
            }
            return FullConfigNormalizationPolicy.normalized(state)
        case .invalid, .ioFailure:
            return nil
        }
    }

    /// Read by the core under `state.json.lock`, which a save transaction on
    /// this thread already holds. A file above 16 MiB is an I/O failure.
    private func loadRawFullConfig() -> StateFileLoadResult {
        StateFileStore.loadRaw(stateFile: stateFile)
    }

    /// Copies the allowlist persisted in state.json into LMDB at launch, so the
    /// resolver's list matches the source of truth. Rust reads and validates
    /// it under `state.json.lock` and leaves LMDB untouched on any refusal,
    /// which it logs. Serialized with saves on `configSaveQueue`.
    func syncAllowlistToLMDB() {
        configSaveQueue.sync {
            if ResolverModule.shared.syncAllowlistFromState(stateFile) {
                environment.allowlistManager.invalidateCache()
            }
        }
    }

    /// Restores services if MacDNS was enabled before the agent restarted. Async
    /// so the license check never blocks the main thread.
    func restoreServicesIfEnabled() async {
        let acquired = lifecycleLock.withLock { () -> Bool in
            guard !isRestoringServices else { return false }
            isRestoringServices = true
            return true
        }
        guard acquired else { return }

        defer {
            lifecycleLock.withLock { isRestoringServices = false }
        }

        let (capturedLifecycle, capturedStop) = lifecycleLock.withLock {
            (lifecycleGeneration, stopGeneration)
        }

        guard loadFullConfig()["isEnabled"] as? Bool ?? false else {
            return
        }

        AgentLogger.shared.info("Restoring MacDNS services (isEnabled=true)...")

        // The license check releases every lifecycle lock, so a concurrent stop
        // or user disable must invalidate this restore.
        guard await environment.licenseAdmission.ensureValidLicense() else {
            AgentLogger.shared.debug("Cannot restore: license not valid")
            stopAllServices()
            return
        }

        let stillEnabled = loadFullConfig()["isEnabled"] as? Bool ?? false
        let (currentLifecycle, currentStop, transitionInProgress) = lifecycleLock.withLock {
            (lifecycleGeneration, stopGeneration, isStartingServices || isStoppingServices)
        }

        guard
            AgentLifecycleGenerationPolicy.canRestoreAfterLicenseCheck(
                isEnabledAfterLicenseCheck: stillEnabled,
                currentLifecycleGeneration: currentLifecycle,
                currentStopGeneration: currentStop,
                capturedLifecycleGeneration: capturedLifecycle,
                capturedStopGeneration: capturedStop,
                transitionInProgress: transitionInProgress
            )
        else {
            AgentLogger.shared.info(
                "Service restore cancelled by a concurrent lifecycle request"
            )
            return
        }

        _ = startServices(
            skipLicenseCheck: true,
            expectedLifecycleGeneration: currentLifecycle,
            expectedStopGeneration: currentStop
        )
    }

    // MARK: - NetworkMonitorDelegate

    func networkStatusChanged(
        isConnected: Bool,
        callbackLifecycleGeneration: UInt64
    ) {
        AgentLogger.shared.notice("Network status changed: connected=\(isConnected)")

        // Capture the intent before enqueuing. If stopAllServices() runs before
        // the block executes, the generation changes and the block aborts.
        guard
            let intent = lifecycleLock.withLock({ () -> ForwardingTransitionIntent? in
                guard
                    let intent = captureForwardingIntentLocked(
                        callbackLifecycleGeneration: callbackLifecycleGeneration
                    )
                else {
                    return nil
                }
                captiveResolverPreparationGeneration = nil
                captiveResolverPreparationFailures = 0
                return intent
            })
        else {
            return
        }

        // reloadConfig blocks up to 30 s, so it must stay off main, and it must
        // finish before a new probe starts or forwarding config goes stale.
        captivePortalQueue.async { [weak self] in
            guard let self = self else { return }
            self.environment.captivePortalDetector.invalidateForNetworkTransition()
            guard let transition = self.forwardingSnapshot(ifCurrent: intent) else { return }

            var sequenceIntent = intent
            if transition.forwardingEnabled {
                guard
                    let disabledTransition = self.disableForwardingMode(
                        expectedIntent: intent
                    )
                else {
                    AgentLogger.shared.warning(
                        "Forwarding disable failed during network change"
                    )
                    self.enterForwardingFailSafe(
                        expectedIntent: intent,
                        forwardingEnabled: true
                    )
                    return
                }
                sequenceIntent = disabledTransition.intent
                AgentLogger.shared.notice("Forwarding mode disabled due to network change")
            }

            guard self.forwardingIntentIsCurrent(sequenceIntent) else { return }
        }

        enqueueCaptiveApprovalReconciliation()
    }

    func networkConfigurationChanged(
        isConnected: Bool,
        callbackLifecycleGeneration: UInt64
    ) {
        guard
            let intent = lifecycleLock.withLock({ () -> ForwardingTransitionIntent? in
                guard
                    let intent = captureForwardingIntentLocked(
                        callbackLifecycleGeneration: callbackLifecycleGeneration
                    )
                else {
                    return nil
                }
                captiveResolverPreparationGeneration = nil
                captiveResolverPreparationFailures = 0
                return intent
            })
        else {
            return
        }
        captivePortalQueue.async { [weak self] in
            guard let self else { return }
            NetworkConfigurationChangeOrchestrator.apply(
                isCurrent: { self.forwardingIntentIsCurrent(intent) },
                invalidateDetector: {
                    self.environment.captivePortalDetector.invalidateForNetworkTransition()
                },
                publishEphemeralRoutes: {
                    self.republishEphemeralRoutes()
                },
                rebuildNetworkInfrastructure: {
                    AgentLogger.shared.info("Network configuration changed, flushing infra cache")
                    ResolverModule.shared.notifyNetworkChange()
                },
                publishNetworkProfile: {
                    self.republishNetworkProfile()
                },
                forwardingActive: {
                    self.lifecycleLock.withLock { self.isInForwardingMode }
                },
                refreshForwardingTargets: {
                    self.refreshForwardingTargets(expectedIntent: intent)
                },
                isConnected: isConnected,
                recheckConnectivity: {
                    self.environment.captivePortalDetector.forceRecheck(
                        trigger: .networkConfiguration,
                        callbackLifecycleGeneration: callbackLifecycleGeneration
                    )
                }
            )
        }

        enqueueCaptiveApprovalReconciliation()
    }

    /// Replaces the routes implied by the attached network's search domains.
    ///
    /// The table is runtime-derived: it never reaches `state.json` and is
    /// replaced as a whole on every network change, so the routes a network
    /// handed out disappear as soon as the host leaves it.
    private func republishEphemeralRoutes() {
        let routes = environment.ephemeralRoutesProvider().routes
        guard ResolverModule.shared.applyEphemeralRoutes(routes) else { return }
        if !routes.isEmpty {
            // These are candidates, not installed routes. The resolver keeps
            // only private-use suffixes and logs each domain it rejects, so
            // claiming publication here would contradict it one line later.
            // `applyEphemeralRoutes` reports that the table was replaced, not
            // how much of it survived. Do not reword this into an outcome.
            AgentLogger.shared.info(
                "Submitted discovered search-domain route candidates to resolver: "
                    + "\(routes.map(\.domain))"
            )
        }
    }

    /// Hands the resolver the attached network's facts so it re-derives the
    /// network profile. Called on start, on every configuration change, and on
    /// wake, because a sleep can span a move to another network before configd
    /// reports the change.
    private func republishNetworkProfile() {
        let snapshot = environment.networkProfileProvider()
        _ = ResolverModule.shared.applyNetworkSnapshot(snapshot)
    }

    // MARK: - CaptivePortalDetectorDelegate

    func captiveConnectivityOutcomeConfirmed(
        from oldOutcome: CaptiveConnectivityOutcome?,
        to newOutcome: CaptiveConnectivityOutcome,
        callbackLifecycleGeneration: UInt64
    ) {
        guard
            let intent = lifecycleLock.withLock({
                captureForwardingIntentLocked(
                    callbackLifecycleGeneration: callbackLifecycleGeneration
                )
            })
        else {
            return
        }

        // The handlers call reloadConfig and startServices, which block up to
        // 30 s. The serial queue keeps transitions in order without overlap.
        captivePortalQueue.async { [weak self] in
            guard let self = self else { return }
            guard self.forwardingIntentIsCurrent(intent) else { return }

            switch newOutcome {
            case .captive:
                self.handleCaptivePortalSuspected(expectedIntent: intent)

            case .healthy:
                let state = self.lifecycleLock.withLock {
                    (self.captivePortalBypassEnabled, self.isInForwardingMode)
                }
                if state.0 {
                    self.handleCaptivePortalResolved(intent: intent)
                } else if state.1 {
                    self.completeVerifiedDirectDoHRecovery(
                        expectedIntent: intent
                    )
                }
                if let onNetworkReady = self.environment.onNetworkReady {
                    Task {
                        await onNetworkReady("direct-doh-healthy")
                    }
                } else {
                    Task {
                        await NetworkReadySignal.shared.markReady(
                            reason: "direct-doh-healthy"
                        )
                    }
                }

            case .compatibilityRequired(let portalCleared):
                self.handleNetworkCompatibilityRequired(
                    expectedIntent: intent,
                    portalCleared: portalCleared
                )
            }
        }
    }

    // MARK: - Captive Portal Logic

    private func enqueueCaptivePortalRecheck(
        trigger: CaptivePortalRecheckTrigger,
        callbackLifecycleGeneration: UInt64
    ) {
        captivePortalQueue.async { [weak self] in
            guard let self else { return }
            let isCurrent = self.lifecycleLock.withLock {
                self.acceptsNetworkCallbacks
                    && !self.isStoppingServices
                    && self.lifecycleGeneration
                        == callbackLifecycleGeneration
            }
            guard isCurrent, self.environment.networkAndWakeMonitor.isConnected else { return }
            self.environment.captivePortalDetector.forceRecheck(
                trigger: trigger,
                callbackLifecycleGeneration: callbackLifecycleGeneration
            )
        }
    }

    func systemDidWake(callbackLifecycleGeneration: UInt64) {
        captivePortalQueue.async { [weak self] in
            guard let self else { return }
            let isCurrent = self.lifecycleLock.withLock {
                self.acceptsNetworkCallbacks
                    && !self.isStoppingServices
                    && self.lifecycleGeneration == callbackLifecycleGeneration
            }
            guard isCurrent else { return }
            self.republishNetworkProfile()
        }
        enqueueCaptivePortalRecheck(
            trigger: .wake,
            callbackLifecycleGeneration: callbackLifecycleGeneration
        )
    }

    func captivePortalResolverPreparationRequested(
        probeGeneration: UInt64,
        callbackLifecycleGeneration: UInt64
    ) {
        captivePortalQueue.async { [weak self] in
            self?.prepareResolverForCaptiveProbe(
                probeGeneration: probeGeneration,
                callbackLifecycleGeneration: callbackLifecycleGeneration
            )
        }
    }

    private func prepareResolverForCaptiveProbe(
        probeGeneration: UInt64,
        callbackLifecycleGeneration: UInt64
    ) {
        guard environment.networkAndWakeMonitor.isConnected else { return }
        guard captiveFullBypassIsAuthorized() else {
            reconcileCaptiveFullBypassAuthorization()
            return
        }

        guard
            let expectedStopGeneration = lifecycleLock.withLock({ () -> UInt64? in
                guard acceptsNetworkCallbacks else { return nil }
                guard !isStoppingServices else { return nil }
                guard lifecycleGeneration == callbackLifecycleGeneration else { return nil }
                guard captivePortalBypassEnabled else { return nil }
                guard !isPreparingCaptiveResolver else { return nil }
                guard captiveResolverPreparationGeneration != probeGeneration else { return nil }
                isPreparingCaptiveResolver = true
                captiveResolverPreparationGeneration = probeGeneration
                return stopGeneration
            })
        else {
            return
        }
        defer {
            lifecycleLock.withLock {
                isPreparingCaptiveResolver = false
            }
        }

        if ResolverModule.shared.isRunning() {
            let generation = lifecycleLock.withLock { lifecycleGeneration }
            enqueueCaptivePortalRecheck(
                trigger: .serviceStart,
                callbackLifecycleGeneration: generation
            )
            return
        }

        let restarted = startServices(
            expectedStopGeneration: expectedStopGeneration,
            keepProxyBypass: true
        )
        guard restarted else {
            guard
                let retryLifecycleGeneration = captiveBypassMonitoringGeneration()
            else {
                return
            }
            guard captiveFullBypassIsAuthorized() else {
                reconcileCaptiveFullBypassAuthorization()
                return
            }
            let failureCount = lifecycleLock.withLock { () -> Int in
                captiveResolverPreparationFailures += 1
                return captiveResolverPreparationFailures
            }
            environment.captivePortalDetector.scheduleRetryAfterResolverPreparationFailure(
                callbackLifecycleGeneration: retryLifecycleGeneration,
                failureCount: failureCount,
                maxFailures: Self.maxCaptiveResolverPreparationFailures
            )
            return
        }

        lifecycleLock.withLock {
            captiveResolverPreparationFailures = 0
        }
        guard captiveFullBypassIsAuthorized() else {
            reconcileCaptiveFullBypassAuthorization()
            return
        }
        // startServices enqueued the fresh service-start probe after installing
        // the new resolver and HMAC session.
    }

    private func captiveBypassMonitoringGeneration() -> UInt64? {
        lifecycleLock.withLock {
            guard !isStartingServices, !isStoppingServices else { return nil }
            guard acceptsNetworkCallbacks else { return nil }
            guard captivePortalBypassEnabled else { return nil }
            guard captiveFullBypassApproval != nil else { return nil }
            return lifecycleGeneration
        }
    }

    private func captureForwardingIntentLocked(
        callbackLifecycleGeneration: UInt64
    ) -> ForwardingTransitionIntent? {
        guard
            let intent = ForwardingTransitionPolicy.nextIntent(
                currentStopGeneration: stopGeneration,
                currentTransitionGeneration: forwardingTransitionGeneration,
                currentLifecycleGeneration: lifecycleGeneration,
                callbackLifecycleGeneration: callbackLifecycleGeneration,
                acceptingCallbacks: acceptsNetworkCallbacks,
                isStopping: isStoppingServices,
                resolverRunning: ResolverModule.shared.isRunning(),
                captiveBypassEnabled: captivePortalBypassEnabled
            )
        else {
            return nil
        }
        forwardingTransitionGeneration = intent.transitionGeneration
        return intent
    }

    private func beginForwardingTransition(
        ifCurrent intent: ForwardingTransitionIntent
    ) -> ForwardingTransitionSnapshot? {
        let resolverRunning = ResolverModule.shared.isRunning()
        return lifecycleLock.withLock {
            guard
                forwardingIntentIsCurrentLocked(
                    intent,
                    resolverRunning: resolverRunning
                )
            else {
                return nil
            }
            forwardingTransitionGeneration &+= 1
            return forwardingTransitionSnapshotLocked(
                resolverRunning: resolverRunning
            )
        }
    }

    private func forwardingTransitionSnapshotLocked(
        resolverRunning: Bool
    ) -> ForwardingTransitionSnapshot {
        ForwardingTransitionSnapshot(
            stopGeneration: stopGeneration,
            transitionGeneration: forwardingTransitionGeneration,
            resolverRunning: resolverRunning,
            forwardingEnabled: isInForwardingMode
        )
    }

    private func forwardingTransitionSnapshotLocked() -> ForwardingTransitionSnapshot {
        forwardingTransitionSnapshotLocked(
            resolverRunning: ResolverModule.shared.isRunning()
        )
    }

    private func forwardingIntentIsCurrent(
        _ intent: ForwardingTransitionIntent
    ) -> Bool {
        lifecycleLock.withLock {
            forwardingIntentIsCurrentLocked(intent)
        }
    }

    private func forwardingIntentIsCurrentLocked(
        _ intent: ForwardingTransitionIntent
    ) -> Bool {
        forwardingIntentIsCurrentLocked(
            intent,
            resolverRunning: ResolverModule.shared.isRunning()
        )
    }

    private func forwardingIntentIsCurrentLocked(
        _ intent: ForwardingTransitionIntent,
        resolverRunning: Bool
    ) -> Bool {
        ForwardingTransitionPolicy.isCurrentIntent(
            intent,
            currentStopGeneration: stopGeneration,
            currentTransitionGeneration: forwardingTransitionGeneration,
            isStopping: isStoppingServices,
            resolverRunning: resolverRunning,
            captiveBypassEnabled: captivePortalBypassEnabled
        )
    }

    private func forwardingSnapshot(
        ifCurrent intent: ForwardingTransitionIntent
    ) -> ForwardingTransitionSnapshot? {
        lifecycleLock.withLock {
            guard forwardingIntentIsCurrentLocked(intent) else { return nil }
            return forwardingTransitionSnapshotLocked()
        }
    }

    private func forwardingTransitionIsCurrent(
        _ captured: ForwardingTransitionSnapshot
    ) -> Bool {
        let resolverRunning = ResolverModule.shared.isRunning()
        return lifecycleLock.withLock {
            ForwardingTransitionPolicy.mayPublish(
                captured: captured,
                current: forwardingTransitionSnapshotLocked(
                    resolverRunning: resolverRunning
                )
            )
        }
    }

    private func publishForwardingModeIfCurrent(
        _ enabled: Bool,
        captured: ForwardingTransitionSnapshot
    ) -> Bool {
        lifecycleLock.withLock {
            guard
                ForwardingTransitionPolicy.mayPublish(
                    captured: captured,
                    current: forwardingTransitionSnapshotLocked()
                )
            else {
                return false
            }
            isInForwardingMode = enabled
            return true
        }
    }

    private func commitForwardingReadinessIfCurrent(
        captured: ForwardingTransitionSnapshot
    ) -> ForwardingReadinessCommitResult {
        lifecycleLock.withLock {
            ForwardingTransitionOrchestrator.commitReadiness(
                captured: captured,
                current: { forwardingTransitionSnapshotLocked() },
                setReady: {
                    ResolverModule.shared.setProxyBypassRequested(false)
                },
                publish: {
                    let wasBypassing = captivePortalBypassEnabled
                    captivePortalBypassEnabled = false
                    isInForwardingMode = true
                    return wasBypassing
                }
            )
        }
    }

    private func commitCaptivePortalResolvedIfCurrent(
        captured: ForwardingTransitionSnapshot
    ) -> ForwardingReadinessCommitResult {
        lifecycleLock.withLock {
            ForwardingTransitionOrchestrator.commitReadiness(
                captured: captured,
                current: { forwardingTransitionSnapshotLocked() },
                setReady: {
                    ResolverModule.shared.setProxyBypassRequested(false)
                },
                publish: {
                    let wasBypassing = captivePortalBypassEnabled
                    captivePortalBypassEnabled = false
                    return wasBypassing
                }
            )
        }
    }

    private func commitDirectDoHRecoveryStateIfCurrent(
        captured: ForwardingTransitionSnapshot
    ) -> Bool? {
        let resolverRunning = ResolverModule.shared.isRunning()
        return lifecycleLock.withLock {
            guard
                ForwardingTransitionPolicy.mayPublish(
                    captured: captured,
                    current: forwardingTransitionSnapshotLocked(
                        resolverRunning: resolverRunning
                    )
                )
            else {
                return nil
            }
            let wasBypassing = captivePortalBypassEnabled
            captivePortalBypassEnabled = false
            isInForwardingMode = false
            return wasBypassing
        }
    }

    @discardableResult
    private func failSafeAuthorization(
        expectedIntent: ForwardingTransitionIntent,
        fullBypassAuthorized: Bool
    ) -> ForwardingFailSafeAuthorizationPolicy.Action {
        lifecycleLock.withLock {
            failSafeAuthorizationLocked(
                expectedIntent: expectedIntent,
                fullBypassAuthorized: fullBypassAuthorized
            )
        }
    }

    private func failSafeAuthorizationLocked(
        expectedIntent: ForwardingTransitionIntent,
        fullBypassAuthorized: Bool
    ) -> ForwardingFailSafeAuthorizationPolicy.Action {
        ForwardingFailSafeAuthorizationPolicy.action(
            isStopping: isStoppingServices,
            stopGenerationMatches: stopGeneration == expectedIntent.stopGeneration,
            transitionGenerationMatches: forwardingTransitionGeneration
                == expectedIntent.transitionGeneration,
            bypassAlreadyActive: captivePortalBypassEnabled,
            fullBypassAuthorized: fullBypassAuthorized
        )
    }

    /// The commit result is informational: `enterFailSafe` already acts on it,
    /// stopping the resolver when the bypass could not be published, so callers
    /// that only need the fail-safe applied may ignore it.
    @discardableResult
    private func enterForwardingFailSafe(
        expectedIntent: ForwardingTransitionIntent,
        forwardingEnabled: Bool
    ) -> ForwardingFailSafeCommitResult {
        let fullBypassAuthorized = captiveFullBypassIsAuthorized()

        return ForwardingTransitionOrchestrator.enterFailSafe(
            commitBypass: {
                ForwardingTransitionOrchestrator.commitFailSafeBypass(
                    decide: {
                        failSafeAuthorization(
                            expectedIntent: expectedIntent,
                            fullBypassAuthorized: fullBypassAuthorized
                        )
                    },
                    restoreInterception: {
                        restoreInterceptionInsteadOfBypass()
                    },
                    publishBypass: {
                        ResolverModule.shared.setProxyBypassRequested(true)
                    },
                    commit: { bypassPublished in
                        // Re-decided after the publish: the approval may have
                        // lapsed and a newer transition may have restored
                        // interception while it was in flight.
                        let stillAuthorized = captiveFullBypassIsAuthorized()
                        return lifecycleLock.withLock {
                            () -> (ForwardingFailSafeCommitResult, Bool) in
                            guard
                                failSafeAuthorizationLocked(
                                    expectedIntent: expectedIntent,
                                    fullBypassAuthorized: stillAuthorized
                                ) == .claimFullBypass
                            else {
                                // The published bypass belongs to no
                                // transition. Take it back, unless another one
                                // is already running its own.
                                return (
                                    .noLongerNeeded,
                                    bypassPublished && !captivePortalBypassEnabled
                                )
                            }
                            if isInForwardingMode != forwardingEnabled
                                || !captivePortalBypassEnabled
                            {
                                forwardingTransitionGeneration =
                                    ForwardingTransitionPolicy.generationAfterFailSafeStateChange(
                                        expectedGeneration: expectedIntent.transitionGeneration,
                                        currentGeneration: forwardingTransitionGeneration
                                    )
                                isInForwardingMode = forwardingEnabled
                                captivePortalBypassEnabled = true
                            }
                            return (bypassPublished ? .published : .bypassRejected, false)
                        }
                    }
                )
            },
            resolverIsRunning: {
                ResolverModule.shared.isRunning()
            },
            stopResolver: {
                _ = ResolverModule.shared.stop()
            },
            wakeProxy: {
                notifyBypassEnable()
            }
        )
    }

    /// Full bypass releases the DNS Proxy, the blocklist and the Content
    /// Filter. Portal suspicion comes from unauthenticated cleartext HTTP, so
    /// only an approval the user granted for the currently attached network,
    /// inside a window no probe result can extend, may authorize it.
    private func captiveFullBypassIsAuthorized() -> Bool {
        CaptivePortalDecisionPolicy(
            portalSuspected: true,
            networkIdentity: environment.networkAndWakeMonitor.currentNetworkIdentity(),
            approval: lifecycleLock.withLock { captiveFullBypassApproval },
            now: Date()
        ).mode == .approvedFullBypass
    }

    /// Publishes resolver readiness so the DNS Proxy keeps intercepting, in
    /// place of the bypass an unapproved fail-safe would otherwise claim.
    ///
    /// Requesting readiness is the only action available here. Stopping the
    /// resolver hands the provider a bypass by itself, which is exactly the
    /// outcome no probe result may produce.
    private func restoreInterceptionInsteadOfBypass() {
        guard ResolverModule.shared.setProxyBypassRequested(false) else {
            AgentLogger.shared.error(
                "Failed to publish resolver readiness while restoring DNS protection; keeping the reported bypass state"
            )
            return
        }
        let wasBypassing = lifecycleLock.withLock { () -> Bool in
            let wasBypassing = captivePortalBypassEnabled
            captivePortalBypassEnabled = false
            return wasBypassing
        }
        guard wasBypassing else { return }
        notifyBypassDisable()
        notifyCaptivePortalResolved()
        AgentLogger.shared.warning(
            "Captive-portal full bypass ended without an approval; DNS protection restored"
        )
    }

    /// Re-evaluates the granted approval against the live bypass and the
    /// attached network.
    ///
    /// Runs on the approval's deadline and after every network change, because
    /// the detector cannot be relied on to notice either: it only calls the
    /// delegate when the confirmed outcome changes, and an attacker who keeps
    /// answering `.captive` produces no change at all.
    private func reconcileCaptiveFullBypassAuthorization() {
        let networkIdentity = environment.networkAndWakeMonitor.currentNetworkIdentity()
        let (fullBypassActive, approval) = lifecycleLock.withLock {
            (captivePortalBypassEnabled, captiveFullBypassApproval)
        }

        switch CaptivePortalDecisionPolicy.continuation(
            fullBypassActive: fullBypassActive,
            networkIdentity: networkIdentity,
            approval: approval,
            now: Date()
        ) {
        case .none:
            return
        case .keepBypass:
            rearmCaptiveApprovalExpiryTimer(for: approval)
        case .dropApproval:
            guard clearCaptiveFullBypassApproval(approval) else { return }
            AgentLogger.shared.notice(
                "Captive-portal bypass approval dropped: window lapsed or the attached network changed"
            )
        case .revokeBypass:
            // A grant that landed after this pass read the state owns the
            // decision now. Restoring here would revoke it before its own
            // transition runs.
            guard clearCaptiveFullBypassApproval(approval) else { return }
            if approval != nil {
                AgentLogger.shared.warning(
                    "Captive-portal bypass approval is no longer valid; returning to the constrained compatibility mode"
                )
            }
            restoreProtectionAfterApprovalLapsed()
        }
    }

    @discardableResult
    private func clearCaptiveFullBypassApproval(
        _ granted: CaptivePortalFullBypassApproval?
    ) -> Bool {
        let cleared = lifecycleLock.withLock { () -> Bool in
            guard captiveFullBypassApproval == granted else { return false }
            captiveFullBypassApproval = nil
            return true
        }
        guard cleared else { return false }
        stopCaptiveApprovalExpiryTimer()
        return true
    }

    /// Re-arms the one-shot deadline of a bypass this pass decided to keep.
    ///
    /// The timer deadline is monotonic while the window is wall-clock, so a
    /// backward clock jump makes reconciliation keep the bypass after the timer
    /// has already been consumed. Without a fresh deadline nothing else would
    /// ever expire it.
    private func rearmCaptiveApprovalExpiryTimer(
        for approval: CaptivePortalFullBypassApproval?
    ) {
        guard let approval else { return }
        startCaptiveApprovalExpiryTimer(
            firingIn: max(
                approval.expiresAt.timeIntervalSince(Date()),
                Self.captiveApprovalRecheckFloor
            )
        )
    }

    /// Leaves the full bypass and re-enters scoped forwarding, so the DNS
    /// Proxy, the blocklist and the Content Filter are active again while a
    /// portal may still stand in front of the host.
    private func restoreProtectionAfterApprovalLapsed() {
        guard
            let resolutionIntent = lifecycleLock.withLock({
                captureForwardingIntentLocked(
                    callbackLifecycleGeneration: lifecycleGeneration
                )
            })
        else {
            return
        }
        handleCaptivePortalResolved(intent: resolutionIntent)

        guard !lifecycleLock.withLock({ captivePortalBypassEnabled }) else {
            // Restoration failed, through a resolver restart or a stale transition.
            // The approval and its deadline are already gone, so nothing else
            // would try again and the host would stay bypassed indefinitely.
            AgentLogger.shared.error(
                "Failed to restore DNS protection after the bypass approval lapsed; retrying"
            )
            startCaptiveApprovalExpiryTimer(
                firingIn: Self.captiveProtectionRestoreRetryInterval
            )
            return
        }

        guard
            CaptiveApprovalActivationPolicy.needsConstrainedForwarding(
                environment.captivePortalDetector.getCurrentStatus()
            )
        else {
            return
        }
        guard
            let constrainedIntent = lifecycleLock.withLock({
                captureForwardingIntentLocked(
                    callbackLifecycleGeneration: lifecycleGeneration
                )
            })
        else {
            return
        }
        handleNetworkCompatibilityRequired(expectedIntent: constrainedIntent)
    }

    /// Enqueues the authorization re-check behind the transition the caller
    /// just scheduled, so it observes the settled state instead of racing it.
    private func enqueueCaptiveApprovalReconciliation() {
        captivePortalQueue.async { [weak self] in
            self?.reconcileCaptiveFullBypassAuthorization()
        }
    }

    /// Lower bound for a re-armed deadline, so a window that rounds to zero
    /// cannot turn reconciliation into a busy loop against itself.
    private static let captiveApprovalRecheckFloor: TimeInterval = 1

    /// Delay before retrying a restoration that did not take.
    private static let captiveProtectionRestoreRetryInterval: TimeInterval = 30

    private func startCaptiveApprovalExpiryTimer(
        firingIn seconds: TimeInterval
    ) {
        let timer = DispatchSource.makeTimerSource(queue: captivePortalQueue)
        timer.schedule(deadline: .now() + max(seconds, 0))
        timer.setEventHandler { [weak self] in
            self?.reconcileCaptiveFullBypassAuthorization()
        }

        lifecycleLock.lock()
        let previous = captiveApprovalExpiryTimer
        captiveApprovalExpiryTimer = timer
        lifecycleLock.unlock()

        previous?.cancel()
        timer.resume()
    }

    private func stopCaptiveApprovalExpiryTimer() {
        lifecycleLock.lock()
        let timer = captiveApprovalExpiryTimer
        captiveApprovalExpiryTimer = nil
        lifecycleLock.unlock()
        timer?.cancel()
    }

    /// Handles a suspected captive portal.
    ///
    /// Without an approval the agent enters the constrained compatibility mode
    /// instead: queries are forwarded to the network's own resolvers while the
    /// DNS Proxy, the blocklist and the Content Filter stay active.
    private func handleCaptivePortalSuspected(
        expectedIntent: ForwardingTransitionIntent
    ) {
        guard captiveFullBypassIsAuthorized() else {
            handleNetworkCompatibilityRequired(expectedIntent: expectedIntent)
            return
        }
        handleCaptivePortalDetected(
            expectedIntent: expectedIntent,
            forwardingEnabled: lifecycleLock.withLock { isInForwardingMode }
        )
    }

    private func handleCaptivePortalDetected(
        expectedIntent: ForwardingTransitionIntent,
        forwardingEnabled: Bool
    ) {
        guard captiveFullBypassIsAuthorized() else {
            AgentLogger.shared.warning(
                "Captive-portal full bypass is not approved for this network; keeping DNS protection active"
            )
            return
        }

        let result = enterForwardingFailSafe(
            expectedIntent: expectedIntent,
            forwardingEnabled: forwardingEnabled
        )
        guard result != .noLongerNeeded else { return }
        if result == .bypassRejected {
            AgentLogger.shared.error(
                "Failed to publish captive-portal bypass readiness; stopping resolver"
            )
        } else {
            AgentLogger.shared.notice("Captive portal bypass enabled")
        }
        notifyCaptivePortalDetected()
    }

    private func handleCaptivePortalResolved(
        intent: ForwardingTransitionIntent
    ) {
        let state = lifecycleLock.withLock { () -> (Bool, Bool)? in
            guard forwardingIntentIsCurrentLocked(intent) else { return nil }
            return (captivePortalBypassEnabled, isInForwardingMode)
        }
        guard let (wasBypassing, wasForwarding) = state else { return }
        guard wasBypassing else { return }

        var sequenceIntent = intent

        if wasForwarding {
            let resolverWasRunning = ResolverModule.shared.isRunning()
            guard
                let disabledTransition = disableForwardingMode(
                    expectedIntent: sequenceIntent
                )
            else {
                if resolverWasRunning {
                    AgentLogger.shared.error(
                        "Failed to disable forwarding after captive portal; keeping bypass enabled"
                    )
                }
                enterForwardingFailSafe(
                    expectedIntent: intent,
                    forwardingEnabled: true
                )
                return
            }
            sequenceIntent = ForwardingTransitionIntent(
                stopGeneration: intent.stopGeneration,
                transitionGeneration: disabledTransition.transitionGeneration
            )
        }

        if !ResolverModule.shared.isRunning() {
            AgentLogger.shared.warning("Local DNS backend not running - restarting via full startServices")
            let restarted = ForwardingTransitionOrchestrator.restartIfCurrent(
                intent: sequenceIntent,
                isCurrent: {
                    forwardingIntentIsCurrent(sequenceIntent)
                },
                restart: { originalStopGeneration in
                    startServices(
                        expectedStopGeneration: originalStopGeneration,
                        keepProxyBypass: true
                    )
                }
            )
            if !restarted {
                AgentLogger.shared.error("Failed to restart services - keeping bypass enabled")
                return
            }
        }

        guard let transition = forwardingSnapshot(ifCurrent: sequenceIntent) else {
            AgentLogger.shared.info("Discarded stale captive-portal resolution")
            enterForwardingFailSafe(
                expectedIntent: intent,
                forwardingEnabled: false
            )
            return
        }
        let result = ForwardingTransitionOrchestrator.finishCaptiveResolution(
            commitReadiness: {
                commitCaptivePortalResolvedIfCurrent(captured: transition)
            },
            enterFailSafe: {
                enterForwardingFailSafe(
                    expectedIntent: intent,
                    forwardingEnabled: false
                )
            },
            wakeReady: {
                notifyBypassDisable()
                notifyCaptivePortalResolved()
            },
            republishNetworkProfile: {
                republishNetworkProfile()
            }
        )
        switch result {
        case .committed:
            AgentLogger.shared.notice(
                "Captive portal bypass disabled - DNS back to local backend"
            )
        case .stale:
            AgentLogger.shared.info("Discarded stale captive-portal resolution")
        case .readinessRejected:
            AgentLogger.shared.error(
                "Failed to publish resolver readiness; keeping captive bypass enabled"
            )
        }
    }

    // MARK: - Network Compatibility Handling

    private func handleNetworkCompatibilityRequired(
        expectedIntent: ForwardingTransitionIntent,
        portalCleared: Bool = false
    ) {
        guard
            let transition = beginForwardingTransition(
                ifCurrent: expectedIntent
            )
        else {
            return
        }

        let compatibilityAction = CompatibilityTransitionPolicy.action(
            forwardingEnabled: transition.forwardingEnabled,
            fullBypassActive: lifecycleLock.withLock {
                captivePortalBypassEnabled
            },
            portalCleared: portalCleared
        )
        switch compatibilityAction {
        case .keepScopedForwarding:
            AgentLogger.shared.info(
                "Direct DoH remains unavailable; keeping scoped network compatibility forwarding"
            )
            return
        case .keepApprovedBypass:
            AgentLogger.shared.info(
                "Portal state remains uncertain; preserving the approved bypass until its deadline"
            )
            reconcileCaptiveFullBypassAuthorization()
            return
        case .restoreScopedForwardingFromBypass:
            switch commitForwardingReadinessIfCurrent(captured: transition) {
            case .committed(let wasBypassing):
                if wasBypassing {
                    notifyBypassDisable()
                    notifyCaptivePortalResolved()
                }
                AgentLogger.shared.notice(
                    "Portal cleared; restored scoped network compatibility forwarding"
                )
            case .stale:
                AgentLogger.shared.debug(
                    "Discarded stale scoped forwarding restoration"
                )
            case .readinessRejected:
                enterForwardingFailSafe(
                    expectedIntent: transition.intent,
                    forwardingEnabled: true
                )
            }
            return
        case .establishScopedForwarding:
            break
        }

        guard transition.resolverRunning else {
            AgentLogger.shared.error(
                "Forwarding enable rejected; keeping bypass enabled"
            )
            handleCaptivePortalDetected(
                expectedIntent: transition.intent,
                forwardingEnabled: false
            )
            return
        }

        let dhcpDNS =
            environment.isLive
            ? NetworkMonitor.getDHCPDNSServers()
            : environment.networkAndWakeMonitor.dhcpDNSServers()
        guard !dhcpDNS.isEmpty else {
            // Without DHCP DNS only bypass is left. The extension stops
            // intercepting and the system resolver answers natively.
            AgentLogger.shared.warning("No DHCP DNS servers, falling back to bypass")
            handleCaptivePortalDetected(
                expectedIntent: transition.intent,
                forwardingEnabled: false
            )
            return
        }

        guard forwardingTransitionIsCurrent(transition) else {
            AgentLogger.shared.info("Discarded stale forwarding enable before FFI")
            return
        }
        guard ResolverModule.shared.enableForwarding(servers: dhcpDNS) else {
            AgentLogger.shared.error(
                "Forwarding enable rejected; keeping bypass enabled"
            )
            handleCaptivePortalDetected(
                expectedIntent: transition.intent,
                forwardingEnabled: false
            )
            return
        }

        let wasBypassing: Bool
        switch commitForwardingReadinessIfCurrent(captured: transition) {
        case .committed(let committedWasBypassing):
            wasBypassing = committedWasBypassing
        case .stale:
            enterForwardingFailSafe(
                expectedIntent: transition.intent,
                forwardingEnabled: true
            )
            AgentLogger.shared.info("Discarded stale forwarding enable")
            return
        case .readinessRejected:
            AgentLogger.shared.error(
                "Failed to publish forwarding readiness; falling back to bypass"
            )
            enterForwardingFailSafe(
                expectedIntent: transition.intent,
                forwardingEnabled: true
            )
            return
        }

        if wasBypassing {
            notifyBypassDisable()
            notifyCaptivePortalResolved()
        }

        AgentLogger.shared.notice(
            "Network compatibility mode enabled with DHCP DNS: \(dhcpDNS)"
        )
    }

    @discardableResult
    private func disableForwardingMode(
        expectedIntent: ForwardingTransitionIntent
    ) -> ForwardingTransitionSnapshot? {
        guard
            let transition = beginForwardingTransition(
                ifCurrent: expectedIntent
            )
        else {
            return nil
        }
        guard transition.resolverRunning else {
            let stateCleared = lifecycleLock.withLock { () -> Bool in
                if stopGeneration == transition.stopGeneration,
                    forwardingTransitionGeneration
                        == transition.transitionGeneration
                {
                    isInForwardingMode = false
                    return true
                }
                return false
            }
            return stateCleared ? transition : nil
        }

        let disabled = ForwardingTransitionOrchestrator.disableAndPublish(
            disableForwarding: {
                ResolverModule.shared.disableForwarding()
            },
            publishDisabledState: {
                publishForwardingModeIfCurrent(
                    false,
                    captured: transition
                )
            }
        )
        if !disabled {
            AgentLogger.shared.info("Discarded stale forwarding disable result")
        }
        return disabled ? transition : nil
    }

    private func refreshForwardingTargets(
        expectedIntent: ForwardingTransitionIntent
    ) {
        guard let transition = forwardingSnapshot(ifCurrent: expectedIntent) else { return }
        guard transition.forwardingEnabled, transition.resolverRunning else { return }

        let dhcpDNS =
            environment.isLive
            ? NetworkMonitor.getDHCPDNSServers()
            : environment.networkAndWakeMonitor.dhcpDNSServers()
        guard !dhcpDNS.isEmpty else {
            AgentLogger.shared.warning(
                "DHCP DNS refresh returned no targets; keeping the previous forwarding snapshot"
            )
            return
        }

        guard forwardingTransitionIsCurrent(transition) else { return }
        guard ResolverModule.shared.enableForwarding(servers: dhcpDNS) else {
            AgentLogger.shared.warning(
                "DHCP DNS refresh was rejected; keeping the previous forwarding snapshot"
            )
            return
        }
        AgentLogger.shared.debug(
            "Refreshed network compatibility forwarding targets: \(dhcpDNS)"
        )
    }

    private func completeVerifiedDirectDoHRecovery(
        expectedIntent: ForwardingTransitionIntent
    ) {
        guard
            let transition = beginForwardingTransition(
                ifCurrent: expectedIntent
            )
        else {
            return
        }
        guard transition.forwardingEnabled, transition.resolverRunning else { return }

        let completion = ForwardingTransitionOrchestrator.completeDirectDoHRecovery(
            isCurrent: {
                forwardingTransitionIsCurrent(transition)
            },
            disableForwarding: {
                ResolverModule.shared.disableForwarding()
            },
            publishReadiness: {
                ResolverModule.shared.setProxyBypassRequested(false)
            },
            commitDisabledState: {
                commitDirectDoHRecoveryStateIfCurrent(
                    captured: transition
                )
            },
            enterFailSafe: { forwardingEnabled in
                enterForwardingFailSafe(
                    expectedIntent: transition.intent,
                    forwardingEnabled: forwardingEnabled
                )
            },
            republishNetworkProfile: {
                republishNetworkProfile()
            }
        )
        switch completion {
        case .committed(let wasBypassing):
            if wasBypassing {
                notifyBypassDisable()
                notifyCaptivePortalResolved()
            }
            AgentLogger.shared.notice(
                "Direct DoH health restored; network compatibility forwarding disabled"
            )
        case .stale:
            AgentLogger.shared.debug(
                "Discarded stale direct DoH recovery commit"
            )
        case .disableRejected:
            AgentLogger.shared.error(
                "Direct DoH recovery could not confirm forwarding disable"
            )
        case .readinessRejected:
            AgentLogger.shared.error(
                "Direct DoH recovery could not publish resolver readiness"
            )
        }
    }

    private func notifyCaptivePortalDetected() {
        postDarwinNotification(DarwinNotifications.captivePortalDetected)
    }

    private func notifyCaptivePortalResolved() {
        postDarwinNotification(DarwinNotifications.captivePortalResolved)
    }

    // MARK: - XPC Methods for Captive Portal

    func getCaptivePortalStatus(withReply reply: @escaping (String) -> Void) {
        let status = environment.captivePortalDetector.getCurrentStatus()

        let statusString: String
        switch status {
        case .normal: statusString = "normal"
        case .captive: statusString = "captive"
        case .dnsIntercepted: statusString = "dnsIntercepted"
        case .unknown: statusString = "unknown"
        }

        let (isBypassing, forwarding) = lifecycleLock.withLock {
            (captivePortalBypassEnabled, isInForwardingMode)
        }
        // Bypass outranks forwarding: the fail-safe can hold both flags, and
        // the App must never read an active full bypass as protected
        // forwarding.
        let modeString: String
        switch CaptivePortalCompatibilityMode.from(
            fullBypassActive: isBypassing,
            forwarding: forwarding
        ) {
        case .approvedFullBypass: modeString = "bypass"
        case .scopedForwarding: modeString = "forwarding"
        case .none: modeString = "normal"
        }

        reply("\(statusString)|\(modeString)")
    }

    func getResolverMode(withReply reply: @escaping (String) -> Void) {
        let isResolverRunning = ResolverModule.shared.isRunning()
        let (isCaptivePortalBypass, forwarding) = lifecycleLock.withLock {
            (captivePortalBypassEnabled, isInForwardingMode)
        }

        let mode: String
        if isCaptivePortalBypass {
            mode = "Bypass (Captive Portal)"
        } else if forwarding {
            mode = "Forwarding (Network Compatibility)"
        } else if isResolverRunning {
            mode = "Normal (via local DNS)"
        } else {
            mode = "Bypass (local DNS stopped)"
        }
        reply(mode)
    }

    func recheckCaptivePortal(withReply reply: @escaping (Bool) -> Void) {
        guard
            let callbackLifecycleGeneration = lifecycleLock.withLock({
                acceptsNetworkCallbacks ? lifecycleGeneration : nil
            })
        else {
            reply(false)
            return
        }
        guard environment.networkAndWakeMonitor.isConnected else {
            reply(false)
            return
        }
        enqueueCaptivePortalRecheck(
            trigger: .manual,
            callbackLifecycleGeneration: callbackLifecycleGeneration
        )
        reply(true)
    }

    /// Records the user's approval for a full bypass on the currently attached
    /// network. The approval only permits the transition. The detector still has
    /// to suspect a portal for it to be used, and it dies with the window, the
    /// network identity or `stopAllServices()`.
    func approveCaptivePortalBypass(withReply reply: @escaping (Bool) -> Void) {
        let resolvedIdentity =
            environment.isLive
            ? NetworkMonitor.currentNetworkIdentity()
            : environment.networkAndWakeMonitor.currentNetworkIdentity()
        guard let identity = resolvedIdentity else {
            AgentLogger.shared.warning(
                "Refusing captive-portal bypass approval: current network cannot be identified"
            )
            reply(false)
            return
        }
        lifecycleLock.withLock {
            captiveFullBypassApproval = .grant(
                networkIdentity: identity,
                at: Date()
            )
        }
        startCaptiveApprovalExpiryTimer(
            firingIn: CaptivePortalFullBypassApproval.window
        )
        AgentLogger.shared.notice(
            "Captive-portal full bypass approved by the user for \(CaptivePortalFullBypassApproval.window)s on this network"
        )
        applyGrantedCaptiveFullBypassApproval()
        reply(true)
    }

    /// Applies a freshly granted approval to the portal the detector already
    /// suspects.
    ///
    /// A probe re-confirmation cannot carry the approval: the detector only
    /// calls the delegate when the confirmed outcome changes, so a portal that keeps
    /// answering `.captive` produces no callback and the grant would sit unused
    /// until the portal cleared. The grant itself is authenticated user intent,
    /// so it is applied directly.
    private func applyGrantedCaptiveFullBypassApproval() {
        let fullBypassActive = lifecycleLock.withLock { captivePortalBypassEnabled }
        guard
            CaptiveApprovalActivationPolicy.appliesImmediately(
                detectorStatus: environment.captivePortalDetector.getCurrentStatus(),
                fullBypassActive: fullBypassActive
            )
        else {
            return
        }
        guard
            let intent = lifecycleLock.withLock({
                captureForwardingIntentLocked(
                    callbackLifecycleGeneration: lifecycleGeneration
                )
            })
        else {
            return
        }

        captivePortalQueue.async { [weak self] in
            guard let self else { return }
            guard self.forwardingIntentIsCurrent(intent) else { return }
            self.handleCaptivePortalSuspected(expectedIntent: intent)
        }
    }

    // MARK: - Blocklist Management

    func getBlocklistSettings(withReply reply: @escaping (Data?) -> Void) {
        reply(environment.blocklistManager.getSettingsData())
    }

    func saveBlocklistSettings(settingsData: Data, withReply reply: @escaping (Bool) -> Void) {
        environment.blocklistManager.updateSettings(from: settingsData, reloadAfterUpdate: true) { success in
            reply(success)
        }
    }

    func forceBlocklistUpdate(withReply reply: @escaping (Bool) -> Void) {
        environment.blocklistManager.forceUpdate(completion: reply)
    }

    // MARK: - Cache Management

    /// The user-facing flush resets everything one resolver session holds:
    /// answers, the cache dump, provider connections and forward/stub
    /// resolvers. `flushCache()` waits out a restart in progress and does all
    /// of it on the session that restart brings up, so the reply never
    /// precedes the eviction. It is a single call on purpose: following it
    /// with `notifyNetworkChange()` could clear a second session started in
    /// between. With the resolver stopped it still removes the dump, so the
    /// next Enable does not restore the flushed answers.
    func flushCache(withReply reply: @escaping (Bool) -> Void) {
        AgentLogger.shared.info("Cache flush requested by the App")
        reply(ResolverModule.shared.flushCache())
    }

    // MARK: - Lookup History

    func queryHistory(request: Data, withReply reply: @escaping (Data?) -> Void) {
        historyQueue.async {
            reply(ResolverModule.shared.queryHistory(request))
        }
    }

    func clearQueryHistory(withReply reply: @escaping (Bool) -> Void) {
        historyQueue.async {
            let cleared = ResolverModule.shared.clearHistory()
            if !cleared {
                AgentLogger.shared.error("Lookup history clear was not confirmed by the resolver")
            }
            reply(cleared)
        }
    }

    // MARK: - License Management

    func getLicenseInfo(withReply reply: @escaping (Data?) -> Void) {
        licenseDispatch.licenseInfo { info in
            let data = try? JSONCoding.encoder.encode(info)
            reply(data)
        }
    }

    func activateLicense(licenseKey: String, withReply reply: @escaping (Data?) -> Void) {
        Task {
            let result = await environment.licenseAdmission.activateLicense(key: licenseKey)
            let data = try? JSONCoding.encoder.encode(result)
            reply(data)
        }
    }

    func deactivateLicense(withReply reply: @escaping (Bool) -> Void) {
        Task {
            let success = await environment.licenseAdmission.deactivateLicense()
            reply(success)
        }
    }

    func validateLicense(withReply reply: @escaping (Data?) -> Void) {
        Task {
            let info = await environment.licenseAdmission.validateLicense()
            let data = try? JSONCoding.encoder.encode(info)
            reply(data)
        }
    }

    // MARK: - Update Management

    func getUpdateInfo(withReply reply: @escaping (Data?) -> Void) {
        guard environment.updateCheckerEnabled else {
            reply(nil)
            return
        }
        Task {
            let info = await UpdateChecker.shared.getCachedUpdateInfo()
            let data = try? JSONEncoder().encode(info)
            reply(data)
        }
    }

    func checkForUpdatesNow(withReply reply: @escaping (Data?) -> Void) {
        guard environment.updateCheckerEnabled else {
            reply(nil)
            return
        }
        Task {
            // Agent-originated network start, so it waits for network-ready like
            // every other one. No system notification, because the user is
            // already in the App.
            let info = await NetworkReadyWorkGate.shared.run {
                await UpdateChecker.shared.checkForUpdates(notifyApp: false)
            }
            let data = try? JSONEncoder().encode(info)
            reply(data)
        }
    }
}

/// Sequencing for a debounced network configuration change.
///
/// A roam or VPN attach changes the DHCP DNS servers while forwarding is live,
/// so the forwarding targets are refreshed immediately instead of waiting for
/// the periodic recovery timer. That timer is up to 600 s away and every
/// configuration change re-arms it, so churn could postpone recovery
/// indefinitely. The transition intent is re-checked before each side effect so
/// a concurrent stop or fail-safe still wins.
enum NetworkConfigurationChangeOrchestrator {
    static func apply(
        isCurrent: () -> Bool,
        invalidateDetector: () -> Void,
        publishEphemeralRoutes: () -> Void,
        rebuildNetworkInfrastructure: () -> Void,
        publishNetworkProfile: () -> Void,
        forwardingActive: () -> Bool,
        refreshForwardingTargets: () -> Void,
        isConnected: Bool,
        recheckConnectivity: () -> Void
    ) {
        guard isCurrent() else { return }
        invalidateDetector()
        guard isCurrent() else { return }
        publishEphemeralRoutes()
        guard isCurrent() else { return }
        rebuildNetworkInfrastructure()
        guard isCurrent() else { return }
        publishNetworkProfile()
        guard isCurrent() else { return }
        if forwardingActive() {
            refreshForwardingTargets()
        }
        guard isCurrent(), isConnected else { return }
        recheckConnectivity()
    }
}

/// What a forwarding fail-safe is allowed to do.
///
/// The fail-safe exists because a failed transition can leave the resolver in a
/// state nobody can describe. Its historical answer, request a proxy bypass
/// and stop the resolver, is also a complete shutdown of the DNS security
/// model, so it cannot be reached from an unauthenticated captive indication.
/// Without a live approval the fail-safe restores interception instead.
///
/// Staleness is graded separately for the two cases: a fail-safe that would
/// *create* a bypass must still own the current transition, otherwise it
/// overrides a newer one. A fail-safe that only re-affirms the bypass it is
/// already holding may run behind a newer transition, because refusing it there
/// would strand an active bypass with no owner.
enum ForwardingFailSafeAuthorizationPolicy {
    enum Action: Equatable {
        /// Another transition owns the state, so do nothing.
        case discard
        /// A user approval covers this network and window.
        case claimFullBypass
        /// No approval: keep the DNS Proxy, the blocklist and the Content
        /// Filter engaged instead of claiming a bypass.
        case keepProtectionClosed
    }

    static func action(
        isStopping: Bool,
        stopGenerationMatches: Bool,
        transitionGenerationMatches: Bool,
        bypassAlreadyActive: Bool,
        fullBypassAuthorized: Bool
    ) -> Action {
        guard !isStopping, stopGenerationMatches else { return .discard }
        if bypassAlreadyActive {
            return fullBypassAuthorized ? .claimFullBypass : .keepProtectionClosed
        }
        guard transitionGenerationMatches else { return .discard }
        return fullBypassAuthorized ? .claimFullBypass : .keepProtectionClosed
    }
}

/// Whether an approval the user just granted has to be applied right away.
///
/// `CaptivePortalDetector` only calls its delegate when the confirmed status
/// changes, so a portal that keeps answering `.captive` produces no callback at
/// all. An approval granted while the constrained compatibility mode is already
/// active would therefore never be applied, and the button would do nothing.
/// A probe re-confirmation may not carry it either. Only the grant itself, which
/// is authenticated user intent, does.
enum CaptiveApprovalActivationPolicy {
    /// Whether the constrained compatibility mode is the right place for this
    /// status. It is the same set an approval may be granted against, so
    /// leaving the bypass returns to it instead of to unconstrained resolution.
    static func needsConstrainedForwarding(
        _ status: CaptivePortalStatus
    ) -> Bool {
        switch status {
        case .captive, .dnsIntercepted:
            return true
        case .normal, .unknown:
            return false
        }
    }

    static func appliesImmediately(
        detectorStatus: CaptivePortalStatus,
        fullBypassActive: Bool
    ) -> Bool {
        guard !fullBypassActive else { return false }
        return needsConstrainedForwarding(detectorStatus)
    }
}

/// The persisted `state.json` document as the agent writes it, through the
/// `normalize_full_config` op (`macdns_config::normalization`): the current
/// schema, a structurally valid DNS policy, fields merged with precedence
/// candidate, then persisted, then the 18 defaults, `dohProviders` and
/// `dohDispatchMode` canonical, and the candidate's revision. Used for
/// bootstrap migration, loads and every mutation.
enum FullConfigNormalizationPolicy {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var cachedDefaults: [String: Any]?

    /// The shipped defaults, read once from the core. Like
    /// `PolicyMetadata.current`, a bundle whose core cannot answer is
    /// damaged, and no Swift copy of the defaults would match what the core
    /// writes, so this stops the process with the reason.
    static func defaults() -> [String: Any] {
        lock.lock()
        defer { lock.unlock() }
        if let cachedDefaults { return cachedDefaults }
        switch normalizedByCore([:], mergedWith: nil) {
        case .success(let defaults):
            cachedDefaults = defaults
            return defaults
        case .failure(let failure):
            // Deliberate: a bundle whose core cannot answer is damaged, like a missing linked framework.
            preconditionFailure("configuration defaults unavailable: \(failure.reason)")
        }
    }

    /// Normalizes a candidate document. `mergedWith` carries the persisted
    /// state for mutations, so a field the caller omitted keeps its stored value
    /// instead of silently reverting to a default. Defaults only fill fields
    /// neither side has.
    static func normalized(
        _ raw: [String: Any],
        mergedWith persisted: [String: Any] = [:]
    ) -> [String: Any]? {
        try? normalization(raw, mergedWith: persisted).get()
    }

    /// `normalized`, with `.unavailable` when the configuration core gave no
    /// verdict, so a reader can keep the file instead of reporting it as
    /// invalid.
    ///
    /// `dylib` gives the structural verdict on the candidate's DNS policy, the
    /// seam the policy tests fake. The normalization itself is a store op,
    /// which has no test seam (`ConfigBindings.store`), so it always runs on
    /// the bundled core.
    static func normalization(
        _ raw: [String: Any],
        mergedWith persisted: [String: Any] = [:],
        dylib: CoreDylib = .shared
    ) -> Result<[String: Any], DNSPolicyStructuralFailure> {
        switch DNSPolicyStructuralPolicy.validate(raw, dylib: dylib) {
        case .success(let validated):
            return normalizedByCore(validated.normalizedConfig, mergedWith: persisted)
        case .failure(let failure):
            return .failure(failure)
        }
    }

    /// The collections `DNSPolicyStructuralPolicy` already normalized. A
    /// validated candidate always holds both, so the core always keeps the
    /// candidate's.
    private static let policyKeys: Set<String> = ["customZones", "dnsOverrides"]
    private static let candidateSide = "candidate"
    private static let persistedSide = "persisted"

    /// The core decides every field. A value it does not read (an unknown
    /// key, or a policy collection) crosses as the name of the side it comes
    /// from, and the chosen side's value is put back here. A document of any
    /// size or depth thus crosses in a few bytes and keeps the value
    /// Foundation decoded.
    private static func normalizedByCore(
        _ candidate: [String: Any],
        mergedWith persisted: [String: Any]?
    ) -> Result<[String: Any], DNSPolicyStructuralFailure> {
        let op = "normalize_full_config"
        let persisted = persisted ?? [:]
        let read =
            candidate.isEmpty && persisted.isEmpty ? [] : Set(defaults().keys).union([ConfigSchemaPolicy.versionKey])
        func sent(_ document: [String: Any], side: String) -> [String: Any] {
            document.reduce(into: [:]) { sent, entry in
                if policyKeys.contains(entry.key) {
                    sent[entry.key] = [Any]()
                } else {
                    sent[entry.key] = read.contains(entry.key) ? entry.value : side
                }
            }
        }
        let candidateSent = sent(candidate, side: candidateSide)
        let persistedSent = sent(persisted, side: persistedSide)
        guard JSONSerialization.isValidJSONObject(candidateSent),
            JSONSerialization.isValidJSONObject(persistedSent),
            let doc1 = try? JSONSerialization.data(withJSONObject: candidateSent),
            let doc2 = try? JSONSerialization.data(withJSONObject: persistedSent)
        else {
            return .failure(.rejected(reason: "configuration is not JSON-serializable"))
        }
        let data: [String: Any]
        switch ConfigOp.store(["op": op], doc1: doc1, doc2: persisted.isEmpty ? nil : doc2) {
        case .success(let answer): data = answer
        case .failure(let error): return .failure(.unavailable(reason: error.localizedDescription))
        }
        switch (data["status"] as? String, ConfigOp.document(data, "document_b64", op: op)) {
        case ("normalized", .success(var document?)):
            let substituted = Set(candidate.keys).union(persisted.keys).filter {
                policyKeys.contains($0) || !read.contains($0)
            }
            for key in substituted {
                switch document[key] as? String {
                case _ where policyKeys.contains(key): document[key] = candidate[key] ?? document[key]
                case candidateSide?: document[key] = candidate[key]
                case persistedSide?: document[key] = persisted[key]
                default: return .failure(.unavailable(reason: "\(op) answered \(key) outside its schema"))
                }
            }
            return .success(document)
        case ("rejected", .success(nil)):
            let reason = (try? ConfigOp.nullableString(data, "reason", op: op).get()) ?? nil
            return .failure(.rejected(reason: reason ?? "rejected"))
        default:
            let reason = (data["reason"] as? String).map { ": \($0)" } ?? ""
            return .failure(.unavailable(reason: "\(op) gave no verdict\(reason)"))
        }
    }
}

/// Field precedence for a configuration mutation: what the caller sent, then
/// what is already persisted, then the shipped defaults.
///
/// Starting from defaults would turn every field a caller omitted into a silent
/// reset, and would drop top-level fields written by a newer build, so a
/// downgrade-then-upgrade round trip would lose them permanently.
enum FullConfigMutationMergePolicy {
    static func merged(
        candidate: [String: Any],
        persisted: [String: Any],
        defaults: [String: Any]
    ) -> [String: Any] {
        var merged = persisted
        for (key, value) in candidate {
            merged[key] = value
        }
        for (key, value) in defaults where merged[key] == nil {
            merged[key] = value
        }
        return merged
    }
}

/// Recovery for a configuration rollback that could not be fully restored.
///
/// A partial restore leaves the persisted document and the live resolver policy
/// divergent, so DNS must stop. Requesting the stop is not enough: an
/// unconfirmed teardown keeps queries flowing through policy nobody can
/// describe. The escalation is a fail-closed bypass first, so the provider
/// stops intercepting immediately, and only then a forced teardown.
enum IncompleteRollbackRecoveryPolicy {
    enum Outcome: Equatable {
        case restored
        case stopped
        case forcedStop
        /// Teardown was never confirmed. Interception stays bypassed.
        case bypassed
    }

    static func recover(
        fullyRestored: Bool,
        stopServices: () -> Bool,
        forceStopServices: () -> Bool,
        failClosedBypass: () -> Void
    ) -> Outcome {
        guard !fullyRestored else { return .restored }
        if stopServices() { return .stopped }
        failClosedBypass()
        return forceStopServices() ? .forcedStop : .bypassed
    }
}

/// Sequencing for a stop request that arrives while another stop is still
/// running.
///
/// Answering `!isRunning()` right away answers "is the resolver stopped *yet*",
/// which is almost always `false` mid-teardown, and the App turns that into a
/// spurious "Stopping DNS failed - retrying". The late caller waits for the
/// in-flight stop and then reports the confirmed state. A wait that times out
/// falls back to the observed state instead of blocking forever.
enum ConcurrentStopSequencer {
    static func awaitInFlightStop<Waiter>(
        enqueueWaiter: () -> Waiter?,
        wait: (Waiter) -> Bool,
        resolverStopped: () -> Bool
    ) -> Bool {
        while let waiter = enqueueWaiter() {
            guard wait(waiter) else { break }
        }
        return resolverStopped()
    }
}
