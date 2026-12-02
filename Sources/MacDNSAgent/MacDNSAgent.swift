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
    private let engineConfigData: Data
    private let engineHandleLock = NSLock()
    private var _engineHandle: UInt64 = 0
    private var engineHandleInitInProgress = false
    private var engineHandleWaiters: [DispatchSemaphore] = []
    private var engineHandleDestroyed = false

    /// Computed once at startup.
    private let binaryHash: String? = BinaryHasher.currentExecutableHash()

    private var scheduledUpdateTask: Task<Void, Never>?
    private var networkReadyBridgeTask: Task<Void, Never>?

    private let configSaveQueue = DispatchQueue(label: "app.macdns.agent.config-save", qos: .userInitiated)
    /// Lookup-history reads and the clear (which waits up to 5 s for the
    /// resolver's writer) run here so they never hold the XPC thread.
    private let historyQueue = DispatchQueue(label: "app.macdns.agent.history", qos: .userInitiated)
    /// Concurrent queue for blocking Rust license engine FFI calls so XPC
    /// license handlers never block the main thread or serialize behind one another.
    private static let licenseFfiQueue = DispatchQueue(
        label: "app.macdns.agent.license-ffi",
        attributes: .concurrent
    )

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
        let license = environment.licenseAdmission
        self.licenseDispatch = LicenseXPCDispatch(
            validate: { await license.ensureValidLicense() },
            info: { await license.getLicenseInfo() }
        )

        ResolverModule.shared.configurePaths(environment.resolverPaths)
        ResolverModule.shared.ensureCallbacksRegistered()

        var engineConfig: [String: Any] = [
            "state_file": environment.stateFile.path,
            "projection_file": environment.blocklistSettings.path,
            "blocklists_dir": environment.blocklistsDir.path,
            "allowlist_db": environment.allowlistDB.path,
            "resolver_cache_file": environment.resolverCacheFile.path,
            "query_history_db": environment.queryHistoryDB.path,
            "resolver_port": Int(environment.resolverPort),
            "maintenance_enabled": environment.maintenanceEnabled,
            "network_ready_initially_open": false,
            "use_host_config_core": environment.configCore !== CoreDylib.shared,
            "use_host_captive_detector": !environment.isLive,
            "use_host_license_admission": !environment.isLive,
            "license_request_timeout_secs": LicenseRequestBudget.perRequest,
            "license_validation_wait_timeout_secs": LicenseRequestBudget.operation,
            "has_host_on_network_ready": environment.onNetworkReady != nil || environment.isLive,
        ]
        if environment.isLive {
            engineConfig["license_file"] = PathResolver.licenseFile.path
            if let trialToken = KeygenTrialToken.trialToken(from: Bundle.main.infoDictionary) {
                engineConfig["keygen_trial_token"] = trialToken
            }
        }
        if let retryInterval = environment.captiveProtectionRestoreRetryInterval {
            engineConfig["captive_protection_restore_retry_interval_ms"] = UInt64(
                (retryInterval * 1000.0).rounded()
            )
        }
        self.engineConfigData = (try? JSONSerialization.data(withJSONObject: engineConfig)) ?? Data("{}".utf8)

        super.init()

        if ensureEngineHandle() == 0 {
            AgentLogger.shared.error("Failed to create Rust agent engine; will retry on next operation")
        }

        environment.networkAndWakeMonitor.networkDelegate = self
        environment.captivePortalDetector.delegate = self
        environment.networkAndWakeMonitor.wakeDelegate = self

        if !environment.isLive {
            environment.licenseAdmission.onStatusChange = { [weak self] _, allowed in
                guard let self else { return }
                let action =
                    self.engineCommandObject(
                        cmd: ["op": "engine_license_status_changed", "allowed": allowed]
                    )?["action"] as? String
                switch action {
                case "restore_services":
                    Task {
                        await self.restoreServicesIfEnabled()
                    }
                case "stop_services":
                    self.stopAllServices()
                default:
                    break
                }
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
    }

    deinit {
        let (handle, bridgeTask): (UInt64, Task<Void, Never>?) = engineHandleLock.withLock {
            engineHandleDestroyed = true
            let current = _engineHandle
            _engineHandle = 0
            let task = networkReadyBridgeTask
            networkReadyBridgeTask = nil
            return (current, task)
        }
        bridgeTask?.cancel()
        scheduledUpdateTask?.cancel()
        if handle != 0 {
            AgentBindings.unregisterHost(handle: handle)
            AgentBindings.destroy(handle: handle)
        }
    }

    // MARK: - Rust AgentEngine Handle & Host Callback Bridge

    private func ensureEngineHandle() -> UInt64 {
        while true {
            var waiter: DispatchSemaphore?
            let claimed: (readyHandle: UInt64, shouldCreate: Bool) = engineHandleLock.withLock {
                if engineHandleDestroyed {
                    return (0, false)
                }
                if _engineHandle != 0 {
                    return (_engineHandle, false)
                }
                if engineHandleInitInProgress {
                    let sem = DispatchSemaphore(value: 0)
                    engineHandleWaiters.append(sem)
                    waiter = sem
                    return (0, false)
                }
                engineHandleInitInProgress = true
                return (0, true)
            }
            if let waiter {
                waiter.wait()
                continue
            }
            if claimed.readyHandle != 0 || !claimed.shouldCreate {
                return claimed.readyHandle
            }

            var publishedHandle: UInt64 = 0
            defer {
                let waiters: [DispatchSemaphore] = engineHandleLock.withLock {
                    engineHandleInitInProgress = false
                    let currentWaiters = engineHandleWaiters
                    engineHandleWaiters.removeAll()
                    return currentWaiters
                }
                waiters.forEach { $0.signal() }
            }

            // Re-register DNS event/log callbacks before creating the engine so
            // recovery after a transient dylib load failure restores logging
            // before services can start.
            ResolverModule.shared.ensureCallbacksRegistered()

            let created = AgentBindings.create(config: engineConfigData)
            guard created != 0 else {
                return 0
            }
            AgentBindings.registerHost(handle: created) { [weak self] requestData in
                guard let self else { return Data("{}".utf8) }
                return self.handleHostRequest(requestData)
            }

            // Complete launch initialization (state.json bootstrap, allowlist
            // path registration, lookup history config) before publishing the
            // handle to concurrent callers.
            _ = AgentBindings.commandObject(
                handle: created,
                cmd: ["op": "engine_initialize_launch"]
            )

            let destroyedDuringInit: Bool = engineHandleLock.withLock {
                if engineHandleDestroyed {
                    return true
                }
                _engineHandle = created
                publishedHandle = created
                if networkReadyBridgeTask == nil {
                    let gate = environment.networkReadyGate
                    networkReadyBridgeTask = Task { [weak self] in
                        await gate.run {
                            guard !Task.isCancelled, let self else { return }
                            _ = self.engineCommandObject(
                                cmd: ["op": "engine_network_ready_mark", "reason": "host_gate_opened"]
                            )
                        }
                    }
                }
                return false
            }
            if destroyedDuringInit {
                AgentBindings.unregisterHost(handle: created)
                AgentBindings.destroy(handle: created)
                return 0
            }
            return publishedHandle
        }
    }

    private func engineCommandObject(
        cmd: [String: Any],
        doc: Data? = nil
    ) -> [String: Any]? {
        let handle = ensureEngineHandle()
        guard handle != 0 else { return nil }
        return AgentBindings.commandObject(handle: handle, cmd: cmd, doc: doc)
    }

    private func handleHostRequest(_ requestData: Data) -> Data {
        func encode(_ dict: [String: Any]) -> Data {
            (try? JSONSerialization.data(withJSONObject: dict)) ?? Data("{}".utf8)
        }
        guard
            let req = try? JSONSerialization.jsonObject(with: requestData) as? [String: Any],
            let op = req["op"] as? String
        else {
            return Data("{}".utf8)
        }

        switch op {
        case "ensure_directories_exist":
            do {
                try environment.ensureDirectoriesExist()
                return encode(["ok": true])
            } catch {
                return encode(["ok": false, "error": "\(error)"])
            }
        case "start_network_monitor":
            let gen = (req["lifecycle_generation"] as? NSNumber)?.uint64Value ?? 0
            let started = environment.networkAndWakeMonitor.startNetworkMonitor(
                callbackLifecycleGeneration: gen
            )
            return encode(["started": started])
        case "stop_network_monitor":
            environment.networkAndWakeMonitor.stopNetworkMonitor()
            return Data("{}".utf8)
        case "start_wake_monitor":
            let gen = (req["lifecycle_generation"] as? NSNumber)?.uint64Value ?? 0
            environment.networkAndWakeMonitor.startWakeMonitor(callbackLifecycleGeneration: gen)
            return Data("{}".utf8)
        case "stop_wake_monitor":
            environment.networkAndWakeMonitor.stopWakeMonitor()
            return Data("{}".utf8)
        case "is_network_connected":
            return encode(["connected": environment.networkAndWakeMonitor.isConnected])
        case "current_network_identity":
            let identity = environment.networkAndWakeMonitor.currentNetworkIdentity()
            return encode(["identity": identity ?? NSNull()])
        case "dhcp_dns_servers":
            return encode(["servers": environment.networkAndWakeMonitor.dhcpDNSServers()])
        case "current_ephemeral_routes":
            let routes: [[String: Any]] = environment.ephemeralRoutesProvider().routes.map {
                ["domain": $0.domain, "servers": [$0.forwardIP]]
            }
            return encode(["routes": routes])
        case "current_network_profile":
            let snapshot = environment.networkProfileProvider()
            return encode([
                "primary_interface": snapshot.interface,
                "interface_index": snapshot.interfaceIndex,
                "dns_servers": snapshot.resolvers,
                "has_ipv4": snapshot.hasIPv4,
                "has_ipv6": snapshot.hasIPv6,
                "is_connected": environment.networkAndWakeMonitor.isConnected,
            ])
        case "license_reconcile_after_wake":
            if !environment.isLive {
                environment.licenseAdmission.reconcileAfterWake()
            }
            return Data("{}".utf8)
        case "on_network_ready":
            let reason = req["reason"] as? String ?? "direct-doh-healthy"
            let stopGen = (req["stop_generation"] as? NSNumber)?.uint64Value
            let outcomeGen = (req["captive_outcome_generation"] as? NSNumber)?.uint64Value
            let readyGen = (req["network_ready_generation"] as? NSNumber)?.uint64Value
            let isStillCurrent: @Sendable () -> Bool = { [weak self] in
                guard let self, let stopGen, let outcomeGen, let readyGen else { return false }
                return self.engineCommandObject(cmd: [
                    "op": "engine_is_network_ready_current",
                    "stop_generation": stopGen,
                    "captive_outcome_generation": outcomeGen,
                    "network_ready_generation": readyGen,
                ])?["current"] as? Bool ?? false
            }
            if let onNetworkReady = environment.onNetworkReady {
                Task {
                    guard isStillCurrent() else { return }
                    await onNetworkReady(reason)
                }
            } else if environment.isLive {
                Task {
                    await NetworkReadySignal.shared.markReady(
                        reason: reason,
                        ifStillCurrent: isStillCurrent
                    )
                }
            }
            return Data("{}".utf8)
        case "captive_invalidate_network":
            environment.captivePortalDetector.invalidateForNetworkTransition()
            return Data("{}".utf8)
        case "captive_supersede_pending":
            environment.captivePortalDetector.supersedePendingCallbacks()
            return Data("{}".utf8)
        case "captive_get_status":
            return encode(["status": environment.captivePortalDetector.getCurrentStatus().rawValue])
        case "captive_force_recheck":
            let triggerStr = req["trigger"] as? String ?? "service-start"
            let trigger = CaptivePortalRecheckTrigger(rawValue: triggerStr) ?? .serviceStart
            let gen = (req["lifecycle_generation"] as? NSNumber)?.uint64Value ?? 0
            environment.captivePortalDetector.forceRecheck(
                trigger: trigger,
                callbackLifecycleGeneration: gen
            )
            return Data("{}".utf8)
        case "captive_schedule_prep_retry":
            let gen = (req["lifecycle_generation"] as? NSNumber)?.uint64Value ?? 0
            let failureCount = (req["failure_count"] as? NSNumber)?.intValue ?? 0
            let maxFailures = (req["max_failures"] as? NSNumber)?.intValue ?? 5
            environment.captivePortalDetector.scheduleRetryAfterResolverPreparationFailure(
                callbackLifecycleGeneration: gen,
                failureCount: failureCount,
                maxFailures: maxFailures
            )
            return Data("{}".utf8)
        case "proxy_control_ensure_session":
            if let proxyControl = environment.proxyControlClient {
                proxyControl.ensureSessionInstalled()
            } else {
                ProxyControlClient.shared.ensureSessionInstalled()
            }
            return Data("{}".utf8)
        case "proxy_control_disconnect":
            if let proxyControl = environment.proxyControlClient {
                proxyControl.disconnect()
            } else {
                ProxyControlClient.shared.disconnect()
            }
            return Data("{}".utf8)
        case "proxy_control_state_report":
            let timeoutMs = (req["timeout_ms"] as? NSNumber)?.uint64Value ?? 500
            let timeout = Double(timeoutMs) / 1000.0
            let report: ProxyControlStateReport?
            let persistentOutageActive: Bool
            if let proxyControl = environment.proxyControlClient {
                report = proxyControl.currentProviderStateReport(timeout: timeout)
                persistentOutageActive = proxyControl.persistentOutageActive
            } else {
                report = ProxyControlClient.shared.currentProviderStateReport(timeout: timeout)
                persistentOutageActive = ProxyControlClient.shared.persistentOutageActive
            }
            var reply: [String: Any] = ["unreachable": persistentOutageActive]
            reply["interception_state"] = report?.state ?? NSNull()
            reply["interception_reason"] = report?.reason ?? NSNull()
            reply["provider_version"] = report?.providerVersion ?? NSNull()
            return encode(reply)
        case "post_darwin_notification":
            let kind = req["kind"] as? String ?? ""
            switch kind {
            case "proxy_enable":
                notifyProxyEnable()
            case "proxy_disable":
                notifyProxyDisable()
            case "bypass_enable":
                notifyBypassEnable()
            case "bypass_disable":
                notifyBypassDisable()
            case "captive_portal_detected":
                notifyCaptivePortalDetected()
            case "captive_portal_resolved":
                notifyCaptivePortalResolved()
            case "license_status_changed":
                notifyLicenseStatusChanged()
            case "update_available":
                notifyUpdateAvailable()
            default:
                break
            }
            return Data("{}".utf8)
        case "license_cached_service_allowed":
            if environment.isLive {
                return encode(["allowed": false])
            }
            return encode(["allowed": environment.licenseAdmission.cachedServiceAllowed()])
        case "license_set_services_running":
            if !environment.isLive {
                let running = req["running"] as? Bool ?? false
                environment.licenseAdmission.setServicesRunning(running)
            }
            return Data("{}".utf8)
        case "config_validate", "config_store":
            guard
                let metaB64 = req["meta_b64"] as? String,
                let meta = Data(base64Encoded: metaB64)
            else {
                return encode(["ok": false, "error": "invalid meta_b64"])
            }
            let doc1 = (req["doc1_b64"] as? String).flatMap { Data(base64Encoded: $0) }
            let doc2 = (req["doc2_b64"] as? String).flatMap { Data(base64Encoded: $0) }
            let result: Result<ConfigEnvelope, ConfigBindingsError> =
                op == "config_validate"
                ? ConfigBindings.validate(meta: meta, doc1: doc1, doc2: doc2, dylib: environment.configCore)
                : ConfigBindings.store(meta: meta, doc1: doc1, doc2: doc2, dylib: environment.configCore)
            switch result {
            case .success(.ok(let data)):
                let envelope: [String: Any] = ["ok": true, "data": data]
                guard
                    JSONSerialization.isValidJSONObject(envelope),
                    let bytes = try? JSONSerialization.data(withJSONObject: envelope),
                    let text = String(data: bytes, encoding: .utf8)
                else {
                    return encode(["ok": false, "error": "envelope not serializable"])
                }
                return encode(["ok": true, "envelope_json": text])
            case .success(.protocolError(let protoError)):
                let envelope: [String: Any] = [
                    "ok": false,
                    "error": ["code": protoError.code.rawValue, "message": protoError.message],
                ]
                guard
                    let bytes = try? JSONSerialization.data(withJSONObject: envelope),
                    let text = String(data: bytes, encoding: .utf8)
                else {
                    return encode(["ok": false, "error": protoError.message])
                }
                return encode(["ok": true, "envelope_json": text])
            case .failure(let error):
                return encode(["ok": false, "error": error.localizedDescription])
            }
        default:
            return Data("{}".utf8)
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

    static func resolverKnobDiffers(
        old: [String: Any], new: [String: Any], key: String
    ) -> Bool {
        (old[key] as? Bool ?? true) != (new[key] as? Bool ?? true)
    }

    static func resolverArrayKnobDiffers(
        old: [String: Any], new: [String: Any], key: String
    ) -> Bool {
        (old[key] as? [String] ?? []) != (new[key] as? [String] ?? [])
    }

    static func providerKnobDiffers(old oldConfig: [String: Any], new fullConfig: [String: Any]) -> Bool {
        resolverKnobDiffers(old: oldConfig, new: fullConfig, key: "dnssecEnabled")
            || resolverArrayKnobDiffers(old: oldConfig, new: fullConfig, key: "dohProviders")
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
        var cmd: [String: Any] = [
            "op": "engine_start_services",
            "skip_license_check": skipLicenseCheck,
            "keep_proxy_bypass": keepProxyBypass,
        ]
        if let expectedLifecycleGeneration {
            cmd["expected_lifecycle_generation"] = expectedLifecycleGeneration
        }
        if let expectedStopGeneration {
            cmd["expected_stop_generation"] = expectedStopGeneration
        }
        return engineCommandObject(cmd: cmd)?["started"] as? Bool ?? false
    }

    /// Stops all MacDNS services (resolver, network monitor, captive portal).
    /// Publishes bypass readiness and sends reconciliation wake-up hints.
    @discardableResult
    private func stopAllServices(
        force: Bool = false,
        preserveApprovedCaptiveBypass: Bool = false,
        deadline: DispatchTime? = nil,
        isInternalStartRollback: Bool = false
    ) -> Bool {
        var cmd: [String: Any] = [
            "op": "engine_stop_services",
            "force": force,
            "preserve_approved_captive_bypass": preserveApprovedCaptiveBypass,
            "is_internal_start_rollback": isInternalStartRollback,
        ]
        if let deadline {
            cmd["deadline_ms"] = ResolverModule.remainingMilliseconds(until: deadline)
        }
        return engineCommandObject(cmd: cmd)?["stopped"] as? Bool ?? false
    }

    private func shutdownEngine(terminationBudgetMs: UInt64) -> Bool {
        engineCommandObject(
            cmd: [
                "op": "engine_shutdown_services",
                "termination_budget_ms": terminationBudgetMs,
            ]
        )?["stopped"] as? Bool ?? false
    }

    /// Graceful shutdown for the SIGTERM and SIGINT handlers. Enforces one
    /// absolute monotonic deadline across `resolveAgent()` and Rust
    /// `AgentEngine::shutdown_services_bounded`.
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
            let remainingMs = ResolverModule.remainingMilliseconds(until: deadline)
            let confirmedStopped = agent.shutdownEngine(terminationBudgetMs: remainingMs)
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
    func stopResolverForce(force: Bool, withReply reply: @escaping (Bool) -> Void) {
        reply(stopAllServices(force: force))
    }

    func getRuntimeState(withReply reply: @escaping (Data?) -> Void) {
        guard
            let result = engineCommandObject(
                cmd: ["op": "engine_get_runtime_state"]
            ),
            let wireJSON = result["wire_json"] as? String
        else {
            reply(nil)
            return
        }
        reply(Data(wireJSON.utf8))
    }

    // MARK: - Binary Hash Management

    func getAgentBinaryHash(withReply reply: @escaping (String?) -> Void) {
        reply(binaryHash)
    }

    // MARK: - Full Configuration Management

    func getFullConfig(withReply reply: @escaping ([String: Any]?) -> Void) {
        configSaveQueue.async { [weak self] in
            guard
                let self,
                let result = self.engineCommandObject(
                    cmd: ["op": "engine_get_full_config"]
                ),
                let configJSON = result["config_json"] as? String,
                let decoded = StateDocumentDecoder.object(from: Data(configJSON.utf8))
            else {
                reply(nil)
                return
            }
            reply(decoded)
        }
    }

    func readFullConfig(withReply reply: @escaping (Data?) -> Void) {
        configSaveQueue.async { [weak self] in
            guard let self else {
                reply(nil)
                return
            }
            let handle = self.ensureEngineHandle()
            guard handle != 0,
                let wireData = AgentBindings.commandRawDataObject(
                    handle: handle,
                    cmd: ["op": "engine_read_full_config"]
                )
            else {
                reply(try? FullConfigReadResponse(status: .ioFailure).encoded())
                return
            }
            reply(wireData)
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

    func saveFullConfig(config: [String: Any], withReply reply: @escaping (Data?) -> Void) {
        configSaveQueue.async { [weak self] in
            guard let self else {
                reply(
                    try? FullConfigSaveResponse(
                        status: .rejected,
                        rejectionReason: .persistenceFailure
                    ).encoded()
                )
                return
            }
            guard FullConfigPayloadPolicy.isValidPayload(config) else {
                AgentLogger.shared.warning("Configuration save rejected: payload is not JSON-serializable")
                reply(
                    try? FullConfigSaveResponse(
                        status: .rejected,
                        rejectionReason: .invalidConfiguration
                    ).encoded()
                )
                return
            }
            if let key = FullConfigPayloadPolicy.historyIntegerWrittenAsFloat(in: config) {
                let reason = QueryHistorySettings.ValidationError.wrongType(key: key).localizedDescription
                AgentLogger.shared.warning("Configuration save rejected: \(reason)")
                reply(
                    try? FullConfigSaveResponse(
                        status: .rejected,
                        rejectionReason: .invalidConfiguration
                    ).encoded()
                )
                return
            }
            guard let payload = ConfigOp.storeDocument(config) else {
                AgentLogger.shared.warning("Configuration save rejected: payload is not JSON-serializable")
                reply(
                    try? FullConfigSaveResponse(
                        status: .rejected,
                        rejectionReason: .invalidConfiguration
                    ).encoded()
                )
                return
            }
            guard
                let result = self.engineCommandObject(
                    cmd: ["op": "engine_save_full_config"],
                    doc: payload
                ),
                let wireJSON = result["wire_json"] as? String
            else {
                reply(
                    try? FullConfigSaveResponse(
                        status: .rejected,
                        rejectionReason: .persistenceFailure
                    ).encoded()
                )
                return
            }
            reply(Data(wireJSON.utf8))
        }
    }

    /// Write-path admission checks a mutation must clear before it is
    /// classified against the persisted revision.
    ///
    /// A payload `JSONSerialization` cannot encode raises an Objective-C
    /// `NSInvalidArgumentException` inside the save that no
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
        let rollback: (_ previousPolicy: Data?) -> Bool
        let didCommit: () -> Void
    }

    enum FullConfigTransactionPreparation {
        case ready(FullConfigTransactionContext)
        case response(FullConfigSaveResponse)
    }

    static func performFullConfigTransaction(
        nextRevision transactionRevision: ConfigRevision,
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
        var acceptedConfig = fullConfig
        acceptedConfig["configRevision"] = transactionRevision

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

        var rollbackResult: Bool?

        func rollbackOnce() -> Bool {
            if let rollbackResult {
                return rollbackResult
            }
            let result = context.rollback(previousPolicy)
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

    // MARK: - State Management

    /// Copies the allowlist persisted in state.json into LMDB at launch, so the
    /// resolver's list matches the source of truth. Rust reads and validates
    /// it under `state.json.lock` and leaves LMDB untouched on any refusal,
    /// which it logs. Serialized with saves on `configSaveQueue`.
    func syncAllowlistToLMDB() {
        configSaveQueue.sync {
            _ = environment.allowlistManager.syncFromState()
        }
    }

    /// Restores services if MacDNS was enabled before the agent restarted. Async
    /// so the license check never blocks the main thread.
    func restoreServicesIfEnabled() async {
        guard
            let begin = engineCommandObject(
                cmd: ["op": "engine_begin_restore"]
            ),
            begin["should_restore"] as? Bool == true,
            let capturedLifecycle = (begin["captured_lifecycle_generation"] as? NSNumber)?.uint64Value,
            let capturedStop = (begin["captured_stop_generation"] as? NSNumber)?.uint64Value
        else {
            return
        }

        var finished = false
        defer {
            if !finished {
                _ = engineCommandObject(
                    cmd: ["op": "engine_abort_restore"]
                )
            }
        }

        let allowed = await environment.licenseAdmission.ensureValidLicense()
        finished = true
        _ = engineCommandObject(
            cmd: [
                "op": "engine_finish_restore",
                "license_allowed": allowed,
                "captured_lifecycle_generation": capturedLifecycle,
                "captured_stop_generation": capturedStop,
            ]
        )
    }

    // MARK: - NetworkMonitorDelegate

    func networkStatusChanged(
        isConnected: Bool,
        callbackLifecycleGeneration: UInt64
    ) {
        _ = engineCommandObject(cmd: [
            "op": "engine_network_status_changed",
            "is_connected": isConnected,
            "callback_lifecycle_generation": callbackLifecycleGeneration,
        ])
    }

    func networkConfigurationChanged(
        isConnected: Bool,
        callbackLifecycleGeneration: UInt64
    ) {
        _ = engineCommandObject(cmd: [
            "op": "engine_network_config_changed",
            "is_connected": isConnected,
            "callback_lifecycle_generation": callbackLifecycleGeneration,
        ])
    }

    // MARK: - SystemWakeMonitorDelegate

    func systemDidWake(callbackLifecycleGeneration: UInt64) {
        _ = engineCommandObject(cmd: [
            "op": "engine_system_did_wake",
            "callback_lifecycle_generation": callbackLifecycleGeneration,
        ])
    }

    // MARK: - CaptivePortalDetectorDelegate

    func captiveConnectivityOutcomeConfirmed(
        from oldOutcome: CaptiveConnectivityOutcome?,
        to newOutcome: CaptiveConnectivityOutcome,
        callbackLifecycleGeneration: UInt64
    ) {
        var cmd: [String: Any] = [
            "op": "engine_captive_outcome_confirmed",
            "new_outcome": newOutcome.wireValue,
            "callback_lifecycle_generation": callbackLifecycleGeneration,
        ]
        if let oldOutcome {
            cmd["old_outcome"] = oldOutcome.wireValue
        }
        _ = engineCommandObject(cmd: cmd)
    }

    func captivePortalResolverPreparationRequested(
        probeGeneration: UInt64,
        callbackLifecycleGeneration: UInt64
    ) {
        _ = engineCommandObject(cmd: [
            "op": "engine_captive_resolver_prep_requested",
            "probe_generation": probeGeneration,
            "callback_lifecycle_generation": callbackLifecycleGeneration,
        ])
    }

    private func notifyCaptivePortalDetected() {
        postDarwinNotification(DarwinNotifications.captivePortalDetected)
    }

    private func notifyCaptivePortalResolved() {
        postDarwinNotification(DarwinNotifications.captivePortalResolved)
    }

    // MARK: - XPC Methods for Captive Portal

    func getCaptivePortalStatus(withReply reply: @escaping (String) -> Void) {
        let status =
            engineCommandObject(cmd: ["op": "engine_get_captive_status"])?["status"] as? String
            ?? "unknown|normal"
        reply(status)
    }

    func approveCaptivePortalBypass(withReply reply: @escaping (Bool) -> Void) {
        let approved =
            engineCommandObject(cmd: ["op": "engine_approve_captive_bypass"])?["approved"] as? Bool
            ?? false
        reply(approved)
    }

    func reconcileEffectiveForwardingMode(
        expectedStopGeneration: UInt64,
        forwardingEnabled: Bool
    ) {
        _ = engineCommandObject(cmd: [
            "op": "engine_reconcile_effective_forwarding_mode",
            "expected_stop_generation": expectedStopGeneration,
            "forwarding_enabled": forwardingEnabled,
        ])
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

    func flushCache(withReply reply: @escaping (Bool) -> Void) {
        let flushed =
            engineCommandObject(
                cmd: ["op": "engine_flush_cache"]
            )?["flushed"] as? Bool ?? false
        reply(flushed)
    }

    // MARK: - Lookup History

    func queryHistory(request: Data, withReply reply: @escaping (Data?) -> Void) {
        historyQueue.async { [weak self] in
            guard let self else {
                reply(nil)
                return
            }
            guard let text = String(data: request, encoding: .utf8), !text.contains("\0") else {
                let err = Data(
                    #"{"status":"error","reason":"request is not a UTF-8 string without NUL bytes"}"#.utf8
                )
                reply(err)
                return
            }
            if let result = self.engineCommandObject(
                cmd: ["op": "engine_query_history"],
                doc: request
            ), let resultJSON = result["result_json"] as? String {
                reply(Data(resultJSON.utf8))
            } else {
                reply(
                    Data(
                        #"{"status":"unavailable","reason":"the resolver failed to read lookup history"}"#.utf8
                    )
                )
            }
        }
    }

    func clearQueryHistory(withReply reply: @escaping (Bool) -> Void) {
        historyQueue.async { [weak self] in
            guard let self else {
                reply(false)
                return
            }
            let cleared =
                self.engineCommandObject(
                    cmd: ["op": "engine_clear_history"]
                )?["cleared"] as? Bool ?? false
            reply(cleared)
        }
    }

    // MARK: - License Management

    private func runLicenseEngineCommandAsync<T: Sendable>(
        _ cmd: [String: Any],
        decode: @escaping @Sendable ([String: Any]?) -> T
    ) async -> T {
        let handle = ensureEngineHandle()
        guard handle != 0,
            JSONSerialization.isValidJSONObject(cmd),
            let cmdData = try? JSONSerialization.data(withJSONObject: cmd)
        else {
            return decode(nil)
        }
        return await withCheckedContinuation { continuation in
            Self.licenseFfiQueue.async {
                let dict: [String: Any]?
                if case .success(.ok(let raw)) = AgentBindings.command(handle: handle, cmd: cmdData) {
                    dict = raw as? [String: Any]
                } else {
                    dict = nil
                }
                continuation.resume(returning: decode(dict))
            }
        }
    }

    func initializeLicense() async {
        guard environment.isLive else { return }
        _ = await runLicenseEngineCommandAsync(["op": "engine_license_initialize"]) { _ in () }
    }

    func licenseCachedServiceAllowed() -> Bool {
        engineCommandObject(cmd: ["op": "engine_license_cached_service_allowed"])?["allowed"] as? Bool ?? false
    }

    func licenseEnsureValid() async -> Bool {
        await runLicenseEngineCommandAsync(["op": "engine_license_ensure_valid"]) { data in
            data?["allowed"] as? Bool ?? false
        }
    }

    func licenseSetServicesRunning(_ running: Bool) {
        _ = engineCommandObject(cmd: [
            "op": "engine_license_set_services_running",
            "running": running,
        ])
    }

    func licenseReconcileAfterWake() {
        _ = engineCommandObject(cmd: ["op": "engine_license_reconcile_after_wake"])
    }

    func licenseGetInfo() async -> LicenseInfo {
        await runLicenseEngineCommandAsync(["op": "engine_license_get_info"]) { data in
            guard
                let infoJSON = data?["info_json"] as? String,
                let info = try? JSONCoding.decoder.decode(LicenseInfo.self, from: Data(infoJSON.utf8))
            else {
                return LicenseInfo.unavailable
            }
            return info
        }
    }

    func licenseActivate(key: String) async -> LicenseActivationResult {
        await runLicenseEngineCommandAsync([
            "op": "engine_license_activate",
            "license_key": key,
        ]) { data in
            guard
                let resultJSON = data?["result_json"] as? String,
                let result = try? JSONCoding.decoder.decode(
                    LicenseActivationResult.self,
                    from: Data(resultJSON.utf8)
                )
            else {
                return .error(message: "License activation failed")
            }
            return result
        }
    }

    func licenseValidate() async -> LicenseInfo {
        await runLicenseEngineCommandAsync(["op": "engine_license_validate"]) { data in
            guard
                let infoJSON = data?["info_json"] as? String,
                let info = try? JSONCoding.decoder.decode(LicenseInfo.self, from: Data(infoJSON.utf8))
            else {
                return LicenseInfo.unavailable
            }
            return info
        }
    }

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
