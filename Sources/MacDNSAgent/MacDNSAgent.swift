// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared

class MacDNSAgent: NSObject, MacDNSXPCProtocol, NetworkMonitorDelegate, SystemWakeMonitorDelegate,
    ProxyControlLinkAuthority
{
    static let shared = MacDNSAgent()

    let environment: AgentTestEnvironment
    private let engineConfigData: Data
    private let engineHandleLock = NSLock()
    private var _engineHandle: UInt64 = 0
    private var engineHandleInitInProgress = false
    private var engineHandleWaiters: [DispatchSemaphore] = []
    private var engineHandleDestroyed = false

    /// Computed once at startup.
    private let binaryHash: String? = BinaryHasher.currentExecutableHash()

    private let configSaveQueue = DispatchQueue(label: "app.macdns.agent.config-save", qos: .userInitiated)
    /// Lookup-history reads and the clear (which waits up to 5 s for the
    /// resolver's writer) run here so they never hold the XPC thread.
    private let historyQueue = DispatchQueue(label: "app.macdns.agent.history", qos: .userInitiated)
    /// Blocklist saves and forced updates. Both can wait behind
    /// `NetworkReadyGate` and a download, so they never run on the XPC thread.
    /// Serial, so saves stage in the order XPC delivered them: a later save
    /// waits behind an earlier refresh.
    private let blocklistQueue = DispatchQueue(label: "app.macdns.agent.blocklist", qos: .utility)
    /// Concurrent queue for blocking Rust license engine FFI calls so XPC
    /// license handlers never block the main thread or serialize behind one another.
    private static let licenseFfiQueue = DispatchQueue(
        label: "app.macdns.agent.license-ffi",
        attributes: .concurrent
    )

    /// Non-blocking bridge for the license XPC handlers. XPC serializes calls to
    /// an exported object, so a blocking license handler stalls every other
    /// request on the same connection.
    private var licenseDispatch: LicenseXPCDispatch {
        LicenseXPCDispatch(
            validate: { [weak self] in await self?.licenseEnsureValid() ?? false },
            info: { [weak self] in await self?.licenseGetInfo() ?? LicenseInfo.unavailable }
        )
    }

    convenience override init() {
        self.init(environment: .live)
    }

    init(environment: AgentTestEnvironment) {
        self.environment = environment

        ResolverModule.shared.ensureCallbacksRegistered()

        let currentBundleVersion =
            environment.currentBundleVersion
            ?? (Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String)
            ?? "0.0.0"

        var engineConfig: [String: Any] = [
            "state_file": environment.stateFile.path,
            "projection_file": environment.blocklistSettings.path,
            "blocklists_dir": environment.blocklistsDir.path,
            "allowlist_db": environment.allowlistDB.path,
            "resolver_cache_file": environment.resolverCacheFile.path,
            "query_history_db": environment.queryHistoryDB.path,
            "resolver_port": Int(environment.resolverPort),
            "maintenance_enabled": environment.maintenanceEnabled,
            "update_checker_enabled": environment.updateCheckerEnabled,
            "arm_network_ready_timeout_fallback": environment.armNetworkReadyTimeoutFallback,
            "network_ready_initially_open": false,
            "current_version": currentBundleVersion,
            "license_request_timeout_secs": LicenseRequestBudget.perRequest,
            "license_validation_wait_timeout_secs": LicenseRequestBudget.operation,
        ]
        if let feedURL = environment.appcastFeedURL {
            engineConfig["feed_url"] = feedURL
        }
        if environment.isLive {
            engineConfig["license_file"] = PathResolver.licenseFile.path
            if let trialToken = KeygenTrialToken.trialToken(from: Bundle.main.infoDictionary) {
                engineConfig["keygen_trial_token"] = trialToken
            }
        } else if let allowed = environment.testLicenseAllowed {
            engineConfig["test_license_allowed"] = allowed
        }
        self.engineConfigData = (try? JSONSerialization.data(withJSONObject: engineConfig)) ?? Data("{}".utf8)

        super.init()

        if ensureEngineHandle() == 0 {
            AgentLogger.shared.error("Failed to create Rust agent engine; will retry on next operation")
        }

        environment.networkAndWakeMonitor.networkDelegate = self
        environment.networkAndWakeMonitor.wakeDelegate = self
        if environment.proxyControlClient == nil {
            ProxyControlClient.shared.authority = self
        }
    }

    deinit {
        let handle: UInt64 = engineHandleLock.withLock {
            engineHandleDestroyed = true
            let current = _engineHandle
            _engineHandle = 0
            return current
        }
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

    private var proxyControl: AgentProxyControlHandling {
        environment.proxyControlClient ?? ProxyControlClient.shared
    }

    /// Answers one host callback request from the Rust engine. The ops and
    /// their reply shapes are the contract in
    /// `Tests/Fixtures/agent-abi/agent-host-callback.json`.
    func handleHostRequest(_ requestData: Data) -> Data {
        func encode(_ dict: [String: Any]) -> Data {
            (try? JSONSerialization.data(withJSONObject: dict)) ?? Data("{}".utf8)
        }
        guard
            let req = try? JSONSerialization.jsonObject(with: requestData) as? [String: Any],
            let op = req["op"] as? String
        else {
            AgentLogger.shared.error("Ignoring host request without an op: \(requestData.count) bytes")
            return Data("{}".utf8)
        }

        switch op {
        case "ensure_directories_exist":
            do {
                try environment.ensureDirectoriesExist()
                return encode(["ok": true])
            } catch {
                return encode(["ok": false, "error": error.localizedDescription])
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
        case "copy_network_values":
            guard let keys = req["keys"] as? [String] else {
                AgentLogger.shared.error("Answering copy_network_values without keys with an empty store")
                return encode(["values": [String: Any]()])
            }
            let values = NetworkValuesReader.wireValues(
                environment.networkAndWakeMonitor.copyNetworkValues(forKeys: keys)
            )
            guard JSONSerialization.isValidJSONObject(values) else {
                AgentLogger.shared.error("Answering copy_network_values with an empty store: values are not JSON")
                return encode(["values": [String: Any]()])
            }
            return encode(["values": values])
        case "proxy_control_ensure_session":
            proxyControl.ensureSessionInstalled()
            return Data("{}".utf8)
        case "proxy_control_disconnect":
            proxyControl.disconnect()
            return Data("{}".utf8)
        case "proxy_control_state_report":
            let timeoutMs = (req["timeout_ms"] as? NSNumber)?.uint64Value ?? 500
            let timeout = Double(timeoutMs) / 1000.0
            let report = proxyControl.currentProviderStateReport(timeout: timeout)
            return encode([
                "interception_state": report?.state ?? NSNull(),
                "interception_reason": report?.reason ?? NSNull(),
                "provider_version": report?.providerVersion ?? NSNull(),
            ])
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
            case "proxy_control_outage_changed":
                postDarwinNotification(DarwinNotifications.proxyControlOutageChanged)
            default:
                AgentLogger.shared.error("Dropping Darwin notification of unknown kind \"\(kind)\" from the engine")
            }
            return Data("{}".utf8)
        default:
            AgentLogger.shared.error("Ignoring host request with unknown op \"\(op)\" from the engine")
            return Data("{}".utf8)
        }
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
            if let reason = Self.fullConfigAdmissionRejection(for: config) {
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
            reply(self.engineSaveFullConfig(payload))
        }
    }

    func saveFullConfigData(_ configJSON: Data, withReply reply: @escaping (Data?) -> Void) {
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
            reply(self.engineSaveFullConfig(configJSON))
        }
    }

    /// The engine's encoded `FullConfigSaveResponse` for `payload`. The engine
    /// owns admission, so an invalid document comes back as its rejection.
    private func engineSaveFullConfig(_ payload: Data) -> Data? {
        guard
            let result = engineCommandObject(
                cmd: ["op": "engine_save_full_config"],
                doc: payload
            ),
            let wireJSON = result["wire_json"] as? String
        else {
            return try? FullConfigSaveResponse(
                status: .rejected,
                rejectionReason: .persistenceFailure
            ).encoded()
        }
        return Data(wireJSON.utf8)
    }

    /// Why the XPC boundary refuses `config` before it reaches the engine, or
    /// `nil`. A payload `JSONSerialization` cannot encode raises an
    /// Objective-C `NSInvalidArgumentException` that no Swift `catch` can
    /// intercept, killing the agent with SIGABRT. `JSONSerialization` writes
    /// a history integer sent as `30.0` as `30`, so the engine would see a
    /// valid integer. Every other rule is the engine's.
    static func fullConfigAdmissionRejection(for config: [String: Any]) -> String? {
        guard FullConfigPayloadPolicy.isValidPayload(config) else {
            return "payload is not JSON-serializable"
        }
        if let key = FullConfigPayloadPolicy.historyIntegerWrittenAsFloat(in: config) {
            return QueryHistorySettings.ValidationError.wrongType(key: key).localizedDescription
        }
        return nil
    }

    // MARK: - State Management

    /// Runs the launch sequence in the engine (`engine_launch`): the
    /// allowlist boot sync, license initialization, then the restore of
    /// services that were enabled, in that order. It blocks on the license
    /// check, so callers run it off the main thread and the XPC threads.
    @discardableResult
    func launch() -> Bool {
        engineCommandObject(cmd: ["op": "engine_launch"])?["restored"] as? Bool ?? false
    }

    /// Releases the Rust `NetworkReadyGate` explicitly in hermetic tests.
    @discardableResult
    func markNetworkReadyForTesting(reason: String = "test") -> Bool {
        guard !environment.isLive else { return false }
        return engineCommandObject(cmd: [
            "op": "engine_network_ready_mark",
            "reason": reason,
        ])?["released"] as? Bool ?? false
    }

    // MARK: - NetworkMonitorDelegate

    func networkKeysChanged(changedKeys: [String], callbackLifecycleGeneration: UInt64) {
        _ = engineCommandObject(cmd: [
            "op": "engine_network_keys_changed",
            "changed_keys": changedKeys,
            "callback_lifecycle_generation": callbackLifecycleGeneration,
        ])
    }

    // MARK: - ProxyControlLinkAuthority

    func proxyControlBegin(retryGeneration: UInt64?) -> UInt64? {
        let reply = engineCommandObject(cmd: [
            "op": "engine_proxy_control_begin",
            "retry_generation": retryGeneration.map { NSNumber(value: $0) } ?? NSNull(),
        ])
        return (reply?["generation"] as? NSNumber)?.uint64Value
    }

    func proxyControlIsCurrent(_ generation: UInt64) -> Bool {
        engineCommandObject(cmd: [
            "op": "engine_proxy_control_is_current",
            "generation": generation,
        ])?["current"] as? Bool ?? false
    }

    func proxyControlSessionInstalled() {
        _ = engineCommandObject(cmd: ["op": "engine_proxy_control_session_installed"])
    }

    func proxyControlDropped(generation: UInt64, hadConnection: Bool) -> ProxyControlDropDecision {
        let reply = engineCommandObject(cmd: [
            "op": "engine_proxy_control_dropped",
            "generation": generation,
            "had_connection": hadConnection,
        ])
        switch reply?["action"] as? String {
        case "ignore":
            return .ignore
        case "stop":
            return .stop
        case "retry":
            if let retryGeneration = (reply?["retry_generation"] as? NSNumber)?.uint64Value,
                let delayMs = (reply?["retry_delay_ms"] as? NSNumber)?.uint64Value
            {
                return .retry(generation: retryGeneration, delay: Double(delayMs) / 1000)
            }
        default:
            break
        }
        AgentLogger.shared.error("Proxy control link stays down: the engine gave no usable drop decision")
        return .stop
    }

    // MARK: - SystemWakeMonitorDelegate

    func systemDidWake(callbackLifecycleGeneration: UInt64) {
        _ = engineCommandObject(cmd: [
            "op": "engine_system_did_wake",
            "callback_lifecycle_generation": callbackLifecycleGeneration,
        ])
    }

    // MARK: - Captive Portal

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

    // MARK: - Blocklist Management

    /// Replies `nil` when the engine gives no answer, so the App never shows
    /// a default profile as if it were the user's.
    func getBlocklistSettings(withReply reply: @escaping (Data?) -> Void) {
        guard let raw = engineCommandObject(cmd: ["op": "blocklist_get_settings"]),
            JSONSerialization.isValidJSONObject(raw),
            let encoded = try? JSONSerialization.data(withJSONObject: raw),
            let settings = try? JSONCoding.decoder.decode(BlocklistSettings.self, from: encoded)
        else {
            AgentLogger.shared.error("Blocklist settings not served: the engine gave no usable answer")
            reply(nil)
            return
        }
        reply(try? JSONCoding.encoder.encode(settings))
    }

    /// Hands `settingsData` to the engine exactly as XPC delivered it. The
    /// engine validates it, persists it and, when the change needs one,
    /// refreshes the lists to completion before it answers.
    func saveBlocklistSettings(settingsData: Data, withReply reply: @escaping (Bool) -> Void) {
        blocklistQueue.async { [weak self] in
            guard let self else {
                reply(false)
                return
            }
            let handle = self.ensureEngineHandle()
            guard handle != 0,
                let cmd = try? JSONSerialization.data(withJSONObject: ["op": "blocklist_save_settings"])
            else {
                reply(false)
                return
            }
            switch AgentBindings.command(handle: handle, cmd: cmd, doc: settingsData) {
            case .success(.ok(let data)):
                reply((data as? [String: Any])?["saved"] as? Bool ?? false)
            case .success(.protocolError(let code, let message)):
                AgentLogger.shared.error("Blocklist settings not saved: \(code): \(message)")
                reply(false)
            case .failure(let error):
                AgentLogger.shared.error("Blocklist settings not saved: \(error.localizedDescription)")
                reply(false)
            }
        }
    }

    func forceBlocklistUpdate(withReply reply: @escaping (Bool) -> Void) {
        blocklistQueue.async { [weak self] in
            guard let self else {
                reply(false)
                return
            }
            let refreshed =
                self.engineCommandObject(cmd: ["op": "blocklist_force_update"])?["refreshed"] as? Bool ?? false
            reply(refreshed)
        }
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

    func licenseEnsureValid() async -> Bool {
        await runLicenseEngineCommandAsync(["op": "engine_license_ensure_valid"]) { data in
            data?["allowed"] as? Bool ?? false
        }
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
            let result = await licenseActivate(key: licenseKey)
            let data = try? JSONCoding.encoder.encode(result)
            reply(data)
        }
    }

    func validateLicense(withReply reply: @escaping (Data?) -> Void) {
        Task {
            let info = await licenseValidate()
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
        guard let raw = engineCommandObject(cmd: ["op": "update_get_cached"]),
            let info = AgentBindings.decodeUpdateInfo(from: raw)
        else {
            reply(nil)
            return
        }
        reply(try? JSONEncoder().encode(info))
    }
}
