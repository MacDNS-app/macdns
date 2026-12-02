// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared

protocol BlocklistResolverBackend: AnyObject {
    /// Whether the resolver runtime is up. Loading the category selection and
    /// reloading LMDB work while it is down. Downloading lists does not,
    /// because the refresh runs on the resolver's Tokio runtime.
    func isRunning() -> Bool

    func lifecycleState() -> ResolverLifecycleState
    func currentSessionGeneration() -> UInt64
    func configureBlocklist(
        stateFile: String,
        blocklistsDir: String?,
        expectedSession: UInt64
    ) -> ResolverModule.SessionBlocklistApplyResult
    func reloadBlocklist(
        stateFile: String?,
        blocklistsDir: String?,
        expectedSession: UInt64
    ) -> ResolverModule.SessionBlocklistApplyResult
    func forceBlocklistUpdateResult(
        expectedSession: UInt64
    ) -> ResolverModule.SessionBlocklistUpdateResult

    /// The session the core admits a settings write against
    /// (`blocklist_mutate` with `expected_session`), or nil for a backend
    /// whose sessions the core does not know.
    func coreAdmissionSession(_ session: UInt64) -> UInt64?
}

extension ResolverModule: BlocklistResolverBackend {
    func coreAdmissionSession(_ session: UInt64) -> UInt64? { session }
}

/// What a blocklist settings mutation did.
enum BlocklistSettingsMutation {
    /// `state.json` holds the transformed settings. The value is the one they
    /// replaced.
    case replaced(BlocklistSettings)
    /// The resolver session the write was admitted against retired first.
    case sessionRetired
    /// The transform declined, or the write was refused or failed.
    case notWritten
}

/// Persistence seam for blocklist settings. Every mutation is a read-modify-write
/// inside one `state.json` transaction, so a caller can never persist a value it
/// derived from a snapshot another writer has already superseded.
protocol BlocklistSettingsStore: AnyObject {
    /// The `state.json` the settings live in, which the Rust scheduler reads.
    var stateFilePath: String { get }

    func settings() -> BlocklistSettings

    /// Applies `transform` to the settings currently persisted, under
    /// `state.json.lock`. With `expectedSession`, the core writes only while
    /// that resolver session is admitted.
    func mutate(
        expectedSession: UInt64?,
        lastUpdatedPolicy: StateFileStore.BlocklistLastUpdatedPolicy,
        _ transform: (BlocklistSettings) -> BlocklistSettings?
    ) -> BlocklistSettingsMutation
}

/// Blocklist settings live only in the `blocklist` fragment of `state.json`,
/// under the same flock and revision guard as the rest of the configuration.
/// The core's `blocklist_*` ops read and write it and keep every other value
/// as it was. The Rust scheduler reads the same fragment, and only Rust
/// stamps `last_updated` when a refresh completes.
final class StateFileBlocklistSettingsStore: BlocklistSettingsStore, Sendable {
    static let shared = StateFileBlocklistSettingsStore()

    private let stateFile: URL
    /// The pre-1D `blocklist_settings.json`, adopted once by
    /// `bootstrapSettings()` and removed. Never read or written otherwise.
    private let projectionFile: URL
    private let blocklistsDir: String
    fileprivate let handleBox: AgentHandleBox

    init(
        stateFile: URL = PathResolver.stateFile,
        projectionFile: URL = PathResolver.blocklistSettings,
        blocklistsDir: String = PathResolver.blocklistsDir.path
    ) {
        self.stateFile = stateFile
        self.projectionFile = projectionFile
        self.blocklistsDir = blocklistsDir
        let statePath = stateFile.path
        let projectionPath = projectionFile.path
        self.handleBox = AgentHandleBox {
            try? JSONSerialization.data(withJSONObject: [
                "state_file": statePath,
                "projection_file": projectionPath,
                "blocklists_dir": blocklistsDir,
            ])
        }
    }

    var stateFilePath: String { stateFile.path }

    private var defaultSettings: BlocklistSettings {
        BlocklistSettings(dbBasePath: blocklistsDir)
    }

    /// The persisted settings, or the default profile when `state.json`
    /// holds none this build can use, the profile the resolver then runs.
    func settings() -> BlocklistSettings {
        let handle = handleBox.ensureHandle()
        guard handle != 0 else { return defaultSettings }
        let cmd = Data(#"{"op":"blocklist_get_settings"}"#.utf8)
        guard case .success(.ok(let data)) = AgentBindings.command(handle: handle, cmd: cmd),
            JSONSerialization.isValidJSONObject(data),
            let encoded = try? JSONSerialization.data(withJSONObject: data),
            let decoded = try? JSONCoding.decoder.decode(BlocklistSettings.self, from: encoded)
        else {
            return defaultSettings
        }
        return decoded
    }

    func mutate(
        expectedSession: UInt64?,
        lastUpdatedPolicy: StateFileStore.BlocklistLastUpdatedPolicy,
        _ transform: (BlocklistSettings) -> BlocklistSettings?
    ) -> BlocklistSettingsMutation {
        do {
            return try ConfigBindings.withStateFileLock(stateFile: stateFile) {
                guard let current = currentLocked(), let updated = transform(current) else {
                    return .notWritten
                }
                return writeLocked(
                    updated,
                    replacing: current,
                    expectedSession: expectedSession,
                    lastUpdatedPolicy: lastUpdatedPolicy
                )
            }
        } catch {
            AgentLogger.shared.error(
                "Blocklist settings transaction refused: state lock failed: \(error.localizedDescription)"
            )
            return .notWritten
        }
    }

    /// Boot reconciliation, decision 4 of the core's `blocklist_bootstrap`:
    /// persists the default profile when `state.json` carries no blocklist
    /// state, migrates legacy blocking actions, adopts the pre-1D
    /// `blocklist_settings.json` only over a malformed fragment, and removes
    /// that file once `state.json` holds usable settings.
    func bootstrapSettings() {
        let handle = handleBox.ensureHandle()
        guard handle != 0 else { return }
        let cmd = Data(#"{"op":"blocklist_bootstrap"}"#.utf8)
        _ = AgentBindings.command(handle: handle, cmd: cmd)
    }

    private func decoded(_ fragment: [String: Any]) -> BlocklistSettings? {
        let document = [BlocklistSettingsTransactionPolicy.stateKey: fragment]
        guard
            case .valid(let settings) = BlocklistSettingsTransactionPolicy.persisted(
                in: document,
                dbBasePath: blocklistsDir
            )
        else {
            return nil
        }
        return settings
    }

    /// The settings a mutation starts from, read under the lock this thread
    /// holds. A fragment the core reads as missing or malformed starts from
    /// the default profile. A file this build must not write refuses the
    /// mutation before the transform runs.
    private func currentLocked() -> BlocklistSettings? {
        switch StateFileStore.readBlocklist(stateFile: stateFile, assumeLocked: true) {
        case .success(.valid(let fragment)):
            guard let settings = decoded(fragment) else {
                AgentLogger.shared.error("Blocklist settings not saved: the persisted fragment does not decode")
                return nil
            }
            return settings
        case .success(.missing), .success(.malformed):
            return defaultSettings
        case .success(.unusable(let status, let reason)):
            AgentLogger.shared.error(
                "Blocklist settings not saved: unusable state.json (\(status)): \(reason ?? "no reason given")"
            )
            return nil
        case .failure:
            return nil
        }
    }

    private func writeLocked(
        _ settings: BlocklistSettings,
        replacing current: BlocklistSettings,
        expectedSession: UInt64?,
        lastUpdatedPolicy: StateFileStore.BlocklistLastUpdatedPolicy
    ) -> BlocklistSettingsMutation {
        guard
            let fragment = try? JSONSerialization.data(
                withJSONObject: BlocklistSettingsTransactionPolicy.fragment(for: settings)
            )
        else {
            AgentLogger.shared.error("Blocklist settings not saved: the settings are not a JSON document")
            return .notWritten
        }
        let answer = StateFileStore.mutateBlocklist(
            stateFile: stateFile,
            fragment: fragment,
            lastUpdatedPolicy: lastUpdatedPolicy,
            expectedSession: expectedSession,
            timestamp: Date().timeIntervalSinceReferenceDate
        )
        switch answer {
        case .success(let written) where written.status == "written" || written.status == "unchanged":
            return .replaced(current)
        case .success(let refused) where refused.status == "session_retired":
            return .sessionRetired
        case .success(let refused):
            AgentLogger.shared.error("Failed to save blocklist settings: state.json not written (\(refused.status))")
            return .notWritten
        case .failure:
            return .notWritten
        }
    }
}

/// Singleton with agent-lifetime scope. Marked `@unchecked Sendable` because it
/// is shared by XPC handlers and refresh completions. Settings are never cached.
/// Every read and every mutation goes through the state-file transaction.
final class BlocklistManager: @unchecked Sendable {
    static let shared = BlocklistManager()

    private let resolver: BlocklistResolverBackend
    private let store: BlocklistSettingsStore
    private let blocklistsDir: String
    private let networkReadyGate: NetworkReadyWorkGate

    init(
        resolver: BlocklistResolverBackend = ResolverModule.shared,
        store: BlocklistSettingsStore = StateFileBlocklistSettingsStore.shared,
        blocklistsDir: String = PathResolver.blocklistsDir.path,
        networkReadyGate: NetworkReadyWorkGate = .shared
    ) {
        self.resolver = resolver
        self.store = store
        self.blocklistsDir = blocklistsDir
        self.networkReadyGate = networkReadyGate
        createBlocklistsDirectory()
    }

    private var productionStateStore: StateFileBlocklistSettingsStore? {
        guard (resolver as? ResolverModule) === ResolverModule.shared else {
            return nil
        }
        return store as? StateFileBlocklistSettingsStore
    }

    // MARK: - Directory Management

    private func createBlocklistsDirectory() {
        do {
            try FileManager.default.createDirectory(
                atPath: blocklistsDir,
                withIntermediateDirectories: true,
                attributes: nil
            )
        } catch {
            AgentLogger.shared.error("Failed to create blocklists directory: \(error)")
        }
    }

    // MARK: - Settings Management

    func getSettings() -> BlocklistSettings {
        store.settings()
    }

    func getSettingsData() -> Data? {
        do {
            return try JSONCoding.encoder.encode(store.settings())
        } catch {
            AgentLogger.shared.error("Failed to encode blocklist settings: \(error)")
            return nil
        }
    }

    func updateSettings(from data: Data, reloadAfterUpdate: Bool = false, completion: @escaping (Bool) -> Void) {
        let newSettings: BlocklistSettings
        do {
            newSettings = try JSONCoding.decoder.decode(BlocklistSettings.self, from: data)
        } catch {
            AgentLogger.shared.error("Failed to decode blocklist settings from XPC: \(error)")
            completion(false)
            return
        }
        updateSettings(newSettings, reloadAfterUpdate: reloadAfterUpdate, completion: completion)
    }

    func updateSettings(
        _ newSettings: BlocklistSettings, reloadAfterUpdate: Bool = false, completion: @escaping (Bool) -> Void
    ) {
        guard let sessionGeneration = admittedSession() else {
            AgentLogger.shared.info(
                "Blocklist settings update rejected: resolver session is draining or changing"
            )
            completion(false)
            return
        }

        // Production path: every mutation persists synchronously through the
        // root-bound Rust handle before waiting on `networkReadyGate.run`, so a
        // later edit (e.g., Disable) always supersedes an earlier Enable queued
        // behind the gate. Only the download refresh is gated.
        if let stateStore = productionStateStore {
            guard let doc = try? JSONCoding.encoder.encode(newSettings) else {
                completion(false)
                return
            }
            switch stageBoundBlocklistSettings(
                stateStore: stateStore,
                doc: doc,
                reloadAfterUpdate: reloadAfterUpdate,
                expectedSession: sessionGeneration
            ) {
            case .completed:
                completion(true)
            case .rejected:
                completion(false)
            case .needsRefresh(
                let previousSettings,
                let admittedSession,
                let isFirstEnable
            ):
                Task {
                    await self.networkReadyGate.run {
                        DispatchQueue.global(qos: .background).async {
                            completion(
                                self.forceBlocklistUpdateWithRefresh(
                                    stateStore: stateStore,
                                    newSettings: newSettings,
                                    previousSettings: previousSettings,
                                    reloadAfterUpdate: reloadAfterUpdate,
                                    expectedSession: admittedSession,
                                    isFirstEnable: isFirstEnable
                                )
                            )
                        }
                    }
                }
            }
            return
        }
        let oldSettings: BlocklistSettings
        switch store.mutate(
            expectedSession: resolver.coreAdmissionSession(sessionGeneration),
            lastUpdatedPolicy: .preservePersisted,
            { _ in newSettings }
        ) {
        case .replaced(let previous):
            oldSettings = previous
        case .sessionRetired:
            AgentLogger.shared.info(
                "Blocklist settings update rejected: resolver session \(sessionGeneration) retired while it waited"
            )
            completion(false)
            return
        case .notWritten:
            completion(false)
            return
        }

        // Push the new category selection to the in-process scheduler so the
        // next refresh cycle picks it up. Fail fast, because the XPC reply must
        // surface scheduler misconfiguration instead of the UI claiming success
        // while filtering runs against stale state.
        let configureResult = resolver.configureBlocklist(
            stateFile: store.stateFilePath,
            blocklistsDir: blocklistsDir,
            expectedSession: sessionGeneration
        )
        switch configureResult {
        case .applied:
            break
        case .sessionRetired:
            AgentLogger.shared.info(
                "Blocklist configure skipped: resolver session \(sessionGeneration) retired"
            )
            completion(false)
            return
        case .failed:
            AgentLogger.shared.error(
                "resolver: configureBlocklist failed during updateSettings — scheduler still running with previous category selection"
            )
            _ = rollback(from: newSettings, to: oldSettings, expectedSession: sessionGeneration)
            completion(false)
            return
        }

        if newSettings.enabled {
            // A stopped resolver has no runtime to download on, so forcing a
            // refresh here would fail and roll the user's selection back.
            // state.json stays authoritative: `startServices()` configures the
            // scheduler and refreshes it once the network-ready gate opens.
            guard resolver.isRunning() else {
                AgentLogger.shared.info(
                    "Blocklist settings saved while the resolver is stopped — lists download on the next service start"
                )
                completeSettingsUpdate(
                    newSettings: newSettings,
                    oldSettings: oldSettings,
                    expectedSession: sessionGeneration,
                    reloadAfterUpdate: reloadAfterUpdate,
                    completion: completion
                )
                return
            }

            if !oldSettings.enabled {
                // First enable: refresh before completeSettingsUpdate reloads
                // so blocking takes effect. Gated so a first enable during the
                // boot window does not race Content Filter activation. The
                // save stands when every selected list is loaded, even from a
                // copy that could not be refreshed. Rust stamps `lastUpdated`
                // when the refresh changed files.
                Task {
                    await self.networkReadyGate.run {
                        DispatchQueue.global(qos: .background).async {
                            let result = self.resolver.forceBlocklistUpdateResult(
                                expectedSession: sessionGeneration
                            )
                            if result.isSessionRetired {
                                AgentLogger.shared.info(
                                    "Blocklist enable refresh ignored: resolver session \(sessionGeneration) retired"
                                )
                                completion(false)
                                return
                            }
                            guard result.selectionLoaded else {
                                AgentLogger.shared.error(
                                    "Blocklist enable rolled back: a selected list is not loaded")
                                _ = self.rollback(
                                    from: newSettings,
                                    to: oldSettings,
                                    expectedSession: sessionGeneration
                                )
                                completion(false)
                                return
                            }
                            self.completeSettingsUpdate(
                                newSettings: newSettings,
                                oldSettings: oldSettings,
                                expectedSession: sessionGeneration,
                                reloadAfterUpdate: reloadAfterUpdate,
                                completion: completion
                            )
                        }
                    }
                }
            } else {
                guard let changed = Self.changedCategories(from: oldSettings, to: newSettings) else {
                    AgentLogger.shared.error(
                        "Blocklist category diff failed: agent core unavailable; rolling back"
                    )
                    _ = rollback(from: newSettings, to: oldSettings, expectedSession: sessionGeneration)
                    completion(false)
                    return
                }

                if !changed.isEmpty {
                    // completeSettingsUpdate does the single reload afterwards.
                    AgentLogger.shared.info("Updating \(changed.count) changed categories, fetching new DBs")
                    refreshDatabases(expectedSession: sessionGeneration) { result in
                        if result.isSessionRetired {
                            AgentLogger.shared.info(
                                "Blocklist category change ignored: resolver session \(sessionGeneration) retired"
                            )
                            completion(false)
                            return
                        }
                        if !result.selectionLoaded {
                            AgentLogger.shared.error(
                                "Blocklist category change rolled back: a selected list is not loaded")
                            _ = self.rollback(
                                from: newSettings,
                                to: oldSettings,
                                expectedSession: sessionGeneration
                            )
                            completion(false)
                            return
                        }
                        self.completeSettingsUpdate(
                            newSettings: newSettings,
                            oldSettings: oldSettings,
                            expectedSession: sessionGeneration,
                            reloadAfterUpdate: reloadAfterUpdate,
                            completion: completion
                        )
                    }
                } else {
                    completeSettingsUpdate(
                        newSettings: newSettings,
                        oldSettings: oldSettings,
                        expectedSession: sessionGeneration,
                        reloadAfterUpdate: reloadAfterUpdate,
                        completion: completion
                    )
                }
            }
        } else {
            completeSettingsUpdate(
                newSettings: newSettings,
                oldSettings: oldSettings,
                expectedSession: sessionGeneration,
                reloadAfterUpdate: reloadAfterUpdate,
                completion: completion
            )
        }
    }

    /// Reads `(lifecycleState, currentSessionGeneration)` twice and delegates
    /// session admission to Rust `blocklist_admitted_session` (fail-closed).
    private func admittedSession() -> UInt64? {
        let state1 = resolver.lifecycleState()
        let gen1 = resolver.currentSessionGeneration()
        let state2 = resolver.lifecycleState()
        let gen2 = resolver.currentSessionGeneration()
        let req = AdmittedSessionRequest(
            state1: state1.wireName,
            gen1: gen1,
            state2: state2.wireName,
            gen2: gen2
        )
        guard let result = AgentBindings.evalEncodable(req),
            let raw = result["admitted_session"] as? NSNumber,
            CFGetTypeID(raw) != CFBooleanGetTypeID()
        else {
            return nil
        }
        return raw.uint64Value
    }

    private static func changedCategories(
        from oldSettings: BlocklistSettings,
        to newSettings: BlocklistSettings
    ) -> [String]? {
        let result = AgentBindings.evalObject([
            "op": "blocklist_changed_categories",
            "old_enabled": oldSettings.enabled,
            "new_enabled": newSettings.enabled,
            "old_levels": levelMap(for: oldSettings),
            "new_levels": levelMap(for: newSettings),
        ])
        return result?["changed_categories"] as? [String]
    }

    private static func levelMap(for settings: BlocklistSettings) -> [String: String] {
        var map: [String: String] = [:]
        for category in settings.categories where map[category.identifier] == nil {
            map[category.identifier] = category.level
        }
        return map
    }

    private func completeSettingsUpdate(
        newSettings: BlocklistSettings,
        oldSettings: BlocklistSettings,
        expectedSession: UInt64,
        reloadAfterUpdate: Bool,
        completion: @escaping (Bool) -> Void
    ) {
        guard reloadAfterUpdate else {
            completion(true)
            return
        }

        switch resolver.reloadBlocklist(
            stateFile: store.stateFilePath,
            blocklistsDir: blocklistsDir,
            expectedSession: expectedSession
        ) {
        case .applied:
            completion(true)
        case .sessionRetired:
            AgentLogger.shared.info(
                "Blocklist reload skipped: resolver session \(expectedSession) retired"
            )
            completion(false)
        case .failed:
            AgentLogger.shared.error("Blocklist settings rolled back: the resolver could not reload them")
            _ = rollback(from: newSettings, to: oldSettings, expectedSession: expectedSession)
            completion(false)
        }
    }

    @discardableResult
    func rollback(
        from expectedCurrentSettings: BlocklistSettings,
        to previousSettings: BlocklistSettings,
        expectedSession: UInt64? = nil
    ) -> Bool {
        if let stateStore = productionStateStore {
            let handle = stateStore.handleBox.ensureHandle()
            guard handle != 0 else { return false }
            let cmdReq = BlocklistRollbackCommand(expectedSession: expectedSession)
            let docPayload = BlocklistRollbackPayload(
                expectedCurrent: expectedCurrentSettings,
                previous: previousSettings
            )
            guard let cmd = try? JSONEncoder().encode(cmdReq),
                let doc = try? JSONCoding.encoder.encode(docPayload),
                case .success(.ok(let raw)) = AgentBindings.command(handle: handle, cmd: cmd, doc: doc),
                let dict = raw as? [String: Any],
                let rolledBack = dict["rolled_back"] as? Bool
            else {
                return false
            }
            return rolledBack
        }

        guard let sessionGeneration = expectedSession ?? admittedSession() else {
            AgentLogger.shared.info("Blocklist rollback skipped: resolver session is draining or changing")
            return false
        }
        let outcome = store.mutate(
            expectedSession: resolver.coreAdmissionSession(sessionGeneration),
            lastUpdatedPolicy: .replace
        ) { current in
            guard current.hasSameConfiguration(as: expectedCurrentSettings) else {
                AgentLogger.shared.warning("Skipping stale blocklist rollback because settings changed after failure")
                return nil
            }
            return previousSettings
        }
        switch outcome {
        case .replaced:
            return reconfigureAfterRollback(expectedSession: sessionGeneration)
        case .sessionRetired:
            AgentLogger.shared.info(
                "Blocklist rollback skipped: resolver session \(sessionGeneration) retired"
            )
            return false
        case .notWritten:
            return false
        }
    }

    private func reconfigureAfterRollback(expectedSession: UInt64) -> Bool {
        let result = resolver.configureBlocklist(
            stateFile: store.stateFilePath,
            blocklistsDir: blocklistsDir,
            expectedSession: expectedSession
        )
        switch result {
        case .applied:
            return true
        case .sessionRetired:
            AgentLogger.shared.info(
                "Blocklist rollback reconfigure skipped: resolver session \(expectedSession) retired"
            )
            return false
        case .failed:
            AgentLogger.shared.error("resolver: configureBlocklist failed during blocklist rollback")
            return false
        }
    }

    // MARK: - Category Update Logic

    /// Downloads changed blocklist databases. The Rust refresh hot-reloads the
    /// live blocklist itself whenever a database changed and stamps
    /// `lastUpdated` in `state.json`, and blocklist decisions run before the
    /// answer cache, so no reload or cache flush is needed here. The caller
    /// decides what the result means for it.
    private func refreshDatabases(
        expectedSession: UInt64,
        completion: @escaping (ResolverModule.SessionBlocklistUpdateResult) -> Void
    ) {
        guard getSettings().enabled else {
            completion(.failed)
            return
        }

        // Gated so a refresh during the boot window waits, up to 30 s, for the
        // network stack to settle instead of stalling reqwest or racing
        // Content Filter activation.
        Task {
            await self.networkReadyGate.run {
                DispatchQueue.global(qos: .background).async {
                    completion(
                        self.resolver.forceBlocklistUpdateResult(expectedSession: expectedSession)
                    )
                }
            }
        }
    }

    // MARK: - Manual Update

    func forceUpdate(completion: @escaping (Bool) -> Void) {
        let expectedSession = resolver.currentSessionGeneration()
        if let stateStore = productionStateStore {
            guard stateStore.settings().enabled else {
                completion(false)
                return
            }
            Task {
                await self.networkReadyGate.run {
                    DispatchQueue.global(qos: .background).async {
                        completion(
                            self.forceBlocklistRefresh(
                                stateStore: stateStore,
                                expectedSession: expectedSession
                            )
                        )
                    }
                }
            }
            return
        }
        refreshDatabases(expectedSession: expectedSession) { result in
            completion(result.refreshed)
        }
    }

    private enum StagedBoundBlocklistResult {
        case completed
        case needsRefresh(
            previousSettings: BlocklistSettings,
            sessionGeneration: UInt64,
            isFirstEnable: Bool
        )
        case rejected
    }

    private func stageBoundBlocklistSettings(
        stateStore: StateFileBlocklistSettingsStore,
        doc: Data,
        reloadAfterUpdate: Bool,
        expectedSession: UInt64
    ) -> StagedBoundBlocklistResult {
        let handle = stateStore.handleBox.ensureHandle()
        guard handle != 0,
            let cmd = try? JSONSerialization.data(withJSONObject: [
                "op": "blocklist_stage_settings",
                "reload_after_update": reloadAfterUpdate,
                "expected_session": NSNumber(value: expectedSession),
            ]),
            case .success(.ok(let raw)) = AgentBindings.command(handle: handle, cmd: cmd, doc: doc),
            let dict = raw as? [String: Any],
            let status = dict["status"] as? String
        else {
            return .rejected
        }
        switch status {
        case "completed":
            return .completed
        case "needs_refresh":
            guard
                let prevRaw = dict["previous_settings"],
                JSONSerialization.isValidJSONObject(prevRaw),
                let prevData = try? JSONSerialization.data(withJSONObject: prevRaw),
                let previousSettings = try? JSONCoding.decoder.decode(BlocklistSettings.self, from: prevData),
                let sessionNumber = dict["session_generation"] as? NSNumber,
                let isFirstEnable = dict["is_first_enable"] as? Bool
            else {
                return .rejected
            }
            return .needsRefresh(
                previousSettings: previousSettings,
                sessionGeneration: sessionNumber.uint64Value,
                isFirstEnable: isFirstEnable
            )
        default:
            return .rejected
        }
    }

    private func forceBlocklistUpdateWithRefresh(
        stateStore: StateFileBlocklistSettingsStore,
        newSettings: BlocklistSettings,
        previousSettings: BlocklistSettings,
        reloadAfterUpdate: Bool,
        expectedSession: UInt64,
        isFirstEnable: Bool
    ) -> Bool {
        let handle = stateStore.handleBox.ensureHandle()
        guard handle != 0,
            let cmd = try? JSONSerialization.data(withJSONObject: [
                "op": "blocklist_finish_settings_refresh",
                "reload_after_update": reloadAfterUpdate,
                "expected_session": NSNumber(value: expectedSession),
                "is_first_enable": isFirstEnable,
            ]),
            let doc = try? JSONCoding.encoder.encode(
                BlocklistFinishRefreshDoc(
                    newSettings: newSettings,
                    previousSettings: previousSettings
                )
            ),
            case .success(.ok(let raw)) = AgentBindings.command(handle: handle, cmd: cmd, doc: doc),
            let dict = raw as? [String: Any],
            let updated = dict["updated"] as? Bool
        else {
            return false
        }
        return updated
    }

    private func forceBlocklistRefresh(
        stateStore: StateFileBlocklistSettingsStore,
        expectedSession: UInt64
    ) -> Bool {
        let handle = stateStore.handleBox.ensureHandle()
        guard handle != 0,
            let cmd = try? JSONSerialization.data(withJSONObject: [
                "op": "blocklist_force_update",
                "expected_session": NSNumber(value: expectedSession),
            ]),
            case .success(.ok(let raw)) = AgentBindings.command(handle: handle, cmd: cmd),
            let dict = raw as? [String: Any],
            let refreshed = dict["refreshed"] as? Bool
        else {
            return false
        }
        return refreshed
    }
}

private struct AdmittedSessionRequest: Encodable {
    let op = "blocklist_admitted_session"
    let state1: String
    let gen1: UInt64
    let state2: String
    let gen2: UInt64
}

private struct BlocklistRollbackCommand: Encodable {
    let op = "blocklist_rollback"
    let expectedSession: UInt64?

    enum CodingKeys: String, CodingKey {
        case op
        case expectedSession = "expected_session"
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(op, forKey: .op)
        try container.encode(expectedSession, forKey: .expectedSession)
    }
}

private struct BlocklistRollbackPayload: Encodable {
    let expectedCurrent: BlocklistSettings
    let previous: BlocklistSettings

    enum CodingKeys: String, CodingKey {
        case expectedCurrent = "expected_current"
        case previous
    }
}

private struct SameConfigurationCategory: Encodable {
    let name: String
    let identifier: String
    let level: String
    let action: String
    let enabled: Bool

    init(_ config: CategoryConfig) {
        self.name = config.name
        self.identifier = config.identifier
        self.level = config.level
        self.action = config.action
        self.enabled = config.enabled
    }
}

private struct SameConfigurationRequest: Encodable {
    let op = "blocklist_same_configuration_ignoring_last_updated"
    let lhsEnabled: Bool
    let lhsDbBasePath: String
    let lhsLastUpdatedRefSecs: Double?
    let lhsCategories: [SameConfigurationCategory]
    let rhsEnabled: Bool
    let rhsDbBasePath: String
    let rhsLastUpdatedRefSecs: Double?
    let rhsCategories: [SameConfigurationCategory]

    enum CodingKeys: String, CodingKey {
        case op
        case lhsEnabled = "lhs_enabled"
        case lhsDbBasePath = "lhs_db_base_path"
        case lhsLastUpdatedRefSecs = "lhs_last_updated_ref_secs"
        case lhsCategories = "lhs_categories"
        case rhsEnabled = "rhs_enabled"
        case rhsDbBasePath = "rhs_db_base_path"
        case rhsLastUpdatedRefSecs = "rhs_last_updated_ref_secs"
        case rhsCategories = "rhs_categories"
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(op, forKey: .op)
        try container.encode(lhsEnabled, forKey: .lhsEnabled)
        try container.encode(lhsDbBasePath, forKey: .lhsDbBasePath)
        try container.encode(lhsLastUpdatedRefSecs, forKey: .lhsLastUpdatedRefSecs)
        try container.encode(lhsCategories, forKey: .lhsCategories)
        try container.encode(rhsEnabled, forKey: .rhsEnabled)
        try container.encode(rhsDbBasePath, forKey: .rhsDbBasePath)
        try container.encode(rhsLastUpdatedRefSecs, forKey: .rhsLastUpdatedRefSecs)
        try container.encode(rhsCategories, forKey: .rhsCategories)
    }
}

private struct BlocklistFinishRefreshDoc: Encodable {
    let newSettings: BlocklistSettings
    let previousSettings: BlocklistSettings

    enum CodingKeys: String, CodingKey {
        case newSettings = "new_settings"
        case previousSettings = "previous_settings"
    }
}

extension ResolverLifecycleState {
    fileprivate var wireName: String {
        switch self {
        case .stopped: return "stopped"
        case .serving: return "serving"
        case .draining: return "draining"
        case .unknown: return "unknown"
        }
    }
}

extension BlocklistSettings {
    fileprivate func hasSameConfiguration(as other: BlocklistSettings) -> Bool {
        let req = SameConfigurationRequest(
            lhsEnabled: enabled,
            lhsDbBasePath: dbBasePath,
            lhsLastUpdatedRefSecs: lastUpdated?.timeIntervalSinceReferenceDate,
            lhsCategories: categories.map(SameConfigurationCategory.init),
            rhsEnabled: other.enabled,
            rhsDbBasePath: other.dbBasePath,
            rhsLastUpdatedRefSecs: other.lastUpdated?.timeIntervalSinceReferenceDate,
            rhsCategories: other.categories.map(SameConfigurationCategory.init)
        )
        guard let result = AgentBindings.evalEncodable(req),
            let same = result["same_configuration"] as? Bool
        else {
            return false
        }
        return same
    }
}
