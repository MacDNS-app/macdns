// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared

protocol BlocklistResolverBackend: AnyObject {
    /// Seams for a backend without sessions. `settingsPath` is the
    /// `state.json` the category selection is read from.
    func configureBlocklist(settingsPath: String) -> Bool
    func forceBlocklistUpdateResult() -> ResolverModule.BlocklistUpdateResult
    func reloadBlocklist() -> Bool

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

extension BlocklistResolverBackend {
    func isRunning() -> Bool { true }
    func lifecycleState() -> ResolverLifecycleState {
        isRunning() ? .serving : .stopped
    }
    /// A backend without sessions serves one fixed session while it runs, so
    /// its state and generation stay the consistent pair
    /// `BlocklistManager.admittedSession()` requires.
    func currentSessionGeneration() -> UInt64 { isRunning() ? 1 : 0 }

    func configureBlocklist(
        stateFile: String,
        blocklistsDir _: String?,
        expectedSession _: UInt64
    ) -> ResolverModule.SessionBlocklistApplyResult {
        configureBlocklist(settingsPath: stateFile) ? .applied : .failed
    }

    func reloadBlocklist(
        stateFile _: String?,
        blocklistsDir _: String?,
        expectedSession _: UInt64
    ) -> ResolverModule.SessionBlocklistApplyResult {
        reloadBlocklist() ? .applied : .failed
    }

    func forceBlocklistUpdateResult(
        expectedSession _: UInt64
    ) -> ResolverModule.SessionBlocklistUpdateResult {
        switch forceBlocklistUpdateResult() {
        case .changed: return .changed
        case .unchanged: return .unchanged
        case .loadedStale: return .loadedStale
        case .failed: return .failed
        }
    }

    func coreAdmissionSession(_: UInt64) -> UInt64? { nil }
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

    var previous: BlocklistSettings? {
        if case .replaced(let previous) = self { return previous }
        return nil
    }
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

extension BlocklistSettingsStore {
    /// Writes exactly what `transform` returns, `last_updated` included.
    /// Returns the settings it replaced, or nil when nothing was written.
    func mutate(
        _ transform: (BlocklistSettings) -> BlocklistSettings?
    ) -> BlocklistSettings? {
        mutate(expectedSession: nil, lastUpdatedPolicy: .replace, transform).previous
    }
}

/// Blocklist settings live only in the `blocklist` fragment of `state.json`,
/// under the same flock and revision guard as the rest of the configuration.
/// The core's `blocklist_*` ops read and write it and keep every other value
/// as it was. The Rust scheduler reads the same fragment, and only Rust
/// stamps `last_updated` when a refresh completes.
final class StateFileBlocklistSettingsStore: BlocklistSettingsStore {
    static let shared = StateFileBlocklistSettingsStore()

    private let stateFile: URL
    /// The pre-1D `blocklist_settings.json`, adopted once by
    /// `bootstrapSettings()` and removed. Never read or written otherwise.
    private let projectionFile: URL
    private let blocklistsDir: String

    init(
        stateFile: URL = PathResolver.stateFile,
        projectionFile: URL = PathResolver.blocklistSettings,
        blocklistsDir: String = PathResolver.blocklistsDir.path
    ) {
        self.stateFile = stateFile
        self.projectionFile = projectionFile
        self.blocklistsDir = blocklistsDir
    }

    var stateFilePath: String { stateFile.path }

    private var defaultSettings: BlocklistSettings {
        BlocklistSettings(dbBasePath: blocklistsDir)
    }

    /// The persisted settings, or the default profile when `state.json`
    /// holds none this build can use, the profile the resolver then runs.
    func settings() -> BlocklistSettings {
        switch StateFileStore.readBlocklist(stateFile: stateFile) {
        case .success(.valid(let fragment)):
            return decoded(fragment) ?? defaultSettings
        case .success(.malformed):
            AgentLogger.shared.warning("Persisted blocklist settings are malformed; reporting the default profile")
            return defaultSettings
        case .success(.missing), .success(.unusable), .failure:
            return defaultSettings
        }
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
        let answer = StateFileStore.bootstrapBlocklist(
            stateFile: stateFile,
            legacyFile: projectionFile,
            timestamp: Date().timeIntervalSinceReferenceDate
        )
        guard case .success(let bootstrap) = answer else { return }
        switch bootstrap.status {
        case "written":
            AgentLogger.shared.info(
                "Reconciled blocklist settings into state.json from \(bootstrap.source ?? "an unknown source")"
            )
        case "unchanged":
            break
        case "refused_incompatible":
            AgentLogger.shared.debug(
                "Keeping blocklist settings: state.json schema is not one this build writes"
            )
        default:
            AgentLogger.shared.error(
                "Blocklist settings not bootstrapped (\(bootstrap.status)): \(bootstrap.reason ?? "no reason given")"
            )
        }
        if bootstrap.legacyRemoved {
            AgentLogger.shared.info("Removed blocklist_settings.json: its settings live in state.json")
        }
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
                var changedCategories: [BlocklistCategory] = []

                for category in BlocklistCategory.allCases {
                    let oldLevel = oldSettings.level(for: category)
                    let newLevel = newSettings.level(for: category)

                    if oldLevel != newLevel {
                        changedCategories.append(category)
                    }
                }

                if !changedCategories.isEmpty {
                    // completeSettingsUpdate does the single reload afterwards.
                    AgentLogger.shared.info("Updating \(changedCategories.count) changed categories, fetching new DBs")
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

    /// The session a mutation is admitted against, read at request entry and
    /// before any wait on `state.json.lock`: the serving generation, or `0`
    /// while stopped. `nil` while draining, initializing or changing. Reading
    /// it after the lock wait would let an edit admitted against one session
    /// commit in the session `saveFullConfig` restarted while it held the lock.
    ///
    /// State and generation are separate reads, so a stop between them can
    /// pair `serving` with the `0` of a draining session, which Rust admits
    /// again once teardown ends. Reading both twice and accepting only a
    /// consistent, unchanged pair rejects that straddle.
    private func admittedSession() -> UInt64? {
        let state = resolver.lifecycleState()
        let generation = resolver.currentSessionGeneration()
        guard resolver.lifecycleState() == state,
            resolver.currentSessionGeneration() == generation
        else { return nil }
        switch state {
        case .serving where generation > 0: return generation
        case .stopped where generation == 0: return 0
        default: return nil
        }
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
    func rollback(to previousSettings: BlocklistSettings) -> Bool {
        guard let sessionGeneration = admittedSession() else {
            AgentLogger.shared.info("Blocklist rollback skipped: resolver session is draining or changing")
            return false
        }
        switch store.mutate(
            expectedSession: resolver.coreAdmissionSession(sessionGeneration),
            lastUpdatedPolicy: .replace,
            { _ in previousSettings }
        ) {
        case .replaced:
            return reconfigureAfterRollback(expectedSession: sessionGeneration)
        case .sessionRetired:
            AgentLogger.shared.info(
                "Blocklist rollback skipped: resolver session \(sessionGeneration) retired while it waited"
            )
            return false
        case .notWritten:
            return false
        }
    }

    @discardableResult
    func rollback(
        from expectedCurrentSettings: BlocklistSettings,
        to previousSettings: BlocklistSettings,
        expectedSession: UInt64? = nil
    ) -> Bool {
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
        refreshDatabases(expectedSession: expectedSession) { result in
            completion(result.refreshed)
        }
    }
}

extension BlocklistSettings {
    fileprivate func hasSameConfiguration(as other: BlocklistSettings) -> Bool {
        var lhs = self
        var rhs = other
        lhs.lastUpdated = nil
        rhs.lastUpdated = nil
        return lhs == rhs
    }
}
