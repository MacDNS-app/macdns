// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared

protocol AllowlistResolverBackend {
    func listAllowedDomains() -> Result<
        [String], ResolverModule.AllowlistListError
    >
    func replaceAllowedDomains(_ domains: [String]) -> Bool
}

extension ResolverModule: AllowlistResolverBackend {}

/// Wraps the in-process allowlist orchestrator (`macdns_agent::allowlist_ops`)
/// via `AgentBindings`. LMDB ownership lives inside the resolver so the Swift
/// side never forks a helper.
///
/// `ResolverModule.shared.setAllowlistPath(...)` runs once at agent startup and
/// the Rust side opens the LMDB env lazily on the first read or write. Every
/// method here is therefore safe while the resolver is stopped, which
/// Preferences relies on to list and replace long before `start()`.
class AllowlistManager {
    static let shared = AllowlistManager(
        stateFile: PathResolver.stateFile,
        allowlistDB: PathResolver.allowlistDB
    )

    private let resolver: AllowlistResolverBackend
    private let stateFile: URL
    private let handleBox: AgentHandleBox

    init(
        resolver: AllowlistResolverBackend = ResolverModule.shared,
        stateFile: URL = PathResolver.stateFile,
        allowlistDB: URL = PathResolver.allowlistDB
    ) {
        self.resolver = resolver
        self.stateFile = stateFile
        let statePath = stateFile.path
        let dbPath = allowlistDB.path
        self.handleBox = AgentHandleBox {
            (try? JSONSerialization.data(withJSONObject: [
                "state_file": statePath,
                "allowlist_db": dbPath,
            ])) ?? Data("{}".utf8)
        }
    }

    /// Copies the enabled entries from the handle's bound `state.json` into its
    /// bound allowlist LMDB at launch, verifying both source and destination
    /// paths under the handle's binding and `ALLOWLIST_INIT_LOCK`.
    @discardableResult
    func syncFromState() -> Bool {
        guard (resolver as? ResolverModule) === ResolverModule.shared else {
            return false
        }
        let handle = handleBox.ensureHandle()
        guard handle != 0 else { return false }
        let cmd = Data(#"{"op":"allowlist_sync_boot"}"#.utf8)
        guard case .success(.ok(let raw)) = AgentBindings.command(handle: handle, cmd: cmd),
            let dict = raw as? [String: Any],
            let synced = dict["synced"] as? Bool
        else {
            return false
        }
        return synced
    }

    /// Publishes the authoritative allowlist as a single atomic replacement.
    ///
    /// The reported `added`/`removed` values are a diff for logging only. The
    /// replacement itself either commits in full or leaves LMDB untouched.
    @discardableResult
    func syncToLMDBStrict(domains: [AllowedDomain]) -> (success: Bool, added: [String], removed: [String]) {
        if (resolver as? ResolverModule) === ResolverModule.shared {
            let handle = handleBox.ensureHandle()
            guard handle != 0 else {
                return (success: false, added: [], removed: [])
            }
            let payload = domains.map { AllowlistSyncEntry(domain: $0.domain, enabled: $0.enabled) }
            let cmd = Data(#"{"op":"allowlist_sync_strict"}"#.utf8)
            guard let doc = try? JSONEncoder().encode(payload),
                case .success(.ok(let raw)) = AgentBindings.command(handle: handle, cmd: cmd, doc: doc),
                let dict = raw as? [String: Any],
                let success = dict["success"] as? Bool,
                let added = dict["added"] as? [String],
                let removed = dict["removed"] as? [String]
            else {
                return (success: false, added: [], removed: [])
            }
            return (success: success, added: added, removed: removed)
        }

        let currentLMDBDomains: Set<String>
        switch resolver.listAllowedDomains() {
        case .success(let listedDomains):
            currentLMDBDomains = Set(listedDomains)
        case .failure:
            return (success: false, added: [], removed: [])
        }
        let enabledDomains = Set(domains.filter { $0.enabled }.map { $0.domain })

        guard resolver.replaceAllowedDomains(Array(enabledDomains).sorted()) else {
            return (success: false, added: [], removed: [])
        }

        let added = enabledDomains.subtracting(currentLMDBDomains).sorted()
        let removed = currentLMDBDomains.subtracting(enabledDomains).sorted()

        if !added.isEmpty || !removed.isEmpty {
            AgentLogger.shared.info(
                "Synced allowlist to LMDB: added \(added.count), removed \(removed.count)"
            )
        }

        return (success: true, added: added, removed: removed)
    }
}

private struct AllowlistSyncEntry: Encodable {
    let domain: String
    let enabled: Bool
}
