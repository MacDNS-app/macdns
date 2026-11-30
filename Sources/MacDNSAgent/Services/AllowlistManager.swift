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

/// Wraps the in-process allowlist FFI (`dns_allowlist_*`) exposed by the
/// resolver dylib. LMDB ownership lives inside the resolver so the Swift
/// side never forks a helper.
///
/// `ResolverModule.shared.setAllowlistPath(...)` runs once at agent startup and
/// the Rust side opens the LMDB env lazily on the first read or write. Every
/// method here is therefore safe while the resolver is stopped, which
/// Preferences relies on to list and replace long before `start()`.
class AllowlistManager {
    static let shared = AllowlistManager()

    private let resolver: AllowlistResolverBackend

    init(resolver: AllowlistResolverBackend = ResolverModule.shared) {
        self.resolver = resolver
    }

    /// Publishes the authoritative allowlist as a single atomic replacement.
    ///
    /// The reported `added`/`removed` values are a diff for logging only. The
    /// replacement itself either commits in full or leaves LMDB untouched.
    @discardableResult
    func syncToLMDBStrict(domains: [AllowedDomain]) -> (success: Bool, added: [String], removed: [String]) {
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
