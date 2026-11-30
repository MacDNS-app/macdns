// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import os.log

public enum PathResolver {
    // MARK: - User Directories

    /// ~/Library/Application Support/MacDNS/
    public static var applicationSupportDir: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/MacDNS")
    }

    /// ~/Library/Logs/MacDNS/
    public static var logDir: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Logs/MacDNS")
    }

    // MARK: - Configuration Files

    /// ~/Library/Application Support/MacDNS/state.json
    public static var stateFile: URL {
        applicationSupportDir.appendingPathComponent("state.json")
    }

    /// ~/Library/Application Support/MacDNS/dns-proxy.dump
    ///
    /// Gzipped postcard dump of the in-process Rust resolver cache. Keeps the
    /// legacy `dns-proxy.dump` name so existing installs restore a warm cache
    /// instead of cold-starting.
    public static var resolverCacheFile: URL {
        applicationSupportDir.appendingPathComponent("dns-proxy.dump")
    }

    /// ~/Library/Application Support/MacDNS/query-history.sqlite
    ///
    /// Lookup history owned by the Rust resolver (SQLite, with `-wal`/`-shm`
    /// sidecars). The App never opens it. It reads history through the agent.
    public static var queryHistoryDB: URL {
        applicationSupportDir.appendingPathComponent("query-history.sqlite")
    }

    /// ~/Library/Application Support/MacDNS/blocklist_settings.json, the
    /// pre-1D copy of the blocklist settings. The Agent adopts it once over a
    /// malformed `blocklist` fragment of `state.json`, then removes it.
    public static var blocklistSettings: URL {
        applicationSupportDir.appendingPathComponent("blocklist_settings.json")
    }

    /// ~/Library/Application Support/MacDNS/blocklists/
    public static var blocklistsDir: URL {
        applicationSupportDir.appendingPathComponent("blocklists")
    }

    /// ~/Library/Application Support/MacDNS/blocklists/allowlist.db
    public static var allowlistDB: URL {
        applicationSupportDir
            .appendingPathComponent("blocklists")
            .appendingPathComponent("allowlist.db")
    }

    /// ~/Library/Application Support/MacDNS/license.json
    public static var licenseFile: URL {
        applicationSupportDir.appendingPathComponent("license.json")
    }

    // MARK: - Bundled Resources (in MacDNS.app/Contents/Resources/)

    public enum PathError: LocalizedError {
        case resourcesNotFound(searchedPaths: [String])

        public var errorDescription: String? {
            switch self {
            case .resourcesNotFound(let paths):
                return "Could not locate app bundle resources. Searched: \(paths.joined(separator: ", "))"
            }
        }
    }

    private static let resourcesLock = NSLock()
    private static var _resourcesDir: String?

    /// Resolves the Resources directory from explicit bundle and executable
    /// paths. `resolved` is `nil` when `libmacdns_resolver.dylib` is not
    /// present at either location.
    static func resolveResourcesDirectoryWithSearchedPaths(
        bundleResourcePath: String?,
        executablePath: String?
    ) -> (resolved: String?, searchedPaths: [String]) {
        var searchedPaths: [String] = []
        let fm = FileManager.default

        // Main app.
        if let resourcePath = bundleResourcePath, !resourcePath.isEmpty {
            searchedPaths.append(resourcePath)
            if fm.fileExists(atPath: resourcePath + "/libmacdns_resolver.dylib") {
                return (resourcePath, searchedPaths)
            }
        }

        // For agent executable: MacDNS.app/Contents/MacOS/MacDNSAgent
        // Resources are at: MacDNS.app/Contents/Resources/
        if let executablePath, !executablePath.isEmpty {
            let macOSDir = (executablePath as NSString).deletingLastPathComponent
            let contentsDir = (macOSDir as NSString).deletingLastPathComponent
            let resourcePath = contentsDir + "/Resources"
            searchedPaths.append(resourcePath)
            if fm.fileExists(atPath: resourcePath + "/libmacdns_resolver.dylib") {
                return (resourcePath, searchedPaths)
            }
        }

        return (nil, searchedPaths)
    }

    /// Resolves the app bundle's Resources directory.
    /// Works for both the main app and the agent executable. The resolver
    /// dylib (`libmacdns_resolver.dylib`) is the anchor file: it is always
    /// present in a correctly built bundle, so locating it proves we found
    /// the real Resources directory rather than a neighboring folder.
    ///
    /// Positive hits are cached; failed lookups are never negatively cached so
    /// a transient bundle mount or copy race recovers on the next probe.
    private static func resolveResourcesState() -> String? {
        resourcesLock.lock()
        defer { resourcesLock.unlock() }

        if let cached = _resourcesDir {
            return cached
        }

        let outcome = resolveResourcesDirectoryWithSearchedPaths(
            bundleResourcePath: Bundle.main.resourcePath,
            executablePath: Bundle.main.executablePath
        )
        if let resolved = outcome.resolved {
            _resourcesDir = resolved
            return resolved
        }

        let error = PathError.resourcesNotFound(searchedPaths: outcome.searchedPaths)
        if let errorDescription = error.errorDescription {
            let logger = Logger(subsystem: "app.macdns", category: "PathResolver")
            logger.error("Failed to locate resources: \(errorDescription, privacy: .public)")
        }
        return nil
    }

    private static var resourcesDir: String {
        resolveResourcesState() ?? "/nonexistent/resources"
    }

    public static var resolverDylib: String {
        resourcesDir + "/libmacdns_resolver.dylib"
    }

    // MARK: - Helper Methods

    public static func ensureDirectoriesExist() throws {
        let fm = FileManager.default

        if !fm.fileExists(atPath: applicationSupportDir.path) {
            try fm.createDirectory(
                at: applicationSupportDir,
                withIntermediateDirectories: true,
                attributes: nil
            )
        }

        if !fm.fileExists(atPath: logDir.path) {
            try fm.createDirectory(
                at: logDir,
                withIntermediateDirectories: true,
                attributes: nil
            )
        }

        if !fm.fileExists(atPath: blocklistsDir.path) {
            try fm.createDirectory(
                at: blocklistsDir,
                withIntermediateDirectories: true,
                attributes: nil
            )
        }
    }
}
