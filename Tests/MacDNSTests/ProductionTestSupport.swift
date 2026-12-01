// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Darwin
import Foundation

@testable import MacDNSAgent
@testable import Shared

/// Test-only `flock` helper moved out of `Shared` once production file locking
/// moved into the Rust core.
enum StateFileLock {
    private static let registryLock = NSLock()
    private static var processLocks: [String: NSRecursiveLock] = [:]
    private static let recursionDepthKeyPrefix = "app.macdns.state-file-lock-depth."

    private static func processLock(forKey key: String) -> NSRecursiveLock {
        registryLock.lock()
        defer { registryLock.unlock() }
        if let existing = processLocks[key] { return existing }
        let created = NSRecursiveLock()
        processLocks[key] = created
        return created
    }

    static func withExclusiveLock<T>(
        stateFile: URL,
        _ operation: () throws -> T
    ) throws -> T {
        let lockFile = stateFile.appendingPathExtension("lock")
        let key = lockFile.resolvingSymlinksInPath().standardizedFileURL.path
        let lock = processLock(forKey: key)
        lock.lock()
        defer { lock.unlock() }

        let threadDictionary = Thread.current.threadDictionary
        let recursionDepthKey = recursionDepthKeyPrefix + key
        let recursionDepth = threadDictionary[recursionDepthKey] as? Int ?? 0
        if recursionDepth > 0 {
            threadDictionary[recursionDepthKey] = recursionDepth + 1
            defer { threadDictionary[recursionDepthKey] = recursionDepth }
            return try operation()
        }

        let descriptor = lockFile.path.withCString {
            Darwin.open($0, O_CREAT | O_RDWR, S_IRUSR | S_IWUSR)
        }
        guard descriptor >= 0 else {
            throw posixError(operation: "open", path: lockFile.path)
        }
        defer { Darwin.close(descriptor) }

        guard flock(descriptor, LOCK_EX) == 0 else {
            throw posixError(operation: "flock", path: lockFile.path)
        }
        threadDictionary[recursionDepthKey] = 1
        defer {
            threadDictionary.removeObject(forKey: recursionDepthKey)
            flock(descriptor, LOCK_UN)
        }
        return try operation()
    }

    private static func posixError(
        operation: String,
        path: String
    ) -> NSError {
        let code = errno
        return NSError(
            domain: NSPOSIXErrorDomain,
            code: Int(code),
            userInfo: [
                NSLocalizedDescriptionKey:
                    "\(operation) failed for \(path): \(String(cString: strerror(code)))"
            ]
        )
    }

    /// Reads `stateFile` the way Foundation decodes it, under the in-process
    /// lock and the `state.json.lock` flock. Tests only: production reads go
    /// through the configuration core (`StateFileStore.loadRaw`).
    static func load(stateFile: URL) -> StateFileLoadResult {
        do {
            return try withExclusiveLock(stateFile: stateFile) {
                var isDirectory: ObjCBool = false
                guard FileManager.default.fileExists(atPath: stateFile.path, isDirectory: &isDirectory) else {
                    return .missing
                }
                guard !isDirectory.boolValue else {
                    return .ioFailure("State file path is a directory")
                }
                let data: Data
                do {
                    data = try Data(contentsOf: stateFile)
                } catch {
                    return .ioFailure(error.localizedDescription)
                }
                do {
                    guard let config = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                        return .invalid("State file root is not a JSON object")
                    }
                    return .valid(config)
                } catch {
                    return .invalid(error.localizedDescription)
                }
            }
        } catch {
            return .ioFailure(error.localizedDescription)
        }
    }
}

extension ConfigSchemaPolicy {
    /// `config` stamped with the current schema version, as the core writes it.
    static func stamped(_ config: [String: Any]) -> [String: Any] {
        var stamped = config
        stamped[versionKey] = currentVersion
        return stamped
    }
}

extension BlocklistSettingsStore {
    /// Writes exactly what `transform` returns, `last_updated` included, with
    /// no resolver session. Returns the settings it replaced, or nil when
    /// nothing was written.
    func mutate(
        _ transform: (BlocklistSettings) -> BlocklistSettings?
    ) -> BlocklistSettings? {
        guard case .replaced(let previous) = mutate(expectedSession: nil, lastUpdatedPolicy: .replace, transform)
        else {
            return nil
        }
        return previous
    }
}

extension CoreDylib {
    /// Resolves `name` from the loaded dylib, loading it first. Tests reach
    /// the `dns_test_*` hooks and check exports through it.
    func rawSymbol(_ name: String) -> UnsafeMutableRawPointer? {
        guard case .success(let handle) = ensureLoaded() else { return nil }
        return dlsym(handle, name)
    }

    func symbol<T>(_ name: String, as type: T.Type = T.self) -> T? {
        rawSymbol(name).map { unsafeBitCast($0, to: T.self) }
    }
}

extension PathResolver {
    /// The Resources directory the dylib was found in, or nil.
    static func resolveResourcesDirectory(bundleResourcePath: String?, executablePath: String?) -> String? {
        resolveResourcesDirectoryWithSearchedPaths(
            bundleResourcePath: bundleResourcePath,
            executablePath: executablePath
        ).resolved
    }
}

/// Classifies a save the way the Agent does (`prepare_full_config_save`).
enum PreparedSaveProbe {
    /// `incoming` against a `state.json` holding `persisted`, or against no
    /// file when it is nil, in a temporary directory. The transaction is
    /// discarded, so nothing is written.
    static func prepare(
        incoming: [String: Any],
        persisted: [String: Any]?
    ) throws -> StateFileStore.PreparedSave {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("macdns-prepare-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let stateFile = directory.appendingPathComponent("state.json")
        if let persisted {
            try JSONSerialization.data(withJSONObject: persisted).write(to: stateFile)
        }
        let prepared = try StateFileStore.prepareFullConfigSave(
            stateFile: stateFile,
            payload: JSONSerialization.data(withJSONObject: incoming)
        ).get()
        if let transactionID = prepared.transactionID {
            StateFileStore.discardTransaction(transactionID)
        }
        return prepared
    }
}
