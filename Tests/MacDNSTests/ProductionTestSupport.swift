// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
@testable import Shared

@testable import MacDNSAgent

extension StateFileLock {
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
