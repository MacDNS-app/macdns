// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Darwin
import Foundation
import XCTest

@testable import MacDNSAgent
@testable import Shared

/// The `state.json` schema version this build writes
/// (`macdns_config::store_revision`).
let currentStateSchemaVersion = 1

/// The Agent's `readFullConfig` reply for a `state.json`, as the engine builds
/// it (`engine_read_full_config`), on a handle whose launch never ran: the
/// file is read as it is, never bootstrapped, repaired or moved aside.
enum AgentFullConfigRead {
    static func response(
        stateFile: URL,
        file: StaticString = #filePath,
        line: UInt = #line
    ) -> FullConfigReadResponse {
        let config: [String: Any] = [
            "state_file": stateFile.path,
            "blocklists_dir": stateFile.deletingLastPathComponent().appendingPathComponent("blocklists").path,
        ]
        let handle = AgentBindings.create(config: try! JSONSerialization.data(withJSONObject: config))
        defer { AgentBindings.destroy(handle: handle) }
        guard handle != 0,
            let reply = AgentBindings.commandRawDataObject(handle: handle, cmd: ["op": "engine_read_full_config"]),
            let response = FullConfigReadResponse.decoded(from: reply)
        else {
            XCTFail("the engine gave no readFullConfig reply for \(stateFile.path)", file: file, line: line)
            return FullConfigReadResponse(status: .ioFailure)
        }
        return response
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

/// `license.json` as tests write it. The format belongs to `macdns-license`
/// (`models.rs`), which reads every field as optional except `status`.
struct LicenseFileFixture: Encodable {
    var licenseKey: String? = nil
    var licenseId: String? = nil
    var status: LicenseStatus
    var expiresAt: Date? = nil
}
