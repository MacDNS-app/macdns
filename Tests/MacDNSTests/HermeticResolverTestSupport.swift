// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import XCTest

/// Setup shared by the tests that start a real resolver in an
/// `AgentTestEnvironment.isolated` state root.
extension XCTestCase {
    /// A fresh directory under the test temp dir, removed when the test ends.
    func makeHermeticTempDir() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("macdns-f0-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        addTeardownBlock {
            try? FileManager.default.removeItem(at: dir)
        }
        return dir
    }

    /// Starts the loopback DoH and blocklist servers and points the resolver's
    /// test hooks at them. Nothing is left running when this throws.
    func startLoopbackTestServers(
        tempDir: URL,
        file: StaticString = #filePath,
        line: UInt = #line
    ) throws -> (doh: LocalDoHTestServer, blocklist: LocalBlocklistTestServer) {
        let doh = try LocalDoHTestServer(tempDir: tempDir)
        let blocklist: LocalBlocklistTestServer
        do {
            blocklist = try LocalBlocklistTestServer(tempDir: tempDir)
        } catch {
            doh.stop()
            throw error
        }
        do {
            try TestResolverHooks.installLoopbackHooks(
                dohServer: doh,
                blocklistServer: blocklist,
                file: file,
                line: line
            )
        } catch {
            doh.stop()
            blocklist.stop()
            throw error
        }
        return (doh, blocklist)
    }
}
