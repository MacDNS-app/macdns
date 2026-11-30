// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared
import XCTest

@testable import MacDNSAgent

/// Gate 2A characterization of the launch allowlist sync (Fatia 1D, row
/// 2A-S16), against the real resolver dylib and its allowlist LMDB in an
/// `AgentTestEnvironment.isolated` state root.
///
/// `MacDNSAgent.syncAllowlistToLMDB()` copies the enabled entries of
/// `state.json` into LMDB as one replacement: a missing `state.json` empties
/// it, a `state.json` the Agent cannot use leaves it untouched, and an
/// unchanged set is still written. The same holds with the resolver stopped
/// and serving.
final class AllowlistBootSyncE2ETests: XCTestCase {
    func testBootSyncWithTheResolverStopped() throws {
        try runBootSync(serving: false)
    }

    func testBootSyncWithTheResolverServing() throws {
        try runBootSync(serving: true)
    }

    private func runBootSync(serving: Bool) throws {
        _ = try requireDebugDylib()
        let tempDir = try makeHermeticTempDir()
        let (dohServer, blocklistServer) = try startLoopbackTestServers(tempDir: tempDir)
        defer {
            _ = ResolverModule.shared.stop(force: true)
            TestResolverHooks.resetAll()
            dohServer.stop()
            blocklistServer.stop()
            ResolverModule.shared.configurePaths(.live)
        }

        let port = try AgentTestEnvironment.allocateFreeLoopbackPort()
        let env = AgentTestEnvironment.isolated(stateRoot: tempDir, resolverPort: port)
        let entries: [(domain: String, enabled: Bool)] = [
            ("b.example", true), ("off.example", false), ("a.example", true),
        ]
        try writeState(allowlist: entries, to: env.stateFile)
        let agent = MacDNSAgent(environment: env)
        let phase = serving ? "serving" : "stopped"

        if serving {
            try startResolver(agent)
            XCTAssertEqual(ResolverModule.shared.lifecycleState(), .serving)
        } else {
            XCTAssertNotEqual(ResolverModule.shared.lifecycleState(), .serving)
        }

        // LMDB equals the sorted enabled entries. A stale entry goes.
        XCTAssertTrue(ResolverModule.shared.replaceAllowedDomains(["stale.example"]), phase)
        XCTAssertEqual(try listed(), ["stale.example"], phase)
        agent.syncAllowlistToLMDB()
        XCTAssertEqual(try listed(), ["a.example", "b.example"], phase)

        // An unchanged set is still replaced.
        let database = env.allowlistDB.appendingPathComponent("data.mdb")
        let beforeUnchanged = try settledModificationDate(database)
        agent.syncAllowlistToLMDB()
        XCTAssertEqual(try listed(), ["a.example", "b.example"], phase)
        XCTAssertNotEqual(try modificationDate(database), beforeUnchanged, "\(phase): unchanged set not replaced")

        // A state.json the Agent cannot use leaves LMDB untouched.
        let valid = try Data(contentsOf: env.stateFile)
        var oversized = valid
        oversized.append(Data(repeating: UInt8(ascii: " "), count: 16 * 1024 * 1024 + 1 - valid.count))
        XCTAssertEqual(oversized.count, 16 * 1024 * 1024 + 1)
        let unusable: [(label: String, bytes: Data, mode: Int)] = [
            ("invalid JSON", Data(#"{"allowlist": ["#.utf8), 0o600),
            ("16 MiB + 1", oversized, 0o600),
            ("mode 000", valid, 0o000),
        ]
        for state in unusable {
            let label = "\(phase), \(state.label)"
            try state.bytes.write(to: env.stateFile)
            try FileManager.default.setAttributes([.posixPermissions: state.mode], ofItemAtPath: env.stateFile.path)
            let before = try settledModificationDate(database)

            agent.syncAllowlistToLMDB()

            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: env.stateFile.path)
            XCTAssertEqual(try listed(), ["a.example", "b.example"], label)
            XCTAssertEqual(try modificationDate(database), before, label)
        }

        // A missing state.json empties LMDB.
        try FileManager.default.removeItem(at: env.stateFile)
        agent.syncAllowlistToLMDB()
        XCTAssertEqual(try listed(), [], phase)

        if serving {
            XCTAssertEqual(ResolverModule.shared.lifecycleState(), .serving, "the sync never stops the resolver")
        }
    }

    // MARK: - Helpers

    private func writeState(allowlist entries: [(domain: String, enabled: Bool)], to stateFile: URL) throws {
        var config = ConfigSchemaPolicy.stamped(FullConfigNormalizationPolicy.defaults())
        config["allowlist"] = entries.map {
            ["id": UUID().uuidString, "domain": $0.domain, "enabled": $0.enabled] as [String: Any]
        }
        try JSONSerialization.data(withJSONObject: config, options: [.sortedKeys]).write(to: stateFile)
    }

    private func listed() throws -> [String] {
        try ResolverModule.shared.listAllowedDomains().get().sorted()
    }

    private func modificationDate(_ url: URL) throws -> Date {
        try XCTUnwrap(try FileManager.default.attributesOfItem(atPath: url.path)[.modificationDate] as? Date)
    }

    /// The current date of `url`, read after a pause long enough that a
    /// later write shows up as a different date.
    private func settledModificationDate(_ url: URL) throws -> Date {
        Thread.sleep(forTimeInterval: 0.02)
        return try modificationDate(url)
    }

    private func startResolver(_ agent: MacDNSAgent) throws {
        var ok = false
        let started = expectation(description: "agent started")
        agent.startResolver {
            ok = $0
            started.fulfill()
        }
        wait(for: [started], timeout: 15)
        guard ok else {
            XCTFail("the Agent must start")
            throw NSError(domain: "AllowlistBootSyncE2ETests", code: 1)
        }
    }

    private func requireDebugDylib() throws -> String {
        if let path = ProcessInfo.processInfo.environment["MACDNS_TEST_DYLIB_PATH"],
            FileManager.default.fileExists(atPath: path)
        {
            return path
        }
        let fallback = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("rust-resolver/target/debug/libmacdns_resolver.dylib").path
        guard FileManager.default.fileExists(atPath: fallback) else {
            XCTFail("Debug libmacdns_resolver.dylib not found; run 'make test-swift' or set MACDNS_TEST_DYLIB_PATH")
            throw NSError(domain: "AllowlistBootSyncE2ETests", code: 2)
        }
        return fallback
    }
}
