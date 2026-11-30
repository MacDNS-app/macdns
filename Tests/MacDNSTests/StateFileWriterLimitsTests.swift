// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared
import XCTest

@testable import MacDNS
@testable import MacDNSAgent

/// The limits every `state.json` writer checks before its first rename, and
/// the values it keeps, through the Swift entry points that reach the core:
/// the App fallback (`RevisionAwareConfigFileStore.save`), the Agent's
/// blocklist edit (`StateFileBlocklistSettingsStore.mutate`), the Agent's
/// save (`MacDNSAgent.saveFullConfig`). Op-level vectors:
/// `Tests/Fixtures/config-abi/store-*.json`.
final class StateFileWriterLimitsTests: XCTestCase {
    private static let mebibyte = 1_048_576
    private static let fiftyDigits = "12345678901234567890123456789012345678901234567890"

    override func setUpWithError() throws {
        guard case .success = CoreDylib.shared.ensureLoaded() else {
            throw XCTSkip("debug libmacdns_resolver.dylib not loadable; run 'make test-swift'")
        }
    }

    // MARK: - App fallback

    func testAppFallbackKeepsAFileAboveSixteenMebibytes() throws {
        let directory = try temporaryDirectory()
        let stateFile = directory.appendingPathComponent("state.json")
        let original = Self.paddedState(revision: 1, totalBytes: 16 * Self.mebibyte + 1)
        try original.write(to: stateFile)

        XCTAssertNil(save(["isEnabled": true], expectedRevision: 1, to: stateFile))
        XCTAssertEqual(try Data(contentsOf: stateFile), original)
    }

    func testAppFallbackRefusesMoreThan128Categories() throws {
        let directory = try temporaryDirectory()
        let stateFile = directory.appendingPathComponent("state.json")
        let original = Data(#"{"schemaVersion":1,"configRevision":7}"#.utf8)
        try original.write(to: stateFile)

        let categories = (0..<129).map { Self.category(name: "c\($0)") }
        let snapshot: [String: Any] = ["blocklist": ["enabled": true, "categories": categories]]
        XCTAssertNil(save(snapshot, expectedRevision: 7, to: stateFile))
        XCTAssertEqual(try Data(contentsOf: stateFile), original)
        XCTAssertEqual(save(["blocklist": ["enabled": true, "categories": Array(categories.prefix(128))]], expectedRevision: 7, to: stateFile), 8)
    }

    func testAppFallbackKeepsAFiftyDigitIntegerItDoesNotReplace() throws {
        let directory = try temporaryDirectory()
        let stateFile = directory.appendingPathComponent("state.json")
        try Data(#"{"schemaVersion":1,"configRevision":1,"future":\#(Self.fiftyDigits)}"#.utf8).write(to: stateFile)

        XCTAssertEqual(save(["isEnabled": true, "customZones": [], "dnsOverrides": []], expectedRevision: 1, to: stateFile), 2)
        XCTAssertTrue(try String(contentsOf: stateFile, encoding: .utf8).contains("\"future\" : \(Self.fiftyDigits)"))
    }

    // MARK: - Agent blocklist edit

    func testBlocklistEditRefusesMoreThan128CategoriesAndKeepsBothFiles() throws {
        let (store, stateFile, projectionFile) = try blocklistStore()
        XCTAssertNotNil(store.mutate { _ in BlocklistSettings(enabled: true, categories: [], dbBasePath: "/b") })
        let stateBefore = try Data(contentsOf: stateFile)

        let categories = (0..<129).map {
            CategoryConfig(name: "c\($0)", identifier: "c\($0)", level: "l")
        }
        XCTAssertNil(store.mutate { _ in BlocklistSettings(enabled: true, categories: categories, dbBasePath: "/b") })
        XCTAssertEqual(try Data(contentsOf: stateFile), stateBefore)
        XCTAssertFalse(FileManager.default.fileExists(atPath: projectionFile.path))
    }

    func testBlocklistEditKeepsAFileAboveSixteenMebibytes() throws {
        let (store, stateFile, projectionFile) = try blocklistStore()
        let original = Self.paddedState(revision: 1, totalBytes: 16 * Self.mebibyte + 1)
        try original.write(to: stateFile)

        XCTAssertNil(store.mutate { _ in BlocklistSettings(enabled: false, categories: [], dbBasePath: "/b") })
        XCTAssertEqual(try Data(contentsOf: stateFile), original)
        XCTAssertFalse(FileManager.default.fileExists(atPath: projectionFile.path))
    }

    func testBlocklistEditKeepsAFiftyDigitIntegerItDoesNotReplace() throws {
        let (store, stateFile, _) = try blocklistStore()
        try Data(#"{"schemaVersion":1,"configRevision":4,"future":\#(Self.fiftyDigits)}"#.utf8).write(to: stateFile)

        XCTAssertNotNil(store.mutate { _ in BlocklistSettings(enabled: false, categories: [], dbBasePath: "/b") })
        let text = try String(contentsOf: stateFile, encoding: .utf8)
        XCTAssertTrue(text.contains("\"future\" : \(Self.fiftyDigits)"))
        XCTAssertTrue(text.contains("\"configRevision\" : 5"))
    }

    // MARK: - Agent save

    func testAgentSaveRefusesARollbackAboveSixteenMebibytesBeforeAnyWrite() throws {
        let (agent, env) = try agent()
        // The shorter edit fits, the document it would roll back to does not
        // once it carries revision 10 and the write's timestamp.
        let original = Self.paddedState(revision: 9, totalBytes: 16_777_016)
        try original.write(to: env.stateFile)
        let pad = String(repeating: "y", count: 16_776_016 - #"{"configRevision":9,"pad":""}"#.count)

        let response = try save(["configRevision": 9, "pad": pad], through: agent)
        XCTAssertEqual(response.status, .rejected)
        XCTAssertEqual(response.rejectionReason, .persistenceFailure)
        XCTAssertEqual(response.authoritativeRevision, 9)
        XCTAssertEqual(try Data(contentsOf: env.stateFile), original)
    }

    func testAgentSaveKeepsAFileAboveSixteenMebibytes() throws {
        let (agent, env) = try agent()
        let original = Self.paddedState(revision: 1, totalBytes: 16 * Self.mebibyte + 1)
        try original.write(to: env.stateFile)

        let response = try save(["configRevision": 1, "isEnabled": true], through: agent)
        XCTAssertEqual(response.status, .rejected)
        XCTAssertEqual(response.rejectionReason, .persistenceFailure)
        XCTAssertNil(response.authoritativeRevision)
        XCTAssertEqual(try Data(contentsOf: env.stateFile), original)
    }

    func testAgentSaveKeepsAFiftyDigitIntegerItDoesNotReplace() throws {
        let (agent, env) = try agent()
        try Data(#"{"schemaVersion":1,"configRevision":3,"future":\#(Self.fiftyDigits)}"#.utf8).write(to: env.stateFile)

        let response = try save(["configRevision": 3, "isEnabled": true], through: agent)
        XCTAssertEqual(response.status, .committed, "\(response)")
        XCTAssertEqual(response.authoritativeRevision, 4)
        let text = try String(contentsOf: env.stateFile, encoding: .utf8)
        XCTAssertTrue(text.contains("\"future\" : \(Self.fiftyDigits)"))
        XCTAssertTrue(text.contains("\"isEnabled\" : true"))
    }

    // MARK: - Number text

    /// CTO decision of 1C: a writer keeps each number it does not change as
    /// the file wrote it. The 700 000-number document (16.1 MB on disk) would
    /// pass 16 MiB as exact decimals (102 MB), and every later save would be
    /// refused. The App sends its zones with the fields it knows, so numbers
    /// inside a zone leave with the zone's unknown key.
    func testTheSevenHundredThousandNumberDocumentStaysWritable() throws {
        let lexeme = Data(Self.sevenHundredThousandLexeme.utf8)
        for insideEntry in [false, true] {
            let label = insideEntry ? "inside an entry" : "top level"
            let original = StateFixture.sevenHundredThousandNumbers(insideEntry: insideEntry)
            var snapshot: [String: Any] = ["dnssecEnabled": false]
            if insideEntry {
                snapshot["customZones"] = [
                    [
                        "id": "ABCDEFAB-CDEF-ABCD-EFAB-000000000001", "domain": "corp.example",
                        "forwardIP": "10.0.0.53", "enabled": true,
                    ]
                ]
            }
            let kept = insideEntry ? 0 : 700_000

            let stateFile = try temporaryDirectory().appendingPathComponent("state.json")
            try original.write(to: stateFile)
            let start = ContinuousClock.now
            XCTAssertEqual(save(snapshot, expectedRevision: 0, to: stateFile), 1, label)
            let fallbackElapsed = ContinuousClock.now - start
            try assertWritten(stateFile, keeps: kept, of: lexeme, label: "App fallback save \(label)")

            let (agent, env) = try agent()
            try original.write(to: env.stateFile)
            var payload = snapshot
            payload["configRevision"] = 0
            let agentStart = ContinuousClock.now
            let response = try save(payload, through: agent)
            let agentElapsed = ContinuousClock.now - agentStart
            XCTAssertEqual(response.status, .committed, "\(label): \(response)")
            XCTAssertEqual(response.authoritativeRevision, 1, label)
            try assertWritten(env.stateFile, keeps: kept, of: lexeme, label: "Agent save \(label)")
            print("700k \(label): App fallback save \(fallbackElapsed), Agent save \(agentElapsed)")
        }
    }

    private static let sevenHundredThousandLexeme = "100000000000000000e127"

    private func assertWritten(
        _ stateFile: URL,
        keeps expected: Int,
        of lexeme: Data,
        label: String,
        file: StaticString = #filePath,
        line: UInt = #line
    ) throws {
        let written = try Data(contentsOf: stateFile)
        XCTAssertLessThanOrEqual(written.count, 16 * Self.mebibyte, label, file: file, line: line)
        var count = 0
        var searchStart = written.startIndex
        while let found = written.range(of: lexeme, in: searchStart..<written.endIndex) {
            count += 1
            searchStart = found.upperBound
        }
        XCTAssertEqual(count, expected, "\(label): numbers kept with the file's text", file: file, line: line)
        let document = try XCTUnwrap(
            JSONSerialization.jsonObject(with: written) as? [String: Any], label, file: file, line: line)
        XCTAssertEqual(document["dnssecEnabled"] as? Bool, false, label, file: file, line: line)
        XCTAssertEqual(document["configRevision"] as? Int, 1, label, file: file, line: line)
        if expected == 0 {
            let zones = try XCTUnwrap(document["customZones"] as? [[String: Any]], label, file: file, line: line)
            XCTAssertEqual(zones.map { $0["domain"] as? String }, ["corp.example"], label, file: file, line: line)
        }
    }

    // MARK: - Helpers

    private func save(_ snapshot: [String: Any], expectedRevision: ConfigRevision, to stateFile: URL) -> ConfigRevision? {
        RevisionAwareConfigFileStore.save(
            snapshot: snapshot,
            expectedRevision: expectedRevision,
            stateFile: stateFile,
            timestamp: 800_000_000.25
        )
    }

    private func save(_ payload: [String: Any], through agent: MacDNSAgent) throws -> FullConfigSaveResponse {
        var reply: Data?
        let replied = expectation(description: "saveFullConfig replied")
        agent.saveFullConfig(config: payload) {
            reply = $0
            replied.fulfill()
        }
        wait(for: [replied], timeout: 60)
        return try XCTUnwrap(FullConfigSaveResponse.decoded(from: reply), "saveFullConfig must answer")
    }

    private func agent() throws -> (MacDNSAgent, AgentTestEnvironment) {
        let env = AgentTestEnvironment.isolated(
            stateRoot: try temporaryDirectory(),
            resolverPort: try AgentTestEnvironment.allocateFreeLoopbackPort()
        )
        return (MacDNSAgent(environment: env), env)
    }

    private func blocklistStore() throws -> (StateFileBlocklistSettingsStore, URL, URL) {
        let directory = try temporaryDirectory()
        let stateFile = directory.appendingPathComponent("state.json")
        let projectionFile = directory.appendingPathComponent("blocklist_settings.json")
        let store = StateFileBlocklistSettingsStore(
            stateFile: stateFile,
            projectionFile: projectionFile,
            blocklistsDir: "/macdns-golden/blocklists"
        )
        return (store, stateFile, projectionFile)
    }

    private func temporaryDirectory() throws -> URL {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("macdns-writer-limits-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: directory) }
        return directory
    }

    /// A `state.json` of exactly `totalBytes`, padded with one string.
    private static func paddedState(revision: Int, totalBytes: Int) -> Data {
        let prefix = #"{"schemaVersion":1,"configRevision":\#(revision),"pad":""#
        let suffix = #""}"#
        return Data((prefix + String(repeating: "x", count: totalBytes - prefix.utf8.count - suffix.utf8.count) + suffix).utf8)
    }

    private static func category(name: String) -> [String: Any] {
        ["name": name, "identifier": "c", "level": "l", "action": "null", "enabled": true]
    }
}
