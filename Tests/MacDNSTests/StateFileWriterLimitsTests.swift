// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared
import XCTest

@testable import MacDNS

/// App-fallback Swift↔core boundary checks for `RevisionAwareConfigFileStore.save`.
/// Agent-side and blocklist-side writer limits live in `macdns-config` and `macdns-agent`.
final class StateFileWriterLimitsTests: XCTestCase {
    private static let mebibyte = 1_048_576
    private static let fiftyDigits = "12345678901234567890123456789012345678901234567890"

    override func setUpWithError() throws {
        guard case .success = CoreDylib.shared.ensureLoaded() else {
            throw XCTSkip("debug libmacdns_resolver.dylib not loadable; run 'make test-swift'")
        }
    }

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
        XCTAssertEqual(
            save(
                ["blocklist": ["enabled": true, "categories": Array(categories.prefix(128))]],
                expectedRevision: 7,
                to: stateFile
            ),
            8
        )
    }

    func testAppFallbackKeepsAFiftyDigitIntegerItDoesNotReplace() throws {
        let directory = try temporaryDirectory()
        let stateFile = directory.appendingPathComponent("state.json")
        try Data(#"{"schemaVersion":1,"configRevision":1,"future":\#(Self.fiftyDigits)}"#.utf8)
            .write(to: stateFile)

        XCTAssertEqual(
            save(["isEnabled": true, "customZones": [], "dnsOverrides": []], expectedRevision: 1, to: stateFile),
            2
        )
        XCTAssertTrue(
            try String(contentsOf: stateFile, encoding: .utf8).contains("\"future\" : \(Self.fiftyDigits)")
        )
    }

    // MARK: - Helpers

    private func save(
        _ snapshot: [String: Any],
        expectedRevision: ConfigRevision,
        to stateFile: URL
    ) -> ConfigRevision? {
        RevisionAwareConfigFileStore.save(
            snapshot: snapshot,
            expectedRevision: expectedRevision,
            stateFile: stateFile,
            timestamp: 800_000_000.25
        )
    }

    private func temporaryDirectory() throws -> URL {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("macdns-writer-limits-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: directory) }
        return directory
    }

    private static func paddedState(revision: Int, totalBytes: Int) -> Data {
        let prefix = #"{"schemaVersion":1,"configRevision":\#(revision),"pad":""#
        let suffix = #""}"#
        return Data(
            (prefix + String(repeating: "x", count: totalBytes - prefix.utf8.count - suffix.utf8.count) + suffix).utf8
        )
    }

    private static func category(name: String) -> [String: Any] {
        ["name": name, "identifier": "c", "level": "l", "action": "null", "enabled": true]
    }
}
