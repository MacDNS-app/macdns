// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared
import XCTest

@testable import MacDNSAgent

final class ConfigSchemaPolicyTests: XCTestCase {
    func testDocumentWithoutVersionIsCurrent() {
        XCTAssertEqual(
            ConfigSchemaPolicy.compatibility(of: ["isEnabled": true]),
            .current
        )
    }

    func testCurrentVersionIsAcceptedAsIs() {
        XCTAssertEqual(
            ConfigSchemaPolicy.compatibility(of: [
                "schemaVersion": ConfigSchemaPolicy.currentVersion
            ]),
            .current
        )
    }

    func testNewerSchemaIsReportedAsIncompatibleWithItsVersion() {
        XCTAssertEqual(
            ConfigSchemaPolicy.compatibility(of: [
                "schemaVersion": ConfigSchemaPolicy.currentVersion + 3
            ]),
            .incompatible(version: ConfigSchemaPolicy.currentVersion + 3)
        )
    }

    func testNonIntegerSchemaVersionIsMalformed() {
        for rawValue in ["1", 1.5, true, -1] as [Any] {
            XCTAssertEqual(
                ConfigSchemaPolicy.compatibility(of: ["schemaVersion": rawValue]),
                .malformed,
                "\(rawValue) should not parse as a schema version"
            )
        }
    }

    /// No build ever wrote a version below the current one.
    func testVersionBelowCurrentIsMalformed() {
        XCTAssertEqual(
            ConfigSchemaPolicy.compatibility(of: [
                "schemaVersion": ConfigSchemaPolicy.currentVersion - 1
            ]),
            .malformed
        )
    }
}

/// What the Agent's launch does with `state.json`: the core's
/// `bootstrap_state`, run on a file in a temporary directory.
final class PersistedStateRecoveryPolicyTests: XCTestCase {
    func testMissingStateCreatesDefaults() throws {
        XCTAssertEqual(try bootstrap(nil), .createDefaults)
    }

    func testUnreadableStateIsLeftUntouched() throws {
        let directory = try temporaryDirectory()
        let stateFile = directory.appendingPathComponent("state.json")
        try FileManager.default.createDirectory(at: stateFile, withIntermediateDirectories: false)

        let decision = try PersistedStateRecoveryPolicy.bootstrap(stateFile: stateFile, timestamp: 0).get()

        guard case .refuseUnreadable = decision else {
            return XCTFail("expected refuseUnreadable, got \(decision)")
        }
        var isDirectory: ObjCBool = false
        XCTAssertTrue(FileManager.default.fileExists(atPath: stateFile.path, isDirectory: &isDirectory))
        XCTAssertTrue(isDirectory.boolValue)
    }

    func testSyntacticallyBrokenStateIsQuarantinedAndReplaced() throws {
        XCTAssertEqual(try quarantineName(after: bootstrap(#"{"isEnabled": tr"#)), "state.json.quarantine-0")
    }

    func testStructurallyInvalidStateIsQuarantinedUnderItsOwnRevision() throws {
        let decision = try bootstrap(#"{"configRevision": 7, "dnsOverrides": ["not-a-dictionary"]}"#)

        XCTAssertEqual(try quarantineName(after: decision), "state.json.quarantine-7")
    }

    func testQuarantineNamesNeverOverwriteAnEarlierQuarantine() throws {
        let decision = try bootstrap(
            #"{"isEnabled": tr"#,
            existingNames: ["state.json.quarantine-0", "state.json.quarantine-0-2"]
        )

        XCTAssertEqual(try quarantineName(after: decision), "state.json.quarantine-0-3")
    }

    func testNewerSchemaIsPreservedInsteadOfQuarantined() throws {
        let newer = ConfigSchemaPolicy.currentVersion + 1
        XCTAssertEqual(
            try bootstrap(#"{"schemaVersion": \#(newer), "dnsOverrides": ["not-a-dictionary"]}"#),
            .refuseIncompatible(version: newer)
        )
    }

    func testValidStateIsKeptWithOrWithoutTheVersion() throws {
        XCTAssertEqual(
            try bootstrap(#"{"schemaVersion": \#(ConfigSchemaPolicy.currentVersion), "isEnabled": true}"#),
            .useExisting
        )
        XCTAssertEqual(try bootstrap(#"{"isEnabled": true}"#), .useExisting)
    }

    func testVersionBelowCurrentIsQuarantined() throws {
        let decision = try bootstrap(
            #"{"configRevision": 3, "schemaVersion": \#(ConfigSchemaPolicy.currentVersion - 1)}"#
        )

        XCTAssertEqual(try quarantineName(after: decision), "state.json.quarantine-3")
    }

    /// Runs the launch bootstrap on a `state.json` holding `contents`, or on
    /// none, beside empty files named `existingNames`.
    private func bootstrap(
        _ contents: String?,
        existingNames: [String] = []
    ) throws -> PersistedStateRecovery {
        let directory = try temporaryDirectory()
        let stateFile = directory.appendingPathComponent("state.json")
        if let contents {
            try Data(contents.utf8).write(to: stateFile)
        }
        for name in existingNames {
            try Data().write(to: directory.appendingPathComponent(name))
        }
        return try PersistedStateRecoveryPolicy.bootstrap(stateFile: stateFile, timestamp: 0).get()
    }

    private func quarantineName(after decision: PersistedStateRecovery) throws -> String {
        guard case .quarantineThenCreateDefaults(let quarantineName, _) = decision else {
            throw NSError(
                domain: "PersistedStateRecoveryPolicyTests", code: 1,
                userInfo: [NSLocalizedDescriptionKey: "expected quarantine, got \(decision)"])
        }
        return quarantineName
    }

    private func temporaryDirectory() throws -> URL {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("macdns-recovery-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: directory) }
        return directory
    }
}
