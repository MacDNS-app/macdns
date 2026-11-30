// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared
import XCTest

@testable import MacDNS
@testable import MacDNSAgent

/// A history integer written `30.0` in `state.json` is the value 30. Only a
/// payload sent over XPC is refused for a floating-point number
/// (`HistoryPayloadFloatTests`), so a file holding one never blocks a save that
/// changes another key.
final class PersistedHistoryNumberTests: XCTestCase {
    private static let persisted =
        #"{"schemaVersion":1,"configRevision":0,"isEnabled":true,"queryHistoryRetentionDays":30.0}"#

    func testAgentSaveOfAnotherKeyIsAccepted() throws {
        let stateFile = try temporaryStateFile()
        let prepared = StateFileStore.prepareFullConfigSave(
            stateFile: stateFile,
            payload: Data(#"{"configRevision":0,"isEnabled":false}"#.utf8)
        )
        guard case .success(let save) = prepared else {
            return XCTFail("prepare_full_config_save did not answer: \(prepared)")
        }
        if let transactionID = save.transactionID {
            StateFileStore.discardTransaction(transactionID)
        }
        XCTAssertEqual(save.status, .accepted)
        XCTAssertEqual(save.acceptedDocument?["isEnabled"] as? Bool, false)
    }

    func testFallbackSaveOfAnotherKeyIsWrittenAndKeepsTheNumber() throws {
        let stateFile = try temporaryStateFile()
        let revision = RevisionAwareConfigFileStore.save(
            snapshot: ["isEnabled": false],
            expectedRevision: 0,
            stateFile: stateFile,
            timestamp: 123
        )
        XCTAssertEqual(revision, 1)
        let text = try String(contentsOf: stateFile, encoding: .utf8)
        XCTAssertTrue(text.contains("30.0"), text)
        let written = try XCTUnwrap(StateDocumentDecoder.object(from: Data(text.utf8)))
        XCTAssertEqual(written["isEnabled"] as? Bool, false)
    }

    private func temporaryStateFile() throws -> URL {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        addTeardownBlock {
            try? FileManager.default.removeItem(at: directory)
        }
        let stateFile = directory.appendingPathComponent("state.json")
        try Data(Self.persisted.utf8).write(to: stateFile)
        return stateFile
    }
}
