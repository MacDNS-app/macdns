// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared
import XCTest

@testable import MacDNS
@testable import MacDNSAgent

/// What Foundation cannot hold must never change the configuration a reader
/// applies. Foundation refuses a whole document for one number beyond `f64`,
/// and it drops a leading U+FEFF from every string it decodes, keys included,
/// even when the text escapes it as `﻿`. Each test reads one file through
/// the Agent's startup read (`StateFileStore.loadRaw`, which
/// `MacDNSAgent.loadFullConfig` calls), the Agent's save preparation, the XPC
/// reply the App decodes and the App's own fallback read.
@MainActor
final class StateDocumentFoundationBoundaryTests: XCTestCase {
    private static let bomOverride =
        #"{"id":"abcdefab-cdef-abcd-efab-000000000002","domain":"host.example","value":"\#u{FEFF}txt","qtype":"TXT","enabled":true}"#

    private func stateFile(_ text: String) throws -> URL {
        let url = try makeHermeticTempDir().appendingPathComponent("state.json")
        try Data(text.utf8).write(to: url)
        return url
    }

    private struct NotValid: Error {}

    private func agentStartupRead(
        _ url: URL, file: StaticString = #filePath, line: UInt = #line
    ) throws -> [String: Any] {
        guard case .valid(let document) = StateFileStore.loadRaw(stateFile: url) else {
            XCTFail("the Agent's startup read did not read the file as valid", file: file, line: line)
            throw NotValid()
        }
        return document
    }

    private func preparedSave(
        _ url: URL, payload: [String: Any], file: StaticString = #filePath, line: UInt = #line
    ) throws -> StateFileStore.PreparedSave {
        let bytes = try XCTUnwrap(ConfigOp.storeDocument(payload))
        let result = StateFileStore.prepareFullConfigSave(stateFile: url, payload: bytes)
        guard case .success(let prepared) = result else {
            XCTFail("save preparation failed: \(result)", file: file, line: line)
            throw NotValid()
        }
        if let transactionID = prepared.transactionID {
            StateFileStore.discardTransaction(transactionID)
        }
        return prepared
    }

    private func xpcRead(_ url: URL) throws -> [String: Any] {
        let response = MacDNSAgent.fullConfigReadResponse(stateFile: url)
        XCTAssertEqual(response.status, .loaded)
        return try XCTUnwrap(response.config)
    }

    private func fallbackRead(
        _ url: URL, file: StaticString = #filePath, line: UInt = #line
    ) throws -> [String: Any] {
        let read = StateFileFallbackRead.read(stateFile: url, dbBasePath: "/macdns-tests/blocklists")
        guard case .valid(let document) = read else {
            XCTFail("the App fallback did not read the file as valid: \(read.outcome)", file: file, line: line)
            throw NotValid()
        }
        return document.config
    }

    private func overrideValue(_ config: [String: Any]?) -> String? {
        (config?["dnsOverrides"] as? [[String: Any]])?.first?["value"] as? String
    }

    /// `getFullConfig`, the legacy selector an older App calls. It serves
    /// the Agent's startup read, normalized. The file is put back after the
    /// Agent's launch bootstrap, as if it changed while the Agent ran.
    private func legacyRead(_ url: URL) throws -> [String: Any]? {
        let bytes = try Data(contentsOf: url)
        let environment = AgentTestEnvironment.isolated(
            stateRoot: url.deletingLastPathComponent(),
            resolverPort: try AgentTestEnvironment.allocateFreeLoopbackPort()
        )
        let agent = MacDNSAgent(environment: environment)
        try bytes.write(to: url)
        var config: [String: Any]?
        let replied = expectation(description: "getFullConfig replied")
        agent.getFullConfig {
            config = $0
            replied.fulfill()
        }
        wait(for: [replied], timeout: 30)
        // The reply holds the Agent weakly.
        withExtendedLifetime(agent) {}
        return config
    }

    private func assertEveryAgentReadRefuses(
        _ url: URL, file: StaticString = #filePath, line: UInt = #line
    ) throws {
        guard case .invalid = StateFileStore.loadRaw(stateFile: url) else {
            return XCTFail("the Agent's startup read accepted the file", file: file, line: line)
        }
        XCTAssertNil(try legacyRead(url), "getFullConfig served the file", file: file, line: line)
        XCTAssertEqual(MacDNSAgent.fullConfigReadResponse(stateFile: url).status, .invalid, file: file, line: line)
    }

    // MARK: - Numbers beyond f64

    /// Gate 8: the App showed this file enabled while the Agent started with
    /// the defaults and refused every save.
    func testAnUnknownNumberBeyondF64LeavesEveryReadValid() throws {
        let text = #"{"configRevision":1,"isEnabled":true,"future":1e310}"#
        let url = try stateFile(text)

        XCTAssertEqual(try xpcRead(url)["isEnabled"] as? Bool, true)
        XCTAssertEqual(try fallbackRead(url)["isEnabled"] as? Bool, true)
        XCTAssertEqual(try agentStartupRead(url)["isEnabled"] as? Bool, true)

        let prepared = try preparedSave(url, payload: ["configRevision": 1, "isEnabled": false])
        XCTAssertEqual(prepared.status, .accepted)
        XCTAssertEqual(prepared.acceptedDocument?["isEnabled"] as? Bool, false)
        XCTAssertEqual(prepared.rollbackDocument?["isEnabled"] as? Bool, true)
        XCTAssertEqual(try String(contentsOf: url, encoding: .utf8), text)
    }

    /// Gate 8: Foundation's view left the setting out, so the Agent served
    /// this file enabled while the XPC read refused it.
    func testASettingBeyondF64IsRefusedByEveryAgentRead() throws {
        let text = #"{"isEnabled":true,"queryHistoryEnabled":1e310}"#
        let url = try stateFile(text)

        try assertEveryAgentReadRefuses(url)
        guard case .invalidConfiguration = StateFileFallbackRead.read(stateFile: url, dbBasePath: "/b") else {
            return XCTFail("the App fallback accepted the file")
        }
        XCTAssertEqual(try String(contentsOf: url, encoding: .utf8), text)
    }

    /// Gate 8: Foundation reads `1.0000000000000001` as the current schema 1.
    func testASchemaVersionFoundationRoundsIsRefusedByEveryAgentRead() throws {
        let text = #"{"schemaVersion":1.0000000000000001,"isEnabled":true}"#
        let url = try stateFile(text)

        try assertEveryAgentReadRefuses(url)
        XCTAssertEqual(try String(contentsOf: url, encoding: .utf8), text)
    }

    /// Gate 8: Foundation reads `2.0000000000000001` as 2. The exact value is
    /// no integer, so the revision is 0 on every read.
    func testARevisionFoundationRoundsIsRevisionZeroOnEveryRead() throws {
        let url = try stateFile(#"{"configRevision":2.0000000000000001,"isEnabled":true}"#)

        let startup = try agentStartupRead(url)
        XCTAssertEqual(startup["configRevision"] as? Int64, 0)
        XCTAssertEqual(startup["isEnabled"] as? Bool, true)
        let legacy = try XCTUnwrap(try legacyRead(url))
        XCTAssertEqual(legacy["configRevision"] as? Int64, 0)
        XCTAssertEqual(MacDNSAgent.fullConfigReadResponse(stateFile: url).extractedRevision, 0)
        XCTAssertEqual(try xpcRead(url)["configRevision"] as? Int64, 0)
    }

    /// Finite numbers Foundation refuses, and some it reads, on each side of
    /// every limit `store_read::foundation_reads` measured.
    private static let finiteNumbers: [String] = {
        let zeros = { (count: Int) in String(repeating: "0", count: count) }
        return [
            "100000000000000000e128", "100000000000000000e127", "100000000000000000e-129",
            "100000000000000000e-128", "1.5e-0000400", "1e+0001", "1e0000", "1e-999",
            "0.\(zeros(17))1e146", "1\(zeros(38))e127", "1\(zeros(39))e127", "1\(zeros(39))e126",
            "1.\(zeros(38))e166", "-123456789012345678901234567890e120", "1\(zeros(120))",
            "0.\(zeros(130))1", "1\(zeros(999))e-900", "12345678901234567e-400",
            "1.7976931348623157e308", "4.9e-324",
        ]
    }()

    /// Gate 8: one exponent above the Gate 5 vector, Foundation refused the
    /// whole document, so the Agent served nothing for an enabled
    /// configuration. Every number is kept on disk, and each read decodes it
    /// as its `Double`.
    func testEveryFiniteNumberLeavesEveryReadDecodable() throws {
        let numbers = Self.finiteNumbers.joined(separator: ",")
        let zone =
            #"{"id":"abcdefab-cdef-abcd-efab-000000000001","domain":"corp.example","forwardIP":"10.0.0.53","enabled":true,"future":[\#(numbers)]}"#
        let text = #"{"configRevision":1,"isEnabled":true,"future":[\#(numbers)],"customZones":[\#(zone)]}"#
        let url = try stateFile(text)

        let startup = try agentStartupRead(url)
        XCTAssertEqual(startup["isEnabled"] as? Bool, true)
        let decoded = try XCTUnwrap(startup["future"] as? [NSNumber])
        XCTAssertEqual(decoded.count, Self.finiteNumbers.count)
        for (lexeme, number) in zip(Self.finiteNumbers, decoded) {
            let refusedAlone = (try? JSONSerialization.jsonObject(with: Data("[\(lexeme)]".utf8))) == nil
            if refusedAlone {
                XCTAssertEqual(number.doubleValue, Double(lexeme), lexeme)
            }
        }
        XCTAssertEqual(try XCTUnwrap(try legacyRead(url))["isEnabled"] as? Bool, true)
        XCTAssertEqual(try xpcRead(url)["isEnabled"] as? Bool, true)
        XCTAssertEqual(try fallbackRead(url)["isEnabled"] as? Bool, true)

        let prepared = try preparedSave(url, payload: ["configRevision": 1, "isEnabled": false])
        XCTAssertEqual(prepared.status, .accepted)
        XCTAssertEqual(prepared.acceptedDocument?["isEnabled"] as? Bool, false)
        XCTAssertEqual(prepared.rollbackDocument?["isEnabled"] as? Bool, true)
        XCTAssertEqual(try String(contentsOf: url, encoding: .utf8), text)
    }

    // MARK: - Leading U+FEFF

    func testALeadingByteOrderMarkInAValueReachesTheAgent() throws {
        let url = try stateFile(#"{"configRevision":1,"dnsOverrides":["# + Self.bomOverride + "]}")

        var persisted = try agentStartupRead(url)
        XCTAssertEqual(overrideValue(persisted), "\u{FEFF}txt")
        persisted["isEnabled"] = false
        let prepared = try preparedSave(url, payload: persisted)
        XCTAssertEqual(prepared.status, .accepted)
        XCTAssertEqual(overrideValue(prepared.acceptedDocument), "\u{FEFF}txt")
        XCTAssertEqual(overrideValue(prepared.rollbackDocument), "\u{FEFF}txt")
    }

    /// Gate 8: `"\u{FEFF}isEnabled"` is an unknown key to the core. Foundation
    /// reads it as `isEnabled`, and the first of two duplicate keys wins.
    func testAKeyStartingWithAByteOrderMarkNeverReplacesTheKnownKey() throws {
        let text = "{\"configRevision\":1,\"\u{FEFF}isEnabled\":true,\"isEnabled\":false}"
        let url = try stateFile(text)

        XCTAssertEqual(try xpcRead(url)["isEnabled"] as? Bool, false)
        XCTAssertEqual(try fallbackRead(url)["isEnabled"] as? Bool, false)
        XCTAssertEqual(try agentStartupRead(url)["isEnabled"] as? Bool, false)
        XCTAssertEqual(try String(contentsOf: url, encoding: .utf8), text)
    }

    func testALoneKeyStartingWithAByteOrderMarkIsNotTheKnownKey() throws {
        let url = try stateFile("{\"configRevision\":1,\"\u{FEFF}isEnabled\":true}")

        XCTAssertEqual(try xpcRead(url)["isEnabled"] as? Bool, false)
        XCTAssertNil(try fallbackRead(url)["isEnabled"])
        XCTAssertNil(try agentStartupRead(url)["isEnabled"])
    }

    func testAnEntryKeyStartingWithAByteOrderMarkNeverReplacesTheKnownKey() throws {
        let entry =
            #"{"id":"abcdefab-cdef-abcd-efab-000000000002","domain":"host.example","\#u{FEFF}value":"other","value":"txt","qtype":"TXT","enabled":true}"#
        let url = try stateFile(#"{"configRevision":1,"dnsOverrides":["# + entry + "]}")

        XCTAssertEqual(overrideValue(try xpcRead(url)), "txt")
        XCTAssertEqual(overrideValue(try fallbackRead(url)), "txt")
        XCTAssertEqual(overrideValue(try agentStartupRead(url)), "txt")
    }
}
