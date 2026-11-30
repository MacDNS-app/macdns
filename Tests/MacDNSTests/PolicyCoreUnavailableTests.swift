// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared
import XCTest

@testable import MacDNS
@testable import MacDNSAgent

/// A configuration core that cannot run gives no verdict on the DNS policy, so
/// every reader of `state.json` handles a valid file as one it cannot read: the
/// file stays where it is with its bytes, nothing is quarantined and no
/// defaults replace it. Repairing the bundle must find the user's
/// configuration intact.
final class PolicyCoreUnavailableTests: XCTestCase {
    private let unavailable = CoreDylib(pathProvider: {
        .failure(.libraryNotFound(path: "/nonexistent", message: "no dylib in this test"))
    })

    /// Enabled, at revision 42, with a zone and an override the core accepts.
    private static let state: [String: Any] = [
        "schemaVersion": 1,
        "configRevision": 42,
        "isEnabled": true,
        "customZones": [
            [
                "id": "abcdefab-cdef-abcd-efab-000000000001",
                "domain": "corp.example",
                "forwardIP": "10.0.0.53",
                "enabled": true,
            ]
        ],
        "dnsOverrides": [
            [
                "id": "abcdefab-cdef-abcd-efab-000000000002",
                "domain": "host.example",
                "value": "10.0.0.10",
                "qtype": "A",
                "enabled": true,
            ]
        ],
    ]

    private var root: URL!

    override func setUpWithError() throws {
        root = FileManager.default.temporaryDirectory
            .appendingPathComponent("PolicyCoreUnavailableTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: root)
    }

    func testTheStateIsValidWhenTheCoreRuns() {
        XCTAssertEqual(
            PersistedStateRecoveryPolicy.decision(for: .valid(Self.state)),
            .useExisting
        )
    }

    func testRecoveryRefusesInsteadOfQuarantining() {
        guard
            case .refuseUnreadable(let reason) = PersistedStateRecoveryPolicy.decision(
                for: .valid(Self.state),
                dylib: unavailable
            )
        else {
            return XCTFail("a policy the core could not judge must not be quarantined")
        }
        XCTAssertTrue(reason.contains("configuration core unavailable"), reason)
    }

    func testAgentBootstrapLeavesStateAndProjectionUntouched() throws {
        let stateFile = root.appendingPathComponent("state.json")
        let projection = root.appendingPathComponent("blocklist_settings.json")
        let stateBytes = try JSONSerialization.data(withJSONObject: Self.state, options: [.sortedKeys])
        let projectionBytes = Data(#"{"categories":[]}"#.utf8)
        try stateBytes.write(to: stateFile)
        try projectionBytes.write(to: projection)
        let namesBefore = try directoryNames()

        var wroteDefaults = false
        try MacDNSAgent.recoverStateFile(stateFile, dylib: unavailable) { wroteDefaults = true }

        XCTAssertFalse(wroteDefaults)
        XCTAssertEqual(try Data(contentsOf: stateFile), stateBytes)
        XCTAssertEqual(try Data(contentsOf: projection), projectionBytes)
        XCTAssertEqual(try directoryNames(), namesBefore)
        XCTAssertFalse(try directoryNames().contains { $0.contains("quarantine") })
    }

    /// The App waits and retries an I/O failure. `.invalid` would show a
    /// configuration error for a file that may be valid.
    func testAgentReadServesAnIOFailure() throws {
        XCTAssertEqual(
            MacDNSAgent.fullConfigReadResponse(for: .valid(Self.state), dylib: unavailable).status,
            .ioFailure
        )
        let stateFile = try writeState()
        XCTAssertEqual(MacDNSAgent.fullConfigReadResponse(stateFile: stateFile, dylib: unavailable).status, .ioFailure)
        XCTAssertEqual(MacDNSAgent.fullConfigReadResponse(stateFile: stateFile).status, .loaded)
    }

    func testAgentLoadAndSaveSeeAnInternalFaultNotAnInvalidDocument() {
        XCTAssertEqual(
            FullConfigNormalizationPolicy.normalization(Self.state, dylib: unavailable).failure?.isUnavailable,
            true
        )
        XCTAssertEqual(MacDNSAgent.fullConfigAdmissionFailure(for: Self.state, dylib: unavailable)?.isUnavailable, true)
        XCTAssertNil(MacDNSAgent.fullConfigAdmissionFailure(for: Self.state))
    }

    func testAppFallbackReadIsAnIOFailure() throws {
        let stateFile = try writeState()
        let stateBytes = try Data(contentsOf: stateFile)
        guard
            case .ioFailure = StateFileFallbackRead.read(stateFile: stateFile, dbBasePath: "/db", dylib: unavailable)
        else {
            return XCTFail("the App fallback must not report a policy it could not judge as invalid")
        }
        guard case .valid = StateFileFallbackRead.read(stateFile: stateFile, dbBasePath: "/db") else {
            return XCTFail("the state is valid when the core runs")
        }
        XCTAssertEqual(try Data(contentsOf: stateFile), stateBytes)
    }

    private func writeState() throws -> URL {
        let stateFile = root.appendingPathComponent("state.json")
        try JSONSerialization.data(withJSONObject: Self.state, options: [.sortedKeys]).write(to: stateFile)
        return stateFile
    }

    /// Every name but the lock file `StateFileLock` creates.
    private func directoryNames() throws -> Set<String> {
        Set(try FileManager.default.contentsOfDirectory(atPath: root.path)).subtracting(["state.json.lock"])
    }
}

extension Result {
    fileprivate var failure: Failure? {
        guard case .failure(let error) = self else { return nil }
        return error
    }
}

extension DNSPolicyStructuralFailure {
    fileprivate var isUnavailable: Bool {
        if case .unavailable = self { return true }
        return false
    }
}
