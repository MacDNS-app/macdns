// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared
import XCTest

@testable import MacDNS

/// A configuration core that cannot run gives no verdict on the DNS policy, so
/// the App's own read of `state.json` handles a valid file as one it cannot
/// read: the file stays where it is with its bytes. Repairing the bundle must
/// find the user's configuration intact. The Agent calls the configuration
/// core in-process, so its reads are tested in `macdns-agent`.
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
}
