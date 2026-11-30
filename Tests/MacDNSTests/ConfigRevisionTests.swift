// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Shared
import XCTest

@testable import MacDNSAgent

final class ConfigRevisionTests: XCTestCase {
    func testMissingAndInvalidRevisionNormalizeToZero() {
        XCTAssertEqual(ConfigRevisionPolicy.revision(from: [:]), 0)
        XCTAssertEqual(
            ConfigRevisionPolicy.revision(from: ["configRevision": -1]),
            0
        )
        XCTAssertEqual(
            ConfigRevisionPolicy.revision(from: ["configRevision": "bad"]),
            0
        )
        XCTAssertEqual(
            ConfigRevisionPolicy.revision(from: ["configRevision": true]),
            0
        )
        XCTAssertEqual(
            ConfigRevisionPolicy.revision(from: ["configRevision": 1.5]),
            0
        )
        XCTAssertEqual(
            ConfigRevisionPolicy.revision(from: [
                "configRevision": UInt64(Int64.max) + 1
            ]),
            0
        )
        XCTAssertEqual(
            ConfigRevisionPolicy.revision(from: [
                "configRevision": UInt64.max
            ]),
            0
        )
    }

    func testJSONRevisionAboveInt64MaximumNormalizesToZero() throws {
        let data = Data(
            #"{"configRevision":9223372036854775808}"#.utf8
        )
        let config = try XCTUnwrap(
            JSONSerialization.jsonObject(with: data) as? [String: Any]
        )

        XCTAssertEqual(ConfigRevisionPolicy.revision(from: config), 0)
    }

    func testCanonicalPayloadIgnoresTimestampAndRevision() throws {
        let left: [String: Any] = [
            "isEnabled": true,
            "timestamp": 1.0,
            "configRevision": 3,
        ]
        let right: [String: Any] = [
            "configRevision": 8,
            "timestamp": 9.0,
            "isEnabled": true,
        ]

        XCTAssertEqual(
            try ConfigRevisionPolicy.canonicalPayload(left),
            try ConfigRevisionPolicy.canonicalPayload(right)
        )
    }

    /// The core classifies saves now (`prepare_full_config_save`). A file at
    /// the last revision can never accept another save.
    func testMaximumCurrentRevisionDoesNotOverflow() throws {
        let prepared = try PreparedSaveProbe.prepare(
            incoming: ["configRevision": ConfigRevision.max, "isEnabled": true],
            persisted: ["configRevision": ConfigRevision.max, "isEnabled": false]
        )

        XCTAssertNotEqual(prepared.status, .accepted)
        XCTAssertNil(prepared.transactionID)
    }
}
