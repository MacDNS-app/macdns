// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared
import XCTest

@testable import MacDNSAgent

/// The Agent's policy replay hands the resolver the document
/// `policy_build_runtime_snapshot` built, byte for byte. The conversion from
/// `dnsOverrides`/`customZones` lives only in the configuration core.
final class AgentPolicyReplayTests: XCTestCase {
    private let candidate: [String: Any] = [
        "customZones": [
            [
                "id": "abcdefab-cdef-abcd-efab-000000000001", "domain": "Corp.Example.",
                "forwardIP": "10.0.0.53", "enabled": true,
            ],
            [
                "id": "abcdefab-cdef-abcd-efab-000000000002", "domain": "off.example",
                "forwardIP": "10.0.0.53", "enabled": false,
            ],
        ],
        "dnsOverrides": [
            [
                "id": "abcdefab-cdef-abcd-efab-000000000003", "domain": "host.example", "qtype": "TXT",
                "value": "v=spf1 ip4:192.0.2.0/24 -all", "enabled": true, "comment": "from a newer build",
            ]
        ],
        "isEnabled": true,
    ]

    /// The core writes `/` unescaped and keys in its own order. A conversion in
    /// Swift through `JSONSerialization` escapes `/` as `\/` and orders keys
    /// differently, so it cannot produce these bytes.
    func testReplayPublishesTheDocumentTheCoreBuilt() throws {
        var published: [Data] = []
        XCTAssertTrue(
            MacDNSAgent.replayPolicy(candidate) {
                published.append($0)
                return .applied
            }
        )
        XCTAssertEqual(published.count, 1)
        XCTAssertEqual(
            published.first.map { String(decoding: $0, as: UTF8.self) },
            #"{"overrides":[{"domain":"host.example","qtype":"TXT","value":"v=spf1 ip4:192.0.2.0/24 -all"}],"#
                + #""forwardZones":[{"domain":"Corp.Example.","forwardIP":"10.0.0.53"}]}"#
        )
    }

    func testStructuralRejectionPublishesNothing() {
        var malformed = candidate
        malformed["customZones"] = [
            [
                "id": "abcdefab-cdef-abcd-efab-000000000001", "domain": "corp.example",
                "forwardIP": "10.0.0.53", "enabled": 1,
            ]
        ]
        var published = 0
        XCTAssertFalse(
            MacDNSAgent.replayPolicy(malformed) { _ in
                published += 1
                return .applied
            }
        )
        XCTAssertEqual(published, 0)
    }

    func testResolverRejectionFailsTheReplay() {
        XCTAssertFalse(MacDNSAgent.replayPolicy(candidate) { _ in .rejected("override host.example TXT: no") })
    }
}
