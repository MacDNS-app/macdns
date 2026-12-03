// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared
import XCTest

@testable import MacDNSAgent

/// The revision facade over `dns_config_store_json`: values a Foundation
/// decode hands it read by the decision 6 rules, and a core that cannot run
/// gives no verdict that overwrites a file.
final class ConfigRevisionFacadeTests: XCTestCase {
    private let unavailable = CoreDylib(pathProvider: {
        .failure(.libraryNotFound(path: "/nonexistent", message: "no dylib in this test"))
    })

    override func setUpWithError() throws {
        guard case .success = CoreDylib.shared.ensureLoaded() else {
            throw XCTSkip("debug libmacdns_resolver.dylib not loadable; run 'make test-swift'")
        }
    }

    private func decoded(_ text: String) throws -> [String: Any] {
        try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
    }

    func testRevisionsAreExactIntegersAfterAFoundationDecode() throws {
        XCTAssertEqual(
            ConfigRevisionPolicy.revision(from: try decoded(#"{"configRevision":1e16}"#)),
            10_000_000_000_000_000
        )
        XCTAssertEqual(
            ConfigRevisionPolicy.revision(from: try decoded(#"{"configRevision":92233720368547758e2}"#)),
            9_223_372_036_854_775_800
        )
        XCTAssertEqual(
            ConfigRevisionPolicy.revision(from: try decoded(#"{"configRevision":2.0000000000000004}"#)),
            0
        )
    }

    func testAnUnavailableCoreNeverAcceptsASave() {
        XCTAssertEqual(ConfigRevisionPolicy.revision(from: ["configRevision": 3], dylib: unavailable), .max)
    }
}
