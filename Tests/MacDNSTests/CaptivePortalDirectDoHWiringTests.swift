// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import XCTest

/// Swift-side guard verifying `Sources/MacDNSAgent` never invokes the direct
/// DoH probe directly (it stays inside the Rust captive detector). Rust-side
/// direct-DoH probe invariants live in `macdns-resolver/src/{query,agent_ffi}.rs`.
final class CaptivePortalDirectDoHWiringTests: XCTestCase {
    func testSwiftAgentNeverCallsDirectProbeDirectly() throws {
        let swiftDirectory = repositoryRoot.appendingPathComponent("Sources/MacDNSAgent")
        let swiftEnumerator = try XCTUnwrap(
            FileManager.default.enumerator(
                at: swiftDirectory,
                includingPropertiesForKeys: nil
            )
        )
        var swiftCallers: [String] = []
        for case let file as URL in swiftEnumerator where file.pathExtension == "swift" {
            let contents = try String(contentsOf: file, encoding: .utf8)
            if contents.contains("probeRecursiveResolution()") {
                swiftCallers.append(file.lastPathComponent)
            }
        }

        XCTAssertEqual(swiftCallers.sorted(), [])
    }

    private var repositoryRoot: URL {
        var url = URL(fileURLWithPath: #filePath)
        for _ in 0..<3 {
            url.deleteLastPathComponent()
        }
        return url
    }
}
