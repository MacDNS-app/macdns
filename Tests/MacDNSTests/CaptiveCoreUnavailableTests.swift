// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared
import XCTest

/// Contract of the `compatibility_mode_from_flags` binding behind
/// `CaptivePortalCompatibilityMode.from`. The mapping rule itself is tested in
/// `macdns-captive`.
final class CaptiveCoreUnavailableTests: XCTestCase {
    private let unavailable = CoreDylib(pathProvider: {
        .failure(.libraryNotFound(path: "/nonexistent", message: "no dylib in this test"))
    })

    private let flagCombinations: [(fullBypassActive: Bool, forwarding: Bool, mode: CaptivePortalCompatibilityMode)] = [
        (true, true, .approvedFullBypass),
        (true, false, .approvedFullBypass),
        (false, true, .scopedForwarding),
        (false, false, .none),
    ]

    /// Presentation fails closed: active bypass or forwarding never shows as normal.
    func testModeFromFlagsKeepsBypassAndForwardingVisibleWhenCoreUnavailable() {
        for flags in flagCombinations {
            XCTAssertEqual(
                CaptivePortalCompatibilityMode.from(
                    fullBypassActive: flags.fullBypassActive,
                    forwarding: flags.forwarding,
                    dylib: unavailable
                ),
                flags.mode,
                "fullBypassActive=\(flags.fullBypassActive) forwarding=\(flags.forwarding)"
            )
        }
    }

    func testModeFromFlagsDecodesEveryModeTheCoreAnswers() throws {
        guard case .success = CoreDylib.shared.ensureLoaded() else {
            throw XCTSkip("libmacdns_resolver.dylib is not available")
        }
        for flags in flagCombinations {
            XCTAssertEqual(
                CaptivePortalCompatibilityMode.from(
                    fullBypassActive: flags.fullBypassActive,
                    forwarding: flags.forwarding
                ),
                flags.mode,
                "fullBypassActive=\(flags.fullBypassActive) forwarding=\(flags.forwarding)"
            )
        }
    }
}
