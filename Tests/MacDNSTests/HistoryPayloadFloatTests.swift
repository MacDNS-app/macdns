// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared
import XCTest

@testable import MacDNSAgent

/// `JSONSerialization` writes `30.0` as `30`, so once a payload reaches the
/// configuration core a history integer sent as a floating-point number looks
/// like a valid integer. The XPC boundary refuses it before encoding.
final class HistoryPayloadFloatTests: XCTestCase {
    func testSaveRefusesAHistoryIntegerSentAsAFloat() {
        for key in [
            QueryHistorySettings.retentionDaysKey,
            QueryHistorySettings.popularCountKey,
            QueryHistorySettings.popularDaysKey,
        ] {
            XCTAssertEqual(
                MacDNSAgent.fullConfigAdmissionRejection(for: [key: 30.0]),
                "\(key) has the wrong type",
                key
            )
        }
    }

    func testSaveAdmitsHistoryIntegersAndAnUnrelatedFloat() {
        XCTAssertNil(
            MacDNSAgent.fullConfigAdmissionRejection(for: [
                QueryHistorySettings.retentionDaysKey: 30,
                "timestamp": 786_000_000.25,
            ])
        )
    }

    func testDirectReadRefusesAFloatTheCoreWouldReadAsAnInteger() {
        XCTAssertThrowsError(try QueryHistorySettings(config: [QueryHistorySettings.retentionDaysKey: 30.0])) {
            XCTAssertEqual(
                $0 as? QueryHistorySettings.ValidationError,
                .wrongType(key: QueryHistorySettings.retentionDaysKey)
            )
        }
    }

    /// A value with no JSON spelling is judged by the core in key order: the
    /// first wrong key is reported.
    func testTheFirstWrongKeyIsReported() {
        XCTAssertThrowsError(
            try QueryHistorySettings(config: [
                QueryHistorySettings.enabledKey: "yes",
                QueryHistorySettings.retentionDaysKey: 30.0,
            ])
        ) {
            XCTAssertEqual($0 as? QueryHistorySettings.ValidationError, .wrongType(key: QueryHistorySettings.enabledKey))
        }
    }
}
