// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared
import XCTest

/// The Swift side of the four lookup-history keys in `state.json`: the keys a
/// save writes and the text the Agent logs for a key of the wrong type. The
/// defaults, the allowed choices and the rejections are `macdns-config` rules,
/// tested in `rust-resolver/crates/macdns-config/tests/history_settings.rs`.
final class QueryHistorySettingsTests: XCTestCase {
    func testWrongTypeIsWordedAsTheCoreWordsIt() {
        XCTAssertEqual(
            QueryHistorySettings.ValidationError.wrongType(key: "popularPrefetchCount").errorDescription,
            "popularPrefetchCount has the wrong type"
        )
    }

    func testStateDictionaryUsesTheStateJSONKeys() {
        let settings = QueryHistorySettings(enabled: false, retentionDays: 90, popularCount: 1000, popularDays: 30)

        XCTAssertEqual(
            settings.stateDictionary as NSDictionary,
            [
                "queryHistoryEnabled": false,
                "queryHistoryRetentionDays": 90,
                "popularPrefetchCount": 1000,
                "popularPrefetchDays": 30,
            ] as NSDictionary
        )
    }
}
