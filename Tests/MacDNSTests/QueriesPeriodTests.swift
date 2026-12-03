// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Shared
import XCTest

@testable import MacDNS

/// Clicking a bar of the Lookups Over Time chart zooms into it, one level at a time.
final class QueriesPeriodTests: XCTestCase {
    /// 2025-11-07 12:17:05 UTC.
    private let now = 1_762_517_825
    /// 2025-11-07 00:00 UTC.
    private let today = 1_762_473_600
    private let day = 86_400

    func testADayOf7DOr30DZoomsIntoThatDay() {
        for range in [QueryHistoryRange.week, .month] {
            XCTAssertEqual(
                QueriesPeriod(range: range).zoom(into: today - 3 * day, now: now),
                QueryHistoryZoom(span: .day, start: today - 3 * day))
        }
    }

    func testTheRequestAndTheBucketsFollowTheZoom() {
        let unzoomed = QueriesPeriod(range: .month)
        XCTAssertEqual(unzoomed.request, .last(.month))
        XCTAssertEqual(unzoomed.bucketRange, .month)

        let zoomedDay = QueryHistoryZoom(span: .day, start: today)
        XCTAssertEqual(QueriesPeriod(range: .month, zoom: zoomedDay).request, .zoomed(zoomedDay))
        XCTAssertEqual(QueriesPeriod(range: .month, zoom: zoomedDay).bucketRange, .day)

        let zoomedHour = QueryHistoryZoom(span: .hour, start: today)
        XCTAssertEqual(QueriesPeriod(range: .day, zoom: zoomedHour).bucketRange, .hour)
    }

    func testTextsNameTheLastRangeOrTheZoomedBucket() {
        XCTAssertEqual(QueriesPeriod(range: .day).phrase, "in the last 24 hours")
        XCTAssertEqual(QueriesPeriod(range: .day, zoom: QueryHistoryZoom(span: .day, start: today)).phrase, "on this day")
        XCTAssertEqual(
            QueriesPeriod(range: .day, zoom: QueryHistoryZoom(span: .hour, start: today)).phrase, "in this hour")
    }
}
