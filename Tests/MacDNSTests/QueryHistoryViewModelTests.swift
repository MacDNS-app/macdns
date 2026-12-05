// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import XCTest

@testable import MacDNS
@testable import Shared

/// The App side of lookup history: how a history answer becomes what a page
/// shows, automatic refresh intervals, and how Clear History reports. History
/// setting parse/clamp rules live in `macdns-config` (`ConfigBindingsTests`).
final class QueryHistoryViewModelTests: XCTestCase {
    // MARK: - Loading

    func testOkAnswerIsLoaded() {
        let status = QueryHistoryStatus(enabled: true, sizeBytes: 10, droppedEvents: 0, retentionDays: 30)

        XCTAssertEqual(QueryHistoryLoad(.success(.ok(status))), .loaded(status))
    }

    func testDisabledAndUnavailableAnswersKeepTheirMeaning() {
        XCTAssertEqual(
            QueryHistoryLoad<QueryHistoryStatus>(.success(.disabled)),
            .disabled
        )
        XCTAssertEqual(
            QueryHistoryLoad<QueryHistoryStatus>(.success(.unavailable(reason: "disk full"))),
            .unavailable(reason: "disk full")
        )
    }

    func testCallerErrorAndTransportFailureAreAGenericFailure() {
        XCTAssertEqual(
            QueryHistoryLoad<QueryHistoryStatus>(.success(.error(reason: "unknown kind"))),
            .failed
        )
        XCTAssertEqual(QueryHistoryLoad<QueryHistoryStatus>(.failure(.timeout)), .failed)
        XCTAssertEqual(QueryHistoryLoad<QueryHistoryStatus>(.failure(.agentNotResponding)), .failed)
    }

    // MARK: - Paging

    func testNewerLookupsArePrependedToTheLoadedLog() {
        let loaded = entries(ids: [8, 7, 6, 5, 4])

        let merged = QueriesPaging.mergingNewestLog(entries(ids: [10, 9, 8, 7]), into: loaded)

        XCTAssertEqual(merged?.map(\.id), [10, 9, 8, 7, 6, 5, 4])
    }

    func testOlderLookupsOfAZoomedPeriodStayInThatPeriod() {
        let zoom = QueryHistoryZoom(span: .hour, start: 1_762_506_000)
        let filter = QueriesLogFilter(result: .all, query: "", zoom: zoom)

        XCTAssertEqual(
            QueriesPaging.olderLogRequest(beforeId: 42, pageSize: 200, loadedWith: filter, current: filter),
            QueryHistoryRequest(.log(result: .all, query: "", limit: 200, beforeId: 42, zoom: zoom)))
    }

    // MARK: - Automatic refresh

    func testRefreshIntervalChoicesRunFromOneToSixtySeconds() {
        XCTAssertEqual(QueriesAutoRefresh.intervalChoices, [1, 2, 5, 10, 30, 60])
    }

    func testDefaultRefreshIntervalIsFiveSeconds() {
        XCTAssertEqual(QueriesAutoRefresh.defaultInterval, 5)
        XCTAssertTrue(QueriesAutoRefresh.intervalChoices.contains(QueriesAutoRefresh.defaultInterval))
    }

    func testLogRequestCarriesTheFilters() {
        let filter = QueriesLogFilter(result: .blocked, query: "ads")

        XCTAssertEqual(
            filter.request(limit: 200, beforeId: 42),
            QueryHistoryRequest(.log(result: .blocked, query: "ads", limit: 200, beforeId: 42)))
        XCTAssertEqual(
            filter.request(limit: QueryHistoryRequest.maxLimit),
            QueryHistoryRequest(
                .log(result: .blocked, query: "ads", limit: QueryHistoryRequest.maxLimit, beforeId: nil)))
    }

    // MARK: - Clear History

    func testSuccessfulClearReportsNoFailureAndAsksPagesToReload() {
        var state = QueryHistoryClearState()

        XCTAssertTrue(state.begin())
        XCTAssertTrue(state.isClearing)
        state.finish(.success(true))

        XCTAssertFalse(state.isClearing)
        XCTAssertNil(state.failureMessage)
        XCTAssertEqual(state.finishedCount, 1)
    }

    func testRefusedClearIsReported() {
        var state = QueryHistoryClearState()

        _ = state.begin()
        state.finish(.success(false))

        XCTAssertFalse(state.isClearing)
        XCTAssertNotNil(state.failureMessage)
        XCTAssertEqual(state.finishedCount, 1, "pages reload so they show what is really left")
    }

    func testUnansweredClearIsReported() {
        var state = QueryHistoryClearState()

        _ = state.begin()
        state.finish(.failure(.timeout))

        XCTAssertFalse(state.isClearing)
        XCTAssertNotNil(state.failureMessage)
    }

    func testSecondClearWhileOneRunsIsRefused() {
        var state = QueryHistoryClearState()

        XCTAssertTrue(state.begin())
        XCTAssertFalse(state.begin())
    }

    func testNewClearDropsThePreviousFailure() {
        var state = QueryHistoryClearState()
        _ = state.begin()
        state.finish(.success(false))

        XCTAssertTrue(state.begin())

        XCTAssertNil(state.failureMessage)
    }

    func testDismissingTheFailureKeepsTheCount() {
        var state = QueryHistoryClearState()
        _ = state.begin()
        state.finish(.failure(.agentNotResponding))

        state.dismissFailure()

        XCTAssertNil(state.failureMessage)
        XCTAssertEqual(state.finishedCount, 1)
    }

    private func entries(ids: [Int]) -> [QueryHistoryLog.Entry] {
        ids.map {
            QueryHistoryLog.Entry(
                id: $0, ts: 1_762_500_000 + $0, name: "host\($0).example", qtype: 1, rcode: 0, route: "cache",
                provider: "", latencyMs: 0.2, blockRule: "", blockCategory: "")
        }
    }
}
