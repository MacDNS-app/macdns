// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared

extension QueryHistorySettings {
    /// The settings a loaded configuration holds, for display. A missing key,
    /// or one of the wrong type, shows its default. A stored value is shown as
    /// it is: `macdns-config` validates the keys and the Agent rejects an
    /// invalid save, so nothing here adjusts it.
    static func persisted(in config: [String: Any], dylib: CoreDylib = .shared) -> QueryHistorySettings {
        let op = "history_settings_parse"
        var subset: [String: Any] = [:]
        for key in [enabledKey, retentionDaysKey, popularCountKey, popularDaysKey] {
            if let value = config[key] {
                subset[key] = value
            }
        }
        guard JSONSerialization.isValidJSONObject(subset),
            let doc1 = try? JSONSerialization.data(withJSONObject: subset),
            case .success(let data) = ConfigOp.run(["op": op], doc1: doc1, dylib: dylib),
            case .success(let enabled) = ConfigOp.boolean(data, "enabled", op: op),
            case .success(let retentionDays) = ConfigOp.integer(data, "retention_days", op: op),
            case .success(let popularCount) = ConfigOp.integer(data, "popular_count", op: op),
            case .success(let popularDays) = ConfigOp.integer(data, "popular_days", op: op)
        else {
            return .default
        }
        return QueryHistorySettings(
            enabled: enabled,
            retentionDays: retentionDays,
            popularCount: popularCount,
            popularDays: popularDays
        )
    }

    /// The look-back can never be longer than the retention.
    var popularDayChoicesWithinRetention: [Int] {
        popularDayChoicesWithinRetention(dylib: .shared)
    }

    func popularDayChoicesWithinRetention(dylib: CoreDylib) -> [Int] {
        setRetentionResult(newRetentionDays: retentionDays, dylib: dylib)?.popularDayChoices ?? []
    }

    /// A shorter retention also shortens a look-back that no longer fits, to the
    /// longest one that does, so both change in one save and the pair stays valid.
    func withRetentionDays(_ days: Int, dylib: CoreDylib = .shared) -> QueryHistorySettings {
        setRetentionResult(newRetentionDays: days, dylib: dylib)?.settings ?? self
    }

    private func setRetentionResult(
        newRetentionDays: Int,
        dylib: CoreDylib
    ) -> (settings: QueryHistorySettings, popularDayChoices: [Int])? {
        let op = "history_settings_set_retention"
        let meta: [String: Any] = [
            "op": op,
            "enabled": enabled,
            "retention_days": retentionDays,
            "popular_count": popularCount,
            "popular_days": popularDays,
            "new_retention_days": newRetentionDays,
        ]
        guard case .success(let data) = ConfigOp.run(meta, dylib: dylib),
            case .success(let enabled) = ConfigOp.boolean(data, "enabled", op: op),
            case .success(let retentionDays) = ConfigOp.integer(data, "retention_days", op: op),
            case .success(let popularCount) = ConfigOp.integer(data, "popular_count", op: op),
            case .success(let popularDays) = ConfigOp.integer(data, "popular_days", op: op),
            case .success(let choices) = ConfigOp.integers(data, "popular_day_choices", op: op)
        else {
            return nil
        }
        return (
            QueryHistorySettings(
                enabled: enabled,
                retentionDays: retentionDays,
                popularCount: popularCount,
                popularDays: popularDays
            ),
            choices
        )
    }
}

/// What a page shows for one history request.
enum QueryHistoryLoad<Payload: Equatable>: Equatable {
    case loaded(Payload)
    /// History is off in Advanced.
    case disabled
    /// The store cannot be read. The reason comes from the resolver.
    case unavailable(reason: String)
    /// The agent did not answer, or rejected the request. A rejection is a bug
    /// in the App, so the page shows a generic failure and the log has the reason.
    case failed

    init(_ result: Result<QueryHistoryResponse<Payload>, XPCError>) where Payload: Decodable {
        let logger = AppLogger.shared.viewModel
        switch result {
        case .success(.ok(let payload)):
            self = .loaded(payload)
        case .success(.disabled):
            self = .disabled
        case .success(.unavailable(let reason)):
            self = .unavailable(reason: reason)
        case .success(.error(let reason)):
            logger.error("Lookup history rejected the request: \(reason, privacy: .public)")
            self = .failed
        case .failure(let error):
            logger.error("Lookup history request failed: \(error.localizedDescription, privacy: .public)")
            self = .failed
        }
    }

    var payload: Payload? {
        if case .loaded(let payload) = self { return payload }
        return nil
    }

    func map<Other: Equatable>(_ transform: (Payload) -> Other) -> QueryHistoryLoad<Other> {
        switch self {
        case .loaded(let payload): return .loaded(transform(payload))
        case .disabled: return .disabled
        case .unavailable(let reason): return .unavailable(reason: reason)
        case .failed: return .failed
        }
    }
}

/// How the Queries page asks for more rows. The core decides
/// (`history_*` ops of `dns_agent_eval_json`). When it cannot answer, the page
/// offers no more rows and keeps what it loaded.
enum QueriesPaging {
    /// The Top Hosts limit after Show More, or `nil` when every host is shown
    /// or the limit is already the most the resolver accepts.
    static func nextHostLimit(shown: Int, totalHosts: Int) -> Int? {
        let op = "history_next_host_limit"
        return try? AgentOp.run(["op": op, "shown": shown, "total_hosts": totalHosts])
            .flatMap { ConfigOp.nullableInteger($0, "limit", op: op) }.get()
    }

    /// The loaded log with the lookups from `newest` that came after it on top.
    /// `nil` when `newest` does not reach the loaded rows, so lookups between
    /// them would be missing. The caller then keeps what it has.
    static func mergingNewestLog(
        _ newest: [QueryHistoryLog.Entry], into loaded: [QueryHistoryLog.Entry]
    ) -> [QueryHistoryLog.Entry]? {
        let op = "history_merge_newest_log"
        let meta: [String: Any] = [
            "op": op,
            "newest_ids": newest.map(\.id),
            "loaded_newest_id": loaded.first.map { $0.id as Any } ?? NSNull(),
        ]
        guard
            let count = try? AgentOp.run(meta).flatMap({ ConfigOp.nullableInteger($0, "prepend_count", op: op) }).get(),
            (0...newest.count).contains(count)
        else { return nil }
        return Array(newest.prefix(count)) + loaded
    }

    /// Whether an automatic refresh adds newer lookups on top of the loaded log
    /// instead of reloading its first page.
    static func addsNewerLog(
        isAutomatic: Bool, loadedCount: Int, pageSize: Int, loadedWith: QueriesLogFilter?, current: QueriesLogFilter
    ) -> Bool {
        let op = "history_adds_newer_log"
        let meta: [String: Any] = [
            "op": op,
            "is_automatic": isAutomatic,
            "loaded_count": loadedCount,
            "page_size": pageSize,
            "loaded_with": loadedWith?.wire ?? NSNull(),
            "current": current.wire,
        ]
        return (try? AgentOp.run(meta).flatMap { ConfigOp.boolean($0, "adds_newer", op: op) }.get()) ?? false
    }

    /// The next page of older lookups, asked with the filters the list came
    /// from. `nil` while the filters on screen differ.
    static func olderLogRequest(
        beforeId: Int, pageSize: Int, loadedWith: QueriesLogFilter?, current: QueriesLogFilter
    ) -> QueryHistoryRequest? {
        let op = "history_older_log_request"
        let meta: [String: Any] = [
            "op": op,
            "before_id": beforeId,
            "page_size": pageSize,
            "loaded_with": loadedWith?.wire ?? NSNull(),
            "current": current.wire,
        ]
        guard case .success(let data) = AgentOp.run(meta), let request = data["request"] as? [String: Any],
            let result = (request["result"] as? String).flatMap(QueryHistoryResultFilter.init(rawValue:)),
            let query = request["query"] as? String,
            let limit = try? ConfigOp.integer(request, "limit", op: op).get(),
            let beforeId = try? ConfigOp.integer(request, "before_id", op: op).get(),
            case .success(let zoom) = QueryHistoryZoom.decoded(request["zoom"])
        else { return nil }
        return QueriesLogFilter(result: result, query: query, zoom: zoom).request(limit: limit, beforeId: beforeId)
    }
}

/// The filters a list of lookups is loaded with.
struct QueriesLogFilter: Equatable {
    var result: QueryHistoryResultFilter
    var query: String
    var zoom: QueryHistoryZoom? = nil

    func request(limit: Int, beforeId: Int? = nil) -> QueryHistoryRequest {
        QueryHistoryRequest(.log(result: result, query: query, limit: limit, beforeId: beforeId, zoom: zoom))
    }

    /// The filter as the history ops take it.
    var wire: [String: Any] {
        ["result": result.rawValue, "query": query, "zoom": zoom?.wire ?? NSNull()]
    }
}

extension QueryHistoryZoom {
    /// The zoom as the history ops take it.
    var wire: [String: Any] {
        ["span": span.rawValue, "start": start]
    }

    /// A zoom the history ops answered: `nil` for JSON null, a failure for
    /// anything outside the contract.
    static func decoded(_ value: Any?) -> Result<QueryHistoryZoom?, ConfigOpError> {
        let op = "history zoom"
        if value is NSNull { return .success(nil) }
        guard let object = value as? [String: Any],
            let span = (object["span"] as? String).flatMap(Span.init(rawValue:)),
            let start = try? ConfigOp.integer(object, "start", op: op).get()
        else { return .failure(.malformedExchange(op: op)) }
        return .success(QueryHistoryZoom(span: span, start: start))
    }
}

/// The period the Queries page shows: the last `range`, or one bar of the
/// chart zoomed in.
struct QueriesPeriod: Equatable {
    let range: QueryHistoryRange
    let zoom: QueryHistoryZoom?

    init(range: QueryHistoryRange, zoom: QueryHistoryZoom? = nil) {
        self.range = range
        self.zoom = zoom
    }

    var request: QueryHistoryPeriod {
        zoom.map(QueryHistoryPeriod.zoomed) ?? .last(range)
    }

    /// The range with the same buckets: a zoomed day has hourly ones like
    /// 24H, a zoomed hour five-minute ones like 1H. When the core cannot
    /// answer, the buckets of `range`.
    var bucketRange: QueryHistoryRange {
        let op = "history_bucket_range"
        let meta: [String: Any] = ["op": op, "range": range.rawValue, "zoom": zoom?.wire ?? NSNull()]
        return (try? AgentOp.run(meta).flatMap { ConfigOp.choice($0, "bucket_range", op: op) }.get()) ?? range
    }

    /// Whether the zoomed period starts before the oldest single lookup the
    /// resolver keeps, so an empty log there was purged, not unmatched.
    /// `false` when the core cannot answer.
    func singleLookupsExpired(now: Int) -> Bool {
        let op = "history_single_lookups_expired"
        let meta: [String: Any] = ["op": op, "zoom": zoom?.wire ?? NSNull(), "now": now]
        return (try? AgentOp.run(meta).flatMap { ConfigOp.boolean($0, "expired", op: op) }.get()) ?? false
    }

    /// What a click on the bar starting at `bucketStart` zooms into, or `nil`
    /// when that bar has no finer view or the core cannot answer.
    func zoom(into bucketStart: Int, now: Int) -> QueryHistoryZoom? {
        let op = "history_zoom_into"
        let meta: [String: Any] = [
            "op": op, "range": range.rawValue, "zoom": zoom?.wire ?? NSNull(), "bucket_start": bucketStart, "now": now,
        ]
        guard case .success(let data) = AgentOp.run(meta),
            case .success(let zoom) = QueryHistoryZoom.decoded(data["zoom"])
        else { return nil }
        return zoom
    }
}

/// How often the Queries page reloads itself while it is on screen. The choice
/// lasts for the app run and is never saved.
enum QueriesAutoRefresh {
    static let intervalChoices = [1, 2, 5, 10, 30, 60]
    static let defaultInterval = 5
}

/// Clear History, shared by Queries, Activity and Advanced.
struct QueryHistoryClearState: Equatable {
    private(set) var isClearing = false
    private(set) var failureMessage: String?
    /// Counts finished clears, whatever the outcome, so visible pages reload what the agent now has.
    private(set) var finishedCount = 0

    mutating func begin() -> Bool {
        guard !isClearing else { return false }
        isClearing = true
        failureMessage = nil
        return true
    }

    mutating func finish(_ result: Result<Bool, XPCError>) {
        isClearing = false
        finishedCount += 1
        switch result {
        case .success(true):
            failureMessage = nil
        case .success(false):
            failureMessage = "MacDNS couldn't delete the lookup history. Try again in a moment."
        case .failure:
            failureMessage = "MacDNS didn't respond, so the lookup history may not be deleted. Try again in a moment."
        }
    }

    mutating func dismissFailure() {
        failureMessage = nil
    }
}

/// Tracks Activity's top-blocked loads so automatic ticks neither overlap nor
/// toggle the toolbar spinner, and unchanged rows do not republish.
struct ActivityStatsRefreshState: Equatable {
    private(set) var domains: [BlockedDomain] = []
    private(set) var isLoading = false
    private(set) var issue: QueryHistoryLoad<[BlockedDomain]>?
    private var inFlight = false
    private var generation: UInt64 = 0

    /// Starts a load and returns its generation, or `nil` when an automatic
    /// tick finds another load already running.
    mutating func begin(isAutomatic: Bool) -> UInt64? {
        if isAutomatic && inFlight { return nil }
        inFlight = true
        if !isAutomatic { isLoading = true }
        generation &+= 1
        return generation
    }

    /// Applies `load` when `loadGeneration` is still current. Returns whether
    /// `domains` changed in displayed content.
    @discardableResult
    mutating func finish(
        _ load: QueryHistoryLoad<[BlockedDomain]>,
        for loadGeneration: UInt64
    ) -> Bool {
        guard loadGeneration == generation else { return false }
        inFlight = false
        isLoading = false
        let nextDomains = load.payload ?? []
        let nextIssue = load.payload == nil ? load : nil
        let domainsChanged = !Self.sameRows(domains, nextDomains)
        if domainsChanged {
            domains = nextDomains
        }
        if issue != nextIssue {
            issue = nextIssue
        }
        return domainsChanged
    }

    private static func sameRows(_ lhs: [BlockedDomain], _ rhs: [BlockedDomain]) -> Bool {
        guard lhs.count == rhs.count else { return false }
        return zip(lhs, rhs).allSatisfy { left, right in
            left.domain == right.domain
                && left.matchedRule == right.matchedRule
                && left.category == right.category
                && left.blockCount == right.blockCount
        }
    }
}
