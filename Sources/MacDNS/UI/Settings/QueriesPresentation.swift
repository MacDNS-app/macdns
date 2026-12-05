// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared
import SwiftUI

/// How one lookup ended, classified by `macdns-agent` (`history_classify_outcomes`,
/// `history_dominant_outcome`) with the same rules as the history `result` filter.
enum QueryOutcome: String, Equatable {
    case answered
    case blocked
    case notFound
    case failed
    case other

    /// The four summary buckets rendered in Summary's Answers card.
    static let summaryCases: [QueryOutcome] = [.answered, .blocked, .notFound, .failed]

    static func classify(
        entries: [(route: String, rcode: Int)],
        dylib: CoreDylib = .shared
    ) -> [QueryOutcome] {
        let op = "history_classify_outcomes"
        let wireEntries = entries.map { ["route": $0.route, "rcode": $0.rcode] as [String: Any] }
        let meta: [String: Any] = ["op": op, "entries": wireEntries]
        guard case .success(let data) = AgentOp.run(meta, dylib: dylib),
            case .success(let rawOutcomes) = ConfigOp.strings(data, "outcomes", op: op),
            rawOutcomes.count == entries.count
        else {
            return Array(repeating: .other, count: entries.count)
        }
        let parsed = rawOutcomes.compactMap(QueryOutcome.init(rawValue:))
        guard parsed.count == entries.count else {
            return Array(repeating: .other, count: entries.count)
        }
        return parsed
    }

    static func classify(route: String, rcode: Int, dylib: CoreDylib = .shared) -> QueryOutcome {
        classify(entries: [(route: route, rcode: rcode)], dylib: dylib).first ?? .other
    }

    /// The result most of a host's lookups had. Ties go to the earlier case.
    static func dominant(
        in host: QueryHistoryTopHosts.Host,
        dylib: CoreDylib = .shared
    ) -> QueryOutcome {
        let op = "history_dominant_outcome"
        let meta: [String: Any] = [
            "op": op,
            "count": host.count,
            "blocked": host.blocked,
            "not_found": host.notFound,
            "failed": host.failed,
        ]
        return
            (try? AgentOp.run(meta, dylib: dylib)
            .flatMap { ConfigOp.choice($0, "outcome", op: op) as Result<QueryOutcome, ConfigOpError> }
            .get()) ?? .answered
    }

    var title: String {
        switch self {
        case .answered: return "Answered"
        case .blocked: return "Blocked"
        case .notFound: return "Not Found"
        case .failed: return "Failed"
        case .other: return "Other"
        }
    }

    var color: Color {
        switch self {
        case .answered: return .statusHealthy
        case .blocked: return .statusCritical
        case .notFound: return .statusCaution
        case .failed: return .historyFailed
        case .other: return .settingsSecondaryText
        }
    }
}

extension QueryHistoryResultFilter {
    var title: String {
        switch self {
        case .all: return "All Results"
        case .answered: return "Answered"
        case .blocked: return "Blocked"
        case .notFound: return "Not Found"
        case .failed: return "Failed"
        }
    }
}

extension QueryHistoryRange {
    var shortTitle: String {
        switch self {
        case .hour: return "1H"
        case .day: return "24H"
        case .week: return "7D"
        case .month: return "30D"
        }
    }

    var periodName: String {
        switch self {
        case .hour: return "hour"
        case .day: return "24 hours"
        case .week: return "7 days"
        case .month: return "30 days"
        }
    }
}

extension QueriesPeriod {
    /// How a sentence names the period, as in "Lookups in the last 24 hours".
    var phrase: String {
        switch zoom?.span {
        case nil: return "in the last \(range.periodName)"
        case .day: return "on this day"
        case .hour: return "in this hour"
        }
    }

    /// A figure tile's caption when there is no earlier period to compare with.
    var caption: String {
        switch zoom?.span {
        case nil: return "last \(range.periodName)"
        case .day: return "this day"
        case .hour: return "this hour"
        }
    }
}

enum QueriesFormat {
    /// Where an answer came from, in words for people who don't know DNS.
    static func answeredBy(route: String, provider: String) -> String {
        switch route {
        case "cache": return "Cache"
        case "provider": return provider.isEmpty ? "Provider" : provider
        case "stale": return "Expired Copy"
        case "blocked": return "Blocklist"
        case "rebinding": return "Rebinding"
        case "override": return "Local Record"
        case "forward": return "Forward Zone"
        case "captive": return "Wi-Fi Login"
        case "local": return "Built-in"
        case "failed": return "MacDNS"
        case "invalid": return "Rejected"
        default: return route
        }
    }

    /// The three biggest sources of a host's answers, providers by name, with shares.
    static func answerSources(
        routes: [String: Int],
        providers: [QueryHistoryHostDetail.ProviderCount],
        dylib: CoreDylib = .shared
    ) -> String {
        let op = "history_answer_sources"
        let wireProviders = providers.map { ["name": $0.name, "count": $0.count] as [String: Any] }
        let meta: [String: Any] = [
            "op": op,
            "routes": routes,
            "providers": wireProviders,
        ]
        guard case .success(let data) = AgentOp.run(meta, dylib: dylib),
            let rawSources = data["sources"] as? [[String: Any]]
        else {
            return ""
        }
        var parts: [String] = []
        parts.reserveCapacity(rawSources.count)
        for item in rawSources {
            guard let kind = item["kind"] as? String,
                let name = item["name"] as? String,
                case .success(let percent) = ConfigOp.integer(item, "percent", op: op),
                case .success(let underOnePercent) = ConfigOp.boolean(item, "under_one_percent", op: op)
            else {
                return ""
            }
            let displayName = kind == "route" ? answeredBy(route: name, provider: "") : name
            let shareText = underOnePercent ? "<1%" : "\(percent)%"
            parts.append("\(displayName) \(shareText)")
        }
        return parts.joined(separator: " · ")
    }

    static func recordType(_ qtype: Int) -> String {
        let names = [
            1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV",
            64: "SVCB", 65: "HTTPS", 255: "ANY",
        ]
        return names[qtype] ?? "TYPE\(qtype)"
    }

    /// Short enough for a figure tile. The page header names the period.
    static func periodChange(total: Int, previous: Int?, period: QueriesPeriod) -> String {
        guard let previous else { return period.caption }
        guard previous > 0 else { return "None in previous" }
        let change = Int((Double(total - previous) / Double(previous) * 100).rounded())
        if change == 0 { return "Same as previous" }
        return "\(change > 0 ? "↑" : "↓") \(abs(change))% vs previous"
    }

    static func share(_ part: Int, of total: Int) -> String {
        guard total > 0, part > 0 else { return "0%" }
        let percent = Double(part) / Double(total) * 100
        return percent < 1 ? "<1%" : "\(Int(percent.rounded()))%"
    }

    /// An average response time, in seconds from one second up.
    static func milliseconds(_ value: Double) -> String {
        if value < 10 { return String(format: "%.1f ms", value) }
        let rounded = Int(value.rounded())
        return rounded < 1000 ? "\(rounded) ms" : String(format: "%.1f s", value / 1000)
    }

    /// One lookup's time for the Log, whose column is in milliseconds. From one
    /// second up it switches to seconds and says so, and it never groups digits.
    static func logLatency(_ value: Double) -> String {
        if value < 1 { return "<1" }
        let rounded = Int(value.rounded())
        return rounded < 1000 ? "\(rounded)" : String(format: "%.1f s", value / 1000)
    }

    /// The zoomed bar, as the page header names it.
    static func zoomTitle(_ zoom: QueryHistoryZoom) -> String {
        let start = time(zoom.start)
        switch zoom.span {
        case .day:
            return start.formatted(.dateTime.weekday(.abbreviated).month(.abbreviated).day())
        case .hour:
            let end = time(zoom.start + 3600)
            let day = start.formatted(.dateTime.month(.abbreviated).day())
            return
                "\(day), \(start.formatted(date: .omitted, time: .shortened))–\(end.formatted(date: .omitted, time: .shortened))"
        }
    }

    static func time(_ unixSeconds: Int) -> Date {
        Date(timeIntervalSince1970: TimeInterval(unixSeconds))
    }

    /// Popular entries are refreshed about once per answer lifetime, and 5
    /// minutes is a typical one. A rough guide, not a measurement.
    static func popularPrefetchImpact(count: Int) -> String {
        guard count > 0 else { return "Off: only answers used in the last few hours are renewed." }
        let perSecond = String(format: "%.1f", Double(count) / 300)
        return "Adds about \(perSecond) lookups per second to your providers while this Mac is awake."
    }
}
