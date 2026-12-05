// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation

/// Allowed values and defaults of the settings the resolver enforces, read
/// once from the `policy_metadata` op (`macdns_config::policy_metadata`), so
/// the App, the Agent and the resolver share one list. Display names stay in
/// Swift.
///
/// The values are constants of the bundled core, exposed through non-throwing
/// properties such as `QueryHistorySettings.retentionDayChoices`. A bundle
/// whose core cannot answer, or answers ids this build has no case for, is
/// broken, and no default chosen here would match what the resolver enforces,
/// so `current` stops the process with the reason instead of guessing.
public struct PolicyMetadata: Equatable {
    public struct ConfigDefaults: Equatable, Sendable {
        public let isEnabled: Bool
        public let dnssecEnabled: Bool
        public let logQueriesEnabled: Bool
        public let logRepliesEnabled: Bool
        public let prefetchEnabled: Bool
        public let serveExpiredEnabled: Bool
        public let dnsAnswerRefinementEnabled: Bool
        public let blockDohDotEnabled: Bool
    }

    public let configDefaults: ConfigDefaults
    public let historyRetentionDayChoices: [Int]
    public let historyPopularCountChoices: [Int]
    public let historyPopularDayChoices: [Int]
    public let historyDefault: QueryHistorySettings
    /// Days the resolver keeps single lookups, and so five-minute detail.
    public let historySingleLookupDays: Int
    public let historyHostPageSize: Int
    public let historyLogPageSize: Int
    public let historyTopBlockedLimit: Int
    public let dohDefaultProviders: [DoHProviderID]
    public let dohDefaultDispatchMode: DoHDispatchMode
    public let dohProviderHosts: [DoHProviderID: String]
    public let blocklistCatalog: BlocklistCatalog
    /// The record types Local Records accept, in the order the editors offer them.
    public let localRecordTypes: [String]
    public let rebindingDefaultEnabled: Bool
    public let rebindingRanges: [RebindingRangeID]
    public let rebindingDefaultBlockedRanges: [RebindingRangeID]

    private static let lock = NSLock()
    nonisolated(unsafe) private static var cached: PolicyMetadata?

    public static var current: PolicyMetadata {
        lock.lock()
        defer { lock.unlock() }
        if let cached { return cached }
        switch load() {
        case .success(let metadata):
            cached = metadata
            return metadata
        case .failure(let error):
            // Deliberate: a bundle whose core cannot answer is damaged, like a missing linked framework.
            preconditionFailure("policy metadata unavailable: \(error.localizedDescription)")
        }
    }

    /// A failed load is not cached, so a later call retries.
    public static func load() -> Result<PolicyMetadata, ConfigOpError> {
        let op = "policy_metadata"
        return ConfigOp.run(["op": op]).flatMap { decode($0, op: op) }
    }

    private static func decode(_ data: [String: Any], op: String) -> Result<PolicyMetadata, ConfigOpError> {
        Result {
            let providerIDs = try ConfigOp.strings(data, "doh_provider_ids", op: op).get()
            let modeIDs = try ConfigOp.strings(data, "doh_dispatch_mode_ids", op: op).get()
            // The core and this build must name the same providers and modes,
            // or a value one side writes is one the other cannot read.
            guard Set(providerIDs) == Set(DoHProviderID.allCases.map(\.rawValue)),
                providerIDs.count == DoHProviderID.allCases.count,
                Set(modeIDs) == Set(DoHDispatchMode.allCases.map(\.rawValue)),
                modeIDs.count == DoHDispatchMode.allCases.count,
                let defaultMode = DoHDispatchMode(
                    rawValue: try ConfigOp.nullableString(data, "doh_default_dispatch_mode", op: op).get() ?? ""
                )
            else {
                throw ConfigOpError.malformedExchange(op: op)
            }
            let defaultProviders = try ConfigOp.strings(data, "doh_default_provider_ids", op: op).get()
                .map { try provider($0, op: op) }
            let rebindingRangeIDs = try ConfigOp.strings(data, "rebinding_range_ids", op: op).get()
            guard Set(rebindingRangeIDs) == Set(RebindingRangeID.allCases.map(\.rawValue)),
                rebindingRangeIDs.count == RebindingRangeID.allCases.count
            else {
                throw ConfigOpError.malformedExchange(op: op)
            }
            let rebindingRanges = try rebindingRangeIDs.map { try rebindingRange($0, op: op) }
            let rebindingDefaultBlockedRanges = try ConfigOp.strings(
                data, "rebinding_default_blocked_range_ids", op: op
            ).get().map { try rebindingRange($0, op: op) }
            guard let rawDefaults = data["config_defaults"] as? [String: Any],
                let rawHosts = data["doh_provider_hosts"] as? [String: Any],
                rawHosts.count == DoHProviderID.allCases.count
            else {
                throw ConfigOpError.malformedExchange(op: op)
            }
            let configDefaults = ConfigDefaults(
                isEnabled: try ConfigOp.boolean(rawDefaults, "is_enabled", op: op).get(),
                dnssecEnabled: try ConfigOp.boolean(rawDefaults, "dnssec_enabled", op: op).get(),
                logQueriesEnabled: try ConfigOp.boolean(rawDefaults, "log_queries_enabled", op: op).get(),
                logRepliesEnabled: try ConfigOp.boolean(rawDefaults, "log_replies_enabled", op: op).get(),
                prefetchEnabled: try ConfigOp.boolean(rawDefaults, "prefetch_enabled", op: op).get(),
                serveExpiredEnabled: try ConfigOp.boolean(rawDefaults, "serve_expired_enabled", op: op).get(),
                dnsAnswerRefinementEnabled: try ConfigOp.boolean(
                    rawDefaults, "dns_answer_refinement_enabled", op: op
                ).get(),
                blockDohDotEnabled: try ConfigOp.boolean(rawDefaults, "block_doh_dot_enabled", op: op).get()
            )
            var dohProviderHosts: [DoHProviderID: String] = [:]
            for id in DoHProviderID.allCases {
                guard let host = rawHosts[id.rawValue] as? String, !host.isEmpty else {
                    throw ConfigOpError.malformedExchange(op: op)
                }
                dohProviderHosts[id] = host
            }
            return PolicyMetadata(
                configDefaults: configDefaults,
                historyRetentionDayChoices: try ConfigOp.integers(data, "history_retention_day_choices", op: op).get(),
                historyPopularCountChoices: try ConfigOp.integers(data, "history_popular_count_choices", op: op).get(),
                historyPopularDayChoices: try ConfigOp.integers(data, "history_popular_day_choices", op: op).get(),
                historyDefault: QueryHistorySettings(
                    enabled: try ConfigOp.boolean(data, "history_default_enabled", op: op).get(),
                    retentionDays: try ConfigOp.integer(data, "history_default_retention_days", op: op).get(),
                    popularCount: try ConfigOp.integer(data, "history_default_popular_count", op: op).get(),
                    popularDays: try ConfigOp.integer(data, "history_default_popular_days", op: op).get()
                ),
                historySingleLookupDays: try ConfigOp.integer(data, "history_single_lookup_days", op: op).get(),
                historyHostPageSize: try ConfigOp.integer(data, "history_host_page_size", op: op).get(),
                historyLogPageSize: try ConfigOp.integer(data, "history_log_page_size", op: op).get(),
                historyTopBlockedLimit: try ConfigOp.integer(data, "history_top_blocked_limit", op: op).get(),
                dohDefaultProviders: defaultProviders,
                dohDefaultDispatchMode: defaultMode,
                dohProviderHosts: dohProviderHosts,
                blocklistCatalog: try BlocklistCatalog.decode(data, op: op),
                localRecordTypes: try ConfigOp.strings(data, "local_record_types", op: op).get(),
                rebindingDefaultEnabled: try ConfigOp.boolean(data, "rebinding_default_enabled", op: op).get(),
                rebindingRanges: rebindingRanges,
                rebindingDefaultBlockedRanges: rebindingDefaultBlockedRanges
            )
        }
        .mapError { $0 as? ConfigOpError ?? .malformedExchange(op: op) }
    }

    private static func provider(_ raw: String, op: String) throws -> DoHProviderID {
        guard let provider = DoHProviderID(rawValue: raw) else { throw ConfigOpError.malformedExchange(op: op) }
        return provider
    }

    private static func rebindingRange(_ raw: String, op: String) throws -> RebindingRangeID {
        guard let range = RebindingRangeID(rawValue: raw) else { throw ConfigOpError.malformedExchange(op: op) }
        return range
    }
}

/// The blocklist catalog (`macdns_config::blocklist_catalog`): each category's
/// persisted name and fresh-install level, and the list each level selects.
/// Level labels and category descriptions are UI text and stay in Swift.
public struct BlocklistCatalog: Equatable, Sendable {
    public struct Category: Equatable, Sendable {
        public let category: BlocklistCategory
        public let name: String
        public let defaultLevel: CategoryLevel
        public let isBinary: Bool
    }

    /// One level a category offers. `disabled` is offered by every category
    /// and is not listed: it writes no entry.
    public struct Level: Equatable, Sendable {
        public let category: BlocklistCategory
        public let level: CategoryLevel
        /// The persisted `level` of the category entry.
        public let listId: String
        /// The persisted `name` of the category entry.
        public let entryName: String
    }

    /// In App order, exactly `BlocklistCategory.allCases`.
    public let categories: [Category]
    /// In category order, lightest first.
    public let levels: [Level]

    static func decode(_ data: [String: Any], op: String) throws -> BlocklistCatalog {
        guard let rawCategories = data["blocklist_categories"] as? [[String: Any]],
            let rawLevels = data["blocklist_levels"] as? [[String: Any]]
        else { throw ConfigOpError.malformedExchange(op: op) }
        let categories = try rawCategories.map { entry in
            Category(
                category: try choice(entry["identifier"], op: op),
                name: try text(entry["name"], op: op),
                defaultLevel: try choice(entry["default_level"], op: op),
                isBinary: try ConfigOp.boolean(entry, "is_binary", op: op).get()
            )
        }
        let levels = try rawLevels.map { entry in
            Level(
                category: try choice(entry["category"], op: op),
                level: try choice(entry["level"], op: op),
                listId: try text(entry["list_id"], op: op),
                entryName: try text(entry["entry_name"], op: op)
            )
        }
        // The core and this build must name the same categories in the same
        // order, or a setting one side writes is one the other cannot show.
        guard categories.map(\.category) == BlocklistCategory.allCases,
            levels.allSatisfy({ $0.level != .disabled && !$0.listId.isEmpty })
        else { throw ConfigOpError.malformedExchange(op: op) }
        return BlocklistCatalog(categories: categories, levels: levels)
    }

    private static func choice<T: RawRepresentable>(_ value: Any?, op: String) throws -> T where T.RawValue == String {
        guard let raw = value as? String, let parsed = T(rawValue: raw) else {
            throw ConfigOpError.malformedExchange(op: op)
        }
        return parsed
    }

    private static func text(_ value: Any?, op: String) throws -> String {
        guard let text = value as? String else { throw ConfigOpError.malformedExchange(op: op) }
        return text
    }

    /// Never missing: `decode` rejects a catalog that does not list every category.
    public func entry(for category: BlocklistCategory) -> Category {
        categories.first { $0.category == category }!
    }

    /// Every level `category` offers, `disabled` first.
    public func levels(for category: BlocklistCategory) -> [CategoryLevel] {
        [.disabled] + levels.filter { $0.category == category }.map(\.level)
    }

    public func level(_ level: CategoryLevel, of category: BlocklistCategory) -> Level? {
        levels.first { $0.category == category && $0.level == level }
    }

    /// The level a persisted list id selects. Anything else reads as `disabled`.
    public func level(listId: String, of category: BlocklistCategory) -> CategoryLevel {
        levels.first { $0.category == category && $0.listId == listId }?.level ?? .disabled
    }

    /// The category a history tag names, matched exactly, or `nil`.
    public func category(tag: String) -> BlocklistCategory? {
        categories.first { $0.category.identifier == tag }?.category
    }
}
