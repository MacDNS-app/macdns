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
    public let historyRetentionDayChoices: [Int]
    public let historyPopularCountChoices: [Int]
    public let historyPopularDayChoices: [Int]
    public let historyDefault: QueryHistorySettings
    public let dohDefaultProviders: [DoHProviderID]
    /// Indexed by the value `dns_configure` takes.
    public let dohDispatchModes: [DoHDispatchMode]
    public let dohDefaultDispatchMode: DoHDispatchMode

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
            return PolicyMetadata(
                historyRetentionDayChoices: try ConfigOp.integers(data, "history_retention_day_choices", op: op).get(),
                historyPopularCountChoices: try ConfigOp.integers(data, "history_popular_count_choices", op: op).get(),
                historyPopularDayChoices: try ConfigOp.integers(data, "history_popular_day_choices", op: op).get(),
                historyDefault: QueryHistorySettings(
                    enabled: try ConfigOp.boolean(data, "history_default_enabled", op: op).get(),
                    retentionDays: try ConfigOp.integer(data, "history_default_retention_days", op: op).get(),
                    popularCount: try ConfigOp.integer(data, "history_default_popular_count", op: op).get(),
                    popularDays: try ConfigOp.integer(data, "history_default_popular_days", op: op).get()
                ),
                dohDefaultProviders: defaultProviders,
                dohDispatchModes: try modeIDs.map { try mode($0, op: op) },
                dohDefaultDispatchMode: defaultMode
            )
        }
        .mapError { $0 as? ConfigOpError ?? .malformedExchange(op: op) }
    }

    private static func provider(_ raw: String, op: String) throws -> DoHProviderID {
        guard let provider = DoHProviderID(rawValue: raw) else { throw ConfigOpError.malformedExchange(op: op) }
        return provider
    }

    private static func mode(_ raw: String, op: String) throws -> DoHDispatchMode {
        guard let mode = DoHDispatchMode(rawValue: raw) else { throw ConfigOpError.malformedExchange(op: op) }
        return mode
    }
}
