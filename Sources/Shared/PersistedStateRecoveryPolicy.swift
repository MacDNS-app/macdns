// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation

/// Versioning of the persisted `state.json` document, a facade over the
/// core's `schema_compatibility` (`macdns_config::store_revision`).
///
/// A document without `schemaVersion` is the current version: client payloads
/// and the empty document of a missing file carry none. A file written by a
/// newer build is never repaired or overwritten. It is reported as incompatible
/// so the downgrade is visible instead of destructive. A version this build
/// cannot read, including one below the current version, is malformed. The
/// version is an exact integer: `2.0` and `2e0` are 2, `2.0000000000000001` is
/// malformed.
public enum ConfigSchemaPolicy {
    public static let currentVersion = 1
    public static let versionKey = "schemaVersion"

    public enum Compatibility: Equatable {
        case current
        case incompatible(version: Int)
        case malformed
        /// The configuration core could not judge the version (`ConfigOp`
        /// logs why). Not a verdict: the document is neither rewritten nor
        /// moved aside.
        case unavailable(reason: String)
    }

    public static func compatibility(
        of config: [String: Any],
        dylib: CoreDylib = .shared
    ) -> Compatibility {
        let op = "schema_compatibility"
        let document = config[versionKey].map { [versionKey: $0] } ?? [:]
        guard JSONSerialization.isValidJSONObject(document),
            let data = try? JSONSerialization.data(withJSONObject: document)
        else {
            return .malformed
        }
        let result = ConfigOp.store(["op": op], doc1: data, dylib: dylib).flatMap {
            data -> Result<Compatibility, ConfigOpError> in
            switch data["compatibility"] as? String {
            case "current":
                return .success(.current)
            case "malformed":
                return .success(.malformed)
            case "incompatible":
                return ConfigOp.integer(data, "version", op: op).map { .incompatible(version: $0) }
            default:
                return .failure(.malformedExchange(op: op))
            }
        }
        switch result {
        case .success(let compatibility):
            return compatibility
        case .failure(let error):
            return .unavailable(reason: error.localizedDescription)
        }
    }

    /// The document stamped with the current version, or `nil` for a document
    /// this build must not rewrite.
    public static func writable(_ config: [String: Any]) -> [String: Any]? {
        guard compatibility(of: config) == .current else {
            return nil
        }
        return stamped(config)
    }

    public static func stamped(_ config: [String: Any]) -> [String: Any] {
        var stamped = config
        stamped[versionKey] = currentVersion
        return stamped
    }
}

public enum PersistedStateRecovery: Equatable {
    case useExisting
    case createDefaults
    case quarantineThenCreateDefaults(quarantineName: String, reason: String)
    case refuseIncompatible(version: Int)
    case refuseUnreadable(reason: String)
}

/// Decides what to do with a persisted `state.json` that could not be used as
/// is. Content this build cannot parse is moved aside so the agent can boot on
/// defaults, while an unreadable file (I/O error), a newer schema, a file above
/// 16 MiB and a policy the configuration core could not judge are all left
/// exactly where they are.
///
/// The Agent's launch runs `bootstrap`, the core's `bootstrap_state`, which
/// reads the file, decides and acts under one hold of `state.json.lock`.
/// `decision(for:)` judges a document that is already loaded.
public enum PersistedStateRecoveryPolicy {
    /// Runs `bootstrap_state` on `stateFile`: a missing file gets the
    /// defaults stamped with `timestamp`, an unusable one is moved aside
    /// verbatim and replaced by the defaults, any other file is kept. The
    /// result is what the core did. A failure means the core did not run, so
    /// nothing on disk changed.
    public static func bootstrap(
        stateFile: URL,
        timestamp: TimeInterval,
        dylib: CoreDylib = .shared
    ) -> Result<PersistedStateRecovery, ConfigOpError> {
        let op = "bootstrap_state"
        let meta: [String: Any] = [
            "op": op,
            "state_path": stateFile.path,
            "timestamp": timestamp,
        ]
        return ConfigOp.store(meta, dylib: dylib).flatMap { recovery(from: $0, op: op) }
    }

    /// The `{decision, quarantine_name, version, reason}` answer of
    /// `recovery_decision` and `bootstrap_state`, refusing any other shape.
    static func recovery(from data: [String: Any], op: String) -> Result<PersistedStateRecovery, ConfigOpError> {
        let malformed = Result<PersistedStateRecovery, ConfigOpError>.failure(.malformedExchange(op: op))
        guard data.count == 4,
            case .success(let quarantineName) = ConfigOp.nullableString(data, "quarantine_name", op: op),
            case .success(let version) = ConfigOp.nullableInteger(data, "version", op: op),
            case .success(let reason) = ConfigOp.nullableString(data, "reason", op: op)
        else {
            return malformed
        }
        switch (data["decision"] as? String, quarantineName, version, reason) {
        case ("use_existing", nil, nil, nil):
            return .success(.useExisting)
        case ("create_defaults", nil, nil, nil):
            return .success(.createDefaults)
        case ("quarantine_then_create_defaults", let name?, nil, let reason?):
            return .success(.quarantineThenCreateDefaults(quarantineName: name, reason: reason))
        case ("refuse_incompatible", nil, let version?, nil):
            return .success(.refuseIncompatible(version: version))
        case ("refuse_unreadable", nil, nil, let reason?):
            return .success(.refuseUnreadable(reason: reason))
        default:
            return malformed
        }
    }

    /// `dylib` answers the policy validation (`dns_config_validate_json`).
    /// The schema and revision ops always run on the shared core, like every
    /// other `dns_config_store_json` caller.
    public static func decision(
        for load: StateFileLoadResult,
        existingNames: Set<String> = [],
        stateFileName: String = "state.json",
        dylib: CoreDylib = .shared
    ) -> PersistedStateRecovery {
        switch load {
        case .missing:
            return .createDefaults
        case .ioFailure(let reason):
            return .refuseUnreadable(reason: reason)
        case .invalid(let reason):
            return quarantine(
                revision: 0,
                reason: reason,
                existingNames: existingNames,
                stateFileName: stateFileName
            )
        case .valid(let config):
            return decision(
                forParsed: config,
                existingNames: existingNames,
                stateFileName: stateFileName,
                dylib: dylib
            )
        }
    }

    private static func quarantineName(
        revision: ConfigRevision,
        existingNames: Set<String>,
        stateFileName: String = "state.json"
    ) -> String {
        let base = "\(stateFileName).quarantine-\(revision)"
        guard existingNames.contains(base) else {
            return base
        }
        var attempt = 2
        while existingNames.contains("\(base)-\(attempt)") {
            attempt += 1
        }
        return "\(base)-\(attempt)"
    }

    private static func decision(
        forParsed config: [String: Any],
        existingNames: Set<String>,
        stateFileName: String,
        dylib: CoreDylib
    ) -> PersistedStateRecovery {
        switch ConfigSchemaPolicy.compatibility(of: config) {
        case .incompatible(let version):
            return .refuseIncompatible(version: version)
        case .unavailable(let reason):
            return .refuseUnreadable(reason: "schema version not judged: \(reason)")
        case .malformed:
            return quarantine(
                revision: ConfigRevisionPolicy.revision(from: config),
                reason: "unreadable \(ConfigSchemaPolicy.versionKey)",
                existingNames: existingNames,
                stateFileName: stateFileName
            )
        case .current:
            switch DNSPolicyStructuralPolicy.validate(config, dylib: dylib) {
            case .success:
                return .useExisting
            case .failure(.rejected):
                return quarantine(
                    revision: ConfigRevisionPolicy.revision(from: config),
                    reason: "malformed customZones or dnsOverrides",
                    existingNames: existingNames,
                    stateFileName: stateFileName
                )
            case .failure(.unavailable(let reason)):
                return .refuseUnreadable(reason: "DNS policy not validated: \(reason)")
            }
        }
    }

    private static func quarantine(
        revision: ConfigRevision,
        reason: String,
        existingNames: Set<String>,
        stateFileName: String
    ) -> PersistedStateRecovery {
        .quarantineThenCreateDefaults(
            quarantineName: quarantineName(
                revision: revision,
                existingNames: existingNames,
                stateFileName: stateFileName
            ),
            reason: reason
        )
    }
}
