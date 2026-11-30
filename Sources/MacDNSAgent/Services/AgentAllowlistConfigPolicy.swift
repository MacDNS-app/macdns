// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared

enum AgentAllowlistConfigClassification {
    case missing
    case valid(
        dictionaries: [[String: Any]],
        domains: [AllowedDomain]
    )
    case invalid
    /// The configuration core gave no verdict. The list may be valid, so the
    /// Agent leaves LMDB as it is.
    case unavailable(reason: String)
}

/// Reads `allowlist` through the `validate_allowlist` op
/// (`macdns_config::normalization`), which owns the entry rules.
enum AgentAllowlistConfigPolicy {
    static func classify(
        _ config: [String: Any],
        dylib: CoreDylib = .shared
    ) -> AgentAllowlistConfigClassification {
        let op = "validate_allowlist"
        let sent = config["allowlist"].map { ["allowlist": $0] } ?? [:]
        // A value JSON cannot hold is not an entry the core could accept.
        guard JSONSerialization.isValidJSONObject(sent),
            let document = try? JSONSerialization.data(withJSONObject: sent)
        else {
            return .invalid
        }
        let data: [String: Any]
        switch ConfigOp.store(["op": op], doc1: document, dylib: dylib) {
        case .success(let answer): data = answer
        case .failure(let error): return .unavailable(reason: error.localizedDescription)
        }
        // `domains` is always present: null for `missing` and `invalid`, the
        // entries for `valid`. Any other answer is no verdict.
        switch (data["status"] as? String, data["domains"]) {
        case ("missing", is NSNull):
            return .missing
        case ("invalid", is NSNull):
            return .invalid
        case ("valid", let entries as [[String: Any]]):
            guard
                let dictionaries = sent["allowlist"] as? [[String: Any]],
                let domains = Self.domains(entries, op: op),
                domains.count == dictionaries.count
            else {
                return .unavailable(reason: "\(op) answered outside its schema")
            }
            return .valid(dictionaries: dictionaries, domains: domains)
        default:
            return .unavailable(reason: "\(op) answered outside its schema")
        }
    }

    private static func domains(_ entries: [[String: Any]], op: String) -> [AllowedDomain]? {
        var domains: [AllowedDomain] = []
        domains.reserveCapacity(entries.count)
        for entry in entries {
            guard
                case .success(let rawID?) = ConfigOp.nullableString(entry, "id", op: op),
                let id = UUID(uuidString: rawID),
                case .success(let domain?) = ConfigOp.nullableString(entry, "domain", op: op),
                case .success(let enabled) = ConfigOp.boolean(entry, "enabled", op: op)
            else {
                return nil
            }
            domains.append(AllowedDomain(id: id, domain: domain, enabled: enabled))
        }
        return domains
    }
}
