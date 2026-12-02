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

/// Reads `allowlist` through `macdns_agent::allowlist_ops::classify_allowlist`
/// (which delegates to `macdns_config::normalization`), falling back to
/// `ConfigOp.store` only when a test injects a custom `CoreDylib`.
enum AgentAllowlistConfigPolicy {
    private static let handleBox = AgentHandleBox { Data("{}".utf8) }

    static func classify(
        _ config: [String: Any],
        dylib: CoreDylib = .shared
    ) -> AgentAllowlistConfigClassification {
        let sent = config["allowlist"].map { ["allowlist": $0] } ?? [:]
        // A value JSON cannot hold is not an entry the core could accept.
        guard JSONSerialization.isValidJSONObject(sent),
            let document = try? JSONSerialization.data(withJSONObject: sent)
        else {
            return .invalid
        }

        let op: String
        let data: [String: Any]
        if dylib === CoreDylib.shared {
            op = "allowlist_classify"
            let handle = handleBox.ensureHandle()
            guard handle != 0 else {
                return .unavailable(reason: "agent core unavailable")
            }
            let cmd = Data(#"{"op":"allowlist_classify"}"#.utf8)
            switch AgentBindings.command(handle: handle, cmd: cmd, doc: document, dylib: dylib) {
            case .success(.ok(let raw)):
                guard let dict = raw as? [String: Any] else {
                    return .unavailable(reason: "\(op) answered outside its schema")
                }
                data = dict
            case .success(.protocolError(let code, let message)):
                return .unavailable(reason: "\(op): \(code): \(message)")
            case .failure(let error):
                return .unavailable(reason: error.localizedDescription)
            }
        } else {
            op = "validate_allowlist"
            switch ConfigOp.store(["op": op], doc1: document, dylib: dylib) {
            case .success(let answer): data = answer
            case .failure(let error): return .unavailable(reason: error.localizedDescription)
            }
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
