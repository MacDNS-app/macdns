// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import os

/// Why a DNS policy snapshot cannot be published to the resolver.
public struct DNSPolicySemanticRejection: Error, Equatable {
    public let reason: String

    public init(_ reason: String) {
        self.reason = reason
    }
}

/// Where a validated name is used. Mirrors `domain_name::NameRole`.
public enum DNSPolicyNameRole: Sendable {
    /// Override owner. Wildcards are accepted, and so is any single-label host
    /// such as `server`, because the resolver answers an exact single-label
    /// owner only for itself and never claims the names under it.
    case overrideOwner
    /// Forward-zone apex. A zone routes every name under it, so a single label
    /// is limited to a reserved TLD.
    case forwardZone

    fileprivate var wireName: String {
        switch self {
        case .overrideOwner: return "override_owner"
        case .forwardZone: return "forward_zone"
        }
    }
}

/// Semantic gate for the overrides and forward zones the resolver will be asked
/// to publish. Both writers run it before committing to `state.json`, so a
/// policy the resolver would refuse never commits while the resolver is
/// stopped and then blocks the next start.
///
/// Facade over `macdns_config::policy_semantic` through
/// `dns_config_validate_json`, the code the resolver's `policy::build_snapshot`
/// runs before it publishes. Only enabled records are checked, because only
/// enabled records are handed to the resolver. A generic record type such as
/// `CAA` is checked by name only: the resolver parses its value when it
/// applies the snapshot and keeps the previous one if hickory refuses it.
///
/// When the configuration core cannot answer, every check fails closed: the
/// policy is rejected and the reason says the core was unavailable, so no
/// writer commits a policy no check accepted. The failure is logged as an
/// error.
public enum DNSPolicySemanticPolicy {
    /// The first rejected enabled record, overrides before zones, named as the
    /// user wrote it (`override <domain> <qtype>: <reason>` or
    /// `forward zone <domain>: <reason>`), or nil when the policy can be
    /// published.
    public static func rejection(
        zones: [ForwardZone],
        overrides: [DNSOverride]
    ) -> DNSPolicySemanticRejection? {
        rejection(zones: zones, overrides: overrides, dylib: .shared)
    }

    static func rejection(
        zones: [ForwardZone],
        overrides: [DNSOverride],
        dylib: CoreDylib
    ) -> DNSPolicySemanticRejection? {
        failure(zones: zones, overrides: overrides, dylib: dylib).map { DNSPolicySemanticRejection($0.reason) }
    }

    /// `rejection`, as `.rejected` for a record the core refused and
    /// `.unavailable` when the core gave no verdict: it could not run, refused
    /// the request or answered outside the op's schema. A writer reports the
    /// second as an internal fault, never as the caller's error.
    public static func failure(
        zones: [ForwardZone],
        overrides: [DNSOverride],
        dylib: CoreDylib = .shared
    ) -> DNSPolicyStructuralFailure? {
        let op = "policy_validate_semantic_entries"
        let document: [String: Any] = [
            "customZones": zones.map {
                ["domain": $0.domain, "forwardIP": $0.forwardIP, "enabled": $0.enabled] as [String: Any]
            },
            "dnsOverrides": overrides.map {
                ["domain": $0.domain, "qtype": $0.qtype, "value": $0.value, "enabled": $0.enabled]
                    as [String: Any]
            },
        ]
        switch run(["op": op], document: document, dylib: dylib) {
        case .failure(let unavailable):
            return .unavailable(reason: unavailable.reason)
        case .success(let data):
            switch data["error"] {
            case is NSNull:
                return nil
            case let reason as String:
                return .rejected(reason: reason)
            default:
                return .unavailable(reason: malformed(op).reason)
            }
        }
    }

    /// Canonical wire form used for duplicate detection and length limits:
    /// lowercase A-labels without the root dot, `*.` kept for a wildcard
    /// owner. Mirrors `domain_name::canonicalize`.
    public static func canonicalName(
        _ input: String,
        role: DNSPolicyNameRole
    ) -> Result<String, DNSPolicySemanticRejection> {
        canonicalName(input, role: role, dylib: .shared)
    }

    static func canonicalName(
        _ input: String,
        role: DNSPolicyNameRole,
        dylib: CoreDylib
    ) -> Result<String, DNSPolicySemanticRejection> {
        let op = "domain_canonicalize"
        switch run(["op": op, "name": input, "role": role.wireName], dylib: dylib) {
        case .failure(let unavailable):
            return .failure(unavailable)
        case .success(let data):
            switch (data["canonical"], data["error"]) {
            case (let canonical as String, is NSNull):
                return .success(canonical)
            case (is NSNull, let reason as String):
                return .failure(DNSPolicySemanticRejection(reason))
            default:
                return .failure(malformed(op))
            }
        }
    }

    /// The one gate for a name that appears in RDATA (CNAME, PTR, NS, MX).
    /// Used by the App UI, the App's file fallback and the agent's save path
    /// so the three cannot drift. Mirrors `domain_name::validate_rdata_target`.
    public static func targetNameRejection(
        _ value: String
    ) -> DNSPolicySemanticRejection? {
        targetNameRejection(value, dylib: .shared)
    }

    static func targetNameRejection(
        _ value: String,
        dylib: CoreDylib
    ) -> DNSPolicySemanticRejection? {
        let op = "domain_canonicalize"
        switch run(["op": op, "name": value, "role": "rdata_target"], dylib: dylib) {
        case .failure(let unavailable):
            return unavailable
        case .success(let data):
            // `rdata_target` only validates, so `canonical` is always null.
            switch (data["canonical"], data["error"]) {
            case (is NSNull, is NSNull):
                return nil
            case (is NSNull, let reason as String):
                return DNSPolicySemanticRejection(reason)
            default:
                return malformed(op)
            }
        }
    }

    private static let logger = Logger(subsystem: "app.macdns", category: "DNSPolicySemanticPolicy")

    /// The `data` object of one op, or the rejection that stands in for it.
    /// `ConfigOp` logs why the core gave none.
    private static func run(
        _ meta: [String: Any],
        document: [String: Any]? = nil,
        dylib: CoreDylib
    ) -> Result<[String: Any], DNSPolicySemanticRejection> {
        let op = meta["op"] as? String ?? "?"
        var documentData: Data?
        if let document {
            guard let encoded = try? JSONSerialization.data(withJSONObject: document) else {
                return .failure(malformed(op))
            }
            documentData = encoded
        }
        return ConfigOp.run(meta, doc1: documentData, dylib: dylib).mapError(rejection)
    }

    private static func rejection(_ error: ConfigOpError) -> DNSPolicySemanticRejection {
        DNSPolicySemanticRejection(error.localizedDescription)
    }

    /// A request or answer outside the op's schema. `ConfigOp.run` cannot see
    /// it, so it is logged here.
    private static func malformed(_ op: String) -> DNSPolicySemanticRejection {
        let error = ConfigOpError.malformedExchange(op: op)
        logger.error("\(error.localizedDescription, privacy: .public)")
        return rejection(error)
    }
}
