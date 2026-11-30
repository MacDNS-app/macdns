// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
@testable import Shared

@testable import MacDNS

// Reads of configuration-core answers the App never makes, kept for the
// characterization and conformance tests that pin those answers.

extension DomainValidator {
    static func isValid(_ domain: String, allowsSingleLabelHost: Bool = false) -> Bool {
        if case .success = validate(domain, allowsSingleLabelHost: allowsSingleLabelHost) { return true }
        return false
    }

    /// `canonical_host` of `ui_validate_domain`, nil when a label cannot be
    /// encoded or the core cannot answer.
    static func canonicalHost(_ domain: String) -> String? {
        let op = "ui_validate_domain"
        let meta: [String: Any] = ["op": op, "domain": domain, "allows_single_label_host": true]
        return try? ConfigOp.run(meta).flatMap { ConfigOp.nullableString($0, "canonical_host", op: op) }.get()
    }

    /// `ui_reserved_tlds`: TLDs reserved for local, testing and internal use.
    static var reservedTLDs: Set<String> {
        let op = "ui_reserved_tlds"
        // A core that cannot answer fails the test instead of yielding an empty set.
        return Set(try! ConfigOp.run(["op": op]).flatMap { ConfigOp.strings($0, "tlds", op: op) }.get())
    }

    static func validateIPv4(_ ip: String) -> Result<Void, ValidationError> {
        validateIP(ip, family: "ipv4")
    }

    static func validateIPv6(_ ip: String) -> Result<Void, ValidationError> {
        validateIP(ip, family: "ipv6")
    }

    private static func validateIP(_ value: String, family: String) -> Result<Void, ValidationError> {
        let op = "ui_validate_ip"
        switch ConfigOp.run(["op": op, "value": value, "family": family])
            .flatMap({ ConfigOp.nullableString($0, "error", op: op) })
        {
        case .success(nil): return .success(())
        case .success(let error?): return .failure(.message(error))
        case .failure(let error): return .failure(.message(error.localizedDescription))
        }
    }
}

extension DNSResolverAddressParser {
    static func isIPAddress(_ value: String) -> Bool {
        let op = "address_inspect"
        return (try? ConfigOp.run(["op": op, "value": value]).flatMap { ConfigOp.boolean($0, "is_ip_address", op: op) }
            .get()) ?? false
    }

    static func unusableForwardTargetKind(_ value: String) -> String? {
        let op = "address_inspect"
        return try? ConfigOp.run(["op": op, "value": value])
            .flatMap { ConfigOp.nullableString($0, "unusable_kind", op: op) }.get()
    }
}

extension DNSPolicyStructuralPolicy {
    static func validateAndNormalize(
        _ candidate: [String: Any],
        dylib: CoreDylib = .shared
    ) -> ValidatedDNSPolicyConfig? {
        try? validate(candidate, dylib: dylib).get()
    }
}

extension DNSPolicySemanticPolicy {
    /// `domain_canonicalize` with the `rdata_target` role: why a name in RDATA
    /// is refused, nil when it is accepted.
    static func targetNameRejection(
        _ value: String,
        dylib: CoreDylib = .shared
    ) -> DNSPolicySemanticRejection? {
        let op = "domain_canonicalize"
        switch ConfigOp.run(["op": op, "name": value, "role": "rdata_target"], dylib: dylib)
            .flatMap({ ConfigOp.nullableString($0, "error", op: op) })
        {
        case .success(nil): return nil
        case .success(let reason?): return DNSPolicySemanticRejection(reason)
        case .failure(let error): return DNSPolicySemanticRejection(error.localizedDescription)
        }
    }
}

extension ConfigRevisionPolicy {
    /// `revision_canonical_payload`: `config` without `timestamp` and
    /// `configRevision`, keys sorted, numbers as exact decimals.
    static func canonicalPayload(_ config: [String: Any]) throws -> Data {
        let op = "revision_canonical_payload"
        guard let document = ConfigOp.storeDocument(config) else { throw ConfigOpError.malformedExchange(op: op) }
        let data = try ConfigOp.store(["op": op], doc1: document).get()
        guard let payload = data["payload"] as? String else { throw ConfigOpError.malformedExchange(op: op) }
        return Data(payload.utf8)
    }
}
