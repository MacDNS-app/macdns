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
