// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared

/// Facade over the Settings ops of `dns_config_validate_json`
/// (`macdns_config::ui_validation` and the `ui_validate_*` ops), so the App
/// checks names, addresses and record values exactly as the resolver does.
/// Shapes and messages: `Tests/Fixtures/config-abi/README.md`.
///
/// When the configuration core cannot answer, every check fails closed with
/// the reason as its message: nothing validates and nothing can be added.
struct DomainValidator {
    enum ValidationError: Error {
        case message(String)

        var localizedDescription: String {
            switch self {
            case .message(let text):
                return text
            }
        }
    }

    // MARK: - Reserved TLDs

    /// TLDs reserved for local, testing and internal use. Single-label
    /// wildcards (*.tld), and single-label names outside override owners, are
    /// allowed only for these. Like `PolicyMetadata`, a core that cannot list
    /// them stops the process.
    static var reservedTLDs: Set<String> {
        let op = "ui_reserved_tlds"
        switch ConfigOp.run(["op": op]).flatMap({ ConfigOp.strings($0, "tlds", op: op) }) {
        case .success(let tlds):
            return Set(tlds)
        case .failure(let error):
            // Deliberate: a bundle whose core cannot answer is damaged, like a missing linked framework.
            preconditionFailure("reserved TLDs unavailable: \(error.localizedDescription)")
        }
    }

    // MARK: - Domains

    /// A leading `*.` makes `domain` a wildcard.
    /// - Parameters:
    ///   - allowsSingleLabelHost: Accepts any exact single-label name such as
    ///     `server`. Only override owners allow it.
    static func validate(_ domain: String, allowsSingleLabelHost: Bool = false) -> Result<Void, ValidationError> {
        switch inspect(domain, allowsSingleLabelHost: allowsSingleLabelHost) {
        case .success(let inspection):
            return verdict(inspection.error)
        case .failure(let error):
            return .failure(.message(error.localizedDescription))
        }
    }

    /// A forward-zone apex. `ui_validate_domain` judges a `*.` name as a
    /// wildcard owner, so the apex must also pass the save gate's
    /// forward-zone role, which refuses any wildcard. The editor's own
    /// message comes first, so a fault it names keeps its wording.
    static func validateForwardZone(_ domain: String) -> Result<Void, ValidationError> {
        validate(domain).flatMap {
            DNSPolicySemanticPolicy.canonicalName(domain, role: .forwardZone)
                .map { _ in () }
                .mapError { .message($0.reason) }
        }
    }

    @discardableResult
    static func validateForwardZoneWithErrorBinding(_ domain: String, errorBinding: inout String?) -> Bool {
        bind(domain, validateForwardZone(domain), to: &errorBinding)
    }

    static func isValid(_ domain: String, allowsSingleLabelHost: Bool = false) -> Bool {
        if case .success = validate(domain, allowsSingleLabelHost: allowsSingleLabelHost) { return true }
        return false
    }

    /// Canonical wire form used for duplicate detection: trailing root dot
    /// removed, labels lowercased and IDN labels encoded the way the resolver
    /// encodes them, so `münchen.de` and `xn--mnchen-3ya.de` collide. Nil when
    /// a label cannot be encoded or the core cannot answer.
    static func canonicalHost(_ domain: String) -> String? {
        try? inspect(domain, allowsSingleLabelHost: true).get().canonicalHost
    }

    /// `canonicalHost`, or the lowercased input when it cannot be encoded.
    /// When the core cannot answer, the lowercased input as well: plain ASCII
    /// names still match their own records, and adding a record is refused by
    /// `validate` anyway.
    static func comparableDomain(_ domain: String) -> String {
        (try? inspect(domain, allowsSingleLabelHost: true).get().comparableDomain) ?? domain.lowercased()
    }

    private struct DomainInspection {
        let error: String?
        let canonicalHost: String?
        let comparableDomain: String
    }

    private static func inspect(
        _ domain: String,
        allowsSingleLabelHost: Bool
    ) -> Result<DomainInspection, ConfigOpError> {
        let op = "ui_validate_domain"
        let meta: [String: Any] = ["op": op, "domain": domain, "allows_single_label_host": allowsSingleLabelHost]
        return ConfigOp.run(meta).flatMap { data in
            Result {
                guard let comparable = data["comparable_domain"] as? String else {
                    throw ConfigOpError.malformedExchange(op: op)
                }
                return DomainInspection(
                    error: try ConfigOp.nullableString(data, "error", op: op).get(),
                    canonicalHost: try ConfigOp.nullableString(data, "canonical_host", op: op).get(),
                    comparableDomain: comparable
                )
            }
            .mapError { $0 as? ConfigOpError ?? .malformedExchange(op: op) }
        }
    }

    // MARK: - IP Addresses

    static func validateIPv4(_ ip: String) -> Result<Void, ValidationError> {
        validateIP(ip, family: "ipv4")
    }

    static func validateIPv6(_ ip: String) -> Result<Void, ValidationError> {
        validateIP(ip, family: "ipv6")
    }

    /// An address usable as a DNS forward target. An unspecified, IPv4
    /// broadcast or multicast address is refused. Loopback and host-owned
    /// addresses stay valid, because a local resolver may listen on port 53.
    static func validateIP(_ ip: String) -> Result<Void, ValidationError> {
        validateIP(ip, family: "forward_target")
    }

    private static func validateIP(_ value: String, family: String) -> Result<Void, ValidationError> {
        errorOp(["op": "ui_validate_ip", "value": value, "family": family])
    }

    @discardableResult
    static func validateIPWithErrorBinding(_ ip: String, errorBinding: inout String?) -> Bool {
        bind(ip, validateIP(ip), to: &errorBinding)
    }

    // MARK: - DNS Override Values

    /// The editor's check for a record value. Types without a rule accept any
    /// value; the save gate is stricter.
    static func validateOverrideValue(_ value: String, forType qtype: String) -> Result<Void, ValidationError> {
        errorOp(["op": "ui_validate_override_value", "value": value, "qtype": qtype])
    }

    @discardableResult
    static func validateOverrideValueWithErrorBinding(
        _ value: String,
        forType qtype: String,
        errorBinding: inout String?
    ) -> Bool {
        bind(value, validateOverrideValue(value, forType: qtype), to: &errorBinding)
    }

    // MARK: - SwiftUI Binding Helpers

    @discardableResult
    static func validateWithErrorBinding(
        _ domain: String,
        allowsSingleLabelHost: Bool = false,
        errorBinding: inout String?
    ) -> Bool {
        bind(domain, validate(domain, allowsSingleLabelHost: allowsSingleLabelHost), to: &errorBinding)
    }

    /// An empty field has no message yet and is not valid.
    private static func bind(
        _ input: String,
        _ result: @autoclosure () -> Result<Void, ValidationError>,
        to errorBinding: inout String?
    ) -> Bool {
        guard !input.isEmpty else {
            errorBinding = nil
            return false
        }
        switch result() {
        case .success:
            errorBinding = nil
            return true
        case .failure(let error):
            errorBinding = error.localizedDescription
            return false
        }
    }

    // MARK: - Public TLD Collision Warning

    /// Non-blocking warning for an exact single-label override owner that is
    /// also a delegated public TLD. The resolver answers such an owner only for
    /// the bare name, so names under the TLD keep resolving. Nil as well when
    /// the core cannot answer, since the warning never blocks.
    static func publicTLDWarning(forOverrideDomain domain: String) -> String? {
        let op = "ui_public_tld_warning"
        return try? ConfigOp.run(["op": op, "domain": domain])
            .flatMap { ConfigOp.nullableString($0, "warning", op: op) }
            .get()
    }

    // MARK: - CNAME Exclusivity Validation

    /// Why a `qtype` override for `domain` conflicts with `existingOverrides`:
    /// a duplicate name and type, CNAME beside another type, or a wildcard
    /// beside a specific override of the same base. Names compare in canonical
    /// IDNA form. When the core cannot answer, the reason is returned, so the
    /// override is not added.
    static func validateCNAMEExclusivity(
        domain: String,
        qtype: String,
        existingOverrides: [DNSOverride],
        excludeId: UUID? = nil
    ) -> String? {
        let overrides: [[String: Any]] = existingOverrides.map {
            ["id": $0.id.uuidString, "domain": $0.domain, "value": $0.value, "qtype": $0.qtype, "enabled": $0.enabled]
        }
        guard let doc1 = try? JSONSerialization.data(withJSONObject: ["dnsOverrides": overrides]) else {
            return ConfigOpError.malformedExchange(op: "ui_validate_cname_exclusivity").localizedDescription
        }
        let meta: [String: Any] = [
            "op": "ui_validate_cname_exclusivity",
            "domain": domain,
            "qtype": qtype,
            "exclude_id": excludeId.map { $0.uuidString as Any } ?? NSNull(),
        ]
        switch errorOp(meta, doc1: doc1) {
        case .success: return nil
        case .failure(let error): return error.localizedDescription
        }
    }

    // MARK: - List Admission

    /// Why the save gate would refuse `zones` once `zone` replaces the entry
    /// with its ID, or is added when none has it. Field checks see one entry,
    /// so two spellings of one apex (`a.example`, `Ａ.example`) pass them.
    /// `zone` goes last, so a duplicate is reported against it. The gate
    /// checks zones apart from overrides, so none are sent. Nil when the list
    /// passes. When the core cannot answer, the reason is returned.
    static func zoneListRejection(saving zone: ForwardZone, in zones: [ForwardZone]) -> String? {
        DNSPolicySemanticPolicy.rejection(
            zones: zones.filter { $0.id != zone.id } + [zone], overrides: []
        )?.reason
    }

    // MARK: - Ops

    /// An op whose `data` is `{error: string | null}`.
    private static func errorOp(_ meta: [String: Any], doc1: Data? = nil) -> Result<Void, ValidationError> {
        let op = meta["op"] as? String ?? "?"
        switch ConfigOp.run(meta, doc1: doc1).flatMap({ ConfigOp.nullableString($0, "error", op: op) }) {
        case .success(let error):
            return verdict(error)
        case .failure(let error):
            return .failure(.message(error.localizedDescription))
        }
    }

    private static func verdict(_ error: String?) -> Result<Void, ValidationError> {
        error.map { .failure(.message($0)) } ?? .success(())
    }
}
