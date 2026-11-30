// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared
import XCTest

@testable import MacDNS

/// Gate 2A characterization of the `dns_config_validate_json` ops (Fatia 1B).
///
/// Each `Tests/Fixtures/config-abi/validate-<op>.json` holds the `meta` and
/// `doc1` a caller sends and the `data` object the op must return. The
/// `baseline` column is what the Swift code returns today, the `approved`
/// column (present only where it differs) is the result the CTO approved for
/// the Rust port. `Tests/Fixtures/config-abi/README.md` defines every schema.
///
/// The test drives the public Swift APIs through `ConfigABISwiftOracle`, so it
/// is the Swift side of the Gate 5 differential oracle. An op whose Swift API
/// is already a facade over the dylib is listed in `facadeOps` and checked
/// against `approved` (else `baseline`). Every other op is checked against
/// `baseline`.
///
/// `policy_validate_structural` is a facade but stays on `baseline` in 1B: it
/// sends only the known entry fields to the dylib and keeps every other key,
/// the decision 6 numbers included, as Foundation decoded them. Its `approved`
/// column is checked against the dylib by `cargo test -p macdns-config` and
/// `DNSPolicyStructuralFacadeTests`.
final class ConfigABICharacterizationTests: XCTestCase {
    private static let facadeOps: Set<String> = [
        "domain_canonicalize", "address_inspect", "address_parse_dhcp_option6", "address_merge_servers",
        "policy_validate_semantic", "policy_build_runtime_snapshot",
        "ui_validate_domain", "ui_validate_ip", "ui_public_tld_warning", "ui_reserved_tlds",
        "policy_metadata", "canonicalize_doh_providers",
        "ui_validate_override_value", "ui_validate_cname_exclusivity",
    ]

    private static func column(_ op: String) -> ConfigABIFixture.Column {
        facadeOps.contains(op) ? .approved : .baseline
    }

    func testDomainCanonicalize() throws { try check("domain_canonicalize") }
    func testDomainClaimsSubnamesHasNoSwiftImplementation() throws {
        let fixture = try ConfigABIFixture.load("domain_claims_subnames")
        XCTAssertEqual(fixture.baselineSource, "rust")
        XCTAssertFalse(fixture.vectors.isEmpty)
    }
    func testAddressInspect() throws { try check("address_inspect") }
    func testAddressParseDHCPOption6() throws { try check("address_parse_dhcp_option6") }
    func testAddressMergeServers() throws { try check("address_merge_servers") }
    func testUIValidateDomain() throws { try check("ui_validate_domain") }
    func testUIValidateIP() throws { try check("ui_validate_ip") }
    func testUIValidateOverrideValue() throws { try check("ui_validate_override_value") }
    func testUIPublicTLDWarning() throws { try check("ui_public_tld_warning") }
    func testUIReservedTLDs() throws { try check("ui_reserved_tlds") }
    func testPolicyMetadata() throws { try check("policy_metadata") }
    func testCanonicalizeDoHProviders() throws { try check("canonicalize_doh_providers") }
    func testPolicyValidateStructural() throws { try check("policy_validate_structural") }
    func testPolicyValidateSemantic() throws { try check("policy_validate_semantic") }
    func testPolicyBuildRuntimeSnapshot() throws { try check("policy_build_runtime_snapshot") }
    func testUIValidateCNAMEExclusivity() throws { try check("ui_validate_cname_exclusivity") }

    /// The ops live in `meta.op`, so a vector filed under the wrong fixture
    /// would test a different op than its file claims.
    func testEveryVectorNamesTheOpOfItsFile() throws {
        for op in ConfigABISwiftOracle.ops {
            let fixture = try ConfigABIFixture.load(op)
            XCTAssertEqual(fixture.op, op)
            for vector in fixture.vectors {
                XCTAssertEqual(vector.meta["op"] as? String, op, "\(op)/\(vector.name)")
            }
        }
    }

    private func check(_ op: String) throws {
        let fixture = try ConfigABIFixture.load(op)
        XCTAssertEqual(fixture.baselineSource, "swift", op)
        XCTAssertFalse(fixture.vectors.isEmpty, op)
        for vector in fixture.vectors {
            let label = "\(op)/\(vector.name)"
            let data = try ConfigABISwiftOracle.data(meta: vector.meta, doc1: vector.doc1)
            let expected = vector.expectation(Self.column(op))
            XCTAssertTrue(
                ConfigABIJSON.matches(actual: data, expected: expected),
                "\(label): got \(ConfigABIJSON.text(data)), expected \(ConfigABIJSON.text(expected))"
            )
            for numberCheck in vector.numberChecks {
                let actual = try ConfigABIJSON.numberText(in: data, at: numberCheck.path)
                XCTAssertEqual(actual, numberCheck.text(Self.column(op)), "\(label) at \(numberCheck.path)")
            }
        }
    }
}

// MARK: - Fixture

struct ConfigABIFixture {
    enum Column {
        case baseline
        case approved
    }

    struct NumberCheck {
        let path: [Any]
        let baselineText: String
        let approvedDecimal: String

        func text(_ column: Column) -> String {
            column == .baseline ? baselineText : approvedDecimal
        }
    }

    struct Vector {
        let name: String
        let meta: [String: Any]
        let doc1: Data?
        let baseline: [String: Any]
        let approved: [String: Any]?
        let numberChecks: [NumberCheck]

        func expectation(_ column: Column) -> [String: Any] {
            column == .approved ? (approved ?? baseline) : baseline
        }
    }

    let op: String
    let baselineSource: String
    let vectors: [Vector]

    static func directory(file: StaticString = #filePath) -> URL {
        URL(fileURLWithPath: "\(file)")
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("Fixtures/config-abi")
    }

    static func load(_ op: String) throws -> ConfigABIFixture {
        let url = directory().appendingPathComponent("validate-\(op).json")
        let root = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any],
            url.path
        )
        let rawVectors = try XCTUnwrap(root["vectors"] as? [[String: Any]], url.path)
        return ConfigABIFixture(
            op: try XCTUnwrap(root["op"] as? String),
            baselineSource: try XCTUnwrap(root["baseline_source"] as? String),
            vectors: try rawVectors.map(vector)
        )
    }

    private static func vector(_ raw: [String: Any]) throws -> Vector {
        let name = try XCTUnwrap(raw["name"] as? String)
        let doc1: Data?
        if let text = raw["doc1_text"] as? String {
            doc1 = Data(text.utf8)
        } else if let object = raw["doc1"] {
            doc1 = try JSONSerialization.data(withJSONObject: object, options: [.fragmentsAllowed])
        } else {
            doc1 = nil
        }
        let checks = (raw["number_checks"] as? [[String: Any]] ?? []).map {
            NumberCheck(
                path: $0["path"] as? [Any] ?? [],
                baselineText: $0["baseline_text"] as? String ?? "",
                approvedDecimal: $0["approved_decimal"] as? String ?? ""
            )
        }
        return Vector(
            name: name,
            meta: try XCTUnwrap(raw["meta"] as? [String: Any], name),
            doc1: doc1,
            baseline: try XCTUnwrap(raw["baseline"] as? [String: Any], name),
            approved: raw["approved"] as? [String: Any],
            numberChecks: checks
        )
    }
}

// MARK: - Swift oracle

/// Maps each op onto the Swift API that implements it today. Field names and
/// shapes follow `Tests/Fixtures/config-abi/README.md`. Documents travel as
/// `document` (a JSON value) instead of `document_b64`, which is transport.
enum ConfigABISwiftOracle {
    struct InvalidArgument: Error, CustomStringConvertible {
        let description: String
    }

    static let ops = [
        "domain_canonicalize", "domain_claims_subnames", "address_inspect",
        "address_parse_dhcp_option6", "address_merge_servers", "ui_validate_domain",
        "ui_validate_ip", "ui_validate_override_value", "ui_public_tld_warning",
        "ui_reserved_tlds", "policy_metadata", "canonicalize_doh_providers",
        "policy_validate_structural", "policy_validate_semantic",
        "policy_build_runtime_snapshot", "ui_validate_cname_exclusivity",
    ]

    static func data(meta: [String: Any], doc1: Data?) throws -> [String: Any] {
        switch try string(meta, "op") {
        case "domain_canonicalize":
            return try domainCanonicalize(meta)
        case "address_inspect":
            let value = try string(meta, "value")
            return [
                "is_ip_address": DNSResolverAddressParser.isIPAddress(value),
                "unusable_kind": optional(DNSResolverAddressParser.unusableForwardTargetKind(value)),
                "usable_forward_target": DNSResolverAddressParser.isUsableForwardTarget(value),
            ]
        case "address_parse_dhcp_option6":
            let option6 = try base64(meta, "option6_b64")
            return ["servers": DNSResolverAddressParser.ipv4Addresses(fromDHCPOption6: option6)]
        case "address_merge_servers":
            return try mergeServers(meta)
        case "ui_validate_domain":
            let domain = try string(meta, "domain")
            let singleLabel = try bool(meta, "allows_single_label_host")
            return [
                "error": error(DomainValidator.validate(domain, allowsSingleLabelHost: singleLabel)),
                "canonical_host": optional(DomainValidator.canonicalHost(domain)),
                "comparable_domain": DomainValidator.comparableDomain(domain),
            ]
        case "ui_validate_ip":
            return try validateIP(meta)
        case "ui_validate_override_value":
            let result = DomainValidator.validateOverrideValue(
                try string(meta, "value"),
                forType: try string(meta, "qtype")
            )
            return ["error": error(result)]
        case "ui_public_tld_warning":
            let warning = DomainValidator.publicTLDWarning(forOverrideDomain: try string(meta, "domain"))
            return ["warning": optional(warning)]
        case "ui_reserved_tlds":
            return ["tlds": DomainValidator.reservedTLDs.sorted()]
        case "policy_metadata":
            return policyMetadata()
        case "canonicalize_doh_providers":
            let providers = try XCTUnwrap(meta["providers"] as? [String], "providers")
            return ["providers": DoHProviderID.canonicalized(providers).map(\.rawValue)]
        case "policy_validate_structural":
            guard let validated = DNSPolicyStructuralPolicy.validateAndNormalize(try document(doc1)) else {
                return ["error": "*", "document": NSNull()]
            }
            return ["error": NSNull(), "document": validated.normalizedConfig]
        case "policy_validate_semantic":
            guard let validated = DNSPolicyStructuralPolicy.validateAndNormalize(try document(doc1)) else {
                return ["stage": "structural", "error": "*"]
            }
            let rejection = DNSPolicySemanticPolicy.rejection(
                zones: validated.customZones,
                overrides: validated.dnsOverrides
            )
            return [
                "stage": rejection == nil ? NSNull() as Any : "semantic",
                "error": optional(rejection?.reason),
            ]
        case "policy_build_runtime_snapshot":
            return try runtimeSnapshot(doc1)
        case "ui_validate_cname_exclusivity":
            return try cnameExclusivity(meta, doc1)
        case let op:
            throw InvalidArgument(description: "no Swift implementation for \(op)")
        }
    }

    private static func domainCanonicalize(_ meta: [String: Any]) throws -> [String: Any] {
        let name = try string(meta, "name")
        let role: DNSPolicyNameRole
        switch try string(meta, "role") {
        case "override_owner": role = .overrideOwner
        case "forward_zone": role = .forwardZone
        case "rdata_target":
            let rejection = DNSPolicySemanticPolicy.targetNameRejection(name)
            return ["canonical": NSNull(), "error": optional(rejection?.reason)]
        case let other: throw InvalidArgument(description: "role \(other)")
        }
        switch DNSPolicySemanticPolicy.canonicalName(name, role: role) {
        case .success(let canonical): return ["canonical": canonical, "error": NSNull()]
        case .failure(let rejection): return ["canonical": NSNull(), "error": rejection.reason]
        }
    }

    private static func mergeServers(_ meta: [String: Any]) throws -> [String: Any] {
        let globalDNS: [String: Any]?
        switch meta["global_servers"] {
        case let servers as [String]: globalDNS = ["ServerAddresses": servers]
        case is NSNull: globalDNS = nil
        default: throw InvalidArgument(description: "global_servers")
        }
        let option6: Data? = meta["option6_b64"] is NSNull ? nil : try base64(meta, "option6_b64")
        return ["servers": DNSResolverAddressParser.serverAddresses(globalDNS: globalDNS, dhcpOption6: option6)]
    }

    private static func validateIP(_ meta: [String: Any]) throws -> [String: Any] {
        let value = try string(meta, "value")
        switch try string(meta, "family") {
        case "ipv4": return ["error": error(DomainValidator.validateIPv4(value))]
        case "ipv6": return ["error": error(DomainValidator.validateIPv6(value))]
        case "forward_target": return ["error": error(DomainValidator.validateIP(value))]
        case let other: throw InvalidArgument(description: "family \(other)")
        }
    }

    private static func policyMetadata() -> [String: Any] {
        let history = QueryHistorySettings.default
        return [
            "history_retention_day_choices": QueryHistorySettings.retentionDayChoices,
            "history_popular_count_choices": QueryHistorySettings.popularCountChoices,
            "history_popular_day_choices": QueryHistorySettings.popularDayChoices,
            "history_default_enabled": history.enabled,
            "history_default_retention_days": history.retentionDays,
            "history_default_popular_count": history.popularCount,
            "history_default_popular_days": history.popularDays,
            "doh_provider_ids": DoHProviderID.allCases.map(\.rawValue),
            "doh_default_provider_ids": DoHProviderID.defaultProviders.map(\.rawValue),
            "doh_dispatch_mode_ids": DoHDispatchMode.allCases.sorted { $0.ffiValue < $1.ffiValue }.map(\.rawValue),
            "doh_default_dispatch_mode": DoHDispatchMode.defaultMode.rawValue,
        ]
    }

    /// The document `MacDNSAgent.replayPolicy` hands to
    /// `ResolverModule.applyPolicySnapshot`.
    private static func runtimeSnapshot(_ doc1: Data?) throws -> [String: Any] {
        switch DNSPolicyStructuralPolicy.runtimeSnapshot(try document(doc1)) {
        case .failure(let rejection):
            return ["error": rejection.reason, "document": NSNull()]
        case .success(let snapshot):
            return ["error": NSNull(), "document": try JSONSerialization.jsonObject(with: snapshot)]
        }
    }

    private static func cnameExclusivity(_ meta: [String: Any], _ doc1: Data?) throws -> [String: Any] {
        let excludeID: UUID?
        switch meta["exclude_id"] {
        case is NSNull: excludeID = nil
        case let raw as String:
            guard let id = UUID(uuidString: raw) else { throw InvalidArgument(description: "exclude_id") }
            excludeID = id
        default: throw InvalidArgument(description: "exclude_id")
        }
        guard let overrides = try document(doc1)["dnsOverrides"],
            let validated = DNSPolicyStructuralPolicy.validateAndNormalize(["dnsOverrides": overrides])
        else {
            throw InvalidArgument(description: "dnsOverrides")
        }
        let conflict = DomainValidator.validateCNAMEExclusivity(
            domain: try string(meta, "domain"),
            qtype: try string(meta, "qtype"),
            existingOverrides: validated.dnsOverrides,
            excludeId: excludeID
        )
        return ["error": optional(conflict)]
    }

    private static func document(_ doc1: Data?) throws -> [String: Any] {
        guard let doc1, let object = try JSONSerialization.jsonObject(with: doc1) as? [String: Any] else {
            throw InvalidArgument(description: "doc1 must be a JSON object")
        }
        return object
    }

    private static func string(_ meta: [String: Any], _ key: String) throws -> String {
        guard let value = meta[key] as? String else { throw InvalidArgument(description: key) }
        return value
    }

    private static func bool(_ meta: [String: Any], _ key: String) throws -> Bool {
        guard let value = meta[key], CFGetTypeID(value as CFTypeRef) == CFBooleanGetTypeID() else {
            throw InvalidArgument(description: key)
        }
        return value as? Bool ?? false
    }

    private static func base64(_ meta: [String: Any], _ key: String) throws -> Data {
        guard let data = Data(base64Encoded: try string(meta, key)) else {
            throw InvalidArgument(description: key)
        }
        return data
    }

    private static func optional(_ value: String?) -> Any {
        value.map { $0 as Any } ?? NSNull()
    }

    private static func error(_ result: Result<Void, DomainValidator.ValidationError>) -> Any {
        if case .failure(let error) = result { return error.localizedDescription }
        return NSNull()
    }
}

// MARK: - Strict JSON comparison

/// `NSDictionary` equality treats `true` and `1` as equal, which would hide
/// the strict-Bool contract, so values are compared by their JSON kind.
enum ConfigABIJSON {
    /// `"*"` in an expectation stands for any non-empty string: the op must
    /// reject, but the baseline has no reason text to freeze.
    static func matches(actual: Any?, expected: Any?) -> Bool {
        switch (actual, expected) {
        case (let actual as String, "*" as String):
            return !actual.isEmpty
        case (is NSNull, is NSNull), (nil, nil):
            return true
        case (let actual as [String: Any], let expected as [String: Any]):
            return Set(actual.keys) == Set(expected.keys)
                && expected.allSatisfy { matches(actual: actual[$0.key], expected: $0.value) }
        case (let actual as [Any], let expected as [Any]):
            return actual.count == expected.count
                && zip(actual, expected).allSatisfy { matches(actual: $0, expected: $1) }
        case (let actual as String, let expected as String):
            return actual == expected
        case (let actual as NSNumber, let expected as NSNumber):
            return isBool(actual) == isBool(expected) && actual == expected
        default:
            return false
        }
    }

    static func numberText(in data: [String: Any], at path: [Any]) throws -> String {
        var current: Any? = data
        for step in path {
            switch step {
            case let key as String: current = (current as? [String: Any])?[key]
            case let index as Int: current = (current as? [Any]).flatMap { index < $0.count ? $0[index] : nil }
            default: current = nil
            }
        }
        let value = try XCTUnwrap(current as? NSNumber, "no number at \(path)")
        return String(decoding: try JSONSerialization.data(withJSONObject: value, options: [.fragmentsAllowed]), as: UTF8.self)
    }

    static func text(_ value: Any) -> String {
        guard
            let data = try? JSONSerialization.data(
                withJSONObject: value,
                options: [.sortedKeys, .fragmentsAllowed, .withoutEscapingSlashes]
            )
        else { return "\(value)" }
        return String(decoding: data, as: UTF8.self)
    }

    private static func isBool(_ number: NSNumber) -> Bool {
        CFGetTypeID(number as CFTypeRef) == CFBooleanGetTypeID()
    }
}
