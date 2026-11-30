// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import os

public struct ValidatedDNSPolicyConfig {
    public let normalizedConfig: [String: Any]
    public let customZones: [ForwardZone]
    public let dnsOverrides: [DNSOverride]
}

/// Structural check of `customZones` and `dnsOverrides`, decided by
/// `policy_validate_structural` in the configuration core
/// (`macdns_config::policy_structural`, rules in
/// `Tests/Fixtures/config-abi/README.md`).
///
/// It judges documents already in memory: an XPC payload, a Settings edit, a
/// policy to replay. Nothing read from or written to `state.json` passes
/// through it: the core's store ops validate the bytes on disk themselves.
///
/// Only the fields the rules read cross the bridge: for each entry of the two
/// collections, `id`, `domain`, `forwardIP`, `enabled` for a zone and `id`,
/// `domain`, `value`, `qtype`, `enabled` for an override. Every other key, at
/// the top level and inside entries, stays in this dictionary and is merged
/// back untouched. Foundation would re-encode those values for the bridge, and
/// a document holding large exponents grows past the 96 MiB `doc1` limit that
/// way (`100000000000000000e127` becomes 145 digits), so a valid payload would
/// be refused.
///
/// Why `validate` gave no validated document.
public enum DNSPolicyStructuralFailure: Error, Equatable {
    /// The core judged the document and refused it.
    case rejected(reason: String)
    /// The core gave no verdict: it could not run, refused the request or
    /// answered outside its contract. The document may be valid, so a caller
    /// treats it like a file it cannot read: it keeps the file, moves nothing
    /// aside and writes no defaults over it.
    case unavailable(reason: String)

    public var reason: String {
        switch self {
        case .rejected(let reason), .unavailable(let reason): return reason
        }
    }
}

/// When the core cannot answer, no Swift copy of the rules decides instead.
/// `validate` reports it as `.unavailable`. `validateAndNormalize` folds both
/// failures into `nil` and serves only callers that refuse either way.
public enum DNSPolicyStructuralPolicy {
    private struct Collection {
        let key: String
        let fields: Set<String>
    }

    private static let zones = Collection(
        key: "customZones",
        fields: ["id", "domain", "forwardIP", "enabled"]
    )
    private static let overrides = Collection(
        key: "dnsOverrides",
        fields: ["id", "domain", "value", "qtype", "enabled"]
    )
    private static let meta: [String: Any] = ["op": "policy_validate_structural"]
    private static let logger = Logger(subsystem: "app.macdns", category: "DNSPolicyStructuralPolicy")

    public static func validateAndNormalize(
        _ candidate: [String: Any]
    ) -> ValidatedDNSPolicyConfig? {
        try? validate(candidate, dylib: .shared).get()
    }

    static func validateAndNormalize(
        _ candidate: [String: Any],
        dylib: CoreDylib
    ) -> ValidatedDNSPolicyConfig? {
        try? validate(candidate, dylib: dylib).get()
    }

    public static func validate(
        _ candidate: [String: Any],
        dylib: CoreDylib = .shared
    ) -> Result<ValidatedDNSPolicyConfig, DNSPolicyStructuralFailure> {
        guard let doc1 = projectedDocument(candidate) else {
            return .failure(.rejected(reason: "an entry holds a value JSON cannot carry"))
        }
        let answer: [String: Any]
        // `ConfigOp` logs why the core gave no answer.
        switch ConfigOp.run(meta, doc1: doc1, dylib: dylib) {
        case .success(let data):
            answer = data
        case .failure(let error):
            return .failure(.unavailable(reason: error.localizedDescription))
        }
        // Only these two pairs are verdicts. Any other answer, such as an
        // error beside a document, is no verdict and must not quarantine a
        // file the core may accept.
        let encoded: String
        switch (answer["error"], answer["document_b64"]) {
        case (let reason as String, is NSNull):
            return .failure(.rejected(reason: reason))
        case (is NSNull, let document as String):
            encoded = document
        default:
            return unexpectedAnswer("error and document_b64 are not one verdict")
        }
        guard let bytes = Data(base64Encoded: encoded) else {
            return unexpectedAnswer("document_b64 is not base64")
        }
        // `JSONDecoder`, not `JSONSerialization`: Darwin's `JSONSerialization`
        // drops a leading U+FEFF from every string it decodes, which would
        // change a TXT value before semantic admission and `state.json` see it.
        guard let document = try? JSONDecoder().decode(CanonicalDocument.self, from: bytes) else {
            return unexpectedAnswer("document_b64 does not hold both collections with their canonical fields")
        }
        let zoneModels = document.customZones.compactMap(\.model)
        let overrideModels = document.dnsOverrides.compactMap(\.model)
        guard
            zoneModels.count == document.customZones.count,
            overrideModels.count == document.dnsOverrides.count
        else {
            return unexpectedAnswer("an accepted entry has an id that is not a UUID")
        }
        guard
            let mergedZones = merge(document.customZones.map(\.fields), into: candidate[zones.key]),
            let mergedOverrides = merge(document.dnsOverrides.map(\.fields), into: candidate[overrides.key])
        else {
            return unexpectedAnswer("document_b64 does not line up with the entries of the request")
        }

        var normalized = candidate
        normalized[zones.key] = mergedZones
        normalized[overrides.key] = mergedOverrides
        return .success(
            ValidatedDNSPolicyConfig(
                normalizedConfig: normalized,
                customZones: zoneModels,
                dnsOverrides: overrideModels
            )
        )
    }

    /// The document `dns_apply_policy_snapshot` reads, built by
    /// `policy_build_runtime_snapshot` from the same projection as
    /// `validateAndNormalize`: structural validation, then the enabled entries
    /// in document order with names as written. The bytes are the core's,
    /// handed on unchanged. The resolver runs the semantic rules when it
    /// applies them. `.rejected` carries the structural reason, `.unavailable`
    /// why the core gave no verdict.
    public static func runtimeSnapshot(
        _ candidate: [String: Any],
        dylib: CoreDylib = .shared
    ) -> Result<Data, DNSPolicyStructuralFailure> {
        let op = "policy_build_runtime_snapshot"
        guard let doc1 = projectedDocument(candidate) else {
            return .failure(.rejected(reason: "an entry holds a value JSON cannot carry"))
        }
        switch ConfigOp.run(["op": op], doc1: doc1, dylib: dylib) {
        case .failure(let error):
            return .failure(.unavailable(reason: error.localizedDescription))
        case .success(let answer):
            switch (answer["error"], answer["document_b64"]) {
            case (let reason as String, is NSNull):
                return .failure(.rejected(reason: reason))
            case (is NSNull, let encoded as String):
                if let snapshot = Data(base64Encoded: encoded) { return .success(snapshot) }
            default:
                break
            }
            let error = ConfigOpError.malformedExchange(op: op)
            logger.error("\(error.localizedDescription, privacy: .public)")
            return .failure(.unavailable(reason: error.localizedDescription))
        }
    }

    /// `customZones` and `dnsOverrides` reduced to their known fields, as the
    /// `doc1` of a policy op. `nil` when a known field holds a value JSON
    /// cannot carry, which makes the candidate malformed.
    ///
    /// A collection, entry or known field of the wrong JSON type crosses
    /// hollowed (`hollow`): the core rejects it by its type alone, and its
    /// contents could push `doc1` past the 96 MiB limit, which the core
    /// refuses without a verdict and recovery then treats as unreadable.
    private static func projectedDocument(_ candidate: [String: Any]) -> Data? {
        var projection: [String: Any] = [:]
        for collection in [zones, overrides] {
            if let raw = candidate[collection.key] {
                projection[collection.key] = project(raw, keeping: collection.fields)
            }
        }
        guard JSONSerialization.isValidJSONObject(projection) else { return nil }
        return try? JSONSerialization.data(withJSONObject: projection)
    }

    /// Keeps only `fields` of each object entry.
    private static func project(_ raw: Any, keeping fields: Set<String>) -> Any {
        guard let entries = raw as? [Any] else { return hollow(raw) }
        return entries.map { entry -> Any in
            guard let fieldsByKey = entry as? [String: Any] else { return hollow(entry) }
            var projected: [String: Any] = [:]
            for (key, value) in fieldsByKey where fields.contains(key) {
                projected[key] = hasFieldType(key, value) ? value : hollow(value)
            }
            return projected
        }
    }

    /// Every known field is a string except `enabled`, a JSON boolean.
    private static func hasFieldType(_ key: String, _ value: Any) -> Bool {
        key == "enabled" ? isBoolean(value) : value is String
    }

    /// `value` with its JSON type and without its contents. A boolean and
    /// null are kept, and so is a value JSON cannot carry, which makes the
    /// projection fail.
    private static func hollow(_ value: Any) -> Any {
        switch value {
        case is [String: Any]: return [String: Any]()
        case is [Any]: return [Any]()
        case is String: return ""
        case _ where isBoolean(value): return value
        case is NSNumber: return 0
        default: return value
        }
    }

    private static func isBoolean(_ value: Any) -> Bool {
        guard let number = value as? NSNumber else { return false }
        return CFGetTypeID(number) == CFBooleanGetTypeID()
    }

    /// Each original entry with its known fields replaced by the canonical
    /// ones. `nil` when the answer does not line up with the request.
    private static func merge(
        _ validated: [[String: Any]],
        into raw: Any?
    ) -> [[String: Any]]? {
        let originals: [Any]
        switch raw {
        case nil: originals = []
        case let entries as [Any]: originals = entries
        default: return nil
        }
        guard originals.count == validated.count else { return nil }
        var merged: [[String: Any]] = []
        merged.reserveCapacity(validated.count)
        for (original, canonical) in zip(originals, validated) {
            guard var entry = original as? [String: Any] else { return nil }
            entry.merge(canonical) { _, canonicalValue in canonicalValue }
            merged.append(entry)
        }
        return merged
    }

    /// The answer's `document_b64`: the projection with canonical known
    /// fields, so it holds no other key.
    private struct CanonicalDocument: Decodable {
        let customZones: [CanonicalZone]
        let dnsOverrides: [CanonicalOverride]
    }

    private struct CanonicalZone: Decodable {
        let id: String
        let domain: String
        let forwardIP: String
        let enabled: Bool

        var fields: [String: Any] {
            ["id": id, "domain": domain, "forwardIP": forwardIP, "enabled": enabled]
        }

        var model: ForwardZone? {
            UUID(uuidString: id).map { ForwardZone(id: $0, domain: domain, forwardIP: forwardIP, enabled: enabled) }
        }
    }

    private struct CanonicalOverride: Decodable {
        let id: String
        let domain: String
        let value: String
        let qtype: String
        let enabled: Bool

        var fields: [String: Any] {
            ["id": id, "domain": domain, "value": value, "qtype": qtype, "enabled": enabled]
        }

        var model: DNSOverride? {
            UUID(uuidString: id).map {
                DNSOverride(id: $0, domain: domain, value: value, qtype: qtype, enabled: enabled)
            }
        }
    }

    private static func unexpectedAnswer(
        _ reason: String
    ) -> Result<ValidatedDNSPolicyConfig, DNSPolicyStructuralFailure> {
        let description = "policy_validate_structural answered outside its contract: \(reason)"
        logger.error("\(description, privacy: .public)")
        return .failure(.unavailable(reason: description))
    }
}
