// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared

/// Block and Add Local Record on the Queries page. Both write Local Records:
/// blocking a host adds A 0.0.0.0 and AAAA ::, so it can be undone from the
/// same row or from the Local Records page.
///
/// The core decides (`local_record_*` ops, `Tests/Fixtures/config-abi/README.md`)
/// and answers with indexes into the list. This type applies them and creates
/// the IDs of new records. When the core cannot answer, nothing is offered and
/// nothing changes.
enum LocalRecordShortcut {
    /// The record types the Local Records page edits.
    static var recordTypes: [String] { PolicyMetadata.current.localRecordTypes }

    enum Block: Equatable {
        case available
        case blocked
        /// Blocking would conflict with the host's own records, or the name is not a valid Local Record name.
        case unavailable(reason: String)
    }

    /// What `local_record_block` answers for `host`.
    private struct BlockPlan {
        let block: Block
        let enable: [Int]
        let add: [(qtype: String, value: String)]
    }

    static func block(for host: String, in overrides: [DNSOverride]) -> Block {
        switch blockPlan(for: host, in: overrides) {
        case .success(let plan): return plan.block
        case .failure(let error): return .unavailable(reason: error.localizedDescription)
        }
    }

    /// `overrides` with both blocking records of `host` on, or `nil` unless
    /// `block(for:in:)` is `.available`.
    static func blocking(_ host: String, in overrides: [DNSOverride]) -> [DNSOverride]? {
        guard case .success(let plan) = blockPlan(for: host, in: overrides), plan.block == .available,
            plan.enable.allSatisfy(overrides.indices.contains)
        else { return nil }
        var result = overrides
        for index in plan.enable {
            result[index].enabled = true
        }
        return result + plan.add.map { DNSOverride(domain: host, value: $0.value, qtype: $0.qtype) }
    }

    /// `overrides` without the blocking records of `host`. Its other records
    /// stay. `nil` when the core cannot answer.
    static func unblocking(_ host: String, in overrides: [DNSOverride]) -> [DNSOverride]? {
        let op = "local_record_unblock"
        guard let doc1 = document(overrides),
            let remove = try? ConfigOp.run(["op": op, "host": host], doc1: doc1)
                .flatMap({ ConfigOp.integers($0, "remove", op: op) }).get(),
            remove.allSatisfy(overrides.indices.contains)
        else { return nil }
        let removed = Set(remove)
        return overrides.indices.filter { !removed.contains($0) }.map { overrides[$0] }
    }

    /// Why `value` cannot be added as a `qtype` record of `host`, with the
    /// editor's words, and whether it can be added. An empty value has no
    /// error yet and cannot be added.
    static func addCheck(
        host: String, qtype: String, value: String, in overrides: [DNSOverride]
    ) -> (error: String?, canAdd: Bool) {
        let op = "local_record_add"
        let meta: [String: Any] = ["op": op, "host": host, "qtype": qtype, "value": value]
        guard let doc1 = document(overrides) else {
            return (ConfigOpError.malformedExchange(op: op).localizedDescription, false)
        }
        let answer = ConfigOp.run(meta, doc1: doc1).flatMap { data in
            ConfigOp.nullableString(data, "error", op: op).flatMap { error in
                ConfigOp.boolean(data, "can_add", op: op).map { (error, $0) }
            }
        }
        switch answer {
        case .success(let check): return check
        case .failure(let error): return (error.localizedDescription, false)
        }
    }

    /// `overrides` with the new record, or `nil` when it cannot be added.
    static func adding(host: String, qtype: String, value: String, to overrides: [DNSOverride]) -> [DNSOverride]? {
        guard addCheck(host: host, qtype: qtype, value: value, in: overrides).canAdd else { return nil }
        return overrides + [DNSOverride(domain: host, value: value, qtype: qtype)]
    }

    /// The type the add form starts with: the looked-up type when Local
    /// Records support it.
    static func initialType(forLookupType lookupType: String?) -> String {
        let op = "local_record_initial_type"
        let meta: [String: Any] = ["op": op, "lookup_type": lookupType ?? NSNull()]
        return (try? ConfigOp.run(meta).flatMap { ConfigOp.nullableString($0, "qtype", op: op) }.get()).flatMap { $0 }
            ?? "A"
    }

    private static func blockPlan(for host: String, in overrides: [DNSOverride]) -> Result<BlockPlan, ConfigOpError> {
        let op = "local_record_block"
        guard let doc1 = document(overrides) else { return .failure(.malformedExchange(op: op)) }
        return ConfigOp.run(["op": op, "host": host], doc1: doc1).flatMap { data in
            Result {
                let block: Block
                switch try ConfigOp.nullableString(data, "status", op: op).get() {
                case "available": block = .available
                case "blocked": block = .blocked
                case "unavailable":
                    guard let reason = try ConfigOp.nullableString(data, "reason", op: op).get() else {
                        throw ConfigOpError.malformedExchange(op: op)
                    }
                    block = .unavailable(reason: reason)
                default: throw ConfigOpError.malformedExchange(op: op)
                }
                guard let add = data["add"] as? [[String: Any]] else { throw ConfigOpError.malformedExchange(op: op) }
                return BlockPlan(
                    block: block,
                    enable: try ConfigOp.integers(data, "enable", op: op).get(),
                    add: try add.map { record in
                        guard let qtype = record["qtype"] as? String, let value = record["value"] as? String else {
                            throw ConfigOpError.malformedExchange(op: op)
                        }
                        return (qtype, value)
                    }
                )
            }
            .mapError { $0 as? ConfigOpError ?? .malformedExchange(op: op) }
        }
    }

    /// `doc1` of the `local_record_*` ops: the list in its structural shape.
    private static func document(_ overrides: [DNSOverride]) -> Data? {
        try? JSONSerialization.data(withJSONObject: ["dnsOverrides": overrides.map { $0.toDictionary() }])
    }
}
