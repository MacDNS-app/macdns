// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import os

public typealias ConfigRevision = Int64

public enum ConfigSaveRequestClassification: Equatable {
    case accept(nextRevision: ConfigRevision)
    case idempotentSuccess
    case conflict
}

/// Facade over the revision ops of `dns_config_store_json`
/// (`macdns_config::store_revision`), the one implementation of the
/// `configRevision` rules for the App and the Agent. Revisions are exact
/// integers in `0...Int64.max` (decision 6 of the Wave 1 plan): a value
/// written `1e16` is 10000000000000000, and `2.0000000000000004` is no
/// revision at all.
///
/// A dictionary reaches the core as `JSONSerialization` writes it, so the
/// rules apply to the values Foundation decoded.
public enum ConfigRevisionPolicy {
    private static let logger = Logger(subsystem: "app.macdns", category: "ConfigRevisionPolicy")

    /// The revision `config` holds, 0 when it holds none or a value that is
    /// not an exact integer in `0...Int64.max`. When the configuration core
    /// cannot answer (`ConfigOp` logs why), `Int64.max`: no revision check
    /// passes against it and no write follows from it.
    public static func revision(
        from config: [String: Any],
        dylib: CoreDylib = .shared
    ) -> ConfigRevision {
        let op = "revision_extract"
        let document = config["configRevision"].map { ["configRevision": $0] } ?? [:]
        guard JSONSerialization.isValidJSONObject(document),
            let data = try? JSONSerialization.data(withJSONObject: document)
        else {
            return 0
        }
        let result = ConfigOp.store(["op": op], doc1: data, dylib: dylib).flatMap {
            ConfigOp.integer($0, "revision", op: op)
        }
        guard case .success(let revision) = result, revision >= 0 else {
            return .max
        }
        return ConfigRevision(revision)
    }

    /// The text two saves are compared in: `config` without `timestamp` and
    /// `configRevision`, keys sorted by byte, `/` unescaped, numbers as exact
    /// decimals. Throws when `config` is not a JSON object or the core cannot
    /// answer.
    public static func canonicalPayload(
        _ config: [String: Any],
        dylib: CoreDylib = .shared
    ) throws -> Data {
        let op = "revision_canonical_payload"
        guard let data = ConfigOp.storeDocument(config) else {
            throw ConfigOpError.malformedExchange(op: op)
        }
        let payload = try ConfigOp.store(["op": op], doc1: data, dylib: dylib).flatMap {
            data -> Result<String, ConfigOpError> in
            guard let payload = data["payload"] as? String else {
                return .failure(.malformedExchange(op: op))
            }
            return .success(payload)
        }.get()
        return Data(payload.utf8)
    }

    /// Classifies a save sent on `expected` against a file at `current`. A
    /// retry one revision behind is idempotent only when its canonical
    /// payload equals the persisted one byte for byte. When the core cannot
    /// answer, `.conflict`, which never overwrites.
    public static func classify(
        expected: ConfigRevision,
        current: ConfigRevision,
        incoming: Data,
        persisted: Data,
        dylib: CoreDylib = .shared
    ) -> ConfigSaveRequestClassification {
        let code = ConfigBindings.classifyRevision(
            expected: expected,
            current: current,
            incoming: incoming,
            persisted: persisted,
            dylib: dylib
        )
        switch code {
        case .success(1):
            return .accept(nextRevision: current + 1)
        case .success(2):
            return .idempotentSuccess
        case .success(3):
            return .conflict
        case .success(let code):
            logger.error("dns_config_classify_revision_bytes refused the save classification: \(code)")
            return .conflict
        case .failure(let error):
            logger.error("save classification failed: \(error.localizedDescription, privacy: .public)")
            return .conflict
        }
    }
}
