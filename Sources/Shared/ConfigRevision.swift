// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation

public typealias ConfigRevision = Int64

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
}
