// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation

/// Facade over the App fallback write of `dns_config_store_json`
/// (`macdns_config::store_write`). The core reads the original bytes, writes
/// every value it does not replace exactly as it was, and checks every size
/// limit before the first rename. The op takes `state.json.lock` itself.
/// Never call it while this thread holds another `flock` on the same lock
/// file: two independent `flock`s on the same thread wait forever.
///
/// This facade checks the shape of the answer and nothing else.
public enum StateFileStore {
    /// The outcome of `cas_save_app_fallback`.
    public struct RevisionWrite: Equatable {
        public let status: String
        /// The revision written, or the one kept when the file already held
        /// the result (`unchanged`). Present exactly for those two statuses.
        public let revision: ConfigRevision?
    }

    // MARK: Revision writes

    /// `cas_save_app_fallback`: `snapshot` over the persisted document when
    /// the file is still at `expectedRevision`. Creates a missing parent
    /// directory. A `blocklist` in `snapshot` keeps the `last_updated` the
    /// file holds: only the Agent stamps a refresh.
    public static func casSaveAppFallback(
        stateFile: URL,
        expectedRevision: ConfigRevision,
        timestamp: TimeInterval,
        snapshot: Data,
        dylib: CoreDylib = .shared
    ) -> Result<RevisionWrite, ConfigOpError> {
        let meta: [String: Any] = [
            "op": "cas_save_app_fallback",
            "state_path": stateFile.path,
            "expected_revision": NSNumber(value: expectedRevision),
            "timestamp": timestamp,
            "preserve_persisted_blocklist_last_updated": true,
        ]
        return revisionWrite(meta, doc1: snapshot, dylib: dylib)
    }

    private static let revisionWriteStatuses: Set<String> = [
        "written", "unchanged", "conflict", "incompatible_schema", "invalid", "invalid_configuration",
        "revision_exhausted", "file_too_large", "blocklist_too_large", "io_failure",
    ]

    private static func revisionWrite(
        _ meta: [String: Any],
        doc1: Data,
        dylib: CoreDylib
    ) -> Result<RevisionWrite, ConfigOpError> {
        let op = meta["op"] as? String ?? "?"
        return ConfigOp.store(meta, doc1: doc1, dylib: dylib).flatMap { data in
            guard data.count == 2, let status = data["status"] as? String,
                revisionWriteStatuses.contains(status),
                case .success(let revision) = ConfigOp.nullableInteger(data, "revision", op: op),
                (status == "written" || status == "unchanged") == (revision != nil)
            else {
                return .failure(.malformedExchange(op: op))
            }
            return .success(RevisionWrite(status: status, revision: revision.map(ConfigRevision.init)))
        }
    }
}
