// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation

public enum StateFileLoadResult {
    case missing
    case valid([String: Any])
    case invalid(String)
    case ioFailure(String)
}

/// Facade over the `state.json` ops of `dns_config_store_json`
/// (`macdns_config::store_write`, `store_recovery`). The core reads the
/// original bytes, writes every value it does not replace exactly as it
/// was, and checks every size limit before the first rename. Each op takes
/// `state.json.lock` itself, reentrant on the calling thread, so a caller
/// inside `ConfigBindings.withStateFileLock` calls them in its hold. Never
/// call them while this thread holds another `flock` on the same lock file:
/// two independent `flock`s on the same thread wait forever.
///
/// These functions check the shape of each answer and nothing else.
public enum StateFileStore {
    /// The outcome of `cas_save_app_fallback` and `blocklist_mutate`.
    public struct RevisionWrite: Equatable {
        public let status: String
        /// The revision written, or the one kept when the file already held
        /// the result (`unchanged`). Present exactly for those two statuses.
        public let revision: ConfigRevision?
    }

    // MARK: Reads

    /// `load_raw`: the document as the core read it, decoded by
    /// `StateDocumentDecoder`, with `configRevision` the core's exact
    /// revision. A file recovery would quarantine for its schema or settings
    /// is `.invalid`. A file above 16 MiB, an unreadable file and a core that
    /// gives no answer are `.ioFailure`, which no caller quarantines or
    /// rewrites. A `blocklist` holding a number beyond `Double` is
    /// `.invalid`, as Foundation read it before.
    public static func loadRaw(
        stateFile: URL,
        assumeLocked: Bool = false,
        dylib: CoreDylib = .shared
    ) -> StateFileLoadResult {
        let op = "load_raw"
        let meta: [String: Any] = ["op": op, "state_path": stateFile.path, "assume_locked": assumeLocked]
        let data: [String: Any]
        switch ConfigOp.store(meta, dylib: dylib) {
        case .success(let answer): data = answer
        case .failure(let error): return .ioFailure(error.localizedDescription)
        }
        let reason = data["reason"] as? String ?? "no reason given"
        switch data["status"] as? String {
        case "missing":
            return .missing
        case "valid":
            guard case .success(let revision) = ConfigOp.integer(data, "extracted_revision", op: op) else {
                return .ioFailure(ConfigOpError.malformedExchange(op: op).localizedDescription)
            }
            switch ConfigOp.document(data, "document_b64", op: op) {
            case .success(var document?):
                // Foundation rounds `2.0000000000000001` to 2. The core read
                // the exact value, which is no integer, so revision 0.
                if document["configRevision"] != nil {
                    document["configRevision"] = NSNumber(value: Int64(revision))
                }
                return .valid(document)
            case .success(nil), .failure:
                return .invalid("state.json holds a value Foundation cannot decode")
            }
        case "invalid":
            return .invalid(reason)
        case "file_too_large", "io_failure":
            return .ioFailure(reason)
        default:
            return .ioFailure(ConfigOpError.malformedExchange(op: op).localizedDescription)
        }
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

    // MARK: Agent save transaction

    /// The answer of `prepare_full_config_save`.
    public struct PreparedSave {
        public enum Status: String {
            case accepted
            case alreadyCommitted = "already_committed"
            case conflict
            case invalidConfiguration = "invalid_configuration"
            case persistenceFailure = "persistence_failure"
        }

        public let status: Status
        public let nextRevision: ConfigRevision?
        public let authoritativeRevision: ConfigRevision?
        /// The merged document the commit writes, without `schemaVersion`.
        public let acceptedDocument: [String: Any]?
        /// The persisted document at the revision the save consumes.
        public let rollbackDocument: [String: Any]?
        public let detail: String?
        /// Present exactly when `status` is `.accepted`.
        public let transactionID: String?
    }

    /// `prepare_full_config_save`: admission and classification of `payload`
    /// against the persisted document, nothing written. An accepted save
    /// must end with `discardTransaction`.
    public static func prepareFullConfigSave(
        stateFile: URL,
        payload: Data,
        dylib: CoreDylib = .shared
    ) -> Result<PreparedSave, ConfigOpError> {
        let op = "prepare_full_config_save"
        let meta: [String: Any] = ["op": op, "state_path": stateFile.path]
        return ConfigOp.store(meta, doc1: payload, dylib: dylib).flatMap { data in
            let malformed = Result<PreparedSave, ConfigOpError>.failure(.malformedExchange(op: op))
            guard let status = (data["status"] as? String).flatMap(PreparedSave.Status.init(rawValue:)),
                case .success(let next) = ConfigOp.nullableInteger(data, "next_revision", op: op),
                case .success(let authoritative) = ConfigOp.nullableInteger(data, "authoritative_revision", op: op),
                case .success(let detail) = ConfigOp.nullableString(data, "detail", op: op)
            else {
                return malformed
            }
            let transactionID = data["tx_id"] as? String
            guard (status == .accepted) == (transactionID != nil), data.count == (transactionID == nil ? 6 : 7)
            else {
                return malformed
            }
            let accepted = ConfigOp.document(data, "accepted_document_b64", op: op)
            let rollback = ConfigOp.document(data, "rollback_document_b64", op: op)
            switch (status, accepted, rollback) {
            case (.accepted, .success(let accepted?), .success(let rollback?)):
                return .success(
                    PreparedSave(
                        status: status, nextRevision: next.map(ConfigRevision.init),
                        authoritativeRevision: authoritative.map(ConfigRevision.init),
                        acceptedDocument: accepted, rollbackDocument: rollback, detail: detail,
                        transactionID: transactionID
                    ))
            case (.accepted, _, _):
                // Kept for the commit, but a document Foundation cannot hold
                // in memory leaves this side unable to apply it.
                if let transactionID { discardTransaction(transactionID, dylib: dylib) }
                return malformed
            case (_, .success(nil), .success(nil)):
                return .success(
                    PreparedSave(
                        status: status, nextRevision: next.map(ConfigRevision.init),
                        authoritativeRevision: authoritative.map(ConfigRevision.init),
                        acceptedDocument: nil, rollbackDocument: nil, detail: detail, transactionID: nil
                    ))
            default:
                return malformed
            }
        }
    }

    public static func discardTransaction(_ transactionID: String, dylib: CoreDylib = .shared) {
        _ = ConfigOp.store(["op": "discard_full_config_tx", "tx_id": transactionID], dylib: dylib)
    }
}
