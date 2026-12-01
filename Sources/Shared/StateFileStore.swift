// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation

public enum StateFileLoadResult {
    case missing
    case valid([String: Any])
    case invalid(String)
    case ioFailure(String)
}

/// Why a `state.json` write did not happen. `refused` is the core's outcome
/// for a request it understood (`status` as the README of
/// `Tests/Fixtures/config-abi/` names it), `core` means the core gave no
/// answer, so nothing on disk changed.
public enum StateFileWriteError: Error, Equatable, LocalizedError {
    case refused(status: String, reason: String?)
    case core(ConfigOpError)

    public var errorDescription: String? {
        switch self {
        case .refused(let status, let reason?):
            return "state.json not written (\(status)): \(reason)"
        case .refused(let status, nil):
            return "state.json not written (\(status))"
        case .core(let error):
            return "state.json not written: \(error.localizedDescription)"
        }
    }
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

    // MARK: Blocklist

    /// What `blocklist_read` found in `state.json`.
    public enum BlocklistRead {
        /// The fragment, holding only the members of its grammar.
        case valid([String: Any])
        case missing
        case malformed
        /// A file or fragment this build must not use: `status` names why
        /// (`blocklist_too_large`, `incompatible_schema`, `invalid_state`,
        /// `file_too_large`, `io_failure`).
        case unusable(status: String, reason: String?)
    }

    private static let unusableBlocklistReads: Set<String> = [
        "blocklist_too_large", "incompatible_schema", "invalid_state", "file_too_large", "io_failure",
    ]

    /// `blocklist_read`: the `blocklist` fragment of `state.json`. Takes the
    /// lock unless `assumeLocked`.
    public static func readBlocklist(
        stateFile: URL,
        assumeLocked: Bool = false,
        dylib: CoreDylib = .shared
    ) -> Result<BlocklistRead, ConfigOpError> {
        let op = "blocklist_read"
        let meta: [String: Any] = ["op": op, "state_path": stateFile.path, "assume_locked": assumeLocked]
        return ConfigOp.store(meta, dylib: dylib).flatMap { data in
            let malformed = Result<BlocklistRead, ConfigOpError>.failure(.malformedExchange(op: op))
            switch data["status"] as? String {
            case "valid":
                guard data.count == 2,
                    case .success(let fragment?) = ConfigOp.document(data, "blocklist_settings_b64", op: op)
                else { return malformed }
                return .success(.valid(fragment))
            case "missing" where data.count == 1:
                return .success(.missing)
            case "malformed" where data.count == 1:
                return .success(.malformed)
            case let status? where unusableBlocklistReads.contains(status):
                return .success(.unusable(status: status, reason: data["reason"] as? String))
            default:
                return malformed
            }
        }
    }

    /// Which `last_updated` a `blocklist_mutate` writes.
    public enum BlocklistLastUpdatedPolicy: String {
        /// The one `state.json` holds, or none: a normal edit never moves the
        /// refresh stamp, which only Rust writes.
        case preservePersisted = "preserve_persisted"
        /// The one of the fragment sent, or none: a rollback.
        case replace
    }

    private static let blocklistMutateStatuses: Set<String> = [
        "written", "unchanged", "session_retired", "blocklist_too_large", "incompatible_schema", "invalid_state",
        "revision_exhausted", "file_too_large", "io_failure",
    ]

    /// `blocklist_mutate`: `fragment` becomes the persisted `blocklist` and
    /// the revision moves on by one. With `expectedSession`, Rust writes only
    /// while that resolver session is admitted (`0` while stopped, `G` while
    /// serving `G`) and answers `session_retired` otherwise. Never creates a
    /// directory. `revision` is present exactly for `written` and `unchanged`.
    public static func mutateBlocklist(
        stateFile: URL,
        fragment: Data,
        lastUpdatedPolicy: BlocklistLastUpdatedPolicy,
        expectedSession: UInt64?,
        timestamp: TimeInterval,
        dylib: CoreDylib = .shared
    ) -> Result<RevisionWrite, ConfigOpError> {
        let op = "blocklist_mutate"
        var meta: [String: Any] = [
            "op": op,
            "state_path": stateFile.path,
            "timestamp": timestamp,
            "last_updated_policy": lastUpdatedPolicy.rawValue,
        ]
        if let expectedSession {
            meta["expected_session"] = NSNumber(value: expectedSession)
        }
        return ConfigOp.store(meta, doc1: fragment, dylib: dylib).flatMap { data in
            guard let status = data["status"] as? String, blocklistMutateStatuses.contains(status) else {
                return .failure(.malformedExchange(op: op))
            }
            guard status == "written" || status == "unchanged" else {
                return .success(RevisionWrite(status: status, revision: nil))
            }
            guard case .success(let revision) = ConfigOp.integer(data, "extracted_revision", op: op) else {
                return .failure(.malformedExchange(op: op))
            }
            return .success(RevisionWrite(status: status, revision: ConfigRevision(revision)))
        }
    }

    /// The outcome of `blocklist_bootstrap`.
    public struct BlocklistBootstrap: Equatable {
        public let status: String
        /// `fragment`, `legacy_projection` or `defaults`: where the fragment
        /// `state.json` holds came from. Nil when the file was not judged.
        public let source: String?
        public let legacyRemoved: Bool
        public let reason: String?
    }

    private static let blocklistBootstrapStatuses: Set<String> = [
        "written", "unchanged", "refused_incompatible", "invalid_state", "blocklist_too_large", "revision_exhausted",
        "file_too_large", "io_failure",
    ]

    /// `blocklist_bootstrap`, once per Agent launch: settles the `blocklist`
    /// fragment of `state.json`, adopting the pre-1D `blocklist_settings.json`
    /// at `legacyFile` only when the fragment is malformed, and removes that
    /// file once `state.json` holds a usable fragment.
    public static func bootstrapBlocklist(
        stateFile: URL,
        legacyFile: URL,
        timestamp: TimeInterval,
        dylib: CoreDylib = .shared
    ) -> Result<BlocklistBootstrap, ConfigOpError> {
        let op = "blocklist_bootstrap"
        let meta: [String: Any] = [
            "op": op,
            "state_path": stateFile.path,
            "legacy_projection_path": legacyFile.path,
            "timestamp": timestamp,
        ]
        return ConfigOp.store(meta, dylib: dylib).flatMap { data in
            guard let status = data["status"] as? String, blocklistBootstrapStatuses.contains(status),
                case .success(let source) = ConfigOp.nullableString(data, "source", op: op),
                case .success(let legacyRemoved) = ConfigOp.boolean(data, "legacy_removed", op: op)
            else {
                return .failure(.malformedExchange(op: op))
            }
            return .success(
                BlocklistBootstrap(
                    status: status, source: source, legacyRemoved: legacyRemoved,
                    reason: data["reason"] as? String
                ))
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

    /// Which document of a prepared save to write.
    public enum TransactionDocument: String {
        case accepted = "commit_full_config_write"
        case rollback = "rollback_full_config_write"
    }

    /// Writes one document of a prepared save, stamped with `timestamp`.
    public static func write(
        _ document: TransactionDocument,
        transactionID: String,
        timestamp: TimeInterval,
        dylib: CoreDylib = .shared
    ) throws {
        let op = document.rawValue
        let data = try answer(["op": op, "tx_id": transactionID, "timestamp": timestamp], dylib: dylib)
        switch data["status"] as? String {
        case "written":
            return
        case let status? where ["unknown_transaction", "file_too_large", "io_failure"].contains(status):
            throw StateFileWriteError.refused(status: status, reason: data["reason"] as? String)
        default:
            throw StateFileWriteError.core(.malformedExchange(op: op))
        }
    }

    public static func discardTransaction(_ transactionID: String, dylib: CoreDylib = .shared) {
        _ = ConfigOp.store(["op": "discard_full_config_tx", "tx_id": transactionID], dylib: dylib)
    }

    private static func answer(_ meta: [String: Any], dylib: CoreDylib) throws -> [String: Any] {
        switch ConfigOp.store(meta, dylib: dylib) {
        case .success(let data): return data
        case .failure(let error): throw StateFileWriteError.core(error)
        }
    }
}
