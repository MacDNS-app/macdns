// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared

enum AgentConfigRevisionPolicy {
    /// Classifies a client save against the persisted document through the
    /// core's `revision_classify_documents`: the revision of each, and for a
    /// retry their canonical payloads (`ConfigRevisionPolicy`). Either may
    /// nest as deep as `jsonObject(with:)` reads `state.json`. Throws when
    /// either is not a JSON object or the core cannot answer, so the save is
    /// rejected instead of classified on a guess.
    static func classify(
        incoming: [String: Any],
        persisted: [String: Any],
        dylib: CoreDylib = .shared
    ) throws -> ConfigSaveRequestClassification {
        let op = "revision_classify_documents"
        guard let doc1 = ConfigOp.storeDocument(incoming),
            let doc2 = ConfigOp.storeDocument(persisted)
        else {
            throw ConfigOpError.malformedExchange(op: op)
        }
        let data = try ConfigOp.store(["op": op], doc1: doc1, doc2: doc2, dylib: dylib).get()
        switch data["classification"] as? String {
        case "accept":
            return .accept(nextRevision: ConfigRevision(try ConfigOp.integer(data, "next_revision", op: op).get()))
        case "idempotent":
            return .idempotentSuccess
        case "conflict":
            return .conflict
        default:
            throw ConfigOpError.malformedExchange(op: op)
        }
    }

    static func rollbackConfig(
        restoring oldConfig: [String: Any],
        consumedRevision: ConfigRevision
    ) -> [String: Any] {
        var rollback = oldConfig
        rollback["configRevision"] = consumedRevision
        return rollback
    }

    static func configForAgentOwnedMutation(
        _ config: [String: Any]
    ) -> [String: Any]? {
        let currentRevision = ConfigRevisionPolicy.revision(from: config)
        guard currentRevision < .max else {
            return nil
        }
        var updated = config
        updated["configRevision"] = currentRevision + 1
        return updated
    }
}
