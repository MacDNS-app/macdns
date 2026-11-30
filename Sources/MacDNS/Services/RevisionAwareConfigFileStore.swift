// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared
import os

/// The App's only `state.json` writer, used while the Agent is unavailable.
/// The core's `cas_save_app_fallback` merges the snapshot over the bytes on
/// disk under `state.json.lock`, only when the file is still at
/// `expectedRevision`, keeps every value the snapshot does not replace as it
/// was, and checks every size limit before it renames anything.
enum RevisionAwareConfigFileStore {
    private static let logger = Logger(subsystem: "app.macdns", category: "RevisionAwareConfigFileStore")

    /// The revision written, or nil when nothing was: a conflict, a file this
    /// build must not rewrite (newer schema, unreadable, above 16 MiB), a
    /// snapshot the core refuses, a result over a size limit, an I/O failure,
    /// or a core that gave no answer.
    static func save(
        snapshot: [String: Any],
        expectedRevision: ConfigRevision,
        stateFile: URL,
        timestamp: TimeInterval = Date().timeIntervalSinceReferenceDate
    ) -> ConfigRevision? {
        guard FullConfigPayloadPolicy.isValidPayload(snapshot),
            let document = ConfigOp.storeDocument(snapshot)
        else {
            logger.error("fallback save refused: the snapshot is not a JSON document")
            return nil
        }
        switch StateFileStore.casSaveAppFallback(
            stateFile: stateFile,
            expectedRevision: expectedRevision,
            timestamp: timestamp,
            snapshot: document
        ) {
        case .success(let written) where written.status == "written":
            return written.revision
        case .success(let refused):
            logger.warning("fallback save refused: \(refused.status, privacy: .public)")
            return nil
        case .failure:
            // `ConfigOp` logged why the core gave no answer.
            return nil
        }
    }
}
