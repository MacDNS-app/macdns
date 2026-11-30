// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared

@testable import MacDNS

extension FullConfigSaveCoordinator {
    /// For an authoritative configuration the caller holds as a dictionary.
    convenience init(
        revision: ConfigRevision,
        saveToAgent: @escaping SaveToAgent,
        loadAuthoritative: @escaping () async -> [String: Any]?,
        shouldUseFallback: @escaping ShouldUseFallback = { false },
        saveFallback: @escaping SaveFallback,
        applyAuthoritative: @escaping ApplyAuthoritative,
        retryDelay: @escaping RetryDelay = { nanoseconds in
            try? await Task.sleep(nanoseconds: nanoseconds)
        },
        publishOutcome: @escaping PublishOutcome = { _ in },
        readRevision: @escaping ReadRevision = { ConfigRevisionPolicy.revision(from: $0) }
    ) {
        self.init(
            revision: revision,
            saveToAgent: saveToAgent,
            loadAuthoritativeConfig: {
                await loadAuthoritative().map {
                    AuthoritativeConfig(displayConfig: $0, provenance: .inMemoryDictionary)
                }
            },
            shouldUseFallback: shouldUseFallback,
            saveFallback: saveFallback,
            applyAuthoritative: applyAuthoritative,
            retryDelay: retryDelay,
            publishOutcome: publishOutcome,
            readRevision: readRevision
        )
    }
}
