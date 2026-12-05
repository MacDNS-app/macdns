// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared

struct ActivitySummary: Equatable {
    let filteredDomains: [BlockedDomain]
    let domainCount: Int
    let totalBlocks: Int
    let topCategory: BlockedCategory?

    init(
        domains: [BlockedDomain],
        categoryFilter: BlockedCategory? = nil,
        dylib: CoreDylib = .shared
    ) {
        let op = "history_activity_summary"
        let wireEntries = domains.map { entry in
            [
                "domain": entry.domain,
                "category": entry.category.identifier,
                "block_count": entry.blockCount,
            ] as [String: Any]
        }
        let meta: [String: Any] = [
            "op": op,
            "category_filter": categoryFilter?.identifier ?? NSNull(),
            "entries": wireEntries,
        ]
        guard case .success(let data) = AgentOp.run(meta, dylib: dylib),
            case .success(let indices) = ConfigOp.integers(data, "filtered_indices", op: op),
            case .success(let domainCount) = ConfigOp.integer(data, "domain_count", op: op),
            case .success(let totalBlocks) = ConfigOp.integer(data, "total_blocks", op: op),
            case .success(let topCategoryRaw) = ConfigOp.nullableString(data, "top_category", op: op),
            indices.allSatisfy({ domains.indices.contains($0) })
        else {
            self.filteredDomains = []
            self.domainCount = 0
            self.totalBlocks = 0
            self.topCategory = nil
            return
        }
        self.filteredDomains = indices.map { domains[$0] }
        self.domainCount = domainCount
        self.totalBlocks = totalBlocks
        self.topCategory = topCategoryRaw.flatMap(Self.blockedCategory(for:))
    }

    private static func blockedCategory(for identifier: String) -> BlockedCategory? {
        if identifier == BlockedCategory.rebinding.identifier {
            return .rebinding
        }
        return PolicyMetadata.current.blocklistCatalog.category(tag: identifier).map(BlockedCategory.blocklist)
    }
}

enum LicenseAttentionPolicy {
    static func badge(licenseStatus: LicenseStatus?, updateAvailable: Bool) -> String? {
        if LicenseDecisions.needsAttention(licenseStatus) { return "!" }
        return updateAvailable ? "1" : nil
    }
}
