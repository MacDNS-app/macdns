// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Shared

struct ActivitySummary: Equatable {
    let domainCount: Int
    let totalBlocks: Int
    let topCategory: BlocklistCategory?

    init(domains: [BlockedDomain]) {
        domainCount = domains.count
        totalBlocks = domains.reduce(0) { $0 + $1.blockCount }
        var perCategory: [BlocklistCategory: Int] = [:]
        for domain in domains {
            perCategory[domain.category, default: 0] += domain.blockCount
        }
        // allCases order breaks ties. Strict > keeps the earlier category.
        var best: (category: BlocklistCategory, count: Int)?
        for category in BlocklistCategory.allCases {
            guard let count = perCategory[category] else { continue }
            if best.map({ count > $0.count }) ?? true {
                best = (category, count)
            }
        }
        topCategory = best?.category
    }
}

enum LicenseAttentionPolicy {
    static func badge(licenseStatus: LicenseStatus?, updateAvailable: Bool) -> String? {
        if LicenseDecisions.needsAttention(licenseStatus) { return "!" }
        return updateAvailable ? "1" : nil
    }
}
