// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation

enum CaptiveHTTPProbeEvidence: String, Equatable {
    case normal
    case captive
    case inconclusive
    case error
}

enum DirectDoHProbeEvidence: String, Equatable {
    case notRun
    case success
    case failure
}

/// Whether the resolvers that compatibility forwarding would use answered a
/// fresh query. Probed only when compatibility is the candidate outcome.
enum NetworkDNSProbeEvidence: String, Equatable {
    case notRun
    case answered
    case unanswered
}

enum CaptiveConnectivityOutcome: Equatable, CustomStringConvertible {
    case healthy
    case captive
    case compatibilityRequired(portalCleared: Bool)

    var status: CaptivePortalStatus {
        switch self {
        case .healthy:
            return .normal
        case .captive:
            return .captive
        case .compatibilityRequired:
            return .dnsIntercepted
        }
    }

    var description: String {
        switch self {
        case .healthy:
            return "healthy"
        case .captive:
            return "captive"
        case .compatibilityRequired(let portalCleared):
            return "compatibility-required(portal-cleared=\(portalCleared))"
        }
    }
}
