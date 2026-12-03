// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation

// MARK: - License Status

public enum LicenseStatus: String, Codable, Sendable {
    case trial  // Active trial period
    case trialExpired  // Trial ended, no license
    case valid  // Valid paid license
    case expired  // Paid license expired
    case invalid  // License key invalid/revoked
    case unknown  // Initial state before first check
}

// MARK: - License Info (XPC Transfer)

public struct LicenseInfo: Codable, Sendable {
    public let status: LicenseStatus
    public let statusDescription: String
    public let expiresAt: Date?
    public let trialDaysRemaining: Int?
    public let trialHoursRemaining: Int?
    public let licenseKey: String?
    public let isServiceAllowed: Bool
    /// Why service is blocked when the status alone does not explain it, such
    /// as an unreadable license file or a clock behind server time.
    public let blockReason: String?

    /// Fail-closed snapshot returned when the Rust licensing core is unavailable.
    public static let unavailable = LicenseInfo(
        status: .unknown,
        statusDescription: "Checking license...",
        expiresAt: nil,
        trialDaysRemaining: nil,
        trialHoursRemaining: nil,
        licenseKey: nil,
        isServiceAllowed: false,
        blockReason: nil
    )

    public init(
        status: LicenseStatus,
        statusDescription: String,
        expiresAt: Date? = nil,
        trialDaysRemaining: Int? = nil,
        trialHoursRemaining: Int? = nil,
        licenseKey: String? = nil,
        isServiceAllowed: Bool,
        blockReason: String? = nil
    ) {
        self.status = status
        self.statusDescription = statusDescription
        self.expiresAt = expiresAt
        self.trialDaysRemaining = trialDaysRemaining
        self.trialHoursRemaining = trialHoursRemaining
        self.licenseKey = licenseKey
        self.isServiceAllowed = isServiceAllowed
        self.blockReason = blockReason
    }
}

// MARK: - License Activation Result

public enum LicenseActivationResult: Codable, Sendable {
    case success(message: String)
    case error(message: String)
    case alreadyActivated
    case machineLimit(limit: Int)
    case invalidKey
    case networkError(message: String)

    private enum CodingKeys: String, CodingKey {
        case type, message, limit
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let type = try container.decode(String.self, forKey: .type)

        switch type {
        case "success":
            let message = try container.decode(String.self, forKey: .message)
            self = .success(message: message)
        case "error":
            let message = try container.decode(String.self, forKey: .message)
            self = .error(message: message)
        case "alreadyActivated":
            self = .alreadyActivated
        case "machineLimit":
            let limit = try container.decode(Int.self, forKey: .limit)
            self = .machineLimit(limit: limit)
        case "invalidKey":
            self = .invalidKey
        case "networkError":
            let message = try container.decode(String.self, forKey: .message)
            self = .networkError(message: message)
        default:
            self = .error(message: "Unknown result type")
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)

        switch self {
        case .success(let message):
            try container.encode("success", forKey: .type)
            try container.encode(message, forKey: .message)
        case .error(let message):
            try container.encode("error", forKey: .type)
            try container.encode(message, forKey: .message)
        case .alreadyActivated:
            try container.encode("alreadyActivated", forKey: .type)
        case .machineLimit(let limit):
            try container.encode("machineLimit", forKey: .type)
            try container.encode(limit, forKey: .limit)
        case .invalidKey:
            try container.encode("invalidKey", forKey: .type)
        case .networkError(let message):
            try container.encode("networkError", forKey: .type)
            try container.encode(message, forKey: .message)
        }
    }
}
