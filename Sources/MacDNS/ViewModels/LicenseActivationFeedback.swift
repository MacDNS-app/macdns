// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Shared

/// What the About tab shows after an activation attempt. Success and the
/// reload come from the core (`LicenseDecisions.activation`), never from the
/// message text.
struct LicenseActivationFeedback: Equatable {
    let message: String
    let isSuccess: Bool
    /// The Agent may still finish the activation, so the license is read again.
    let reloadsLicense: Bool

    init(outcome: Result<LicenseActivationResult, XPCError>) {
        let decision = LicenseDecisions.activation(outcome)
        isSuccess = decision.succeeded
        reloadsLicense = decision.reloadLicense
        message = Self.message(for: outcome)
    }

    private static func message(for outcome: Result<LicenseActivationResult, XPCError>) -> String {
        switch outcome {
        case .success(.success(let message)):
            return message
        case .success(.alreadyActivated):
            return "License already activated on this machine"
        case .success(.error(let message)):
            return message
        case .success(.machineLimit(let limit)):
            return "Machine limit reached (\(limit) machines)"
        case .success(.invalidKey):
            return "Invalid license key"
        case .success(.networkError(let message)):
            return "Network error: \(message)"
        case .failure(.timeout):
            return "MacDNS did not answer in time. Press Refresh to see if the key was activated."
        case .failure:
            return "Failed to connect to agent"
        }
    }
}
