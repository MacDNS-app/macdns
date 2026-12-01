// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared

/// Explains a license block that the license status alone cannot, so the user
/// knows what to do instead of seeing a valid license that does not work.
enum LicenseBlockReason {
    /// `operationInterrupted` means a license operation journal is still on
    /// disk. The next license check finishes it. `machineIdentityUnavailable`
    /// means the last hardware read gave no fingerprint, so no license check
    /// could run. `checkUnanswered` means the last check got no answer from the
    /// license server and denied service, while the status still reads as a
    /// license that works or is being checked.
    static func message(
        latch: LicenseFailClosedReason?,
        clockTrusted: Bool,
        licenseFileExists: Bool = true,
        operationInterrupted: Bool = false,
        machineIdentityUnavailable: Bool = false,
        checkUnanswered: Bool = false,
        dylib: CoreDylib = .shared
    ) -> String? {
        let op = "block_reason_message"
        let meta: [String: Any] = [
            "op": op,
            "latch": latch?.rawValue ?? NSNull(),
            "clock_trusted": clockTrusted,
            "license_file_exists": licenseFileExists,
            "operation_interrupted": operationInterrupted,
            "machine_identity_unavailable": machineIdentityUnavailable,
            "check_unanswered": checkUnanswered,
        ]
        if case .success(let data) = LicenseOp.run(meta, dylib: dylib),
            case .success(let message) = LicenseOp.nullableString(data, "message", op: op)
        {
            return message
        }
        if latch != nil || !clockTrusted || machineIdentityUnavailable || checkUnanswered {
            return "MacDNS couldn't check your license. Turn MacDNS on again."
        }
        return nil
    }
}
