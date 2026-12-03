// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared

/// The App's license decisions, made by the core (`enable_gate`,
/// `first_run_enable_gate`, `activation_feedback` and `license_attention` of
/// `dns_license_eval_json`, `Tests/Fixtures/license-abi/README.md`).
///
/// The Agent owns every license verdict. When the core cannot answer, Enable
/// is never refused, because the Agent decides and a fresh install must reach
/// Enable, an activation reads as failed and reloads the license, and the
/// license is not flagged, because the License page still shows the Agent's
/// status.
enum LicenseDecisions {
    /// Whether the App may refuse an explicit Enable before asking the Agent.
    static func blocksEnable(_ info: LicenseInfo?, agentInstalled: Bool, dylib: CoreDylib = .shared) -> Bool {
        let op = "enable_gate"
        let meta: [String: Any] = [
            "op": op,
            "agent_installed": agentInstalled,
            "license": info.map(wire) ?? NSNull(),
        ]
        return (try? LicenseOp.run(meta, dylib: dylib).flatMap { LicenseOp.boolean($0, "blocks_enable", op: op) }.get())
            ?? false
    }

    /// Whether first-run Turn On stops at Trial ended, judged at `now`.
    static func firstRunBlocksEnable(_ info: LicenseInfo, now: Date, dylib: CoreDylib = .shared) -> Bool {
        let op = "first_run_enable_gate"
        let meta: [String: Any] = ["op": op, "license": wire(info), "now_epoch_secs": now.timeIntervalSince1970]
        return (try? LicenseOp.run(meta, dylib: dylib).flatMap { LicenseOp.boolean($0, "blocks_enable", op: op) }.get())
            ?? false
    }

    /// Whether an activation succeeded, and whether the license must be
    /// reloaded because the Agent may still finish it.
    static func activation(
        _ outcome: Result<LicenseActivationResult, XPCError>,
        dylib: CoreDylib = .shared
    ) -> (succeeded: Bool, reloadLicense: Bool) {
        let op = "activation_feedback"
        let answer = LicenseOp.run(["op": op, "outcome": tag(outcome)], dylib: dylib).flatMap { data in
            LicenseOp.boolean(data, "succeeded", op: op).flatMap { succeeded in
                LicenseOp.boolean(data, "reload_license", op: op).map { (succeeded, $0) }
            }
        }
        return (try? answer.get()) ?? (succeeded: false, reloadLicense: true)
    }

    /// Whether Settings flags the license for the user to act on.
    static func needsAttention(_ status: LicenseStatus?, dylib: CoreDylib = .shared) -> Bool {
        let op = "license_attention"
        let meta: [String: Any] = ["op": op, "status": status?.rawValue ?? NSNull()]
        return
            (try? LicenseOp.run(meta, dylib: dylib).flatMap { LicenseOp.boolean($0, "needs_attention", op: op) }
            .get()) ?? false
    }

    private static func wire(_ info: LicenseInfo) -> [String: Any] {
        [
            "status": info.status.rawValue,
            "is_service_allowed": info.isServiceAllowed,
            "expires_at_epoch_secs": info.expiresAt.map { $0.timeIntervalSince1970 as Any } ?? NSNull(),
        ]
    }

    /// The Agent's `LicenseActivationResult` `type` tag, `replyTimeout` when
    /// the App stopped waiting, `noReply` for any other failed request.
    private static func tag(_ outcome: Result<LicenseActivationResult, XPCError>) -> String {
        switch outcome {
        case .success(.success): return "success"
        case .success(.alreadyActivated): return "alreadyActivated"
        case .success(.error): return "error"
        case .success(.machineLimit): return "machineLimit"
        case .success(.invalidKey): return "invalidKey"
        case .success(.networkError): return "networkError"
        case .failure(.timeout): return "replyTimeout"
        case .failure: return "noReply"
        }
    }
}
