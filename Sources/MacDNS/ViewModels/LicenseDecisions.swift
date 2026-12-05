// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared

/// The App's license decisions, made by the core (`enable_gate`,
/// `first_run_enable_gate`, `activation_feedback`, `license_attention`,
/// `load_failure_resolution`, `wake_lifecycle_action` and
/// `expiration_notification_plan` of `dns_license_eval_json`,
/// `Tests/Fixtures/license-abi/README.md`).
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

    enum LoadFailureResolution: String, Equatable {
        case useRefreshed = "use_refreshed"
        case readFileFallback = "read_file_fallback"
        case keepLastAuthoritative = "keep_last_authoritative"
        case failClosed = "fail_closed"
    }

    struct ScheduledReminder: Equatable {
        enum Kind: String, Equatable {
            case trial
            case license
        }

        enum Threshold: String, Equatable {
            case hours24 = "24h"
            case hours12 = "12h"
            case hours2 = "2h"
            case now
        }

        let id: String
        let kind: Kind
        let threshold: Threshold
        let timeInterval: TimeInterval
    }

    /// Whether Settings flags the license for the user to act on.
    static func needsAttention(_ status: LicenseStatus?, dylib: CoreDylib = .shared) -> Bool {
        let op = "license_attention"
        let meta: [String: Any] = ["op": op, "status": status?.rawValue ?? NSNull()]
        return
            (try? LicenseOp.run(meta, dylib: dylib).flatMap { LicenseOp.boolean($0, "needs_attention", op: op) }
            .get()) ?? false
    }

    /// How a failed or refreshed license load resolves. Fails closed if the
    /// core cannot answer.
    static func loadFailureResolution(
        hasRefreshed: Bool,
        hasLastAuthoritative: Bool,
        canUseFileFallback: Bool,
        dylib: CoreDylib = .shared
    ) -> LoadFailureResolution {
        let op = "load_failure_resolution"
        let meta: [String: Any] = [
            "op": op,
            "has_refreshed": hasRefreshed,
            "has_last_authoritative": hasLastAuthoritative,
            "can_use_file_fallback": canUseFileFallback,
        ]
        return
            (try? LicenseOp.run(meta, dylib: dylib)
            .flatMap { ConfigOp.choice($0, "action", op: op) as Result<LoadFailureResolution, ConfigOpError> }
            .get()) ?? .failClosed
    }

    /// Whether a license-change wake-up applies, and which lifecycle action it
    /// asks the App to take.
    static func wakeLifecycleAction(
        isServiceAllowed: Bool,
        isEnabled: Bool,
        isStoppingDNS: Bool,
        generationsCurrent: Bool,
        allowsLifecycleActions: Bool,
        dylib: CoreDylib = .shared
    ) -> (shouldApply: Bool, action: LicenseStatusLifecycleAction) {
        let op = "wake_lifecycle_action"
        let meta: [String: Any] = [
            "op": op,
            "is_service_allowed": isServiceAllowed,
            "is_enabled": isEnabled,
            "is_stopping_dns": isStoppingDNS,
            "generations_current": generationsCurrent,
            "allows_lifecycle_actions": allowsLifecycleActions,
        ]
        let answer = LicenseOp.run(meta, dylib: dylib).flatMap { data in
            LicenseOp.boolean(data, "should_apply", op: op).flatMap { shouldApply in
                (ConfigOp.choice(data, "action", op: op) as Result<LicenseStatusLifecycleAction, ConfigOpError>)
                    .map { (shouldApply, $0) }
            }
        }
        return (try? answer.get()) ?? (shouldApply: false, action: .none)
    }

    /// Which pending reminder identifiers to clear and which future reminders
    /// to schedule for a license at `now`.
    static func expirationNotificationPlan(
        status: LicenseStatus?,
        expiresAt: Date?,
        now: Date,
        dylib: CoreDylib = .shared
    ) -> (removeIds: [String], notifications: [ScheduledReminder]) {
        let op = "expiration_notification_plan"
        let meta: [String: Any] = [
            "op": op,
            "status": status?.rawValue ?? NSNull(),
            "expires_at": expiresAt.map { $0.timeIntervalSince1970 as Any } ?? NSNull(),
            "now": now.timeIntervalSince1970,
        ]
        guard case .success(let data) = LicenseOp.run(meta, dylib: dylib),
            case .success(let removeIds) = ConfigOp.strings(data, "remove_ids", op: op),
            let rawNotifications = data["notifications"] as? [[String: Any]]
        else {
            return (removeIds: [], notifications: [])
        }
        var reminders: [ScheduledReminder] = []
        reminders.reserveCapacity(rawNotifications.count)
        for item in rawNotifications {
            guard let id = item["id"] as? String,
                case .success(let kind) =
                    ConfigOp.choice(item, "kind", op: op) as Result<ScheduledReminder.Kind, ConfigOpError>,
                case .success(let threshold) =
                    ConfigOp.choice(item, "threshold", op: op) as Result<ScheduledReminder.Threshold, ConfigOpError>,
                let intervalNumber = item["time_interval"] as? NSNumber,
                CFGetTypeID(intervalNumber) != CFBooleanGetTypeID()
            else {
                return (removeIds: [], notifications: [])
            }
            reminders.append(
                ScheduledReminder(
                    id: id,
                    kind: kind,
                    threshold: threshold,
                    timeInterval: intervalNumber.doubleValue
                )
            )
        }
        return (removeIds: removeIds, notifications: reminders)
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
