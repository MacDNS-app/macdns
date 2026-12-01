// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared

/// Reason the license subsystem latched into fail-closed mode.
enum LicenseFailClosedReason: String, Codable, Equatable, Sendable {
    case stateLoadFailed
    case statePersistenceFailed
    case networkGraceExpired
}

/// Durable fail-closed latch.
///
/// Once engaged, only an authoritative license transition that was persisted
/// successfully may clear it. Network grace, timers, and in-memory parses never
/// clear the latch.
final class LicenseFailClosedLatch: @unchecked Sendable {
    private let lock = NSLock()
    private let store: LicenseStateFileStore
    private var state: LicenseFailClosedState?

    init(store: LicenseStateFileStore) {
        self.store = store
    }

    var reason: LicenseFailClosedReason? {
        lock.lock()
        defer { lock.unlock() }
        return state?.reason
    }

    func restore(_ persistedState: LicenseFailClosedState) {
        lock.lock()
        defer { lock.unlock() }
        guard state == nil else { return }
        state = persistedState
    }

    @discardableResult
    func engage(
        _ reason: LicenseFailClosedReason,
        engagedAt: Date = Date()
    ) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if state == nil {
            state = LicenseFailClosedState(
                reason: reason,
                engagedAt: engagedAt
            )
        }
        guard let state else { return false }
        return store.saveFailClosedState(state)
    }

    /// Clears the latch for a rights-*granting* authoritative transition.
    ///
    /// `AuthoritativeEvidence` can only be produced by `LicenseResponseVerifier`,
    /// so an unverified, forged or replayed API response can never reach here.
    @discardableResult
    func clearForAuthoritativeTransition(evidence: AuthoritativeEvidence) -> Bool {
        _ = evidence
        return clearLatch()
    }

    /// Clears the latch for an explicit rights-*reducing* transition, i.e. user
    /// deactivation. It only removes rights, so it needs no server evidence.
    @discardableResult
    func clearForRightsReducingTransition() -> Bool {
        clearLatch()
    }

    private func clearLatch() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard store.clearFailClosedState() else { return false }
        state = nil
        return true
    }
}

/// Pure scheduling rule for the periodic license validation timer.
enum LicenseValidationSchedule {
    /// A grace admission expires at `deadline`, so validation must re-run then
    /// and not up to a whole interval later. Always at least one second so a
    /// past deadline cannot produce a zero or negative timer.
    static func nextInterval(
        now: Date,
        deadline: Date?,
        maxInterval: TimeInterval,
        dylib: CoreDylib = .shared
    ) -> TimeInterval {
        let op = "validation_schedule_next_interval"
        let meta: [String: Any] = [
            "op": op,
            "now_epoch_secs": now.timeIntervalSince1970,
            "deadline_epoch_secs": deadline?.timeIntervalSince1970 ?? NSNull(),
            "max_interval_secs": maxInterval,
        ]
        if case .success(let data) = LicenseOp.run(meta, dylib: dylib),
            case .success(let interval) = LicenseOp.double(data, "interval_secs", op: op)
        {
            return interval
        }
        return max(60, min(maxInterval, 60))
    }
}

/// What a stored `validate-key` answer proves once its signature verified:
/// when Keygen last confirmed this machine's license and when that license
/// ends.
struct LicenseOfflineProof: Equatable, Sendable {
    let validatedAt: Date
    let expiresAt: Date?
}

/// Pure admission rules for license state.
///
/// The effective deadline is always the earliest of the offline validation
/// grace deadline and the license expiration, so grace can never extend a
/// license past its own expiry.
enum LicenseFailClosedPolicy {
    static let gracePeriod: TimeInterval = 72 * 60 * 60

    /// Statuses that may run while the license is otherwise admissible.
    static func isRunnableStatus(
        _ status: LicenseStatus,
        dylib: CoreDylib = .shared
    ) -> Bool {
        let op = "fail_closed_is_runnable_status"
        let meta: [String: Any] = [
            "op": op,
            "status": status.rawValue,
        ]
        if case .success(let data) = LicenseOp.run(meta, dylib: dylib),
            case .success(let runnable) = LicenseOp.boolean(data, "runnable", op: op)
        {
            return runnable
        }
        return false
    }

    /// Latest instant a state may still admit service without fresh validation.
    ///
    /// Returns nil when the state can never admit service offline: no signed
    /// validation proves it, its status is not runnable, or the machine still
    /// needs reactivation. A machine awaiting reactivation has no confirmed
    /// seat, so offline grace must never cover it.
    ///
    /// The validation time and the expiry come from `proof`, never from
    /// `state`. `license.json` is user-writable, so what it says about them
    /// would let an edited file run offline forever.
    static func effectiveDeadline(
        for state: LicenseState,
        proof: LicenseOfflineProof?,
        dylib: CoreDylib = .shared
    ) -> Date? {
        let op = "fail_closed_effective_deadline"
        let meta: [String: Any] = [
            "op": op,
            "status": state.status.rawValue,
            "machine_reactivation_pending": state.machineReactivationPending ?? NSNull(),
            "state_expires_at_epoch_secs": state.expiresAt?.timeIntervalSince1970 ?? NSNull(),
            "proof_validated_at_epoch_secs": proof?.validatedAt.timeIntervalSince1970 ?? NSNull(),
            "proof_expires_at_epoch_secs": proof?.expiresAt?.timeIntervalSince1970 ?? NSNull(),
        ]
        if case .success(let data) = LicenseOp.run(meta, dylib: dylib),
            case .success(let deadlineSecs) = LicenseOp.nullableDouble(
                data,
                "deadline_epoch_secs",
                op: op
            )
        {
            guard let deadlineSecs else { return nil }
            // Preserve the exact 53-bit Apple-reference-date mantissa of the
            // input Date Rust selected, avoiding 1-ULP Unix-epoch round-trip drift.
            if let proof {
                if let expiry = proof.expiresAt,
                    abs(expiry.timeIntervalSince1970 - deadlineSecs) <= 1e-5
                {
                    return expiry
                }
                let graceDeadline = proof.validatedAt.addingTimeInterval(Self.gracePeriod)
                if abs(graceDeadline.timeIntervalSince1970 - deadlineSecs) <= 1e-5 {
                    return graceDeadline
                }
            }
            return Date(timeIntervalSince1970: deadlineSecs)
        }
        return nil
    }

    static func graceHoursRemaining(
        _ state: LicenseState,
        proof: LicenseOfflineProof?,
        now: Date = Date(),
        dylib: CoreDylib = .shared
    ) -> Int {
        let op = "fail_closed_grace_hours_remaining"
        let meta: [String: Any] = [
            "op": op,
            "status": state.status.rawValue,
            "machine_reactivation_pending": state.machineReactivationPending ?? NSNull(),
            "state_expires_at_epoch_secs": state.expiresAt?.timeIntervalSince1970 ?? NSNull(),
            "proof_validated_at_epoch_secs": proof?.validatedAt.timeIntervalSince1970 ?? NSNull(),
            "proof_expires_at_epoch_secs": proof?.expiresAt?.timeIntervalSince1970 ?? NSNull(),
            "now_epoch_secs": now.timeIntervalSince1970,
        ]
        if case .success(let data) = LicenseOp.run(meta, dylib: dylib),
            case .success(let hours) = LicenseOp.integer(data, "hours", op: op)
        {
            return hours
        }
        return 0
    }

    /// Whether the persisted state alone admits service.
    static func allowsService(
        _ state: LicenseState,
        now: Date = Date(),
        dylib: CoreDylib = .shared
    ) -> Bool {
        let op = "fail_closed_allows_service"
        let meta: [String: Any] = [
            "op": op,
            "status": state.status.rawValue,
            "machine_reactivation_pending": state.machineReactivationPending ?? NSNull(),
            "expires_at_epoch_secs": state.expiresAt?.timeIntervalSince1970 ?? NSNull(),
            "now_epoch_secs": now.timeIntervalSince1970,
        ]
        if case .success(let data) = LicenseOp.run(meta, dylib: dylib),
            case .success(let allowed) = LicenseOp.boolean(data, "allowed", op: op)
        {
            return allowed
        }
        return false
    }
}
