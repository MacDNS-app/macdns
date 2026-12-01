// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Fail-closed admission policy, durable latch, validation scheduling, and
//! user-facing block reason messages.
//!
//! Matches `LicenseFailClosedPolicy.swift` and `LicenseBlockReason.swift`.

use crate::models::{LicenseFailClosedReason, LicenseFailClosedState, LicenseState, LicenseStatus};
use crate::store::LicenseStateFileStore;
use crate::verifier::AuthoritativeEvidence;
use std::sync::{Mutex, MutexGuard, PoisonError};

/// Offline grace window: 72 hours from the last signed validation.
pub const GRACE_PERIOD_SECS: f64 = 72.0 * 60.0 * 60.0;

/// What a verified stored `validate-key` answer proves.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LicenseOfflineProof {
    pub validated_at: f64,
    pub expires_at: Option<f64>,
}

/// Statuses that may run while the license is otherwise admissible.
pub const fn is_runnable_status(status: LicenseStatus) -> bool {
    matches!(status, LicenseStatus::Trial | LicenseStatus::Valid)
}

/// Latest Unix instant a state may still admit service without fresh validation.
///
/// Validation time and expiry come solely from `proof`, never from `state`.
pub fn effective_deadline(
    state: &LicenseState,
    proof: Option<&LicenseOfflineProof>,
) -> Option<f64> {
    if !is_runnable_status(state.status) {
        return None;
    }
    if state.machine_reactivation_pending == Some(true) {
        return None;
    }
    let proof = proof?;
    let grace_deadline = proof.validated_at + GRACE_PERIOD_SECS;
    match proof.expires_at {
        Some(expires_at) => Some(grace_deadline.min(expires_at)),
        None => Some(grace_deadline),
    }
}

/// Whole hours remaining before [`effective_deadline`] expires, clamped to 0.
pub fn grace_hours_remaining(
    state: &LicenseState,
    proof: Option<&LicenseOfflineProof>,
    now_unix: f64,
) -> i64 {
    let Some(deadline) = effective_deadline(state, proof) else {
        return 0;
    };
    let hours = ((deadline - now_unix) / 3600.0).trunc() as i64;
    hours.max(0)
}

/// Whether the persisted state alone admits service at `now_unix`.
pub fn allows_service(state: &LicenseState, now_unix: f64) -> bool {
    if state.deactivation_pending == Some(true) || state.machine_reactivation_pending == Some(true)
    {
        return false;
    }
    match state.status {
        LicenseStatus::Trial | LicenseStatus::Valid => match state.expires_at {
            Some(expires_at) => now_unix < expires_at,
            None => true,
        },
        LicenseStatus::TrialExpired
        | LicenseStatus::Expired
        | LicenseStatus::Invalid
        | LicenseStatus::Unknown => false,
    }
}

/// Pure scheduling rule for the periodic license validation timer.
///
/// Always at least 1.0 second so a past deadline never yields a zero or
/// negative interval.
pub fn validation_schedule_next_interval(
    now_unix: f64,
    deadline_unix: Option<f64>,
    max_interval_secs: f64,
) -> f64 {
    match deadline_unix {
        None => max_interval_secs,
        Some(deadline) => (deadline - now_unix).min(max_interval_secs).max(1.0),
    }
}

/// Explains a license block that the license status alone cannot.
pub fn block_reason_message(
    latch: Option<LicenseFailClosedReason>,
    clock_trusted: bool,
    license_file_exists: bool,
    operation_interrupted: bool,
    machine_identity_unavailable: bool,
    check_unanswered: bool,
) -> Option<String> {
    match latch {
        None | Some(LicenseFailClosedReason::NetworkGraceExpired)
            if machine_identity_unavailable =>
        {
            Some(
                "MacDNS can't read this Mac's hardware ID, which your license is tied to. Press Refresh to try again."
                    .to_string(),
            )
        }
        Some(LicenseFailClosedReason::StateLoadFailed) if !license_file_exists => Some(
            "Turn MacDNS on again to restore your license. If you bought a license, enter your key again."
                .to_string(),
        ),
        Some(LicenseFailClosedReason::StatePersistenceFailed) if operation_interrupted => {
            Some("A license check was interrupted. Turn MacDNS on again to finish it.".to_string())
        }
        Some(LicenseFailClosedReason::StateLoadFailed) => Some(
            "MacDNS can't read license.json. Delete it from ~/Library/Application Support/MacDNS and turn MacDNS on again. If you bought a license, enter your key again."
                .to_string(),
        ),
        Some(LicenseFailClosedReason::StatePersistenceFailed) => Some(
            "MacDNS can't save license.json. Free up disk space and turn MacDNS on again."
                .to_string(),
        ),
        Some(LicenseFailClosedReason::NetworkGraceExpired) => Some(
            "MacDNS needs to check your license online. Connect to the internet and it checks again."
                .to_string(),
        ),
        None if !clock_trusted => Some(
            "Your Mac's clock is behind. Turn on \"Set time and date automatically\" in System Settings."
                .to_string(),
        ),
        None => {
            if check_unanswered {
                Some(
                    "MacDNS couldn't check your license. Connect to the internet and it tries again."
                        .to_string(),
                )
            } else {
                None
            }
        }
    }
}

/// Durable fail-closed latch backed by `license.json.fail-closed`.
pub struct LicenseFailClosedLatch {
    state: Mutex<Option<LicenseFailClosedState>>,
    store: LicenseStateFileStore,
}

impl LicenseFailClosedLatch {
    pub fn new(store: LicenseStateFileStore) -> Self {
        Self {
            state: Mutex::new(None),
            store,
        }
    }

    fn lock_state(&self) -> MutexGuard<'_, Option<LicenseFailClosedState>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn reason(&self) -> Option<LicenseFailClosedReason> {
        self.lock_state().as_ref().map(|s| s.reason)
    }

    pub fn is_engaged(&self) -> bool {
        self.reason().is_some()
    }

    pub fn restore(&self, persisted: LicenseFailClosedState) {
        let mut guard = self.lock_state();
        if guard.is_none() {
            *guard = Some(persisted);
        }
    }

    pub fn engage(&self, reason: LicenseFailClosedReason, engaged_at_unix: f64) -> bool {
        let mut guard = self.lock_state();
        if guard.is_none() {
            *guard = Some(LicenseFailClosedState {
                reason,
                engaged_at: Some(engaged_at_unix),
            });
        }
        let Some(ref current) = *guard else {
            return false;
        };
        self.store.save_fail_closed_state(current)
    }

    /// Clears the latch for a rights-granting authoritative transition.
    pub fn clear_for_authoritative_transition(&self, _evidence: &AuthoritativeEvidence) -> bool {
        self.clear_latch()
    }

    /// Clears the latch for an explicit rights-reducing transition (user deactivation).
    pub fn clear_for_rights_reducing_transition(&self) -> bool {
        self.clear_latch()
    }

    fn clear_latch(&self) -> bool {
        let mut guard = self.lock_state();
        if !self.store.clear_fail_closed_state() {
            return false;
        }
        *guard = None;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_service_denies_when_deactivation_is_pending() {
        let mut state = LicenseState {
            status: LicenseStatus::Valid,
            expires_at: Some(2_000_000_000.0),
            deactivation_pending: Some(true),
            ..LicenseState::default()
        };
        assert!(!allows_service(&state, 1_700_000_000.0));

        state.deactivation_pending = Some(false);
        assert!(allows_service(&state, 1_700_000_000.0));
    }
}
