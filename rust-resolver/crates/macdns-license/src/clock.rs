// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Trusted monotonic clock and cross-boot rollback detection.
//!
//! Matches `Sources/MacDNSAgent/Services/LicenseTrustedClock.swift`.

use crate::models::LicenseTrustedTimeMark;
use crate::store::{LicenseStateFileStore, TrustedTimeMarkLoadResult};
use crate::verifier::AuthoritativeEvidence;
use std::sync::{Mutex, MutexGuard, PoisonError};

/// Default tolerance for wall-clock drift behind the persisted high-water mark (5 minutes).
pub const DEFAULT_TOLERANCE_SECS: f64 = 5.0 * 60.0;

/// Why local time cannot be trusted for a licensing decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LicenseClockDistrust {
    /// The wall clock is behind the highest server time already seen.
    RollbackDetected,
    /// A high-water mark exists on disk but could not be read.
    MarkUnreadable,
}

impl LicenseClockDistrust {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RollbackDetected => "rollback_detected",
            Self::MarkUnreadable => "mark_unreadable",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "rollback_detected" => Some(Self::RollbackDetected),
            "mark_unreadable" => Some(Self::MarkUnreadable),
            _ => None,
        }
    }
}

/// Output of [`LicenseTrustedClock::now`] and [`evaluate`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ClockReading {
    Trusted(f64),
    Untrusted(LicenseClockDistrust),
}

impl ClockReading {
    pub fn date(self) -> Option<f64> {
        match self {
            Self::Trusted(date) => Some(date),
            Self::Untrusted(_) => None,
        }
    }
}

/// Pure evaluation of trusted clock state against current wall time and uptime.
pub fn evaluate(
    anchor_server_epoch_secs: Option<f64>,
    anchor_uptime_secs: Option<f64>,
    high_water_mark_epoch_secs: Option<f64>,
    distrust: Option<LicenseClockDistrust>,
    wall_epoch_secs: f64,
    uptime_secs: f64,
    tolerance_secs: f64,
) -> ClockReading {
    if let (Some(anchor_server), Some(anchor_uptime)) =
        (anchor_server_epoch_secs, anchor_uptime_secs)
    {
        let elapsed = (uptime_secs - anchor_uptime).max(0.0);
        return ClockReading::Trusted(anchor_server + elapsed);
    }

    if let Some(reason) = distrust {
        return ClockReading::Untrusted(reason);
    }

    let Some(mark) = high_water_mark_epoch_secs else {
        return ClockReading::Trusted(wall_epoch_secs);
    };
    if wall_epoch_secs + tolerance_secs >= mark {
        ClockReading::Trusted(wall_epoch_secs)
    } else {
        ClockReading::Untrusted(LicenseClockDistrust::RollbackDetected)
    }
}

#[derive(Debug, Clone, Copy)]
struct Anchor {
    server_time: f64,
    uptime: f64,
}

#[derive(Debug, Default)]
struct ClockState {
    anchor: Option<Anchor>,
    high_water_mark: Option<f64>,
    distrust: Option<LicenseClockDistrust>,
}

/// Trusted time source for licensing decisions.
pub struct LicenseTrustedClock {
    state: Mutex<ClockState>,
    store: LicenseStateFileStore,
    wall_clock: Box<dyn Fn() -> f64 + Send + Sync>,
    uptime: Box<dyn Fn() -> f64 + Send + Sync>,
    tolerance_secs: f64,
}

impl LicenseTrustedClock {
    pub fn new(
        store: LicenseStateFileStore,
        wall_clock: impl Fn() -> f64 + Send + Sync + 'static,
        uptime: impl Fn() -> f64 + Send + Sync + 'static,
        tolerance_secs: f64,
    ) -> Self {
        Self {
            state: Mutex::new(ClockState::default()),
            store,
            wall_clock: Box::new(wall_clock),
            uptime: Box::new(uptime),
            tolerance_secs,
        }
    }

    fn lock_state(&self) -> MutexGuard<'_, ClockState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Loads the persisted high-water mark. Safe to call more than once.
    pub fn restore(&self) {
        match self.store.load_trusted_time_mark() {
            TrustedTimeMarkLoadResult::Missing => {}
            TrustedTimeMarkLoadResult::Loaded(mark) => {
                let mut state = self.lock_state();
                if state
                    .high_water_mark
                    .is_some_and(|current| current >= mark.server_time)
                {
                    return;
                }
                state.high_water_mark = Some(mark.server_time);
            }
            TrustedTimeMarkLoadResult::MissingWithPersistedLicense { last_validated_at } => {
                log::warn!(
                    "Trusted license time high-water mark is missing for a persisted license"
                );
                let Some(last_validated_at) = last_validated_at else {
                    return;
                };
                let mut state = self.lock_state();
                if state
                    .high_water_mark
                    .is_some_and(|current| current >= last_validated_at)
                {
                    return;
                }
                state.high_water_mark = Some(last_validated_at);
            }
            TrustedTimeMarkLoadResult::Invalid(reason)
            | TrustedTimeMarkLoadResult::IoFailure(reason) => {
                log::error!("Trusted license time high-water mark is unreadable: {reason}");
                let mut state = self.lock_state();
                state.distrust = Some(LicenseClockDistrust::MarkUnreadable);
            }
            TrustedTimeMarkLoadResult::LockFailure(reason) => {
                // Directory is unusable; `LicenseStateFileStore::load()` latches fail-closed.
                log::error!("Failed to read trusted license time: {reason}");
            }
        }
    }

    /// Records signed server time from verified evidence and persists the
    /// high-water mark when it advances.
    pub fn record(&self, evidence: &AuthoritativeEvidence) -> bool {
        let server_time = evidence.server_time();
        let should_persist = {
            let mut state = self.lock_state();
            self.advance_anchor_locked(&mut state, server_time);
            !state
                .high_water_mark
                .is_some_and(|current| current >= server_time)
        };
        if !should_persist {
            return true;
        }
        if !self
            .store
            .save_trusted_time_mark(&LicenseTrustedTimeMark { server_time })
        {
            return false;
        }
        let mut state = self.lock_state();
        if state
            .high_water_mark
            .is_some_and(|current| current >= server_time)
        {
            return true;
        }
        state.high_water_mark = Some(server_time);
        true
    }

    /// Anchors this boot on verified server time without persisting a mark.
    pub fn observe(&self, evidence: &AuthoritativeEvidence) {
        let mut state = self.lock_state();
        self.advance_anchor_locked(&mut state, evidence.server_time());
    }

    /// Raises the in-memory high-water mark to the signed time of a stored
    /// receipt without anchoring this boot.
    pub fn acknowledge_stored(&self, evidence: &AuthoritativeEvidence) {
        let server_time = evidence.server_time();
        let mut state = self.lock_state();
        if state
            .high_water_mark
            .is_some_and(|current| current >= server_time)
        {
            return;
        }
        state.high_water_mark = Some(server_time);
    }

    pub fn now(&self) -> ClockReading {
        let state = self.lock_state();
        let (anchor_server, anchor_uptime) = match state.anchor {
            Some(a) => (Some(a.server_time), Some(a.uptime)),
            None => (None, None),
        };
        evaluate(
            anchor_server,
            anchor_uptime,
            state.high_water_mark,
            state.distrust,
            (self.wall_clock)(),
            (self.uptime)(),
            self.tolerance_secs,
        )
    }

    #[cfg(feature = "test-hooks")]
    pub fn persisted_high_water_mark(&self) -> Option<f64> {
        self.lock_state().high_water_mark
    }

    fn advance_anchor_locked(&self, state: &mut ClockState, server_time: f64) {
        let current_uptime = (self.uptime)();
        if let Some(anchor) = state.anchor {
            let projected = anchor.server_time + (current_uptime - anchor.uptime).max(0.0);
            if server_time <= projected {
                return;
            }
        }
        state.anchor = Some(Anchor {
            server_time,
            uptime: current_uptime,
        });
    }
}
