// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Attempt budget for the intensive captive-polling phase.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CaptivePollingDecision {
    EnterIntensivePolling,
    ContinueIntensivePolling,
    RemainInHealthCheck,
}

impl CaptivePollingDecision {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EnterIntensivePolling => "enter_intensive_polling",
            Self::ContinueIntensivePolling => "continue_intensive_polling",
            Self::RemainInHealthCheck => "remain_in_health_check",
        }
    }
}

/// Attempt budget for the intensive captive-polling phase.
///
/// Re-confirming captive while already polling must reschedule without
/// resetting the budget, otherwise a stable portal never reaches the timeout
/// and polls forever. Once the budget is exhausted the detector stays in
/// health check until a real status change or an explicit recheck.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptivePollingPhase {
    max_attempts: i64,
    attempts: i64,
    is_exhausted: bool,
}

impl CaptivePollingPhase {
    pub const fn new(max_attempts: i64) -> Self {
        Self {
            max_attempts,
            attempts: 0,
            is_exhausted: false,
        }
    }

    #[cfg(test)]
    pub const fn from_state(max_attempts: i64, attempts: i64, is_exhausted: bool) -> Self {
        Self {
            max_attempts,
            attempts,
            is_exhausted,
        }
    }

    pub const fn max_attempts(&self) -> i64 {
        self.max_attempts
    }

    pub const fn attempts(&self) -> i64 {
        self.attempts
    }

    pub const fn is_exhausted(&self) -> bool {
        self.is_exhausted
    }

    /// Decides how a confirmed captive status is handled.
    pub fn confirm_captive(
        &mut self,
        status_changed: bool,
        is_polling: bool,
    ) -> CaptivePollingDecision {
        if is_polling && !status_changed {
            return CaptivePollingDecision::ContinueIntensivePolling;
        }
        if self.is_exhausted && !status_changed {
            return CaptivePollingDecision::RemainInHealthCheck;
        }
        self.attempts = 0;
        self.is_exhausted = false;
        CaptivePollingDecision::EnterIntensivePolling
    }

    /// Records one intensive-polling tick. Returns `false` once the budget is
    /// exhausted and the caller must fall back to health check.
    pub fn record_attempt(&mut self) -> bool {
        self.attempts = self.attempts.saturating_add(1);
        if self.attempts > self.max_attempts {
            self.is_exhausted = true;
            return false;
        }
        true
    }

    pub fn reset(&mut self) {
        self.attempts = 0;
        self.is_exhausted = false;
    }
}
