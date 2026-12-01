// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Exponential backoff policy for license-owned retries.

/// Exponential backoff matching `LicenseRetryPolicy` in Swift.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LicenseRetryPolicy {
    pub base_delay_secs: f64,
    pub multiplier: f64,
    pub max_delay_secs: f64,
    pub max_attempts: Option<usize>,
}

impl Default for LicenseRetryPolicy {
    fn default() -> Self {
        Self {
            base_delay_secs: 30.0,
            multiplier: 2.0,
            max_delay_secs: 15.0 * 60.0,
            max_attempts: None,
        }
    }
}

impl LicenseRetryPolicy {
    /// Delay in seconds before `attempt` (1-indexed; attempts <= 1 use exponent 0).
    pub fn delay_for_attempt(&self, attempt: i64) -> f64 {
        let exponent = attempt.saturating_sub(1).max(0) as f64;
        let raw = self.base_delay_secs * self.multiplier.powf(exponent);
        raw.min(self.max_delay_secs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_starts_at_30s_and_caps_at_fifteen_minutes() {
        let policy = LicenseRetryPolicy::default();
        assert_eq!(policy.delay_for_attempt(0), 30.0);
        assert_eq!(policy.delay_for_attempt(1), 30.0);
        assert_eq!(policy.delay_for_attempt(2), 60.0);
        assert_eq!(policy.delay_for_attempt(3), 120.0);
        assert_eq!(policy.delay_for_attempt(100), 15.0 * 60.0);
        assert_eq!(policy.max_attempts, None);
    }
}
