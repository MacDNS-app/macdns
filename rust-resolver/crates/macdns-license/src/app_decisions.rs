// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! License decisions the App takes over the `LicenseInfo` the Agent served.
//!
//! Pure functions over their inputs: they never call Keygen, read
//! `license.json` or touch the fail-closed latch. The Agent owns every
//! license verdict. These rules only decide what the App does with one.
//! The App reaches them through `dns_license_eval_json` (`enable_gate`,
//! `first_run_enable_gate`, `activation_feedback`, `license_attention`,
//! `load_failure_resolution`, `wake_lifecycle_action`,
//! `expiration_notification_plan`), and the text it shows for each outcome
//! stays in Swift.

use crate::models::LicenseStatus;

/// The fields of the App's `LicenseInfo` these decisions read.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LicenseSnapshot {
    pub status: LicenseStatus,
    pub is_service_allowed: bool,
    pub expires_at: Option<f64>,
}

/// Whether the App may refuse an explicit Enable before asking the Agent.
///
/// Only a definitive verdict the Agent already served refuses. An unknown or
/// transiently denied license reaches the Agent, whose `startResolver`
/// registers a missing trial and revalidates an existing license. Without a
/// running Agent nothing is refused: Enable is the only path that installs
/// it, and activating a purchased key needs it.
pub fn blocks_enable(license: Option<&LicenseSnapshot>, agent_installed: bool) -> bool {
    let Some(license) = license else {
        return false;
    };
    if !agent_installed || license.is_service_allowed {
        return false;
    }
    is_denial(license.status)
}

/// Whether Settings flags the license for the user: the Agent served a
/// verdict that stops protection until the user acts. A missing license, an
/// `unknown` one and a running trial do not.
pub fn needs_attention(status: Option<LicenseStatus>) -> bool {
    status.is_some_and(is_denial)
}

/// A definitive verdict that denies service until the user acts.
fn is_denial(status: LicenseStatus) -> bool {
    match status {
        LicenseStatus::TrialExpired | LicenseStatus::Expired | LicenseStatus::Invalid => true,
        LicenseStatus::Trial | LicenseStatus::Valid | LicenseStatus::Unknown => false,
    }
}

/// Whether first-run Turn On stops at Trial ended instead of continuing to
/// Enable. The first-run step runs only after it installed the Agent.
///
/// Periodic validation runs only while protection is on, so a trial that
/// ended while it was off is still stored as `trial`. Its expiry settles it
/// without calling Keygen with protection off.
pub fn first_run_blocks_enable(license: &LicenseSnapshot, now_unix: f64) -> bool {
    blocks_enable(Some(license), true) || trial_ran_out(license, now_unix)
}

fn trial_ran_out(license: &LicenseSnapshot, now_unix: f64) -> bool {
    if license.status != LicenseStatus::Trial || license.is_service_allowed {
        return false;
    }
    license
        .expires_at
        .is_some_and(|expires_at| now_unix >= expires_at)
}

/// How an activation request ended, as the App saw it: the Agent's
/// `LicenseActivationResult` case, or no answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivationOutcome {
    Success,
    AlreadyActivated,
    Error,
    MachineLimit,
    InvalidKey,
    NetworkError,
    /// The App stopped waiting. The Agent may still finish the activation.
    ReplyTimeout,
    /// The Agent could not be reached or its answer could not be read.
    NoReply,
}

impl ActivationOutcome {
    /// Parses the wire name: the `type` tag of `LicenseActivationResult`, or
    /// `replyTimeout` / `noReply` for an activation without an answer.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "success" => Some(Self::Success),
            "alreadyActivated" => Some(Self::AlreadyActivated),
            "error" => Some(Self::Error),
            "machineLimit" => Some(Self::MachineLimit),
            "invalidKey" => Some(Self::InvalidKey),
            "networkError" => Some(Self::NetworkError),
            "replyTimeout" => Some(Self::ReplyTimeout),
            "noReply" => Some(Self::NoReply),
            _ => None,
        }
    }
}

/// What the App does after an activation attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActivationFeedback {
    /// The key is active on this machine. Comes from the result case, never
    /// from message text ("Invalid license key" contains "valid").
    pub succeeded: bool,
    /// Reload the license from the Agent, because a timed-out activation may
    /// still have succeeded.
    pub reload_license: bool,
}

pub fn activation_feedback(outcome: ActivationOutcome) -> ActivationFeedback {
    ActivationFeedback {
        succeeded: matches!(
            outcome,
            ActivationOutcome::Success | ActivationOutcome::AlreadyActivated
        ),
        reload_license: outcome == ActivationOutcome::ReplyTimeout,
    }
}

/// How the App resolves a license info refresh or load failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadFailureAction {
    UseRefreshed,
    ReadFileFallback,
    KeepLastAuthoritative,
    FailClosed,
}

impl LoadFailureAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UseRefreshed => "use_refreshed",
            Self::ReadFileFallback => "read_file_fallback",
            Self::KeepLastAuthoritative => "keep_last_authoritative",
            Self::FailClosed => "fail_closed",
        }
    }
}

pub const fn load_failure_resolution(
    has_refreshed: bool,
    has_last_authoritative: bool,
    can_use_file_fallback: bool,
) -> LoadFailureAction {
    if has_refreshed {
        LoadFailureAction::UseRefreshed
    } else if can_use_file_fallback {
        LoadFailureAction::ReadFileFallback
    } else if has_last_authoritative {
        LoadFailureAction::KeepLastAuthoritative
    } else {
        LoadFailureAction::FailClosed
    }
}

/// Lifecycle action the App takes when a wake license check completes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WakeLifecycleAction {
    None,
    Reconcile,
    Disable,
}

impl WakeLifecycleAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Reconcile => "reconcile",
            Self::Disable => "disable",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WakeLifecycleDecision {
    pub should_apply: bool,
    pub action: WakeLifecycleAction,
}

pub const fn wake_lifecycle_action(
    is_service_allowed: bool,
    is_enabled: bool,
    is_stopping_dns: bool,
    generations_current: bool,
    allows_lifecycle_actions: bool,
) -> WakeLifecycleDecision {
    let should_apply = generations_current && !is_stopping_dns;
    let action = if !should_apply {
        WakeLifecycleAction::None
    } else if !is_service_allowed {
        WakeLifecycleAction::Disable
    } else if !allows_lifecycle_actions {
        WakeLifecycleAction::None
    } else if is_enabled {
        WakeLifecycleAction::Reconcile
    } else {
        WakeLifecycleAction::None
    };
    WakeLifecycleDecision {
        should_apply,
        action,
    }
}

pub const EXPIRATION_NOTIFICATION_REMOVE_IDS: [&str; 8] = [
    "trial-expiring-24h",
    "trial-expiring-12h",
    "trial-expiring-2h",
    "trial-expiring-now",
    "license-expiring-24h",
    "license-expiring-12h",
    "license-expiring-2h",
    "license-expiring-now",
];

const EXPIRATION_THRESHOLDS: [(&str, i64); 4] = [("24h", 24), ("12h", 12), ("2h", 2), ("now", 0)];

#[derive(Debug, Clone, PartialEq)]
pub struct ScheduledExpirationNotification {
    pub id: String,
    pub kind: &'static str,
    pub threshold: &'static str,
    pub time_interval: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ExpirationNotificationPlan {
    pub remove_ids: &'static [&'static str; 8],
    pub notifications: Vec<ScheduledExpirationNotification>,
}

/// Builds the set of expiration reminders to clear and schedule for a license.
pub fn expiration_notification_plan(
    status: Option<LicenseStatus>,
    expires_at: Option<f64>,
    now: f64,
) -> ExpirationNotificationPlan {
    let (Some(status), Some(expires_at)) = (status, expires_at) else {
        return ExpirationNotificationPlan {
            remove_ids: &EXPIRATION_NOTIFICATION_REMOVE_IDS,
            notifications: Vec::new(),
        };
    };

    let kind = if status == LicenseStatus::Trial {
        "trial"
    } else {
        "license"
    };

    let mut notifications = Vec::with_capacity(EXPIRATION_THRESHOLDS.len());
    for (suffix, hours_before) in EXPIRATION_THRESHOLDS {
        let fire_at = expires_at - (hours_before as f64) * 3600.0;
        let time_interval = fire_at - now;
        if time_interval > 1.0 {
            notifications.push(ScheduledExpirationNotification {
                id: format!("{kind}-expiring-{suffix}"),
                kind,
                threshold: suffix,
                time_interval,
            });
        }
    }

    ExpirationNotificationPlan {
        remove_ids: &EXPIRATION_NOTIFICATION_REMOVE_IDS,
        notifications,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_failure_resolution_precedence() {
        assert_eq!(
            load_failure_resolution(true, false, false),
            LoadFailureAction::UseRefreshed
        );
        assert_eq!(
            load_failure_resolution(true, true, true),
            LoadFailureAction::UseRefreshed
        );
        assert_eq!(
            load_failure_resolution(false, true, true),
            LoadFailureAction::ReadFileFallback
        );
        assert_eq!(
            load_failure_resolution(false, false, true),
            LoadFailureAction::ReadFileFallback
        );
        assert_eq!(
            load_failure_resolution(false, true, false),
            LoadFailureAction::KeepLastAuthoritative
        );
        assert_eq!(
            load_failure_resolution(false, false, false),
            LoadFailureAction::FailClosed
        );
    }

    #[test]
    fn wake_lifecycle_action_guards_and_disables_before_lifecycle_gate() {
        assert_eq!(
            wake_lifecycle_action(false, true, false, false, true),
            WakeLifecycleDecision {
                should_apply: false,
                action: WakeLifecycleAction::None,
            }
        );
        assert_eq!(
            wake_lifecycle_action(false, true, true, true, true),
            WakeLifecycleDecision {
                should_apply: false,
                action: WakeLifecycleAction::None,
            }
        );
        assert_eq!(
            wake_lifecycle_action(false, false, false, true, false),
            WakeLifecycleDecision {
                should_apply: true,
                action: WakeLifecycleAction::Disable,
            }
        );
        assert_eq!(
            wake_lifecycle_action(true, true, false, true, false),
            WakeLifecycleDecision {
                should_apply: true,
                action: WakeLifecycleAction::None,
            }
        );
        assert_eq!(
            wake_lifecycle_action(true, true, false, true, true),
            WakeLifecycleDecision {
                should_apply: true,
                action: WakeLifecycleAction::Reconcile,
            }
        );
        assert_eq!(
            wake_lifecycle_action(true, false, false, true, true),
            WakeLifecycleDecision {
                should_apply: true,
                action: WakeLifecycleAction::None,
            }
        );
    }

    #[test]
    fn expiration_notification_plan_filters_by_one_second_threshold() {
        let now = 1_700_000_000.0;
        let plan = expiration_notification_plan(
            Some(LicenseStatus::Trial),
            Some(now + 30.0 * 3600.0),
            now,
        );
        assert_eq!(plan.remove_ids, &EXPIRATION_NOTIFICATION_REMOVE_IDS);
        assert_eq!(plan.notifications.len(), 4);
        assert_eq!(plan.notifications[0].id, "trial-expiring-24h");
        assert_eq!(plan.notifications[0].time_interval, 6.0 * 3600.0);
        assert_eq!(plan.notifications[3].id, "trial-expiring-now");
        assert_eq!(plan.notifications[3].time_interval, 30.0 * 3600.0);

        let boundary =
            expiration_notification_plan(Some(LicenseStatus::Valid), Some(now + 1.0), now);
        assert!(boundary.notifications.is_empty());

        let just_over =
            expiration_notification_plan(Some(LicenseStatus::Valid), Some(now + 1.5), now);
        assert_eq!(just_over.notifications.len(), 1);
        assert_eq!(just_over.notifications[0].id, "license-expiring-now");
        assert_eq!(just_over.notifications[0].kind, "license");
        assert_eq!(just_over.notifications[0].threshold, "now");
    }
}
