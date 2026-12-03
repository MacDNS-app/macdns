// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! License decisions the App takes over the `LicenseInfo` the Agent served.
//!
//! Pure functions over their inputs: they never call Keygen, read
//! `license.json` or touch the fail-closed latch. The Agent owns every
//! license verdict. These rules only decide what the App does with one.
//! The App reaches them through `dns_license_eval_json` (`enable_gate`,
//! `first_run_enable_gate`, `activation_feedback`, `license_attention`), and
//! the text it shows for each outcome stays in Swift.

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
