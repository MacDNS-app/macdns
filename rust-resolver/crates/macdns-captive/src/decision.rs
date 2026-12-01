// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Captive portal compatibility mode, full-bypass approval, decision policy,
//! and approval activation rules.

use crate::connectivity::CaptivePortalStatus;

/// How much of the DNS security model a suspected captive portal may switch
/// off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CaptivePortalCompatibilityMode {
    None,
    ScopedForwarding,
    ApprovedFullBypass,
}

impl CaptivePortalCompatibilityMode {
    pub const fn from_flags(full_bypass_active: bool, forwarding: bool) -> Self {
        if full_bypass_active {
            return Self::ApprovedFullBypass;
        }
        if forwarding {
            Self::ScopedForwarding
        } else {
            Self::None
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::ScopedForwarding => "scoped_forwarding",
            Self::ApprovedFullBypass => "approved_full_bypass",
        }
    }
}

/// A user-granted authorization to bypass interception, bound to one network
/// identity and one short fixed window.
#[derive(Debug, Clone, PartialEq)]
pub struct CaptivePortalFullBypassApproval {
    pub network_identity: String,
    pub expires_at_epoch_secs: f64,
}

impl CaptivePortalFullBypassApproval {
    /// Fixed lifetime of a granted approval, in seconds.
    pub const WINDOW_SECS: f64 = 900.0;

    pub fn new(network_identity: impl Into<String>, expires_at_epoch_secs: f64) -> Self {
        Self {
            network_identity: network_identity.into(),
            expires_at_epoch_secs,
        }
    }

    pub fn grant(network_identity: impl Into<String>, now_epoch_secs: f64) -> Self {
        Self {
            network_identity: network_identity.into(),
            expires_at_epoch_secs: now_epoch_secs + Self::WINDOW_SECS,
        }
    }

    pub fn authorizes(&self, network_identity: Option<&str>, now_epoch_secs: f64) -> bool {
        let Some(network_identity) = network_identity else {
            return false;
        };
        if network_identity != self.network_identity {
            return false;
        }
        now_epoch_secs < self.expires_at_epoch_secs
    }
}

/// What has to happen to a full bypass that is already active.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CaptiveFullBypassContinuation {
    KeepBypass,
    RevokeBypass,
    DropApproval,
    None,
}

impl CaptiveFullBypassContinuation {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KeepBypass => "keep_bypass",
            Self::RevokeBypass => "revoke_bypass",
            Self::DropApproval => "drop_approval",
            Self::None => "none",
        }
    }
}

/// Decides what a captive-portal probe result is allowed to change.
pub struct CaptivePortalDecisionPolicy;

impl CaptivePortalDecisionPolicy {
    pub fn mode(
        portal_suspected: bool,
        network_identity: Option<&str>,
        approval: Option<&CaptivePortalFullBypassApproval>,
        now_epoch_secs: f64,
    ) -> CaptivePortalCompatibilityMode {
        if !portal_suspected {
            return CaptivePortalCompatibilityMode::None;
        }
        if approval.is_some_and(|a| a.authorizes(network_identity, now_epoch_secs)) {
            CaptivePortalCompatibilityMode::ApprovedFullBypass
        } else {
            CaptivePortalCompatibilityMode::ScopedForwarding
        }
    }

    /// Re-evaluates an authorization against the live bypass state.
    pub fn continuation(
        full_bypass_active: bool,
        network_identity: Option<&str>,
        approval: Option<&CaptivePortalFullBypassApproval>,
        now_epoch_secs: f64,
    ) -> CaptiveFullBypassContinuation {
        let authorized = approval.is_some_and(|a| a.authorizes(network_identity, now_epoch_secs));
        if full_bypass_active {
            return if authorized {
                CaptiveFullBypassContinuation::KeepBypass
            } else {
                CaptiveFullBypassContinuation::RevokeBypass
            };
        }
        if approval.is_some() && !authorized {
            CaptiveFullBypassContinuation::DropApproval
        } else {
            CaptiveFullBypassContinuation::None
        }
    }
}

/// Whether an approval the user just granted has to be applied right away.
pub struct CaptiveApprovalActivationPolicy;

impl CaptiveApprovalActivationPolicy {
    pub const fn needs_constrained_forwarding(status: CaptivePortalStatus) -> bool {
        matches!(
            status,
            CaptivePortalStatus::Captive | CaptivePortalStatus::DnsIntercepted
        )
    }

    pub const fn applies_immediately(
        detector_status: CaptivePortalStatus,
        full_bypass_active: bool,
    ) -> bool {
        if full_bypass_active {
            return false;
        }
        Self::needs_constrained_forwarding(detector_status)
    }
}
