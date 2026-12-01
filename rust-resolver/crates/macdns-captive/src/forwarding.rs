// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Compatibility transition actions, forwarding transition generation guards,
//! and fail-safe authorization policy.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ForwardingTransitionIntent {
    pub stop_generation: u64,
    pub transition_generation: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ForwardingTransitionSnapshot {
    pub stop_generation: u64,
    pub transition_generation: u64,
    pub resolver_running: bool,
    pub forwarding_enabled: bool,
}

impl ForwardingTransitionSnapshot {
    pub const fn intent(&self) -> ForwardingTransitionIntent {
        ForwardingTransitionIntent {
            stop_generation: self.stop_generation,
            transition_generation: self.transition_generation,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CompatibilityTransitionAction {
    KeepScopedForwarding,
    KeepApprovedBypass,
    RestoreScopedForwardingFromBypass,
    EstablishScopedForwarding,
}

impl CompatibilityTransitionAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KeepScopedForwarding => "keep_scoped_forwarding",
            Self::KeepApprovedBypass => "keep_approved_bypass",
            Self::RestoreScopedForwardingFromBypass => "restore_scoped_forwarding_from_bypass",
            Self::EstablishScopedForwarding => "establish_scoped_forwarding",
        }
    }
}

pub struct CompatibilityTransitionPolicy;

impl CompatibilityTransitionPolicy {
    pub const fn action(
        forwarding_enabled: bool,
        full_bypass_active: bool,
        portal_cleared: bool,
    ) -> CompatibilityTransitionAction {
        if full_bypass_active {
            if !portal_cleared {
                return CompatibilityTransitionAction::KeepApprovedBypass;
            }
            return if forwarding_enabled {
                CompatibilityTransitionAction::RestoreScopedForwardingFromBypass
            } else {
                CompatibilityTransitionAction::EstablishScopedForwarding
            };
        }
        if forwarding_enabled {
            CompatibilityTransitionAction::KeepScopedForwarding
        } else {
            CompatibilityTransitionAction::EstablishScopedForwarding
        }
    }
}

pub struct ForwardingTransitionPolicy;

impl ForwardingTransitionPolicy {
    #[allow(clippy::too_many_arguments)]
    pub const fn next_intent(
        current_stop_generation: u64,
        current_transition_generation: u64,
        current_lifecycle_generation: u64,
        callback_lifecycle_generation: u64,
        accepting_callbacks: bool,
        is_stopping: bool,
        resolver_running: bool,
        captive_bypass_enabled: bool,
    ) -> Option<ForwardingTransitionIntent> {
        if !(accepting_callbacks
            && !is_stopping
            && current_lifecycle_generation == callback_lifecycle_generation
            && (resolver_running || captive_bypass_enabled))
        {
            return None;
        }
        Some(ForwardingTransitionIntent {
            stop_generation: current_stop_generation,
            transition_generation: current_transition_generation.wrapping_add(1),
        })
    }

    pub const fn is_current_intent(
        intent: ForwardingTransitionIntent,
        current_stop_generation: u64,
        current_transition_generation: u64,
        is_stopping: bool,
        resolver_running: bool,
        captive_bypass_enabled: bool,
    ) -> bool {
        !is_stopping
            && current_stop_generation == intent.stop_generation
            && current_transition_generation == intent.transition_generation
            && (resolver_running || captive_bypass_enabled)
    }

    pub fn may_publish(
        captured: ForwardingTransitionSnapshot,
        current: ForwardingTransitionSnapshot,
    ) -> bool {
        captured == current && current.resolver_running
    }

    pub const fn generation_after_fail_safe_state_change(
        expected_generation: u64,
        current_generation: u64,
    ) -> u64 {
        if current_generation != expected_generation {
            return current_generation;
        }
        current_generation.wrapping_add(1)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ForwardingFailSafeAction {
    Discard,
    ClaimFullBypass,
    KeepProtectionClosed,
}

impl ForwardingFailSafeAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Discard => "discard",
            Self::ClaimFullBypass => "claim_full_bypass",
            Self::KeepProtectionClosed => "keep_protection_closed",
        }
    }
}

pub struct ForwardingFailSafeAuthorizationPolicy;

impl ForwardingFailSafeAuthorizationPolicy {
    pub const fn action(
        is_stopping: bool,
        stop_generation_matches: bool,
        transition_generation_matches: bool,
        bypass_already_active: bool,
        full_bypass_authorized: bool,
    ) -> ForwardingFailSafeAction {
        if is_stopping || !stop_generation_matches {
            return ForwardingFailSafeAction::Discard;
        }
        if bypass_already_active {
            return if full_bypass_authorized {
                ForwardingFailSafeAction::ClaimFullBypass
            } else {
                ForwardingFailSafeAction::KeepProtectionClosed
            };
        }
        if !transition_generation_matches {
            return ForwardingFailSafeAction::Discard;
        }
        if full_bypass_authorized {
            ForwardingFailSafeAction::ClaimFullBypass
        } else {
            ForwardingFailSafeAction::KeepProtectionClosed
        }
    }
}
