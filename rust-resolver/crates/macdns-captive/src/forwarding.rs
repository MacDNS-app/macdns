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

    /// Captures a transition intent for internal approval-expiry restoration.
    ///
    /// Unlike external network callbacks, revoking an expired bypass must run
    /// even when network monitoring failed to restart (`accepting_callbacks == false`),
    /// while still honoring stop and lifecycle generation guards.
    #[allow(clippy::too_many_arguments)]
    pub const fn next_approval_restoration_intent(
        current_stop_generation: u64,
        current_transition_generation: u64,
        current_lifecycle_generation: u64,
        expected_lifecycle_generation: u64,
        is_stopping: bool,
        resolver_running: bool,
        captive_bypass_enabled: bool,
    ) -> Option<ForwardingTransitionIntent> {
        if !(!is_stopping
            && current_lifecycle_generation == expected_lifecycle_generation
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

impl ForwardingFailSafeAction {
    pub fn from_wire(value: &str) -> Option<Self> {
        match value {
            "discard" => Some(Self::Discard),
            "claim_full_bypass" => Some(Self::ClaimFullBypass),
            "keep_protection_closed" => Some(Self::KeepProtectionClosed),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ForwardingReadinessCommitResult {
    Committed { was_bypassing: bool },
    Stale,
    ReadinessRejected,
}

impl ForwardingReadinessCommitResult {
    pub const fn wire_kind(self) -> &'static str {
        match self {
            Self::Committed { .. } => "committed",
            Self::Stale => "stale",
            Self::ReadinessRejected => "readiness_rejected",
        }
    }

    pub fn from_wire_kind(kind: &str, was_bypassing: Option<bool>) -> Option<Self> {
        match kind {
            "committed" => Some(Self::Committed {
                was_bypassing: was_bypassing.unwrap_or(false),
            }),
            "stale" => Some(Self::Stale),
            "readiness_rejected" => Some(Self::ReadinessRejected),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ForwardingFailSafeCommitResult {
    Published,
    NoLongerNeeded,
    BypassRejected,
}

impl ForwardingFailSafeCommitResult {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Published => "published",
            Self::NoLongerNeeded => "no_longer_needed",
            Self::BypassRejected => "bypass_rejected",
        }
    }

    pub fn from_wire(value: &str) -> Option<Self> {
        match value {
            "published" => Some(Self::Published),
            "no_longer_needed" => Some(Self::NoLongerNeeded),
            "bypass_rejected" => Some(Self::BypassRejected),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DirectDoHRecoveryCompletionResult {
    Committed { was_bypassing: bool },
    Stale,
    DisableRejected,
    ReadinessRejected,
}

impl DirectDoHRecoveryCompletionResult {
    pub const fn wire_kind(self) -> &'static str {
        match self {
            Self::Committed { .. } => "committed",
            Self::Stale => "stale",
            Self::DisableRejected => "disable_rejected",
            Self::ReadinessRejected => "readiness_rejected",
        }
    }

    pub const fn was_bypassing(self) -> Option<bool> {
        match self {
            Self::Committed { was_bypassing } => Some(was_bypassing),
            Self::Stale | Self::DisableRejected | Self::ReadinessRejected => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CommitReadinessStep {
    SetReady,
    Publish,
    Done(ForwardingReadinessCommitResult),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FinishCaptiveResolutionAction {
    RepublishAndWake,
    EnterFailSafe,
}

impl FinishCaptiveResolutionAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RepublishAndWake => "republish_and_wake",
            Self::EnterFailSafe => "enter_fail_safe",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FailSafeBypassStep {
    PublishAndCommit,
    Done {
        result: ForwardingFailSafeCommitResult,
        restore_interception: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EnterFailSafeStep {
    CheckResolverRunning,
    Done {
        stop_resolver: bool,
        wake_proxy: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DirectDoHRecoveryPhase {
    BeforeDisable,
    AfterDisable,
    AfterDisableCurrent,
    AfterPublishReadiness,
    AfterCommit,
}

impl DirectDoHRecoveryPhase {
    pub fn from_wire(value: &str) -> Option<Self> {
        match value {
            "before_disable" => Some(Self::BeforeDisable),
            "after_disable" => Some(Self::AfterDisable),
            "after_disable_current" => Some(Self::AfterDisableCurrent),
            "after_publish_readiness" => Some(Self::AfterPublishReadiness),
            "after_commit" => Some(Self::AfterCommit),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DirectDoHRecoveryNextStep {
    DisableForwarding,
    CheckCurrentAfterDisable,
    PublishReadiness,
    CommitDisabledState,
}

impl DirectDoHRecoveryNextStep {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DisableForwarding => "disable_forwarding",
            Self::CheckCurrentAfterDisable => "check_current_after_disable",
            Self::PublishReadiness => "publish_readiness",
            Self::CommitDisabledState => "commit_disabled_state",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DirectDoHRecoveryAction {
    EnterFailSafe { forwarding_enabled: bool },
    RepublishNetworkProfile,
}

impl DirectDoHRecoveryAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EnterFailSafe {
                forwarding_enabled: true,
            } => "enter_fail_safe_forwarding_enabled",
            Self::EnterFailSafe {
                forwarding_enabled: false,
            } => "enter_fail_safe_forwarding_disabled",
            Self::RepublishNetworkProfile => "republish_network_profile",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DirectDoHRecoveryStep {
    Next(DirectDoHRecoveryNextStep),
    Done {
        action: DirectDoHRecoveryAction,
        result: DirectDoHRecoveryCompletionResult,
    },
}

/// Pure step machine and orchestrator for forwarding/captive-portal state
/// transitions. The host supplies side-effect closures; Rust owns every
/// sequencing decision, short-circuit, and fail-safe rollback rule.
pub struct ForwardingTransitionOrchestrator;

impl ForwardingTransitionOrchestrator {
    pub const fn restart_step(is_current: bool, stop_generation: u64) -> Option<u64> {
        if is_current {
            Some(stop_generation)
        } else {
            None
        }
    }

    pub fn commit_readiness_check_step(
        captured: ForwardingTransitionSnapshot,
        current: ForwardingTransitionSnapshot,
    ) -> CommitReadinessStep {
        if ForwardingTransitionPolicy::may_publish(captured, current) {
            CommitReadinessStep::SetReady
        } else {
            CommitReadinessStep::Done(ForwardingReadinessCommitResult::Stale)
        }
    }

    pub const fn commit_readiness_after_set_ready_step(ready_ok: bool) -> CommitReadinessStep {
        if ready_ok {
            CommitReadinessStep::Publish
        } else {
            CommitReadinessStep::Done(ForwardingReadinessCommitResult::ReadinessRejected)
        }
    }

    pub const fn finish_captive_resolution_action(
        result: ForwardingReadinessCommitResult,
    ) -> FinishCaptiveResolutionAction {
        match result {
            ForwardingReadinessCommitResult::Committed { .. } => {
                FinishCaptiveResolutionAction::RepublishAndWake
            }
            ForwardingReadinessCommitResult::Stale
            | ForwardingReadinessCommitResult::ReadinessRejected => {
                FinishCaptiveResolutionAction::EnterFailSafe
            }
        }
    }

    pub const fn fail_safe_bypass_opening_step(
        decision: ForwardingFailSafeAction,
    ) -> FailSafeBypassStep {
        match decision {
            ForwardingFailSafeAction::Discard => FailSafeBypassStep::Done {
                result: ForwardingFailSafeCommitResult::NoLongerNeeded,
                restore_interception: false,
            },
            ForwardingFailSafeAction::KeepProtectionClosed => FailSafeBypassStep::Done {
                result: ForwardingFailSafeCommitResult::NoLongerNeeded,
                restore_interception: true,
            },
            ForwardingFailSafeAction::ClaimFullBypass => FailSafeBypassStep::PublishAndCommit,
        }
    }

    pub const fn fail_safe_bypass_after_commit_step(
        commit_result: ForwardingFailSafeCommitResult,
        must_restore_interception: bool,
    ) -> FailSafeBypassStep {
        FailSafeBypassStep::Done {
            result: commit_result,
            restore_interception: must_restore_interception,
        }
    }

    pub const fn enter_fail_safe_step(
        commit: ForwardingFailSafeCommitResult,
        resolver_running: Option<bool>,
    ) -> EnterFailSafeStep {
        match (commit, resolver_running) {
            (ForwardingFailSafeCommitResult::NoLongerNeeded, _) => EnterFailSafeStep::Done {
                stop_resolver: false,
                wake_proxy: false,
            },
            (ForwardingFailSafeCommitResult::Published, _) => EnterFailSafeStep::Done {
                stop_resolver: false,
                wake_proxy: true,
            },
            (ForwardingFailSafeCommitResult::BypassRejected, None) => {
                EnterFailSafeStep::CheckResolverRunning
            }
            (ForwardingFailSafeCommitResult::BypassRejected, Some(running)) => {
                EnterFailSafeStep::Done {
                    stop_resolver: running,
                    wake_proxy: true,
                }
            }
        }
    }

    pub const fn direct_doh_recovery_step(
        phase: DirectDoHRecoveryPhase,
        ok: Option<bool>,
        was_bypassing: Option<bool>,
    ) -> DirectDoHRecoveryStep {
        match phase {
            DirectDoHRecoveryPhase::BeforeDisable => {
                if matches!(ok, Some(true)) {
                    DirectDoHRecoveryStep::Next(DirectDoHRecoveryNextStep::DisableForwarding)
                } else {
                    DirectDoHRecoveryStep::Done {
                        action: DirectDoHRecoveryAction::EnterFailSafe {
                            forwarding_enabled: true,
                        },
                        result: DirectDoHRecoveryCompletionResult::Stale,
                    }
                }
            }
            DirectDoHRecoveryPhase::AfterDisable => {
                if matches!(ok, Some(true)) {
                    DirectDoHRecoveryStep::Next(DirectDoHRecoveryNextStep::CheckCurrentAfterDisable)
                } else {
                    DirectDoHRecoveryStep::Done {
                        action: DirectDoHRecoveryAction::EnterFailSafe {
                            forwarding_enabled: true,
                        },
                        result: DirectDoHRecoveryCompletionResult::DisableRejected,
                    }
                }
            }
            DirectDoHRecoveryPhase::AfterDisableCurrent => {
                if matches!(ok, Some(true)) {
                    DirectDoHRecoveryStep::Next(DirectDoHRecoveryNextStep::PublishReadiness)
                } else {
                    DirectDoHRecoveryStep::Done {
                        action: DirectDoHRecoveryAction::EnterFailSafe {
                            forwarding_enabled: false,
                        },
                        result: DirectDoHRecoveryCompletionResult::Stale,
                    }
                }
            }
            DirectDoHRecoveryPhase::AfterPublishReadiness => {
                if matches!(ok, Some(true)) {
                    DirectDoHRecoveryStep::Next(DirectDoHRecoveryNextStep::CommitDisabledState)
                } else {
                    DirectDoHRecoveryStep::Done {
                        action: DirectDoHRecoveryAction::EnterFailSafe {
                            forwarding_enabled: false,
                        },
                        result: DirectDoHRecoveryCompletionResult::ReadinessRejected,
                    }
                }
            }
            DirectDoHRecoveryPhase::AfterCommit => match was_bypassing {
                Some(was_bypassing) => DirectDoHRecoveryStep::Done {
                    action: DirectDoHRecoveryAction::RepublishNetworkProfile,
                    result: DirectDoHRecoveryCompletionResult::Committed { was_bypassing },
                },
                None => DirectDoHRecoveryStep::Done {
                    action: DirectDoHRecoveryAction::EnterFailSafe {
                        forwarding_enabled: false,
                    },
                    result: DirectDoHRecoveryCompletionResult::Stale,
                },
            },
        }
    }

    pub const fn disable_and_publish_step(disable_ok: bool) -> bool {
        disable_ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(
        stop: u64,
        trans: u64,
        running: bool,
        forwarding: bool,
    ) -> ForwardingTransitionSnapshot {
        ForwardingTransitionSnapshot {
            stop_generation: stop,
            transition_generation: trans,
            resolver_running: running,
            forwarding_enabled: forwarding,
        }
    }

    #[test]
    fn restart_step_short_circuits_when_stale() {
        assert_eq!(
            ForwardingTransitionOrchestrator::restart_step(false, 7),
            None
        );
        assert_eq!(
            ForwardingTransitionOrchestrator::restart_step(true, 7),
            Some(7)
        );
    }

    #[test]
    fn commit_readiness_steps_check_snapshot_then_ready_then_publish() {
        let s = snap(1, 2, true, false);
        assert_eq!(
            ForwardingTransitionOrchestrator::commit_readiness_check_step(
                s,
                snap(1, 3, true, false)
            ),
            CommitReadinessStep::Done(ForwardingReadinessCommitResult::Stale)
        );
        assert_eq!(
            ForwardingTransitionOrchestrator::commit_readiness_check_step(s, s),
            CommitReadinessStep::SetReady
        );
        assert_eq!(
            ForwardingTransitionOrchestrator::commit_readiness_after_set_ready_step(false),
            CommitReadinessStep::Done(ForwardingReadinessCommitResult::ReadinessRejected)
        );
        assert_eq!(
            ForwardingTransitionOrchestrator::commit_readiness_after_set_ready_step(true),
            CommitReadinessStep::Publish
        );
    }

    #[test]
    fn finish_captive_resolution_action_republishes_only_on_commit() {
        assert_eq!(
            ForwardingTransitionOrchestrator::finish_captive_resolution_action(
                ForwardingReadinessCommitResult::Committed {
                    was_bypassing: false
                }
            ),
            FinishCaptiveResolutionAction::RepublishAndWake
        );
        assert_eq!(
            ForwardingTransitionOrchestrator::finish_captive_resolution_action(
                ForwardingReadinessCommitResult::Stale
            ),
            FinishCaptiveResolutionAction::EnterFailSafe
        );
        assert_eq!(
            ForwardingTransitionOrchestrator::finish_captive_resolution_action(
                ForwardingReadinessCommitResult::ReadinessRejected
            ),
            FinishCaptiveResolutionAction::EnterFailSafe
        );
    }

    #[test]
    fn fail_safe_bypass_steps_enforce_opening_decision_and_post_commit_rollback() {
        assert_eq!(
            ForwardingTransitionOrchestrator::fail_safe_bypass_opening_step(
                ForwardingFailSafeAction::Discard
            ),
            FailSafeBypassStep::Done {
                result: ForwardingFailSafeCommitResult::NoLongerNeeded,
                restore_interception: false,
            }
        );
        assert_eq!(
            ForwardingTransitionOrchestrator::fail_safe_bypass_opening_step(
                ForwardingFailSafeAction::KeepProtectionClosed
            ),
            FailSafeBypassStep::Done {
                result: ForwardingFailSafeCommitResult::NoLongerNeeded,
                restore_interception: true,
            }
        );
        assert_eq!(
            ForwardingTransitionOrchestrator::fail_safe_bypass_opening_step(
                ForwardingFailSafeAction::ClaimFullBypass
            ),
            FailSafeBypassStep::PublishAndCommit
        );
        assert_eq!(
            ForwardingTransitionOrchestrator::fail_safe_bypass_after_commit_step(
                ForwardingFailSafeCommitResult::NoLongerNeeded,
                true
            ),
            FailSafeBypassStep::Done {
                result: ForwardingFailSafeCommitResult::NoLongerNeeded,
                restore_interception: true,
            }
        );
        assert_eq!(
            ForwardingTransitionOrchestrator::fail_safe_bypass_after_commit_step(
                ForwardingFailSafeCommitResult::Published,
                false
            ),
            FailSafeBypassStep::Done {
                result: ForwardingFailSafeCommitResult::Published,
                restore_interception: false,
            }
        );
    }

    #[test]
    fn enter_fail_safe_step_short_circuits_resolver_check_unless_bypass_rejected() {
        assert_eq!(
            ForwardingTransitionOrchestrator::enter_fail_safe_step(
                ForwardingFailSafeCommitResult::NoLongerNeeded,
                None
            ),
            EnterFailSafeStep::Done {
                stop_resolver: false,
                wake_proxy: false,
            }
        );
        assert_eq!(
            ForwardingTransitionOrchestrator::enter_fail_safe_step(
                ForwardingFailSafeCommitResult::Published,
                None
            ),
            EnterFailSafeStep::Done {
                stop_resolver: false,
                wake_proxy: true,
            }
        );
        assert_eq!(
            ForwardingTransitionOrchestrator::enter_fail_safe_step(
                ForwardingFailSafeCommitResult::BypassRejected,
                None
            ),
            EnterFailSafeStep::CheckResolverRunning
        );
        assert_eq!(
            ForwardingTransitionOrchestrator::enter_fail_safe_step(
                ForwardingFailSafeCommitResult::BypassRejected,
                Some(true)
            ),
            EnterFailSafeStep::Done {
                stop_resolver: true,
                wake_proxy: true,
            }
        );
        assert_eq!(
            ForwardingTransitionOrchestrator::enter_fail_safe_step(
                ForwardingFailSafeCommitResult::BypassRejected,
                Some(false)
            ),
            EnterFailSafeStep::Done {
                stop_resolver: false,
                wake_proxy: true,
            }
        );
    }

    #[test]
    fn direct_doh_recovery_step_covers_all_five_phases() {
        assert_eq!(
            ForwardingTransitionOrchestrator::direct_doh_recovery_step(
                DirectDoHRecoveryPhase::BeforeDisable,
                Some(false),
                None
            ),
            DirectDoHRecoveryStep::Done {
                action: DirectDoHRecoveryAction::EnterFailSafe {
                    forwarding_enabled: true
                },
                result: DirectDoHRecoveryCompletionResult::Stale,
            }
        );
        assert_eq!(
            ForwardingTransitionOrchestrator::direct_doh_recovery_step(
                DirectDoHRecoveryPhase::BeforeDisable,
                Some(true),
                None
            ),
            DirectDoHRecoveryStep::Next(DirectDoHRecoveryNextStep::DisableForwarding)
        );
        assert_eq!(
            ForwardingTransitionOrchestrator::direct_doh_recovery_step(
                DirectDoHRecoveryPhase::AfterDisable,
                Some(false),
                None
            ),
            DirectDoHRecoveryStep::Done {
                action: DirectDoHRecoveryAction::EnterFailSafe {
                    forwarding_enabled: true
                },
                result: DirectDoHRecoveryCompletionResult::DisableRejected,
            }
        );
        assert_eq!(
            ForwardingTransitionOrchestrator::direct_doh_recovery_step(
                DirectDoHRecoveryPhase::AfterDisable,
                Some(true),
                None
            ),
            DirectDoHRecoveryStep::Next(DirectDoHRecoveryNextStep::CheckCurrentAfterDisable)
        );
        assert_eq!(
            ForwardingTransitionOrchestrator::direct_doh_recovery_step(
                DirectDoHRecoveryPhase::AfterDisableCurrent,
                Some(false),
                None
            ),
            DirectDoHRecoveryStep::Done {
                action: DirectDoHRecoveryAction::EnterFailSafe {
                    forwarding_enabled: false
                },
                result: DirectDoHRecoveryCompletionResult::Stale,
            }
        );
        assert_eq!(
            ForwardingTransitionOrchestrator::direct_doh_recovery_step(
                DirectDoHRecoveryPhase::AfterDisableCurrent,
                Some(true),
                None
            ),
            DirectDoHRecoveryStep::Next(DirectDoHRecoveryNextStep::PublishReadiness)
        );
        assert_eq!(
            ForwardingTransitionOrchestrator::direct_doh_recovery_step(
                DirectDoHRecoveryPhase::AfterPublishReadiness,
                Some(false),
                None
            ),
            DirectDoHRecoveryStep::Done {
                action: DirectDoHRecoveryAction::EnterFailSafe {
                    forwarding_enabled: false
                },
                result: DirectDoHRecoveryCompletionResult::ReadinessRejected,
            }
        );
        assert_eq!(
            ForwardingTransitionOrchestrator::direct_doh_recovery_step(
                DirectDoHRecoveryPhase::AfterPublishReadiness,
                Some(true),
                None
            ),
            DirectDoHRecoveryStep::Next(DirectDoHRecoveryNextStep::CommitDisabledState)
        );
        assert_eq!(
            ForwardingTransitionOrchestrator::direct_doh_recovery_step(
                DirectDoHRecoveryPhase::AfterCommit,
                None,
                None
            ),
            DirectDoHRecoveryStep::Done {
                action: DirectDoHRecoveryAction::EnterFailSafe {
                    forwarding_enabled: false
                },
                result: DirectDoHRecoveryCompletionResult::Stale,
            }
        );
        assert_eq!(
            ForwardingTransitionOrchestrator::direct_doh_recovery_step(
                DirectDoHRecoveryPhase::AfterCommit,
                None,
                Some(true)
            ),
            DirectDoHRecoveryStep::Done {
                action: DirectDoHRecoveryAction::RepublishNetworkProfile,
                result: DirectDoHRecoveryCompletionResult::Committed {
                    was_bypassing: true
                },
            }
        );
    }

    #[test]
    fn disable_and_publish_step_publishes_only_when_disable_succeeds() {
        assert!(!ForwardingTransitionOrchestrator::disable_and_publish_step(
            false
        ));
        assert!(ForwardingTransitionOrchestrator::disable_and_publish_step(
            true
        ));
    }

    #[test]
    fn next_approval_restoration_intent_works_without_network_callbacks_and_enforces_guards() {
        // Succeeds during active bypass even when external network callbacks are disabled.
        assert_eq!(
            ForwardingTransitionPolicy::next_approval_restoration_intent(
                3, 7, 11, 11, false, false, true
            ),
            Some(ForwardingTransitionIntent {
                stop_generation: 3,
                transition_generation: 8,
            })
        );
        // Rejects while stopping.
        assert_eq!(
            ForwardingTransitionPolicy::next_approval_restoration_intent(
                3, 7, 11, 11, true, false, true
            ),
            None
        );
        // Rejects lifecycle generation mismatch.
        assert_eq!(
            ForwardingTransitionPolicy::next_approval_restoration_intent(
                3, 7, 12, 11, false, false, true
            ),
            None
        );
        // Rejects when neither resolver nor bypass is active.
        assert_eq!(
            ForwardingTransitionPolicy::next_approval_restoration_intent(
                3, 7, 11, 11, false, false, false
            ),
            None
        );
        // Succeeds when resolver is running even if bypass is already false.
        assert_eq!(
            ForwardingTransitionPolicy::next_approval_restoration_intent(
                4, 9, 2, 2, false, true, false
            ),
            Some(ForwardingTransitionIntent {
                stop_generation: 4,
                transition_generation: 10,
            })
        );
        // Contrasts directly with `next_intent`: network-monitor failure (`accepting_callbacks = false`)
        // blocks external callbacks but never blocks approval restoration.
        assert_eq!(
            ForwardingTransitionPolicy::next_intent(4, 9, 2, 2, false, false, false, true),
            None
        );
        assert_eq!(
            ForwardingTransitionPolicy::next_approval_restoration_intent(
                4, 9, 2, 2, false, false, true
            ),
            Some(ForwardingTransitionIntent {
                stop_generation: 4,
                transition_generation: 10,
            })
        );
    }

    #[test]
    fn approval_restoration_intent_abi_ignores_network_monitor_failure_while_enforcing_guards() {
        let eval = |meta: serde_json::Value| -> serde_json::Value {
            let encoded = meta.to_string();
            let raw = crate::abi::eval_json_bytes(Some(encoded.as_bytes()));
            serde_json::from_str(&raw).expect("valid ABI JSON")
        };

        // Allowed through ABI without `accepting_callbacks`.
        let allowed = eval(serde_json::json!({
            "op": "forwarding_next_approval_restoration_intent",
            "current_stop_generation": 4,
            "current_transition_generation": 9,
            "current_lifecycle_generation": 2,
            "expected_lifecycle_generation": 2,
            "is_stopping": false,
            "resolver_running": false,
            "captive_bypass_enabled": true,
        }));
        assert_eq!(
            allowed,
            serde_json::json!({
                "ok": true,
                "data": {
                    "accepted": true,
                    "stop_generation": 4,
                    "transition_generation": 10,
                }
            })
        );

        // Lifecycle generation mismatch rejected.
        let mismatched = eval(serde_json::json!({
            "op": "forwarding_next_approval_restoration_intent",
            "current_stop_generation": 4,
            "current_transition_generation": 9,
            "current_lifecycle_generation": 3,
            "expected_lifecycle_generation": 2,
            "is_stopping": false,
            "resolver_running": false,
            "captive_bypass_enabled": true,
        }));
        assert_eq!(
            mismatched,
            serde_json::json!({
                "ok": true,
                "data": {
                    "accepted": false,
                    "stop_generation": null,
                    "transition_generation": null,
                }
            })
        );

        // Stopping rejected.
        let stopping = eval(serde_json::json!({
            "op": "forwarding_next_approval_restoration_intent",
            "current_stop_generation": 4,
            "current_transition_generation": 9,
            "current_lifecycle_generation": 2,
            "expected_lifecycle_generation": 2,
            "is_stopping": true,
            "resolver_running": false,
            "captive_bypass_enabled": true,
        }));
        assert_eq!(
            stopping,
            serde_json::json!({
                "ok": true,
                "data": {
                    "accepted": false,
                    "stop_generation": null,
                    "transition_generation": null,
                }
            })
        );
    }
}
