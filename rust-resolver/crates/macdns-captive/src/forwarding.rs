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

    pub fn restart_if_current(
        intent: ForwardingTransitionIntent,
        is_current: impl FnOnce() -> bool,
        restart: impl FnOnce(u64) -> bool,
    ) -> bool {
        match Self::restart_step(is_current(), intent.stop_generation) {
            Some(stop_gen) => restart(stop_gen),
            None => false,
        }
    }

    pub fn commit_readiness(
        captured: ForwardingTransitionSnapshot,
        current: impl FnOnce() -> ForwardingTransitionSnapshot,
        set_ready: impl FnOnce() -> bool,
        publish: impl FnOnce() -> bool,
    ) -> ForwardingReadinessCommitResult {
        match Self::commit_readiness_check_step(captured, current()) {
            CommitReadinessStep::Done(result) => result,
            CommitReadinessStep::SetReady => {
                match Self::commit_readiness_after_set_ready_step(set_ready()) {
                    CommitReadinessStep::Publish => ForwardingReadinessCommitResult::Committed {
                        was_bypassing: publish(),
                    },
                    CommitReadinessStep::Done(result) => result,
                    CommitReadinessStep::SetReady => {
                        ForwardingReadinessCommitResult::ReadinessRejected
                    }
                }
            }
            CommitReadinessStep::Publish => ForwardingReadinessCommitResult::ReadinessRejected,
        }
    }

    pub fn finish_captive_resolution(
        commit_readiness: impl FnOnce() -> ForwardingReadinessCommitResult,
        enter_fail_safe: impl FnOnce(),
        wake_ready: impl FnOnce(),
        republish_network_profile: impl FnOnce(),
    ) -> ForwardingReadinessCommitResult {
        let result = commit_readiness();
        match Self::finish_captive_resolution_action(result) {
            FinishCaptiveResolutionAction::RepublishAndWake => {
                republish_network_profile();
                wake_ready();
            }
            FinishCaptiveResolutionAction::EnterFailSafe => enter_fail_safe(),
        }
        result
    }

    pub fn commit_fail_safe_bypass(
        decide: impl FnOnce() -> ForwardingFailSafeAction,
        mut restore_interception: impl FnMut(),
        publish_bypass: impl FnOnce() -> bool,
        commit: impl FnOnce(bool) -> (ForwardingFailSafeCommitResult, bool),
    ) -> ForwardingFailSafeCommitResult {
        match Self::fail_safe_bypass_opening_step(decide()) {
            FailSafeBypassStep::Done {
                result,
                restore_interception: must_restore,
            } => {
                if must_restore {
                    restore_interception();
                }
                result
            }
            FailSafeBypassStep::PublishAndCommit => {
                let (result, must_restore) = commit(publish_bypass());
                if let FailSafeBypassStep::Done {
                    result,
                    restore_interception: restore,
                } = Self::fail_safe_bypass_after_commit_step(result, must_restore)
                {
                    if restore {
                        restore_interception();
                    }
                    result
                } else {
                    ForwardingFailSafeCommitResult::NoLongerNeeded
                }
            }
        }
    }

    pub fn enter_fail_safe(
        commit_bypass: impl FnOnce() -> ForwardingFailSafeCommitResult,
        resolver_is_running: impl FnOnce() -> bool,
        stop_resolver: impl FnOnce(),
        wake_proxy: impl FnOnce(),
    ) -> ForwardingFailSafeCommitResult {
        let commit = commit_bypass();
        let final_step = match Self::enter_fail_safe_step(commit, None) {
            EnterFailSafeStep::CheckResolverRunning => {
                Self::enter_fail_safe_step(commit, Some(resolver_is_running()))
            }
            done => done,
        };
        if let EnterFailSafeStep::Done {
            stop_resolver: should_stop,
            wake_proxy: should_wake,
        } = final_step
        {
            if should_stop {
                stop_resolver();
            }
            if should_wake {
                wake_proxy();
            }
        }
        commit
    }

    pub fn complete_direct_doh_recovery(
        mut is_current: impl FnMut() -> bool,
        disable_forwarding: impl FnOnce() -> bool,
        publish_readiness: impl FnOnce() -> bool,
        commit_disabled_state: impl FnOnce() -> Option<bool>,
        enter_fail_safe: impl FnOnce(bool),
        republish_network_profile: impl FnOnce(),
    ) -> DirectDoHRecoveryCompletionResult {
        let step = Self::direct_doh_recovery_step(
            DirectDoHRecoveryPhase::BeforeDisable,
            Some(is_current()),
            None,
        );
        let step = match step {
            DirectDoHRecoveryStep::Next(DirectDoHRecoveryNextStep::DisableForwarding) => {
                Self::direct_doh_recovery_step(
                    DirectDoHRecoveryPhase::AfterDisable,
                    Some(disable_forwarding()),
                    None,
                )
            }
            done => done,
        };
        let step = match step {
            DirectDoHRecoveryStep::Next(DirectDoHRecoveryNextStep::CheckCurrentAfterDisable) => {
                Self::direct_doh_recovery_step(
                    DirectDoHRecoveryPhase::AfterDisableCurrent,
                    Some(is_current()),
                    None,
                )
            }
            done => done,
        };
        let step = match step {
            DirectDoHRecoveryStep::Next(DirectDoHRecoveryNextStep::PublishReadiness) => {
                Self::direct_doh_recovery_step(
                    DirectDoHRecoveryPhase::AfterPublishReadiness,
                    Some(publish_readiness()),
                    None,
                )
            }
            done => done,
        };
        let step = match step {
            DirectDoHRecoveryStep::Next(DirectDoHRecoveryNextStep::CommitDisabledState) => {
                Self::direct_doh_recovery_step(
                    DirectDoHRecoveryPhase::AfterCommit,
                    None,
                    commit_disabled_state(),
                )
            }
            done => done,
        };
        match step {
            DirectDoHRecoveryStep::Done { action, result } => {
                match action {
                    DirectDoHRecoveryAction::EnterFailSafe { forwarding_enabled } => {
                        enter_fail_safe(forwarding_enabled);
                    }
                    DirectDoHRecoveryAction::RepublishNetworkProfile => {
                        republish_network_profile();
                    }
                }
                result
            }
            DirectDoHRecoveryStep::Next(_) => {
                enter_fail_safe(false);
                DirectDoHRecoveryCompletionResult::Stale
            }
        }
    }

    pub fn disable_and_publish(
        disable_forwarding: impl FnOnce() -> bool,
        publish_disabled_state: impl FnOnce() -> bool,
    ) -> bool {
        if Self::disable_and_publish_step(disable_forwarding()) {
            publish_disabled_state()
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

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
    fn restart_if_current_short_circuits_when_stale() {
        let intent = ForwardingTransitionIntent {
            stop_generation: 7,
            transition_generation: 11,
        };
        let mut called = false;
        assert!(!ForwardingTransitionOrchestrator::restart_if_current(
            intent,
            || false,
            |_| {
                called = true;
                true
            }
        ));
        assert!(!called);

        let mut seen_gen = None;
        assert!(ForwardingTransitionOrchestrator::restart_if_current(
            intent,
            || true,
            |g| {
                seen_gen = Some(g);
                true
            }
        ));
        assert_eq!(seen_gen, Some(7));
    }

    #[test]
    fn commit_readiness_checks_snapshot_then_sets_ready_then_publishes() {
        let events = RefCell::new(Vec::new());
        let s = snap(1, 2, true, false);
        let stale = ForwardingTransitionOrchestrator::commit_readiness(
            s,
            || snap(1, 3, true, false),
            || {
                events.borrow_mut().push("ready");
                true
            },
            || {
                events.borrow_mut().push("publish");
                true
            },
        );
        assert_eq!(stale, ForwardingReadinessCommitResult::Stale);
        assert!(events.borrow().is_empty());

        let rejected = ForwardingTransitionOrchestrator::commit_readiness(
            s,
            || s,
            || {
                events.borrow_mut().push("ready");
                false
            },
            || {
                events.borrow_mut().push("publish");
                true
            },
        );
        assert_eq!(rejected, ForwardingReadinessCommitResult::ReadinessRejected);
        assert_eq!(*events.borrow(), vec!["ready"]);

        events.borrow_mut().clear();
        let committed = ForwardingTransitionOrchestrator::commit_readiness(
            s,
            || s,
            || {
                events.borrow_mut().push("ready");
                true
            },
            || {
                events.borrow_mut().push("publish");
                true
            },
        );
        assert_eq!(
            committed,
            ForwardingReadinessCommitResult::Committed {
                was_bypassing: true
            }
        );
        assert_eq!(*events.borrow(), vec!["ready", "publish"]);
    }

    #[test]
    fn finish_captive_resolution_republishes_before_waking_or_enters_fail_safe() {
        let events = RefCell::new(Vec::new());
        let committed = ForwardingTransitionOrchestrator::finish_captive_resolution(
            || ForwardingReadinessCommitResult::Committed {
                was_bypassing: false,
            },
            || events.borrow_mut().push("fail-safe"),
            || events.borrow_mut().push("wake"),
            || events.borrow_mut().push("profile"),
        );
        assert_eq!(
            committed,
            ForwardingReadinessCommitResult::Committed {
                was_bypassing: false
            }
        );
        assert_eq!(*events.borrow(), vec!["profile", "wake"]);

        events.borrow_mut().clear();
        let stale = ForwardingTransitionOrchestrator::finish_captive_resolution(
            || ForwardingReadinessCommitResult::Stale,
            || events.borrow_mut().push("fail-safe"),
            || events.borrow_mut().push("wake"),
            || events.borrow_mut().push("profile"),
        );
        assert_eq!(stale, ForwardingReadinessCommitResult::Stale);
        assert_eq!(*events.borrow(), vec!["fail-safe"]);
    }

    #[test]
    fn commit_fail_safe_bypass_enforces_decide_publish_reverify_and_rollback() {
        let events = RefCell::new(Vec::new());
        let discarded = ForwardingTransitionOrchestrator::commit_fail_safe_bypass(
            || ForwardingFailSafeAction::Discard,
            || events.borrow_mut().push("restore"),
            || {
                events.borrow_mut().push("publish");
                true
            },
            |_| {
                events.borrow_mut().push("commit");
                (ForwardingFailSafeCommitResult::Published, false)
            },
        );
        assert_eq!(discarded, ForwardingFailSafeCommitResult::NoLongerNeeded);
        assert!(events.borrow().is_empty());

        let closed = ForwardingTransitionOrchestrator::commit_fail_safe_bypass(
            || ForwardingFailSafeAction::KeepProtectionClosed,
            || events.borrow_mut().push("restore"),
            || {
                events.borrow_mut().push("publish");
                true
            },
            |_| (ForwardingFailSafeCommitResult::Published, false),
        );
        assert_eq!(closed, ForwardingFailSafeCommitResult::NoLongerNeeded);
        assert_eq!(*events.borrow(), vec!["restore"]);

        events.borrow_mut().clear();
        let rolled_back = ForwardingTransitionOrchestrator::commit_fail_safe_bypass(
            || ForwardingFailSafeAction::ClaimFullBypass,
            || events.borrow_mut().push("restore"),
            || {
                events.borrow_mut().push("publish");
                true
            },
            |published| {
                assert!(published);
                events.borrow_mut().push("commit");
                (ForwardingFailSafeCommitResult::NoLongerNeeded, true)
            },
        );
        assert_eq!(rolled_back, ForwardingFailSafeCommitResult::NoLongerNeeded);
        assert_eq!(*events.borrow(), vec!["publish", "commit", "restore"]);
    }

    #[test]
    fn enter_fail_safe_short_circuits_resolver_check_unless_bypass_rejected() {
        let events = RefCell::new(Vec::new());
        let noop = ForwardingTransitionOrchestrator::enter_fail_safe(
            || {
                events.borrow_mut().push("commit");
                ForwardingFailSafeCommitResult::NoLongerNeeded
            },
            || {
                events.borrow_mut().push("running");
                true
            },
            || events.borrow_mut().push("stop"),
            || events.borrow_mut().push("wake"),
        );
        assert_eq!(noop, ForwardingFailSafeCommitResult::NoLongerNeeded);
        assert_eq!(*events.borrow(), vec!["commit"]);

        events.borrow_mut().clear();
        let published = ForwardingTransitionOrchestrator::enter_fail_safe(
            || {
                events.borrow_mut().push("commit");
                ForwardingFailSafeCommitResult::Published
            },
            || {
                events.borrow_mut().push("running");
                true
            },
            || events.borrow_mut().push("stop"),
            || events.borrow_mut().push("wake"),
        );
        assert_eq!(published, ForwardingFailSafeCommitResult::Published);
        assert_eq!(*events.borrow(), vec!["commit", "wake"]);

        events.borrow_mut().clear();
        let rejected = ForwardingTransitionOrchestrator::enter_fail_safe(
            || {
                events.borrow_mut().push("commit");
                ForwardingFailSafeCommitResult::BypassRejected
            },
            || {
                events.borrow_mut().push("running");
                true
            },
            || events.borrow_mut().push("stop"),
            || events.borrow_mut().push("wake"),
        );
        assert_eq!(rejected, ForwardingFailSafeCommitResult::BypassRejected);
        assert_eq!(*events.borrow(), vec!["commit", "running", "stop", "wake"]);
    }

    #[test]
    fn complete_direct_doh_recovery_covers_all_five_phases() {
        let events = RefCell::new(Vec::new());
        let ok = ForwardingTransitionOrchestrator::complete_direct_doh_recovery(
            || {
                events.borrow_mut().push("current");
                true
            },
            || {
                events.borrow_mut().push("disable");
                true
            },
            || {
                events.borrow_mut().push("readiness");
                true
            },
            || {
                events.borrow_mut().push("commit");
                Some(true)
            },
            |_| events.borrow_mut().push("fail-safe"),
            || events.borrow_mut().push("profile"),
        );
        assert_eq!(
            ok,
            DirectDoHRecoveryCompletionResult::Committed {
                was_bypassing: true
            }
        );
        assert_eq!(
            *events.borrow(),
            vec![
                "current",
                "disable",
                "current",
                "readiness",
                "commit",
                "profile"
            ]
        );

        let mut fs = None;
        let stale1 = ForwardingTransitionOrchestrator::complete_direct_doh_recovery(
            || false,
            || true,
            || true,
            || Some(false),
            |enabled| fs = Some(enabled),
            || {},
        );
        assert_eq!(stale1, DirectDoHRecoveryCompletionResult::Stale);
        assert_eq!(fs, Some(true));

        fs = None;
        let dis = ForwardingTransitionOrchestrator::complete_direct_doh_recovery(
            || true,
            || false,
            || true,
            || Some(false),
            |enabled| fs = Some(enabled),
            || {},
        );
        assert_eq!(dis, DirectDoHRecoveryCompletionResult::DisableRejected);
        assert_eq!(fs, Some(true));

        fs = None;
        let mut calls = 0;
        let stale2 = ForwardingTransitionOrchestrator::complete_direct_doh_recovery(
            || {
                calls += 1;
                calls == 1
            },
            || true,
            || true,
            || Some(false),
            |enabled| fs = Some(enabled),
            || {},
        );
        assert_eq!(stale2, DirectDoHRecoveryCompletionResult::Stale);
        assert_eq!(fs, Some(false));

        fs = None;
        let rej = ForwardingTransitionOrchestrator::complete_direct_doh_recovery(
            || true,
            || true,
            || false,
            || Some(false),
            |enabled| fs = Some(enabled),
            || {},
        );
        assert_eq!(rej, DirectDoHRecoveryCompletionResult::ReadinessRejected);
        assert_eq!(fs, Some(false));

        fs = None;
        let stale3 = ForwardingTransitionOrchestrator::complete_direct_doh_recovery(
            || true,
            || true,
            || true,
            || None,
            |enabled| fs = Some(enabled),
            || {},
        );
        assert_eq!(stale3, DirectDoHRecoveryCompletionResult::Stale);
        assert_eq!(fs, Some(false));
    }

    #[test]
    fn disable_and_publish_publishes_only_when_disable_succeeds() {
        let mut published = false;
        assert!(!ForwardingTransitionOrchestrator::disable_and_publish(
            || false,
            || {
                published = true;
                true
            }
        ));
        assert!(!published);

        assert!(!ForwardingTransitionOrchestrator::disable_and_publish(
            || true,
            || {
                published = true;
                false
            }
        ));
        assert!(published);

        assert!(ForwardingTransitionOrchestrator::disable_and_publish(
            || true,
            || true
        ));
    }
}
