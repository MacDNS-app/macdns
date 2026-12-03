// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Ops only the fixture runner calls. They expose captive-portal rules that the
//! Agent runs in-process, so the vectors under `Tests/Fixtures/captive-abi/`
//! keep pinning them. Compiled only for tests: the export never serves them.

use super::*;
use crate::connectivity::{
    CaptiveConnectivityConfirmationTracker, CaptiveConnectivityConfirmationUpdate,
    CaptiveConnectivityDecision, CaptiveConnectivityOutcome, CaptiveConnectivityPolicy,
    CaptiveHttpProbeEvidence, CaptivePortalStatus, DirectDoHProbeEvidence, NetworkDnsProbeEvidence,
    ResolverProbeAvailability,
};
use crate::decision::{
    CaptiveApprovalActivationPolicy, CaptivePortalDecisionPolicy, CaptivePortalFullBypassApproval,
};
use crate::forwarding::{
    CompatibilityTransitionPolicy, DirectDoHRecoveryPhase, DirectDoHRecoveryStep,
    EnterFailSafeStep, FailSafeBypassStep, ForwardingFailSafeAction,
    ForwardingFailSafeAuthorizationPolicy, ForwardingFailSafeCommitResult,
    ForwardingReadinessCommitResult, ForwardingTransitionIntent, ForwardingTransitionOrchestrator,
    ForwardingTransitionPolicy, ForwardingTransitionSnapshot,
};
use crate::http_parse::{classify_http_probe, TransportErrorKind};
use crate::polling::CaptivePollingPhase;

pub(super) fn op_connectivity_decide(meta: &Map<String, Value>) -> Result<Value, ProtocolError> {
    check_allowed_keys(
        meta,
        &["op", "http", "direct_doh", "network_dns", "resolver"],
    )?;
    let http = CaptiveHttpProbeEvidence::from_wire(req_str(meta, "http")?)
        .ok_or_else(|| ProtocolError::invalid_argument("invalid meta.http"))?;
    let direct_doh = DirectDoHProbeEvidence::from_wire(req_str(meta, "direct_doh")?)
        .ok_or_else(|| ProtocolError::invalid_argument("invalid meta.direct_doh"))?;
    let network_dns = NetworkDnsProbeEvidence::from_wire(req_str(meta, "network_dns")?)
        .ok_or_else(|| ProtocolError::invalid_argument("invalid meta.network_dns"))?;
    let resolver = ResolverProbeAvailability::from_wire(req_str(meta, "resolver")?)
        .ok_or_else(|| ProtocolError::invalid_argument("invalid meta.resolver"))?;

    let decision = CaptiveConnectivityPolicy::decide(http, direct_doh, network_dns, resolver);
    let outcome = decision.outcome();
    Ok(json!({
        "decision": decision.wire_name(),
        "outcome": outcome.map(CaptiveConnectivityOutcome::wire_name),
        "portal_cleared": outcome.and_then(CaptiveConnectivityOutcome::portal_cleared),
        "status": outcome.map(|o| o.status().as_str()),
    }))
}

pub(super) fn op_connectivity_needs_network_dns_probe(
    meta: &Map<String, Value>,
) -> Result<Value, ProtocolError> {
    check_allowed_keys(meta, &["op", "http", "direct_doh", "resolver"])?;
    let http = CaptiveHttpProbeEvidence::from_wire(req_str(meta, "http")?)
        .ok_or_else(|| ProtocolError::invalid_argument("invalid meta.http"))?;
    let direct_doh = DirectDoHProbeEvidence::from_wire(req_str(meta, "direct_doh")?)
        .ok_or_else(|| ProtocolError::invalid_argument("invalid meta.direct_doh"))?;
    let resolver = ResolverProbeAvailability::from_wire(req_str(meta, "resolver")?)
        .ok_or_else(|| ProtocolError::invalid_argument("invalid meta.resolver"))?;

    let needs_probe =
        CaptiveConnectivityPolicy::needs_network_dns_probe(http, direct_doh, resolver);
    Ok(json!({ "needs_probe": needs_probe }))
}

pub(super) fn op_connectivity_tracker_step(
    meta: &Map<String, Value>,
) -> Result<Value, ProtocolError> {
    check_allowed_keys(
        meta,
        &[
            "op",
            "confirmations_required",
            "confirmed_outcome",
            "confirmed_portal_cleared",
            "candidate_outcome",
            "candidate_portal_cleared",
            "candidate_streak",
            "decision",
            "outcome",
            "portal_cleared",
        ],
    )?;

    let confirmations_required = req_usize(meta, "confirmations_required")?;
    let confirmed_outcome = parse_optional_outcome(
        opt_str(meta, "confirmed_outcome")?,
        opt_bool(meta, "confirmed_portal_cleared")?,
        "confirmed_",
    )?;
    let candidate_outcome = parse_optional_outcome(
        opt_str(meta, "candidate_outcome")?,
        opt_bool(meta, "candidate_portal_cleared")?,
        "candidate_",
    )?;
    let candidate_streak = req_usize(meta, "candidate_streak")?;
    if candidate_outcome.is_none() && candidate_streak != 0 {
        return Err(ProtocolError::invalid_argument(
            "candidate_streak must be 0 when candidate_outcome is null",
        ));
    }

    let decision_str = req_str(meta, "decision")?;
    let input_outcome = parse_optional_outcome(
        opt_str(meta, "outcome")?,
        opt_bool(meta, "portal_cleared")?,
        "",
    )?;
    let decision = match (decision_str, input_outcome) {
        ("candidate", Some(outcome)) => CaptiveConnectivityDecision::Candidate(outcome),
        ("candidate", None) => {
            return Err(ProtocolError::invalid_argument(
                "outcome is required when decision is candidate",
            ));
        }
        ("retry", None) => CaptiveConnectivityDecision::Retry,
        ("prepare_resolver", None) => CaptiveConnectivityDecision::PrepareResolver,
        ("retry" | "prepare_resolver", Some(_)) => {
            return Err(ProtocolError::invalid_argument(
                "outcome must be null when decision is retry or prepare_resolver",
            ));
        }
        _ => return Err(ProtocolError::invalid_argument("invalid meta.decision")),
    };

    let mut tracker = CaptiveConnectivityConfirmationTracker::from_state(
        confirmations_required,
        confirmed_outcome,
        candidate_outcome,
        candidate_streak,
    )
    .map_err(ProtocolError::invalid_argument)?;

    let update = tracker.consume(decision);
    let (update_outcome, update_portal_cleared, changed) = match update {
        CaptiveConnectivityConfirmationUpdate::Confirmed { outcome, changed } => (
            Some(outcome.wire_name()),
            outcome.portal_cleared(),
            Some(changed),
        ),
        CaptiveConnectivityConfirmationUpdate::Pending
        | CaptiveConnectivityConfirmationUpdate::Retry
        | CaptiveConnectivityConfirmationUpdate::PrepareResolver => (None, None, None),
    };

    let new_confirmed = tracker.confirmed_outcome();
    let new_candidate = tracker.candidate();
    Ok(json!({
        "update": update.wire_name(),
        "outcome": update_outcome,
        "portal_cleared": update_portal_cleared,
        "changed": changed,
        "confirmed_outcome": new_confirmed.map(CaptiveConnectivityOutcome::wire_name),
        "confirmed_portal_cleared": new_confirmed.and_then(CaptiveConnectivityOutcome::portal_cleared),
        "candidate_outcome": new_candidate.map(CaptiveConnectivityOutcome::wire_name),
        "candidate_portal_cleared": new_candidate.and_then(CaptiveConnectivityOutcome::portal_cleared),
        "candidate_streak": tracker.candidate_streak(),
    }))
}

pub(super) fn op_polling_confirm_captive_step(
    meta: &Map<String, Value>,
) -> Result<Value, ProtocolError> {
    check_allowed_keys(
        meta,
        &[
            "op",
            "max_attempts",
            "attempts",
            "is_exhausted",
            "status_changed",
            "is_polling",
        ],
    )?;
    let max_attempts = req_i64(meta, "max_attempts")?;
    let attempts = req_i64(meta, "attempts")?;
    let is_exhausted = req_bool(meta, "is_exhausted")?;
    let status_changed = req_bool(meta, "status_changed")?;
    let is_polling = req_bool(meta, "is_polling")?;

    let mut phase = CaptivePollingPhase::from_state(max_attempts, attempts, is_exhausted);
    let decision = phase.confirm_captive(status_changed, is_polling);
    Ok(json!({
        "decision": decision.as_str(),
        "attempts": phase.attempts(),
        "is_exhausted": phase.is_exhausted(),
    }))
}

pub(super) fn op_polling_record_attempt_step(
    meta: &Map<String, Value>,
) -> Result<Value, ProtocolError> {
    check_allowed_keys(meta, &["op", "max_attempts", "attempts", "is_exhausted"])?;
    let max_attempts = req_i64(meta, "max_attempts")?;
    let attempts = req_i64(meta, "attempts")?;
    let is_exhausted = req_bool(meta, "is_exhausted")?;

    let mut phase = CaptivePollingPhase::from_state(max_attempts, attempts, is_exhausted);
    let allowed = phase.record_attempt();
    Ok(json!({
        "allowed": allowed,
        "attempts": phase.attempts(),
        "is_exhausted": phase.is_exhausted(),
    }))
}

pub(super) fn op_approval_grant(meta: &Map<String, Value>) -> Result<Value, ProtocolError> {
    check_allowed_keys(meta, &["op", "network_identity", "now_epoch_secs"])?;
    let network_identity = req_str(meta, "network_identity")?;
    let now_epoch_secs = req_f64(meta, "now_epoch_secs")?;

    let approval = CaptivePortalFullBypassApproval::grant(network_identity, now_epoch_secs);
    Ok(json!({
        "network_identity": approval.network_identity,
        "expires_at_epoch_secs": approval.expires_at_epoch_secs,
        "window_secs": CaptivePortalFullBypassApproval::WINDOW_SECS,
    }))
}

pub(super) fn op_approval_authorizes(meta: &Map<String, Value>) -> Result<Value, ProtocolError> {
    check_allowed_keys(
        meta,
        &[
            "op",
            "approval_network_identity",
            "approval_expires_at_epoch_secs",
            "network_identity",
            "now_epoch_secs",
        ],
    )?;
    let approval_network_identity = req_str(meta, "approval_network_identity")?;
    let approval_expires_at = req_f64(meta, "approval_expires_at_epoch_secs")?;
    let network_identity = opt_str(meta, "network_identity")?;
    let now_epoch_secs = req_f64(meta, "now_epoch_secs")?;

    let approval =
        CaptivePortalFullBypassApproval::new(approval_network_identity, approval_expires_at);
    let authorized = approval.authorizes(network_identity, now_epoch_secs);
    Ok(json!({ "authorized": authorized }))
}

pub(super) fn op_decision_policy_mode(meta: &Map<String, Value>) -> Result<Value, ProtocolError> {
    check_allowed_keys(
        meta,
        &[
            "op",
            "portal_suspected",
            "network_identity",
            "approval_network_identity",
            "approval_expires_at_epoch_secs",
            "now_epoch_secs",
        ],
    )?;
    let portal_suspected = req_bool(meta, "portal_suspected")?;
    let network_identity = opt_str(meta, "network_identity")?;
    let approval = parse_optional_approval(meta)?;
    let now_epoch_secs = req_f64(meta, "now_epoch_secs")?;

    let mode = CaptivePortalDecisionPolicy::mode(
        portal_suspected,
        network_identity,
        approval.as_ref(),
        now_epoch_secs,
    );
    Ok(json!({ "mode": mode.as_str() }))
}

pub(super) fn op_decision_policy_continuation(
    meta: &Map<String, Value>,
) -> Result<Value, ProtocolError> {
    check_allowed_keys(
        meta,
        &[
            "op",
            "full_bypass_active",
            "network_identity",
            "approval_network_identity",
            "approval_expires_at_epoch_secs",
            "now_epoch_secs",
        ],
    )?;
    let full_bypass_active = req_bool(meta, "full_bypass_active")?;
    let network_identity = opt_str(meta, "network_identity")?;
    let approval = parse_optional_approval(meta)?;
    let now_epoch_secs = req_f64(meta, "now_epoch_secs")?;

    let continuation = CaptivePortalDecisionPolicy::continuation(
        full_bypass_active,
        network_identity,
        approval.as_ref(),
        now_epoch_secs,
    );
    Ok(json!({ "continuation": continuation.as_str() }))
}

pub(super) fn op_approval_activation_applies_immediately(
    meta: &Map<String, Value>,
) -> Result<Value, ProtocolError> {
    check_allowed_keys(meta, &["op", "detector_status", "full_bypass_active"])?;
    let detector_status = CaptivePortalStatus::from_wire(req_str(meta, "detector_status")?)
        .ok_or_else(|| ProtocolError::invalid_argument("invalid meta.detector_status"))?;
    let full_bypass_active = req_bool(meta, "full_bypass_active")?;

    let applies_immediately =
        CaptiveApprovalActivationPolicy::applies_immediately(detector_status, full_bypass_active);
    Ok(json!({ "applies_immediately": applies_immediately }))
}

pub(super) fn op_approval_activation_needs_constrained_forwarding(
    meta: &Map<String, Value>,
) -> Result<Value, ProtocolError> {
    check_allowed_keys(meta, &["op", "detector_status"])?;
    let detector_status = CaptivePortalStatus::from_wire(req_str(meta, "detector_status")?)
        .ok_or_else(|| ProtocolError::invalid_argument("invalid meta.detector_status"))?;

    let needs_constrained_forwarding =
        CaptiveApprovalActivationPolicy::needs_constrained_forwarding(detector_status);
    Ok(json!({ "needs_constrained_forwarding": needs_constrained_forwarding }))
}

pub(super) fn op_compatibility_transition_action(
    meta: &Map<String, Value>,
) -> Result<Value, ProtocolError> {
    check_allowed_keys(
        meta,
        &[
            "op",
            "forwarding_enabled",
            "full_bypass_active",
            "portal_cleared",
        ],
    )?;
    let forwarding_enabled = req_bool(meta, "forwarding_enabled")?;
    let full_bypass_active = req_bool(meta, "full_bypass_active")?;
    let portal_cleared = req_bool(meta, "portal_cleared")?;

    let action = CompatibilityTransitionPolicy::action(
        forwarding_enabled,
        full_bypass_active,
        portal_cleared,
    );
    Ok(json!({ "action": action.as_str() }))
}

pub(super) fn op_forwarding_next_intent(meta: &Map<String, Value>) -> Result<Value, ProtocolError> {
    check_allowed_keys(
        meta,
        &[
            "op",
            "current_stop_generation",
            "current_transition_generation",
            "current_lifecycle_generation",
            "callback_lifecycle_generation",
            "accepting_callbacks",
            "is_stopping",
            "resolver_running",
            "captive_bypass_enabled",
        ],
    )?;
    let intent = ForwardingTransitionPolicy::next_intent(
        req_u64(meta, "current_stop_generation")?,
        req_u64(meta, "current_transition_generation")?,
        req_u64(meta, "current_lifecycle_generation")?,
        req_u64(meta, "callback_lifecycle_generation")?,
        req_bool(meta, "accepting_callbacks")?,
        req_bool(meta, "is_stopping")?,
        req_bool(meta, "resolver_running")?,
        req_bool(meta, "captive_bypass_enabled")?,
    );
    match intent {
        Some(intent) => Ok(json!({
            "accepted": true,
            "stop_generation": intent.stop_generation,
            "transition_generation": intent.transition_generation,
        })),
        None => Ok(json!({
            "accepted": false,
            "stop_generation": null,
            "transition_generation": null,
        })),
    }
}

pub(super) fn op_forwarding_next_approval_restoration_intent(
    meta: &Map<String, Value>,
) -> Result<Value, ProtocolError> {
    check_allowed_keys(
        meta,
        &[
            "op",
            "current_stop_generation",
            "current_transition_generation",
            "current_lifecycle_generation",
            "expected_lifecycle_generation",
            "is_stopping",
            "resolver_running",
            "captive_bypass_enabled",
        ],
    )?;
    let intent = ForwardingTransitionPolicy::next_approval_restoration_intent(
        req_u64(meta, "current_stop_generation")?,
        req_u64(meta, "current_transition_generation")?,
        req_u64(meta, "current_lifecycle_generation")?,
        req_u64(meta, "expected_lifecycle_generation")?,
        req_bool(meta, "is_stopping")?,
        req_bool(meta, "resolver_running")?,
        req_bool(meta, "captive_bypass_enabled")?,
    );
    match intent {
        Some(intent) => Ok(json!({
            "accepted": true,
            "stop_generation": intent.stop_generation,
            "transition_generation": intent.transition_generation,
        })),
        None => Ok(json!({
            "accepted": false,
            "stop_generation": null,
            "transition_generation": null,
        })),
    }
}

pub(super) fn op_forwarding_is_current_intent(
    meta: &Map<String, Value>,
) -> Result<Value, ProtocolError> {
    check_allowed_keys(
        meta,
        &[
            "op",
            "intent_stop_generation",
            "intent_transition_generation",
            "current_stop_generation",
            "current_transition_generation",
            "is_stopping",
            "resolver_running",
            "captive_bypass_enabled",
        ],
    )?;
    let intent = ForwardingTransitionIntent {
        stop_generation: req_u64(meta, "intent_stop_generation")?,
        transition_generation: req_u64(meta, "intent_transition_generation")?,
    };
    let is_current = ForwardingTransitionPolicy::is_current_intent(
        intent,
        req_u64(meta, "current_stop_generation")?,
        req_u64(meta, "current_transition_generation")?,
        req_bool(meta, "is_stopping")?,
        req_bool(meta, "resolver_running")?,
        req_bool(meta, "captive_bypass_enabled")?,
    );
    Ok(json!({ "is_current": is_current }))
}

pub(super) fn op_forwarding_may_publish(meta: &Map<String, Value>) -> Result<Value, ProtocolError> {
    check_allowed_keys(
        meta,
        &[
            "op",
            "captured_stop_generation",
            "captured_transition_generation",
            "captured_resolver_running",
            "captured_forwarding_enabled",
            "current_stop_generation",
            "current_transition_generation",
            "current_resolver_running",
            "current_forwarding_enabled",
        ],
    )?;
    let captured = ForwardingTransitionSnapshot {
        stop_generation: req_u64(meta, "captured_stop_generation")?,
        transition_generation: req_u64(meta, "captured_transition_generation")?,
        resolver_running: req_bool(meta, "captured_resolver_running")?,
        forwarding_enabled: req_bool(meta, "captured_forwarding_enabled")?,
    };
    let current = ForwardingTransitionSnapshot {
        stop_generation: req_u64(meta, "current_stop_generation")?,
        transition_generation: req_u64(meta, "current_transition_generation")?,
        resolver_running: req_bool(meta, "current_resolver_running")?,
        forwarding_enabled: req_bool(meta, "current_forwarding_enabled")?,
    };
    let may_publish = ForwardingTransitionPolicy::may_publish(captured, current);
    Ok(json!({ "may_publish": may_publish }))
}

pub(super) fn op_forwarding_generation_after_fail_safe(
    meta: &Map<String, Value>,
) -> Result<Value, ProtocolError> {
    check_allowed_keys(meta, &["op", "expected_generation", "current_generation"])?;
    let next_generation = ForwardingTransitionPolicy::generation_after_fail_safe_state_change(
        req_u64(meta, "expected_generation")?,
        req_u64(meta, "current_generation")?,
    );
    Ok(json!({ "next_generation": next_generation }))
}

pub(super) fn op_forwarding_fail_safe_authorization(
    meta: &Map<String, Value>,
) -> Result<Value, ProtocolError> {
    check_allowed_keys(
        meta,
        &[
            "op",
            "is_stopping",
            "stop_generation_matches",
            "transition_generation_matches",
            "bypass_already_active",
            "full_bypass_authorized",
        ],
    )?;
    let action = ForwardingFailSafeAuthorizationPolicy::action(
        req_bool(meta, "is_stopping")?,
        req_bool(meta, "stop_generation_matches")?,
        req_bool(meta, "transition_generation_matches")?,
        req_bool(meta, "bypass_already_active")?,
        req_bool(meta, "full_bypass_authorized")?,
    );
    Ok(json!({ "action": action.as_str() }))
}

pub(super) fn op_forwarding_orchestrate_restart_step(
    meta: &Map<String, Value>,
) -> Result<Value, ProtocolError> {
    check_allowed_keys(meta, &["op", "is_current", "stop_generation"])?;
    let is_current = req_bool(meta, "is_current")?;
    let stop_generation = req_u64(meta, "stop_generation")?;
    match ForwardingTransitionOrchestrator::restart_step(is_current, stop_generation) {
        Some(expected_stop_generation) => Ok(json!({
            "should_restart": true,
            "expected_stop_generation": expected_stop_generation,
        })),
        None => Ok(json!({
            "should_restart": false,
            "expected_stop_generation": null,
        })),
    }
}

pub(super) fn op_forwarding_orchestrate_finish_captive_resolution(
    meta: &Map<String, Value>,
) -> Result<Value, ProtocolError> {
    check_allowed_keys(meta, &["op", "commit_result"])?;
    let result = match req_str(meta, "commit_result")? {
        "committed" => ForwardingReadinessCommitResult::Committed {
            was_bypassing: false,
        },
        "stale" => ForwardingReadinessCommitResult::Stale,
        "readiness_rejected" => ForwardingReadinessCommitResult::ReadinessRejected,
        _ => {
            return Err(ProtocolError::invalid_argument(
                "invalid meta.commit_result",
            ))
        }
    };
    let action = ForwardingTransitionOrchestrator::finish_captive_resolution_action(result);
    Ok(json!({ "action": action.as_str() }))
}

pub(super) fn op_forwarding_orchestrate_fail_safe_bypass_step(
    meta: &Map<String, Value>,
) -> Result<Value, ProtocolError> {
    let phase = req_str(meta, "phase")?;
    let step = match phase {
        "opening_decision" => {
            check_allowed_keys(meta, &["op", "phase", "decision"])?;
            let decision = ForwardingFailSafeAction::from_wire(req_str(meta, "decision")?)
                .ok_or_else(|| ProtocolError::invalid_argument("invalid meta.decision"))?;
            ForwardingTransitionOrchestrator::fail_safe_bypass_opening_step(decision)
        }
        "after_commit" => {
            check_allowed_keys(
                meta,
                &["op", "phase", "commit_result", "must_restore_interception"],
            )?;
            let commit_result =
                ForwardingFailSafeCommitResult::from_wire(req_str(meta, "commit_result")?)
                    .ok_or_else(|| ProtocolError::invalid_argument("invalid meta.commit_result"))?;
            let must_restore = req_bool(meta, "must_restore_interception")?;
            ForwardingTransitionOrchestrator::fail_safe_bypass_after_commit_step(
                commit_result,
                must_restore,
            )
        }
        _ => {
            return Err(ProtocolError::invalid_argument("invalid meta.phase"));
        }
    };
    match step {
        FailSafeBypassStep::PublishAndCommit => Ok(json!({
            "next_step": "publish_and_commit",
            "result": null,
            "restore_interception": false,
        })),
        FailSafeBypassStep::Done {
            result,
            restore_interception,
        } => Ok(json!({
            "next_step": "done",
            "result": result.as_str(),
            "restore_interception": restore_interception,
        })),
    }
}

pub(super) fn op_forwarding_orchestrate_enter_fail_safe_step(
    meta: &Map<String, Value>,
) -> Result<Value, ProtocolError> {
    check_allowed_keys(meta, &["op", "commit_result", "resolver_running"])?;
    let commit = ForwardingFailSafeCommitResult::from_wire(req_str(meta, "commit_result")?)
        .ok_or_else(|| ProtocolError::invalid_argument("invalid meta.commit_result"))?;
    let resolver_running = opt_bool(meta, "resolver_running")?;
    match ForwardingTransitionOrchestrator::enter_fail_safe_step(commit, resolver_running) {
        EnterFailSafeStep::CheckResolverRunning => Ok(json!({
            "next_step": "check_resolver_running",
            "stop_resolver": false,
            "wake_proxy": false,
        })),
        EnterFailSafeStep::Done {
            stop_resolver,
            wake_proxy,
        } => Ok(json!({
            "next_step": "done",
            "stop_resolver": stop_resolver,
            "wake_proxy": wake_proxy,
        })),
    }
}

pub(super) fn op_forwarding_orchestrate_direct_doh_recovery_step(
    meta: &Map<String, Value>,
) -> Result<Value, ProtocolError> {
    check_allowed_keys(meta, &["op", "phase", "ok", "was_bypassing"])?;
    let phase = DirectDoHRecoveryPhase::from_wire(req_str(meta, "phase")?)
        .ok_or_else(|| ProtocolError::invalid_argument("invalid meta.phase"))?;
    let ok = opt_bool(meta, "ok")?;
    let was_bypassing = opt_bool(meta, "was_bypassing")?;
    match ForwardingTransitionOrchestrator::direct_doh_recovery_step(phase, ok, was_bypassing) {
        DirectDoHRecoveryStep::Next(next) => Ok(json!({
            "next_step": next.as_str(),
            "action": null,
            "result": null,
            "was_bypassing": null,
        })),
        DirectDoHRecoveryStep::Done { action, result } => Ok(json!({
            "next_step": "done",
            "action": action.as_str(),
            "result": result.wire_kind(),
            "was_bypassing": result.was_bypassing(),
        })),
    }
}

pub(super) fn op_forwarding_orchestrate_disable_and_publish_step(
    meta: &Map<String, Value>,
) -> Result<Value, ProtocolError> {
    check_allowed_keys(meta, &["op", "disable_ok"])?;
    let should_publish =
        ForwardingTransitionOrchestrator::disable_and_publish_step(req_bool(meta, "disable_ok")?);
    Ok(json!({ "should_publish": should_publish }))
}

pub(super) fn op_http_probe_classify(meta: &Map<String, Value>) -> Result<Value, ProtocolError> {
    check_allowed_keys(
        meta,
        &["op", "transport_error_kind", "status_code", "body_b64"],
    )?;
    let transport_error_kind =
        TransportErrorKind::from_wire(req_str(meta, "transport_error_kind")?)
            .ok_or_else(|| ProtocolError::invalid_argument("invalid meta.transport_error_kind"))?;
    let status_code = opt_i64(meta, "status_code")?;
    let body =
        match opt_str(meta, "body_b64")? {
            None => None,
            Some(encoded) => Some(decode_base64(encoded).ok_or_else(|| {
                ProtocolError::invalid_argument("meta.body_b64 is not valid base64")
            })?),
        };

    let evidence = classify_http_probe(transport_error_kind, status_code, body.as_deref());
    Ok(json!({ "evidence": evidence.as_str() }))
}

pub(super) fn req_str<'a>(
    meta: &'a Map<String, Value>,
    key: &str,
) -> Result<&'a str, ProtocolError> {
    req_value(meta, key)?
        .as_str()
        .ok_or_else(|| ProtocolError::invalid_argument(format!("meta.{key} must be a string")))
}

pub(super) fn opt_str<'a>(
    meta: &'a Map<String, Value>,
    key: &str,
) -> Result<Option<&'a str>, ProtocolError> {
    match req_value(meta, key)? {
        Value::Null => Ok(None),
        Value::String(s) => Ok(Some(s.as_str())),
        _ => Err(ProtocolError::invalid_argument(format!(
            "meta.{key} must be a string or null"
        ))),
    }
}

pub(super) fn opt_bool(
    meta: &Map<String, Value>,
    key: &str,
) -> Result<Option<bool>, ProtocolError> {
    match req_value(meta, key)? {
        Value::Null => Ok(None),
        Value::Bool(b) => Ok(Some(*b)),
        _ => Err(ProtocolError::invalid_argument(format!(
            "meta.{key} must be a boolean or null"
        ))),
    }
}

pub(super) fn req_u64(meta: &Map<String, Value>, key: &str) -> Result<u64, ProtocolError> {
    match req_value(meta, key)? {
        Value::Number(n) => n.as_u64().ok_or_else(|| {
            ProtocolError::invalid_argument(format!("meta.{key} must be an unsigned integer"))
        }),
        _ => Err(ProtocolError::invalid_argument(format!(
            "meta.{key} must be an unsigned integer"
        ))),
    }
}

pub(super) fn req_i64(meta: &Map<String, Value>, key: &str) -> Result<i64, ProtocolError> {
    match req_value(meta, key)? {
        Value::Number(n) => n.as_i64().ok_or_else(|| {
            ProtocolError::invalid_argument(format!("meta.{key} must be a signed integer"))
        }),
        _ => Err(ProtocolError::invalid_argument(format!(
            "meta.{key} must be a signed integer"
        ))),
    }
}

pub(super) fn opt_i64(meta: &Map<String, Value>, key: &str) -> Result<Option<i64>, ProtocolError> {
    match req_value(meta, key)? {
        Value::Null => Ok(None),
        Value::Number(n) => n.as_i64().map(Some).ok_or_else(|| {
            ProtocolError::invalid_argument(format!("meta.{key} must be an integer or null"))
        }),
        _ => Err(ProtocolError::invalid_argument(format!(
            "meta.{key} must be an integer or null"
        ))),
    }
}

pub(super) fn req_usize(meta: &Map<String, Value>, key: &str) -> Result<usize, ProtocolError> {
    let raw = req_u64(meta, key)?;
    usize::try_from(raw)
        .map_err(|_| ProtocolError::invalid_argument(format!("meta.{key} is out of range")))
}

pub(super) fn req_f64(meta: &Map<String, Value>, key: &str) -> Result<f64, ProtocolError> {
    match req_value(meta, key)? {
        Value::Number(n) => n.as_f64().filter(|v| v.is_finite()).ok_or_else(|| {
            ProtocolError::invalid_argument(format!("meta.{key} must be a finite number"))
        }),
        _ => Err(ProtocolError::invalid_argument(format!(
            "meta.{key} must be a finite number"
        ))),
    }
}

pub(super) fn opt_f64(meta: &Map<String, Value>, key: &str) -> Result<Option<f64>, ProtocolError> {
    match req_value(meta, key)? {
        Value::Null => Ok(None),
        Value::Number(n) => n
            .as_f64()
            .filter(|v| v.is_finite())
            .map(Some)
            .ok_or_else(|| {
                ProtocolError::invalid_argument(format!(
                    "meta.{key} must be a finite number or null"
                ))
            }),
        _ => Err(ProtocolError::invalid_argument(format!(
            "meta.{key} must be a finite number or null"
        ))),
    }
}

pub(super) fn parse_optional_outcome(
    outcome: Option<&str>,
    portal_cleared: Option<bool>,
    field_prefix: &str,
) -> Result<Option<CaptiveConnectivityOutcome>, ProtocolError> {
    match (outcome, portal_cleared) {
        (None, None) => Ok(None),
        (None, Some(_)) => Err(ProtocolError::invalid_argument(format!(
            "{field_prefix}portal_cleared must be null when {field_prefix}outcome is null"
        ))),
        (Some(name), cleared) => outcome_from_wire_parts(name, cleared)
            .map(Some)
            .map_err(ProtocolError::invalid_argument),
    }
}

pub(super) fn parse_optional_approval(
    meta: &Map<String, Value>,
) -> Result<Option<CaptivePortalFullBypassApproval>, ProtocolError> {
    let network_identity = opt_str(meta, "approval_network_identity")?;
    let expires_at = opt_f64(meta, "approval_expires_at_epoch_secs")?;
    match (network_identity, expires_at) {
        (None, None) => Ok(None),
        (Some(id), Some(exp)) => Ok(Some(CaptivePortalFullBypassApproval::new(id, exp))),
        _ => Err(ProtocolError::invalid_argument(
            "approval_network_identity and approval_expires_at_epoch_secs must both be null or both be set",
        )),
    }
}

/// Parses the fixture spelling of an outcome: `portal_cleared` is set only
/// for `compatibility_required`.
pub(super) fn outcome_from_wire_parts(
    outcome: &str,
    portal_cleared: Option<bool>,
) -> Result<CaptiveConnectivityOutcome, &'static str> {
    match (outcome, portal_cleared) {
        ("healthy", None) => Ok(CaptiveConnectivityOutcome::Healthy),
        ("captive", None) => Ok(CaptiveConnectivityOutcome::Captive),
        ("compatibility_required", Some(portal_cleared)) => {
            Ok(CaptiveConnectivityOutcome::CompatibilityRequired { portal_cleared })
        }
        ("healthy" | "captive", Some(_)) => {
            Err("portal_cleared must be null unless outcome is compatibility_required")
        }
        ("compatibility_required", None) => {
            Err("portal_cleared must be a boolean when outcome is compatibility_required")
        }
        _ => Err("outcome must be healthy, captive, or compatibility_required"),
    }
}

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE64_INVALID: u8 = 0xff;
const BASE64_SEXTETS: [u8; 256] = {
    let mut table = [BASE64_INVALID; 256];
    let mut index = 0;
    while index < 64 {
        table[BASE64_ALPHABET[index] as usize] = index as u8;
        index += 1;
    }
    table
};

/// Decodes canonical standard base64 (RFC 4648 section 4, padded, no
/// whitespace, zero unused trailing bits). Returns `None` for any other input.
pub(super) fn decode_base64(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    if bytes.is_empty() {
        return Some(Vec::new());
    }

    let (body, last) = bytes.split_at(bytes.len() - 4);
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in body.as_chunks::<4>().0 {
        let group = decode_sextets(chunk)?;
        out.extend_from_slice(&group.to_be_bytes()[1..]);
    }

    let padding = match last {
        [_, _, b'=', b'='] => 2,
        [_, _, _, b'='] => 1,
        _ => 0,
    };
    let mut padded = [b'A'; 4];
    padded[..4 - padding].copy_from_slice(&last[..4 - padding]);
    let group = decode_sextets(&padded)?;
    let unused_mask = [0u32, 0xff, 0xffff][padding];
    if group & unused_mask != 0 {
        return None;
    }
    out.extend_from_slice(&group.to_be_bytes()[1..4 - padding]);
    Some(out)
}

fn decode_sextets(chunk: &[u8]) -> Option<u32> {
    let mut group = 0u32;
    for &byte in chunk {
        let value = BASE64_SEXTETS[byte as usize];
        if value == BASE64_INVALID {
            return None;
        }
        group = (group << 6) | u32::from(value);
    }
    Some(group)
}
