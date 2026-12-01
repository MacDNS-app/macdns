// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! JSON ABI dispatcher for `macdns-captive`.
//!
//! `macdns-resolver` owns the C FFI symbols (`dns_captive_eval_json` and
//! `dns_captive_free_json`) and delegates raw bytes here.

use crate::connectivity::{
    CaptiveConnectivityConfirmationTracker, CaptiveConnectivityConfirmationUpdate,
    CaptiveConnectivityDecision, CaptiveConnectivityOutcome, CaptiveConnectivityPolicy,
    CaptiveHttpProbeEvidence, CaptivePortalStatus, DirectDoHProbeEvidence, NetworkDnsProbeEvidence,
    ResolverProbeAvailability,
};
use crate::decision::{
    CaptiveApprovalActivationPolicy, CaptivePortalCompatibilityMode, CaptivePortalDecisionPolicy,
    CaptivePortalFullBypassApproval,
};
use crate::forwarding::{
    CommitReadinessStep, CompatibilityTransitionPolicy, DirectDoHRecoveryPhase,
    DirectDoHRecoveryStep, EnterFailSafeStep, FailSafeBypassStep, ForwardingFailSafeAction,
    ForwardingFailSafeAuthorizationPolicy, ForwardingFailSafeCommitResult,
    ForwardingReadinessCommitResult, ForwardingTransitionIntent, ForwardingTransitionOrchestrator,
    ForwardingTransitionPolicy, ForwardingTransitionSnapshot,
};
use crate::http_parse::{classify_http_probe, decode_base64, TransportErrorKind};
use crate::polling::CaptivePollingPhase;
use serde_json::{json, Map, Value};

/// Maximum `meta` payload accepted, in bytes (1 MiB).
pub const MAX_META_BYTES: usize = 1_048_576;

/// Maximum JSON container nesting depth accepted for `meta`.
pub const MAX_META_DEPTH: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolErrorCode {
    NullInput,
    InvalidUtf8,
    PayloadTooLarge,
    DepthExceeded,
    InvalidJson,
    UnknownOp,
    InvalidArgument,
}

impl ProtocolErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NullInput => "null_input",
            Self::InvalidUtf8 => "invalid_utf8",
            Self::PayloadTooLarge => "payload_too_large",
            Self::DepthExceeded => "depth_exceeded",
            Self::InvalidJson => "invalid_json",
            Self::UnknownOp => "unknown_op",
            Self::InvalidArgument => "invalid_argument",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProtocolError {
    code: ProtocolErrorCode,
    message: String,
}

impl ProtocolError {
    fn new(code: ProtocolErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    fn invalid_argument(message: impl Into<String>) -> Self {
        Self::new(ProtocolErrorCode::InvalidArgument, message)
    }
}

/// Evaluates one JSON ABI request and returns the serialized JSON envelope.
pub fn eval_json_bytes(meta: Option<&[u8]>) -> String {
    match eval_inner(meta) {
        Ok(data) => json!({ "ok": true, "data": data }).to_string(),
        Err(error) => json!({
            "ok": false,
            "error": {
                "code": error.code.as_str(),
                "message": error.message,
            }
        })
        .to_string(),
    }
}

fn eval_inner(meta: Option<&[u8]>) -> Result<Value, ProtocolError> {
    let bytes =
        meta.ok_or_else(|| ProtocolError::new(ProtocolErrorCode::NullInput, "meta is required"))?;

    if bytes.len() > MAX_META_BYTES {
        return Err(ProtocolError::new(
            ProtocolErrorCode::PayloadTooLarge,
            format!("meta is larger than {MAX_META_BYTES} bytes"),
        ));
    }

    let text = std::str::from_utf8(bytes).map_err(|error| {
        ProtocolError::new(
            ProtocolErrorCode::InvalidUtf8,
            format!("meta is not valid UTF-8 at byte {}", error.valid_up_to()),
        )
    })?;

    if exceeds_json_depth(text, MAX_META_DEPTH) {
        return Err(ProtocolError::new(
            ProtocolErrorCode::DepthExceeded,
            format!("meta nests deeper than {MAX_META_DEPTH} levels"),
        ));
    }

    let value: Value = serde_json::from_str(text).map_err(|error| {
        ProtocolError::new(
            ProtocolErrorCode::InvalidJson,
            format!("meta is not valid JSON: {error}"),
        )
    })?;

    let obj = value
        .as_object()
        .ok_or_else(|| ProtocolError::invalid_argument("meta must be a JSON object"))?;

    let op = obj
        .get("op")
        .and_then(Value::as_str)
        .ok_or_else(|| ProtocolError::invalid_argument("meta.op must be a string"))?;

    match op {
        "connectivity_decide" => op_connectivity_decide(obj),
        "connectivity_needs_network_dns_probe" => op_connectivity_needs_network_dns_probe(obj),
        "connectivity_tracker_step" => op_connectivity_tracker_step(obj),
        "polling_confirm_captive_step" => op_polling_confirm_captive_step(obj),
        "polling_record_attempt_step" => op_polling_record_attempt_step(obj),
        "compatibility_mode_from_flags" => op_compatibility_mode_from_flags(obj),
        "approval_grant" => op_approval_grant(obj),
        "approval_authorizes" => op_approval_authorizes(obj),
        "decision_policy_mode" => op_decision_policy_mode(obj),
        "decision_policy_continuation" => op_decision_policy_continuation(obj),
        "approval_activation_applies_immediately" => {
            op_approval_activation_applies_immediately(obj)
        }
        "approval_activation_needs_constrained_forwarding" => {
            op_approval_activation_needs_constrained_forwarding(obj)
        }
        "compatibility_transition_action" => op_compatibility_transition_action(obj),
        "forwarding_next_intent" => op_forwarding_next_intent(obj),
        "forwarding_next_approval_restoration_intent" => {
            op_forwarding_next_approval_restoration_intent(obj)
        }
        "forwarding_is_current_intent" => op_forwarding_is_current_intent(obj),
        "forwarding_may_publish" => op_forwarding_may_publish(obj),
        "forwarding_generation_after_fail_safe" => op_forwarding_generation_after_fail_safe(obj),
        "forwarding_fail_safe_authorization" => op_forwarding_fail_safe_authorization(obj),
        "forwarding_orchestrate_restart_step" => op_forwarding_orchestrate_restart_step(obj),
        "forwarding_orchestrate_commit_readiness_step" => {
            op_forwarding_orchestrate_commit_readiness_step(obj)
        }
        "forwarding_orchestrate_finish_captive_resolution" => {
            op_forwarding_orchestrate_finish_captive_resolution(obj)
        }
        "forwarding_orchestrate_fail_safe_bypass_step" => {
            op_forwarding_orchestrate_fail_safe_bypass_step(obj)
        }
        "forwarding_orchestrate_enter_fail_safe_step" => {
            op_forwarding_orchestrate_enter_fail_safe_step(obj)
        }
        "forwarding_orchestrate_direct_doh_recovery_step" => {
            op_forwarding_orchestrate_direct_doh_recovery_step(obj)
        }
        "forwarding_orchestrate_disable_and_publish_step" => {
            op_forwarding_orchestrate_disable_and_publish_step(obj)
        }
        "http_probe_classify" => op_http_probe_classify(obj),
        _ => Err(ProtocolError::new(
            ProtocolErrorCode::UnknownOp,
            "meta.op names no operation",
        )),
    }
}

/// Iterative JSON container depth check run before `serde_json` parsing so
/// deeply nested inputs never risk stack exhaustion.
fn exceeds_json_depth(text: &str, max_depth: usize) -> bool {
    let mut in_string = false;
    let mut escaped = false;
    let mut depth = 0usize;

    for &byte in text.as_bytes() {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
        } else {
            match byte {
                b'"' => in_string = true,
                b'{' | b'[' => {
                    depth += 1;
                    if depth > max_depth {
                        return true;
                    }
                }
                b'}' | b']' => {
                    depth = depth.saturating_sub(1);
                }
                _ => {}
            }
        }
    }
    false
}

fn check_allowed_keys(meta: &Map<String, Value>, allowed: &[&str]) -> Result<(), ProtocolError> {
    for key in meta.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(ProtocolError::invalid_argument(format!(
                "unexpected key in meta: {key}"
            )));
        }
    }
    Ok(())
}

fn req_value<'a>(meta: &'a Map<String, Value>, key: &str) -> Result<&'a Value, ProtocolError> {
    meta.get(key)
        .ok_or_else(|| ProtocolError::invalid_argument(format!("meta.{key} is required")))
}

fn req_str<'a>(meta: &'a Map<String, Value>, key: &str) -> Result<&'a str, ProtocolError> {
    req_value(meta, key)?
        .as_str()
        .ok_or_else(|| ProtocolError::invalid_argument(format!("meta.{key} must be a string")))
}

fn opt_str<'a>(meta: &'a Map<String, Value>, key: &str) -> Result<Option<&'a str>, ProtocolError> {
    match req_value(meta, key)? {
        Value::Null => Ok(None),
        Value::String(s) => Ok(Some(s.as_str())),
        _ => Err(ProtocolError::invalid_argument(format!(
            "meta.{key} must be a string or null"
        ))),
    }
}

fn req_bool(meta: &Map<String, Value>, key: &str) -> Result<bool, ProtocolError> {
    req_value(meta, key)?
        .as_bool()
        .ok_or_else(|| ProtocolError::invalid_argument(format!("meta.{key} must be a boolean")))
}

fn opt_bool(meta: &Map<String, Value>, key: &str) -> Result<Option<bool>, ProtocolError> {
    match req_value(meta, key)? {
        Value::Null => Ok(None),
        Value::Bool(b) => Ok(Some(*b)),
        _ => Err(ProtocolError::invalid_argument(format!(
            "meta.{key} must be a boolean or null"
        ))),
    }
}

fn req_u64(meta: &Map<String, Value>, key: &str) -> Result<u64, ProtocolError> {
    match req_value(meta, key)? {
        Value::Number(n) => n.as_u64().ok_or_else(|| {
            ProtocolError::invalid_argument(format!("meta.{key} must be an unsigned integer"))
        }),
        _ => Err(ProtocolError::invalid_argument(format!(
            "meta.{key} must be an unsigned integer"
        ))),
    }
}

fn req_i64(meta: &Map<String, Value>, key: &str) -> Result<i64, ProtocolError> {
    match req_value(meta, key)? {
        Value::Number(n) => n.as_i64().ok_or_else(|| {
            ProtocolError::invalid_argument(format!("meta.{key} must be a signed integer"))
        }),
        _ => Err(ProtocolError::invalid_argument(format!(
            "meta.{key} must be a signed integer"
        ))),
    }
}

fn opt_i64(meta: &Map<String, Value>, key: &str) -> Result<Option<i64>, ProtocolError> {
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

fn req_usize(meta: &Map<String, Value>, key: &str) -> Result<usize, ProtocolError> {
    let raw = req_u64(meta, key)?;
    usize::try_from(raw)
        .map_err(|_| ProtocolError::invalid_argument(format!("meta.{key} is out of range")))
}

fn req_f64(meta: &Map<String, Value>, key: &str) -> Result<f64, ProtocolError> {
    match req_value(meta, key)? {
        Value::Number(n) => n.as_f64().filter(|v| v.is_finite()).ok_or_else(|| {
            ProtocolError::invalid_argument(format!("meta.{key} must be a finite number"))
        }),
        _ => Err(ProtocolError::invalid_argument(format!(
            "meta.{key} must be a finite number"
        ))),
    }
}

fn opt_f64(meta: &Map<String, Value>, key: &str) -> Result<Option<f64>, ProtocolError> {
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

fn parse_optional_outcome(
    outcome: Option<&str>,
    portal_cleared: Option<bool>,
    field_prefix: &str,
) -> Result<Option<CaptiveConnectivityOutcome>, ProtocolError> {
    match (outcome, portal_cleared) {
        (None, None) => Ok(None),
        (None, Some(_)) => Err(ProtocolError::invalid_argument(format!(
            "{field_prefix}portal_cleared must be null when {field_prefix}outcome is null"
        ))),
        (Some(name), cleared) => CaptiveConnectivityOutcome::from_wire_parts(name, cleared)
            .map(Some)
            .map_err(ProtocolError::invalid_argument),
    }
}

fn parse_optional_approval(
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

fn op_connectivity_decide(meta: &Map<String, Value>) -> Result<Value, ProtocolError> {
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

fn op_connectivity_needs_network_dns_probe(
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

fn op_connectivity_tracker_step(meta: &Map<String, Value>) -> Result<Value, ProtocolError> {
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

fn op_polling_confirm_captive_step(meta: &Map<String, Value>) -> Result<Value, ProtocolError> {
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

fn op_polling_record_attempt_step(meta: &Map<String, Value>) -> Result<Value, ProtocolError> {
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

fn op_compatibility_mode_from_flags(meta: &Map<String, Value>) -> Result<Value, ProtocolError> {
    check_allowed_keys(meta, &["op", "full_bypass_active", "forwarding"])?;
    let full_bypass_active = req_bool(meta, "full_bypass_active")?;
    let forwarding = req_bool(meta, "forwarding")?;

    let mode = CaptivePortalCompatibilityMode::from_flags(full_bypass_active, forwarding);
    Ok(json!({ "mode": mode.as_str() }))
}

fn op_approval_grant(meta: &Map<String, Value>) -> Result<Value, ProtocolError> {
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

fn op_approval_authorizes(meta: &Map<String, Value>) -> Result<Value, ProtocolError> {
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

fn op_decision_policy_mode(meta: &Map<String, Value>) -> Result<Value, ProtocolError> {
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

fn op_decision_policy_continuation(meta: &Map<String, Value>) -> Result<Value, ProtocolError> {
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

fn op_approval_activation_applies_immediately(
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

fn op_approval_activation_needs_constrained_forwarding(
    meta: &Map<String, Value>,
) -> Result<Value, ProtocolError> {
    check_allowed_keys(meta, &["op", "detector_status"])?;
    let detector_status = CaptivePortalStatus::from_wire(req_str(meta, "detector_status")?)
        .ok_or_else(|| ProtocolError::invalid_argument("invalid meta.detector_status"))?;

    let needs_constrained_forwarding =
        CaptiveApprovalActivationPolicy::needs_constrained_forwarding(detector_status);
    Ok(json!({ "needs_constrained_forwarding": needs_constrained_forwarding }))
}

fn op_compatibility_transition_action(meta: &Map<String, Value>) -> Result<Value, ProtocolError> {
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

fn op_forwarding_next_intent(meta: &Map<String, Value>) -> Result<Value, ProtocolError> {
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

fn op_forwarding_next_approval_restoration_intent(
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

fn op_forwarding_is_current_intent(meta: &Map<String, Value>) -> Result<Value, ProtocolError> {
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

fn op_forwarding_may_publish(meta: &Map<String, Value>) -> Result<Value, ProtocolError> {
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

fn op_forwarding_generation_after_fail_safe(
    meta: &Map<String, Value>,
) -> Result<Value, ProtocolError> {
    check_allowed_keys(meta, &["op", "expected_generation", "current_generation"])?;
    let next_generation = ForwardingTransitionPolicy::generation_after_fail_safe_state_change(
        req_u64(meta, "expected_generation")?,
        req_u64(meta, "current_generation")?,
    );
    Ok(json!({ "next_generation": next_generation }))
}

fn op_forwarding_fail_safe_authorization(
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

fn op_http_probe_classify(meta: &Map<String, Value>) -> Result<Value, ProtocolError> {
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

fn op_forwarding_orchestrate_restart_step(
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

fn op_forwarding_orchestrate_commit_readiness_step(
    meta: &Map<String, Value>,
) -> Result<Value, ProtocolError> {
    let phase = req_str(meta, "phase")?;
    let step = match phase {
        "check_publish" => {
            check_allowed_keys(
                meta,
                &[
                    "op",
                    "phase",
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
            ForwardingTransitionOrchestrator::commit_readiness_check_step(captured, current)
        }
        "after_set_ready" => {
            check_allowed_keys(meta, &["op", "phase", "ready_ok"])?;
            ForwardingTransitionOrchestrator::commit_readiness_after_set_ready_step(req_bool(
                meta, "ready_ok",
            )?)
        }
        _ => {
            return Err(ProtocolError::invalid_argument("invalid meta.phase"));
        }
    };
    match step {
        CommitReadinessStep::SetReady => Ok(json!({
            "next_step": "set_ready",
            "result": null,
        })),
        CommitReadinessStep::Publish => Ok(json!({
            "next_step": "publish",
            "result": null,
        })),
        CommitReadinessStep::Done(result) => Ok(json!({
            "next_step": "done",
            "result": result.wire_kind(),
        })),
    }
}

fn op_forwarding_orchestrate_finish_captive_resolution(
    meta: &Map<String, Value>,
) -> Result<Value, ProtocolError> {
    check_allowed_keys(meta, &["op", "commit_result"])?;
    let result =
        ForwardingReadinessCommitResult::from_wire_kind(req_str(meta, "commit_result")?, None)
            .ok_or_else(|| ProtocolError::invalid_argument("invalid meta.commit_result"))?;
    let action = ForwardingTransitionOrchestrator::finish_captive_resolution_action(result);
    Ok(json!({ "action": action.as_str() }))
}

fn op_forwarding_orchestrate_fail_safe_bypass_step(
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

fn op_forwarding_orchestrate_enter_fail_safe_step(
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

fn op_forwarding_orchestrate_direct_doh_recovery_step(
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

fn op_forwarding_orchestrate_disable_and_publish_step(
    meta: &Map<String, Value>,
) -> Result<Value, ProtocolError> {
    check_allowed_keys(meta, &["op", "disable_ok"])?;
    let should_publish =
        ForwardingTransitionOrchestrator::disable_and_publish_step(req_bool(meta, "disable_ok")?);
    Ok(json!({ "should_publish": should_publish }))
}
