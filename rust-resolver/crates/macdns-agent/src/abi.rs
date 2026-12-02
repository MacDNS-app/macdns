// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Pure-Rust JSON ABI dispatcher for `macdns-agent`.
//!
//! Implements all 19 ops pinned in `Tests/Fixtures/agent-abi/README.md` with
//! strict envelope depth <= 4 and protocol error handling. Zero FFI symbols
//! live in this crate.

use crate::blocklist_ops::{
    admitted_session, changed_categories, has_same_configuration_ignoring_last_updated,
    needs_refresh_when_running, BlocklistSettings, CategoryConfig,
};
use crate::policies::{
    can_restore_after_license_check, captive_status_wire_string, concurrent_stop_sequencer,
    generations_match, history_settings_outcome, incomplete_rollback_recovery,
    license_status_change_action, network_config_change_orchestrator, provider_knob_differs,
    proxy_readiness_captive_bypass_actions, proxy_readiness_start_actions,
    proxy_readiness_stop_actions, resolver_options_from_config, should_reconcile_running_resolver,
    HistorySettingsOutcome, ProxyReadinessAction,
};
use crate::traits::{AgentRuntimeStateSnapshot, ResolverLifecycleState, ResolverStatsSnapshot};
use crate::update_checker::{
    parse_appcast_version, UpdateInfo, CHECK_INTERVAL_SECS, INITIAL_RETRY_DELAYS,
};
use macdns_captive::connectivity::CaptivePortalStatus;
use macdns_config::base64;
use macdns_config::json_codec::{self, JsonObject, ParseError, RawJsonValue};
use serde_json::{json, Value};
use std::cell::RefCell;

/// Maximum `meta` payload accepted, in bytes (1 MiB).
pub const MAX_META_BYTES: usize = 1_048_576;

/// Maximum JSON container nesting depth accepted for `meta`.
pub const MAX_META_DEPTH: usize = 16;

/// Maximum `doc1` / `doc2` payload accepted, in bytes (96 MiB).
pub const MAX_DOC_BYTES: usize = 96 * 1024 * 1024;

/// Maximum JSON container nesting depth accepted for `doc1` / `doc2`.
pub const MAX_DOC_DEPTH: usize = json_codec::MAX_JSON_DEPTH;

/// Deepest response envelope an op may produce.
pub const MAX_ENVELOPE_DEPTH: usize = 4;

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
pub fn eval_json(meta_bytes: &[u8], doc1: Option<&[u8]>, doc2: Option<&[u8]>) -> String {
    eval_json_opt(Some(meta_bytes), doc1, doc2)
}

/// Evaluates one JSON ABI request where `meta` itself may be absent (`None` -> `null_input`).
pub fn eval_json_opt(
    meta_bytes: Option<&[u8]>,
    doc1: Option<&[u8]>,
    doc2: Option<&[u8]>,
) -> String {
    match eval_inner(meta_bytes, doc1, doc2) {
        Ok(data) => {
            let envelope = json!({ "ok": true, "data": data });
            if value_depth(&envelope) > MAX_ENVELOPE_DEPTH {
                return error_envelope(&ProtocolError::invalid_argument(format!(
                    "response envelope exceeded max depth {MAX_ENVELOPE_DEPTH}"
                )));
            }
            envelope.to_string()
        }
        Err(error) => error_envelope(&error),
    }
}

fn error_envelope(error: &ProtocolError) -> String {
    json!({
        "ok": false,
        "error": {
            "code": error.code.as_str(),
            "message": error.message,
        }
    })
    .to_string()
}

fn parse_part(
    name: &str,
    bytes: &[u8],
    max_bytes: usize,
    max_depth: usize,
) -> Result<RawJsonValue, ProtocolError> {
    if bytes.len() > max_bytes {
        return Err(ProtocolError::new(
            ProtocolErrorCode::PayloadTooLarge,
            format!("{name} is larger than {max_bytes} bytes"),
        ));
    }
    if bytes.contains(&0) {
        return Err(ProtocolError::invalid_argument(format!(
            "{name} contains a raw 0x00 byte"
        )));
    }
    let text = std::str::from_utf8(bytes).map_err(|err| {
        ProtocolError::new(
            ProtocolErrorCode::InvalidUtf8,
            format!("{name} is not UTF-8 at byte {}", err.valid_up_to()),
        )
    })?;
    json_codec::parse(text, max_depth).map_err(|err| match err {
        ParseError::DepthExceeded { .. } => ProtocolError::new(
            ProtocolErrorCode::DepthExceeded,
            format!("{name} nests deeper than {max_depth} levels"),
        ),
        ParseError::Invalid { offset } => ProtocolError::new(
            ProtocolErrorCode::InvalidJson,
            format!("{name} is not valid JSON at byte {offset}"),
        ),
    })
}

fn eval_inner(
    meta_bytes: Option<&[u8]>,
    doc1: Option<&[u8]>,
    doc2: Option<&[u8]>,
) -> Result<Value, ProtocolError> {
    let bytes = meta_bytes
        .ok_or_else(|| ProtocolError::new(ProtocolErrorCode::NullInput, "meta is required"))?;
    let meta_val = parse_part("meta", bytes, MAX_META_BYTES, MAX_META_DEPTH)?;
    let meta = meta_val
        .as_object()
        .ok_or_else(|| ProtocolError::invalid_argument("meta must be a JSON object"))?;
    let op = meta
        .get("op")
        .and_then(RawJsonValue::as_str)
        .ok_or_else(|| ProtocolError::invalid_argument("meta.op must be a string"))?;

    // Check unknown op before inspecting doc slots.
    let handler: fn(&JsonObject) -> Result<Value, ProtocolError> = match op {
        "lifecycle_should_reconcile_running_resolver" => op_lifecycle_should_reconcile,
        "lifecycle_generations_match" => op_lifecycle_generations_match,
        "lifecycle_can_restore_after_license_check" => op_lifecycle_can_restore,
        "license_status_change_action" => op_license_status_change_action,
        "proxy_readiness_actions" => op_proxy_readiness_actions,
        "incomplete_rollback_recovery" => op_incomplete_rollback_recovery,
        "concurrent_stop_sequencer" => op_concurrent_stop_sequencer,
        "network_config_change_orchestrator" => op_network_config_change_orchestrator,
        "update_info_compare" => op_update_info_compare,
        "appcast_parse_version" => op_appcast_parse_version,
        "update_retry_schedule" => op_update_retry_schedule,
        "resolver_options_from_config" => op_resolver_options_from_config,
        "provider_knob_differs" => op_provider_knob_differs,
        "history_settings_outcome" => op_history_settings_outcome,
        "blocklist_admitted_session" => op_blocklist_admitted_session,
        "blocklist_changed_categories" => op_blocklist_changed_categories,
        "blocklist_same_configuration_ignoring_last_updated" => {
            op_blocklist_same_configuration_ignoring_last_updated
        }
        "runtime_state_snapshot_wire_roundtrip" => op_runtime_state_snapshot_wire_roundtrip,
        "captive_status_wire_string" => op_captive_status_wire_string,
        _ => {
            return Err(ProtocolError::new(
                ProtocolErrorCode::UnknownOp,
                "meta.op names no operation",
            ))
        }
    };

    // None of the 19 policy ops consume external doc1/doc2 slots; still validate
    // any supplied bytes so malformed payloads surface their exact protocol error.
    if let Some(d1) = doc1 {
        let _ = parse_part("doc1", d1, MAX_DOC_BYTES, MAX_DOC_DEPTH)?;
        return Err(ProtocolError::invalid_argument(
            "this operation takes no doc1",
        ));
    }
    if let Some(d2) = doc2 {
        let _ = parse_part("doc2", d2, MAX_DOC_BYTES, MAX_DOC_DEPTH)?;
        return Err(ProtocolError::invalid_argument(
            "this operation takes no doc2",
        ));
    }

    handler(meta)
}

/// Iterative container depth of a `serde_json::Value`.
fn value_depth(value: &Value) -> usize {
    let mut deepest = 0;
    let mut pending = vec![(value, 0usize)];
    while let Some((node, depth)) = pending.pop() {
        match node {
            Value::Array(items) => {
                deepest = deepest.max(depth + 1);
                pending.extend(items.iter().map(|child| (child, depth + 1)));
            }
            Value::Object(map) => {
                deepest = deepest.max(depth + 1);
                pending.extend(map.values().map(|child| (child, depth + 1)));
            }
            _ => {}
        }
    }
    deepest
}

// ---- Field extraction helpers ------------------------------------------------

fn check_allowed_keys(meta: &JsonObject, allowed: &[&str]) -> Result<(), ProtocolError> {
    for (key, _) in meta.iter() {
        if !allowed.contains(&key) {
            return Err(ProtocolError::invalid_argument(format!(
                "unexpected key in meta: {key}"
            )));
        }
    }
    Ok(())
}

fn req_value<'a>(obj: &'a JsonObject, key: &str) -> Result<&'a RawJsonValue, ProtocolError> {
    obj.get(key)
        .ok_or_else(|| ProtocolError::invalid_argument(format!("meta.{key} is required")))
}

fn req_bool(obj: &JsonObject, key: &str) -> Result<bool, ProtocolError> {
    match req_value(obj, key)? {
        RawJsonValue::Bool(v) => Ok(*v),
        _ => Err(ProtocolError::invalid_argument(format!(
            "meta.{key} must be a boolean"
        ))),
    }
}

fn opt_bool(obj: &JsonObject, key: &str) -> Result<Option<bool>, ProtocolError> {
    match req_value(obj, key)? {
        RawJsonValue::Null => Ok(None),
        RawJsonValue::Bool(v) => Ok(Some(*v)),
        _ => Err(ProtocolError::invalid_argument(format!(
            "meta.{key} must be a boolean or null"
        ))),
    }
}

fn req_str<'a>(obj: &'a JsonObject, key: &str) -> Result<&'a str, ProtocolError> {
    req_value(obj, key)?
        .as_str()
        .ok_or_else(|| ProtocolError::invalid_argument(format!("meta.{key} must be a string")))
}

fn opt_str<'a>(obj: &'a JsonObject, key: &str) -> Result<Option<&'a str>, ProtocolError> {
    match req_value(obj, key)? {
        RawJsonValue::Null => Ok(None),
        RawJsonValue::String(s) => Ok(Some(s.as_str())),
        _ => Err(ProtocolError::invalid_argument(format!(
            "meta.{key} must be a string or null"
        ))),
    }
}

fn req_u64(obj: &JsonObject, key: &str) -> Result<u64, ProtocolError> {
    match req_value(obj, key)? {
        RawJsonValue::Number(num) => num.as_str().parse::<u64>().map_err(|_| {
            ProtocolError::invalid_argument(format!("meta.{key} must be an unsigned integer"))
        }),
        _ => Err(ProtocolError::invalid_argument(format!(
            "meta.{key} must be an unsigned integer"
        ))),
    }
}

fn req_usize(obj: &JsonObject, key: &str) -> Result<usize, ProtocolError> {
    let raw = req_u64(obj, key)?;
    usize::try_from(raw)
        .map_err(|_| ProtocolError::invalid_argument(format!("meta.{key} is out of range")))
}

fn opt_f64(obj: &JsonObject, key: &str) -> Result<Option<f64>, ProtocolError> {
    match req_value(obj, key)? {
        RawJsonValue::Null => Ok(None),
        RawJsonValue::Number(num) => num
            .as_str()
            .parse::<f64>()
            .ok()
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

fn req_object<'a>(obj: &'a JsonObject, key: &str) -> Result<&'a JsonObject, ProtocolError> {
    req_value(obj, key)?
        .as_object()
        .ok_or_else(|| ProtocolError::invalid_argument(format!("meta.{key} must be a JSON object")))
}

fn req_bool_array(obj: &JsonObject, key: &str) -> Result<Vec<bool>, ProtocolError> {
    let RawJsonValue::Array(items) = req_value(obj, key)? else {
        return Err(ProtocolError::invalid_argument(format!(
            "meta.{key} must be a boolean array"
        )));
    };
    items
        .iter()
        .map(|item| match item {
            RawJsonValue::Bool(b) => Ok(*b),
            _ => Err(ProtocolError::invalid_argument(format!(
                "meta.{key} elements must be booleans"
            ))),
        })
        .collect()
}

fn json_number_f64(v: f64) -> Value {
    if v.is_finite() && v.fract() == 0.0 && v >= 0.0 && v <= u64::MAX as f64 {
        json!(v as u64)
    } else {
        json!(v)
    }
}

// ---- Lifecycle policies (8 ops) ----------------------------------------------

fn op_lifecycle_should_reconcile(meta: &JsonObject) -> Result<Value, ProtocolError> {
    check_allowed_keys(meta, &["op", "resolver_running", "accepting_callbacks"])?;
    let should_reconcile = should_reconcile_running_resolver(
        req_bool(meta, "resolver_running")?,
        req_bool(meta, "accepting_callbacks")?,
    );
    Ok(json!({ "should_reconcile": should_reconcile }))
}

fn op_lifecycle_generations_match(meta: &JsonObject) -> Result<Value, ProtocolError> {
    check_allowed_keys(
        meta,
        &[
            "op",
            "lifecycle_generation",
            "stop_generation",
            "expected_lifecycle_generation",
            "expected_stop_generation",
        ],
    )?;
    let matches = generations_match(
        req_u64(meta, "lifecycle_generation")?,
        req_u64(meta, "stop_generation")?,
        req_u64(meta, "expected_lifecycle_generation")?,
        req_u64(meta, "expected_stop_generation")?,
    );
    Ok(json!({ "matches": matches }))
}

fn op_lifecycle_can_restore(meta: &JsonObject) -> Result<Value, ProtocolError> {
    check_allowed_keys(
        meta,
        &[
            "op",
            "is_enabled_after_license_check",
            "current_lifecycle_generation",
            "current_stop_generation",
            "captured_lifecycle_generation",
            "captured_stop_generation",
            "transition_in_progress",
        ],
    )?;
    let can_restore = can_restore_after_license_check(
        req_bool(meta, "is_enabled_after_license_check")?,
        req_u64(meta, "current_lifecycle_generation")?,
        req_u64(meta, "current_stop_generation")?,
        req_u64(meta, "captured_lifecycle_generation")?,
        req_u64(meta, "captured_stop_generation")?,
        req_bool(meta, "transition_in_progress")?,
    );
    Ok(json!({ "can_restore": can_restore }))
}

fn op_license_status_change_action(meta: &JsonObject) -> Result<Value, ProtocolError> {
    check_allowed_keys(
        meta,
        &["op", "allowed", "is_restoring_services", "resolver_running"],
    )?;
    let action = license_status_change_action(
        req_bool(meta, "allowed")?,
        req_bool(meta, "is_restoring_services")?,
        req_bool(meta, "resolver_running")?,
    );
    Ok(json!({ "action": action.as_str() }))
}

fn op_proxy_readiness_actions(meta: &JsonObject) -> Result<Value, ProtocolError> {
    check_allowed_keys(meta, &["op", "event", "keep_proxy_bypass"])?;
    let event = req_str(meta, "event")?;
    let keep_proxy_bypass = opt_bool(meta, "keep_proxy_bypass")?;
    let actions = match (event, keep_proxy_bypass) {
        ("start", Some(keep)) => proxy_readiness_start_actions(keep),
        ("start", None) => {
            return Err(ProtocolError::invalid_argument(
                "meta.keep_proxy_bypass is required when event is \"start\"",
            ))
        }
        ("stop", None) => proxy_readiness_stop_actions(),
        ("captive_portal_bypass", None) => proxy_readiness_captive_bypass_actions(),
        ("stop" | "captive_portal_bypass", Some(_)) => {
            return Err(ProtocolError::invalid_argument(
                "meta.keep_proxy_bypass must be null unless event is \"start\"",
            ))
        }
        _ => {
            return Err(ProtocolError::invalid_argument(
                "meta.event must be \"start\", \"stop\", or \"captive_portal_bypass\"",
            ))
        }
    };
    let wire: Vec<&str> = actions
        .into_iter()
        .map(ProxyReadinessAction::as_str)
        .collect();
    Ok(json!({ "actions": wire }))
}

fn op_incomplete_rollback_recovery(meta: &JsonObject) -> Result<Value, ProtocolError> {
    check_allowed_keys(
        meta,
        &[
            "op",
            "fully_restored",
            "stop_succeeds",
            "forced_stop_succeeds",
        ],
    )?;
    let fully_restored = req_bool(meta, "fully_restored")?;
    let stop_succeeds = req_bool(meta, "stop_succeeds")?;
    let forced_stop_succeeds = req_bool(meta, "forced_stop_succeeds")?;
    let steps: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
    let outcome = incomplete_rollback_recovery(
        fully_restored,
        || {
            steps.borrow_mut().push("stop_services");
            stop_succeeds
        },
        || {
            steps.borrow_mut().push("force_stop_services");
            forced_stop_succeeds
        },
        || {
            steps.borrow_mut().push("fail_closed_bypass");
        },
    );
    Ok(json!({
        "outcome": outcome.as_str(),
        "steps": steps.into_inner(),
    }))
}

fn op_concurrent_stop_sequencer(meta: &JsonObject) -> Result<Value, ProtocolError> {
    check_allowed_keys(
        meta,
        &[
            "op",
            "in_flight_rounds",
            "wait_results",
            "resolver_stopped_after",
        ],
    )?;
    let mut remaining_rounds = req_usize(meta, "in_flight_rounds")?;
    let wait_results = req_bool_array(meta, "wait_results")?;
    let resolver_stopped_after = req_bool(meta, "resolver_stopped_after")?;

    let mut enqueue_calls = 0usize;
    let mut wait_calls = 0usize;
    let stopped = concurrent_stop_sequencer(
        || {
            enqueue_calls += 1;
            if remaining_rounds == 0 {
                return None;
            }
            remaining_rounds -= 1;
            Some(enqueue_calls)
        },
        |_| {
            let idx = wait_calls;
            wait_calls += 1;
            wait_results.get(idx).copied().unwrap_or(false)
        },
        || resolver_stopped_after,
    );
    Ok(json!({
        "stopped": stopped,
        "enqueue_calls": enqueue_calls,
        "wait_calls": wait_calls,
    }))
}

fn op_network_config_change_orchestrator(meta: &JsonObject) -> Result<Value, ProtocolError> {
    check_allowed_keys(
        meta,
        &[
            "op",
            "is_current_results",
            "forwarding_active",
            "is_connected",
        ],
    )?;
    let is_current_results = req_bool_array(meta, "is_current_results")?;
    let forwarding_active = req_bool(meta, "forwarding_active")?;
    let is_connected = req_bool(meta, "is_connected")?;

    let steps: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
    let mut is_current_calls = 0usize;
    network_config_change_orchestrator(
        || {
            let idx = is_current_calls;
            is_current_calls += 1;
            is_current_results.get(idx).copied().unwrap_or(false)
        },
        || steps.borrow_mut().push("invalidate_detector"),
        || steps.borrow_mut().push("publish_ephemeral_routes"),
        || steps.borrow_mut().push("rebuild_network_infrastructure"),
        || steps.borrow_mut().push("publish_network_profile"),
        || {
            steps.borrow_mut().push("check_forwarding_active");
            forwarding_active
        },
        || steps.borrow_mut().push("refresh_forwarding_targets"),
        is_connected,
        || steps.borrow_mut().push("recheck_connectivity"),
    );
    Ok(json!({
        "steps": steps.into_inner(),
        "is_current_calls": is_current_calls,
    }))
}

// ---- Update checker (3 ops) --------------------------------------------------

fn op_update_info_compare(meta: &JsonObject) -> Result<Value, ProtocolError> {
    check_allowed_keys(meta, &["op", "current_version", "latest_version"])?;
    let info = UpdateInfo::new(
        req_str(meta, "current_version")?,
        req_str(meta, "latest_version")?,
    );
    Ok(json!({ "is_update_available": info.is_update_available }))
}

fn op_appcast_parse_version(meta: &JsonObject) -> Result<Value, ProtocolError> {
    check_allowed_keys(meta, &["op", "xml_b64"])?;
    let xml_b64 = req_str(meta, "xml_b64")?;
    let bytes = base64::decode(xml_b64)
        .ok_or_else(|| ProtocolError::invalid_argument("meta.xml_b64 is not valid base64"))?;
    let version = parse_appcast_version(&bytes);
    Ok(json!({ "version": version }))
}

fn op_update_retry_schedule(meta: &JsonObject) -> Result<Value, ProtocolError> {
    check_allowed_keys(meta, &["op"])?;
    let delays: Vec<Value> = INITIAL_RETRY_DELAYS
        .iter()
        .copied()
        .map(json_number_f64)
        .collect();
    Ok(json!({
        "initial_retry_delays_secs": delays,
        "check_interval_secs": json_number_f64(CHECK_INTERVAL_SECS),
    }))
}

// ---- Config save matrix (3 ops) ----------------------------------------------

fn op_resolver_options_from_config(meta: &JsonObject) -> Result<Value, ProtocolError> {
    check_allowed_keys(meta, &["op", "config"])?;
    let config = req_object(meta, "config")?;
    let opts = resolver_options_from_config(config);
    Ok(json!({
        "dnssec": opts.dnssec,
        "log_queries": opts.log_queries,
        "log_replies": opts.log_replies,
        "prefetch": opts.prefetch,
        "serve_expired": opts.serve_expired,
        "doh_providers": opts.doh_providers,
        "doh_dispatch_mode": opts.doh_dispatch_mode,
        "dns_answer_refinement_enabled": opts.dns_answer_refinement_enabled,
    }))
}

fn op_provider_knob_differs(meta: &JsonObject) -> Result<Value, ProtocolError> {
    check_allowed_keys(meta, &["op", "old", "new"])?;
    let old = req_object(meta, "old")?;
    let new = req_object(meta, "new")?;
    Ok(json!({ "differs": provider_knob_differs(old, new) }))
}

fn op_history_settings_outcome(meta: &JsonObject) -> Result<Value, ProtocolError> {
    check_allowed_keys(meta, &["op", "old", "new"])?;
    let old = req_object(meta, "old")?;
    let new = req_object(meta, "new")?;
    Ok(match history_settings_outcome(old, new) {
        HistorySettingsOutcome::Unchanged => json!({
            "outcome": "unchanged",
            "enabled": null,
            "retention_days": null,
            "popular_count": null,
            "popular_days": null,
            "reason": null,
        }),
        HistorySettingsOutcome::Apply(settings) => json!({
            "outcome": "apply",
            "enabled": settings.enabled,
            "retention_days": settings.retention_days,
            "popular_count": settings.popular_count,
            "popular_days": settings.popular_days,
            "reason": null,
        }),
        HistorySettingsOutcome::Rejected { reason } => json!({
            "outcome": "rejected",
            "enabled": null,
            "retention_days": null,
            "popular_count": null,
            "popular_days": null,
            "reason": reason,
        }),
        HistorySettingsOutcome::Unavailable { reason } => json!({
            "outcome": "unavailable",
            "enabled": null,
            "retention_days": null,
            "popular_count": null,
            "popular_days": null,
            "reason": reason,
        }),
    })
}

// ---- Blocklist transaction (3 ops) -------------------------------------------

fn op_blocklist_admitted_session(meta: &JsonObject) -> Result<Value, ProtocolError> {
    check_allowed_keys(meta, &["op", "state1", "gen1", "state2", "gen2"])?;
    let state1 = ResolverLifecycleState::from_wire(req_str(meta, "state1")?)
        .ok_or_else(|| ProtocolError::invalid_argument("invalid meta.state1"))?;
    let gen1 = req_u64(meta, "gen1")?;
    let state2 = ResolverLifecycleState::from_wire(req_str(meta, "state2")?)
        .ok_or_else(|| ProtocolError::invalid_argument("invalid meta.state2"))?;
    let gen2 = req_u64(meta, "gen2")?;
    let session = admitted_session(state1, gen1, state2, gen2);
    Ok(json!({ "admitted_session": session }))
}

fn op_blocklist_changed_categories(meta: &JsonObject) -> Result<Value, ProtocolError> {
    check_allowed_keys(
        meta,
        &[
            "op",
            "old_enabled",
            "new_enabled",
            "old_levels",
            "new_levels",
        ],
    )?;
    let old_enabled = req_bool(meta, "old_enabled")?;
    let new_enabled = req_bool(meta, "new_enabled")?;
    let old_levels = req_object(meta, "old_levels")?;
    let new_levels = req_object(meta, "new_levels")?;

    let old_settings = settings_from_levels(old_enabled, old_levels, "old_levels")?;
    let new_settings = settings_from_levels(new_enabled, new_levels, "new_levels")?;

    let changed: Vec<&str> = changed_categories(&old_settings, &new_settings)
        .into_iter()
        .map(|cat| cat.identifier())
        .collect();
    let needs_refresh = needs_refresh_when_running(&old_settings, &new_settings);
    Ok(json!({
        "changed_categories": changed,
        "needs_refresh_when_running": needs_refresh,
    }))
}

fn settings_from_levels(
    enabled: bool,
    levels: &JsonObject,
    field: &str,
) -> Result<BlocklistSettings, ProtocolError> {
    let mut pairs: Vec<(&str, &str)> = Vec::with_capacity(levels.len());
    for (id, val) in levels.iter() {
        let level = val.as_str().ok_or_else(|| {
            ProtocolError::invalid_argument(format!("meta.{field}.{id} must be a string"))
        })?;
        pairs.push((id, level));
    }
    pairs.sort_by_key(|(id, _)| *id);
    let categories = pairs
        .into_iter()
        .map(|(id, level)| CategoryConfig::new(id, id, level))
        .collect();
    Ok(BlocklistSettings {
        enabled,
        categories,
        db_base_path: String::new(),
        last_updated: None,
    })
}

fn op_blocklist_same_configuration_ignoring_last_updated(
    meta: &JsonObject,
) -> Result<Value, ProtocolError> {
    check_allowed_keys(
        meta,
        &[
            "op",
            "lhs_enabled",
            "lhs_db_base_path",
            "lhs_last_updated_ref_secs",
            "lhs_categories",
            "rhs_enabled",
            "rhs_db_base_path",
            "rhs_last_updated_ref_secs",
            "rhs_categories",
        ],
    )?;
    let lhs = BlocklistSettings {
        enabled: req_bool(meta, "lhs_enabled")?,
        db_base_path: req_str(meta, "lhs_db_base_path")?.to_owned(),
        last_updated: opt_f64(meta, "lhs_last_updated_ref_secs")?,
        categories: parse_category_configs(meta, "lhs_categories")?,
    };
    let rhs = BlocklistSettings {
        enabled: req_bool(meta, "rhs_enabled")?,
        db_base_path: req_str(meta, "rhs_db_base_path")?.to_owned(),
        last_updated: opt_f64(meta, "rhs_last_updated_ref_secs")?,
        categories: parse_category_configs(meta, "rhs_categories")?,
    };
    let same = has_same_configuration_ignoring_last_updated(&lhs, &rhs);
    Ok(json!({ "same_configuration": same }))
}

fn parse_category_configs(
    meta: &JsonObject,
    key: &str,
) -> Result<Vec<CategoryConfig>, ProtocolError> {
    let RawJsonValue::Array(items) = req_value(meta, key)? else {
        return Err(ProtocolError::invalid_argument(format!(
            "meta.{key} must be an array"
        )));
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let obj = item.as_object().ok_or_else(|| {
            ProtocolError::invalid_argument(format!("meta.{key} items must be objects"))
        })?;
        check_allowed_keys(obj, &["name", "identifier", "level", "action", "enabled"])?;
        out.push(CategoryConfig {
            name: req_str(obj, "name")?.to_owned(),
            identifier: req_str(obj, "identifier")?.to_owned(),
            level: req_str(obj, "level")?.to_owned(),
            action: req_str(obj, "action")?.to_owned(),
            enabled: req_bool(obj, "enabled")?,
        });
    }
    Ok(out)
}

// ---- Runtime state snapshot (2 ops) ------------------------------------------

fn op_runtime_state_snapshot_wire_roundtrip(meta: &JsonObject) -> Result<Value, ProtocolError> {
    check_allowed_keys(
        meta,
        &[
            "op",
            "services_running",
            "captive_portal_detected",
            "forwarding",
            "lifecycle_generation",
            "transition_in_progress",
            "proxy_interception_state",
            "proxy_interception_reason",
            "proxy_provider_version",
            "proxy_control_unreachable",
            "resolver_stats",
        ],
    )?;

    let resolver_stats = match req_value(meta, "resolver_stats")? {
        RawJsonValue::Null => None,
        RawJsonValue::Object(stats) => {
            check_allowed_keys(
                stats,
                &[
                    "queries_total",
                    "cache_hits",
                    "cache_misses",
                    "blocked",
                    "servfail",
                    "prefetch_refills",
                    "stale_served",
                    "rebinding_filtered",
                    "below_nxdomain_hits",
                    "udp_overload_drops",
                    "tcp_overload_drops",
                ],
            )?;
            Some(ResolverStatsSnapshot {
                queries_total: req_u64(stats, "queries_total")?,
                cache_hits: req_u64(stats, "cache_hits")?,
                cache_misses: req_u64(stats, "cache_misses")?,
                blocked: req_u64(stats, "blocked")?,
                servfail: req_u64(stats, "servfail")?,
                prefetch_refills: req_u64(stats, "prefetch_refills")?,
                stale_served: req_u64(stats, "stale_served")?,
                rebinding_filtered: req_u64(stats, "rebinding_filtered")?,
                below_nxdomain_hits: req_u64(stats, "below_nxdomain_hits")?,
                udp_overload_drops: req_u64(stats, "udp_overload_drops")?,
                tcp_overload_drops: req_u64(stats, "tcp_overload_drops")?,
            })
        }
        _ => {
            return Err(ProtocolError::invalid_argument(
                "meta.resolver_stats must be an object or null",
            ))
        }
    };

    let snapshot = AgentRuntimeStateSnapshot {
        services_running: req_bool(meta, "services_running")?,
        captive_portal_detected: req_bool(meta, "captive_portal_detected")?,
        forwarding: req_bool(meta, "forwarding")?,
        lifecycle_generation: req_u64(meta, "lifecycle_generation")?,
        transition_in_progress: req_bool(meta, "transition_in_progress")?,
        proxy_interception_state: opt_str(meta, "proxy_interception_state")?.map(str::to_owned),
        proxy_interception_reason: opt_str(meta, "proxy_interception_reason")?.map(str::to_owned),
        proxy_provider_version: opt_str(meta, "proxy_provider_version")?.map(str::to_owned),
        proxy_control_unreachable: opt_bool(meta, "proxy_control_unreachable")?,
        resolver_stats,
    };

    let wire_json = snapshot.to_wire_json().map_err(|err| {
        ProtocolError::invalid_argument(format!(
            "failed to serialize runtime state snapshot: {err}"
        ))
    })?;
    // Verify lossless round-trip on every call.
    let decoded = AgentRuntimeStateSnapshot::from_wire_json(&wire_json).map_err(|err| {
        ProtocolError::invalid_argument(format!(
            "failed to round-trip runtime state snapshot: {err}"
        ))
    })?;
    if decoded != snapshot {
        return Err(ProtocolError::invalid_argument(
            "runtime state snapshot round-trip mismatch",
        ));
    }

    Ok(json!({ "wire_json": wire_json }))
}

fn op_captive_status_wire_string(meta: &JsonObject) -> Result<Value, ProtocolError> {
    check_allowed_keys(
        meta,
        &["op", "detector_status", "full_bypass_active", "forwarding"],
    )?;
    let detector_status = CaptivePortalStatus::from_wire(req_str(meta, "detector_status")?)
        .ok_or_else(|| ProtocolError::invalid_argument("invalid meta.detector_status"))?;
    let full_bypass_active = req_bool(meta, "full_bypass_active")?;
    let forwarding = req_bool(meta, "forwarding")?;
    let wire_string = captive_status_wire_string(detector_status, full_bypass_active, forwarding);
    Ok(json!({ "wire_string": wire_string }))
}
