// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! JSON C-ABI dispatcher for `macdns-license`.
//!
//! `macdns-resolver/src/license_ffi.rs` exports the C ABI symbols and
//! forwards raw bytes to [`eval_json_bytes`]. Every operational outcome
//! (verification failure, policy denial, clock distrust, store failure) is
//! returned inside `{"ok": true, "data": {...}}`. Only malformed ABI calls
//! produce `{"ok": false, "error": {"code": "...", "message": "..."}}`.

use crate::app_decisions::{self, ActivationOutcome, LicenseSnapshot};
use crate::budget;
use crate::models::LicenseStatus;
use crate::store;
use crate::verifier::{LicenseResponseVerifier, ResponseVerificationInput};
use macdns_config::base64;
use macdns_config::json_codec::{self, ParseError};
use serde_json::{json, Map, Value};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(test)]
mod fixture_tests;
#[cfg(test)]
mod test_ops;

/// Largest `meta` JSON payload accepted, in bytes (1 MiB).
pub const MAX_META_BYTES: usize = 1024 * 1024;

/// Deepest `meta` JSON nesting accepted.
pub const MAX_META_DEPTH: usize = 16;

/// Deepest response envelope allowed by the ABI contract.
pub const MAX_ENVELOPE_DEPTH: usize = 4;

struct ProtocolErr {
    code: &'static str,
    message: String,
}

impl ProtocolErr {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    fn invalid_arg(message: impl Into<String>) -> Self {
        Self::new("invalid_argument", message)
    }
}

/// Evaluates one JSON op request and returns the serialized JSON envelope.
pub fn eval_json_bytes(meta: Option<&[u8]>) -> String {
    match eval_inner(meta) {
        Ok(data) => {
            let envelope = json!({ "ok": true, "data": data });
            debug_assert!(
                value_depth(&envelope) <= MAX_ENVELOPE_DEPTH,
                "response envelope exceeded max depth {MAX_ENVELOPE_DEPTH}"
            );
            envelope.to_string()
        }
        Err(err) => json!({
            "ok": false,
            "error": {
                "code": err.code,
                "message": err.message,
            }
        })
        .to_string(),
    }
}

fn eval_inner(meta: Option<&[u8]>) -> Result<Value, ProtocolErr> {
    let bytes = meta.ok_or_else(|| ProtocolErr::new("null_input", "meta is required"))?;
    if bytes.len() > MAX_META_BYTES {
        return Err(ProtocolErr::new(
            "payload_too_large",
            format!("meta is larger than {MAX_META_BYTES} bytes"),
        ));
    }
    if bytes.contains(&0) {
        return Err(ProtocolErr::invalid_arg("meta contains a raw 0x00 byte"));
    }
    let text = std::str::from_utf8(bytes).map_err(|err| {
        ProtocolErr::new(
            "invalid_utf8",
            format!("meta is not UTF-8 at byte {}", err.valid_up_to()),
        )
    })?;

    match json_codec::parse(text, MAX_META_DEPTH) {
        Ok(_) => {}
        Err(ParseError::DepthExceeded { .. }) => {
            return Err(ProtocolErr::new(
                "depth_exceeded",
                format!("meta nests deeper than {MAX_META_DEPTH} levels"),
            ));
        }
        Err(ParseError::Invalid { offset }) => {
            return Err(ProtocolErr::new(
                "invalid_json",
                format!("meta is not valid JSON at byte {offset}"),
            ));
        }
    }

    let root: Value = serde_json::from_str(text).map_err(|err| {
        ProtocolErr::new("invalid_json", format!("meta is not valid JSON: {err}"))
    })?;
    let obj = root
        .as_object()
        .ok_or_else(|| ProtocolErr::invalid_arg("meta must be a JSON object"))?;
    let op = obj
        .get("op")
        .and_then(Value::as_str)
        .ok_or_else(|| ProtocolErr::invalid_arg("meta.op must be a string"))?;

    match op {
        #[cfg(test)]
        "fingerprint_compute" => test_ops::op_fingerprint_compute(obj),
        #[cfg(test)]
        "fingerprint_resolve_sequence" => test_ops::op_fingerprint_resolve_sequence(obj),
        "verify_response" => op_verify_response(obj),
        #[cfg(test)]
        "verify_stored_receipt" => test_ops::op_verify_stored_receipt(obj),
        #[cfg(test)]
        "fail_closed_is_runnable_status" => test_ops::op_fail_closed_is_runnable_status(obj),
        #[cfg(test)]
        "fail_closed_effective_deadline" => test_ops::op_fail_closed_effective_deadline(obj),
        #[cfg(test)]
        "fail_closed_grace_hours_remaining" => test_ops::op_fail_closed_grace_hours_remaining(obj),
        #[cfg(test)]
        "fail_closed_allows_service" => test_ops::op_fail_closed_allows_service(obj),
        #[cfg(test)]
        "validation_schedule_next_interval" => test_ops::op_validation_schedule_next_interval(obj),
        #[cfg(test)]
        "block_reason_message" => test_ops::op_block_reason_message(obj),
        #[cfg(test)]
        "keygen_api_error_parse" => test_ops::op_keygen_api_error_parse(obj),
        #[cfg(test)]
        "keygen_api_error_list" => test_ops::op_keygen_api_error_list(obj),
        #[cfg(test)]
        "retry_policy_delay" => test_ops::op_retry_policy_delay(obj),
        "request_budget_constants" => Ok(op_request_budget_constants()),
        #[cfg(test)]
        "store_json_roundtrip" => test_ops::op_store_json_roundtrip(obj),
        #[cfg(test)]
        "info_file_fallback" => test_ops::op_info_file_fallback(obj),
        #[cfg(test)]
        "store_load_license" => test_ops::op_store_load_license(obj),
        #[cfg(test)]
        "store_load_trusted_time_mark" => test_ops::op_store_load_trusted_time_mark(obj),
        #[cfg(test)]
        "store_save_trusted_time_mark" => test_ops::op_store_save_trusted_time_mark(obj),
        "app_fallback_load_path" => op_app_fallback_load_path(obj),
        #[cfg(test)]
        "trusted_clock_evaluate" => test_ops::op_trusted_clock_evaluate(obj),
        "enable_gate" => op_enable_gate(obj),
        "first_run_enable_gate" => op_first_run_enable_gate(obj),
        "activation_feedback" => op_activation_feedback(obj),
        "license_attention" => op_license_attention(obj),
        "load_failure_resolution" => op_load_failure_resolution(obj),
        "wake_lifecycle_action" => op_wake_lifecycle_action(obj),
        "expiration_notification_plan" => op_expiration_notification_plan(obj),
        _ => Err(ProtocolErr::new("unknown_op", "meta.op names no operation")),
    }
}

// MARK: - Ops

fn op_verify_response(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
    let account_id = req_str(meta, "account_id")?;
    let public_key_hex = req_str(meta, "public_key_hex")?;
    let expected_host = req_str(meta, "expected_host")?;
    let freshness_tolerance_secs = req_f64(meta, "freshness_tolerance_secs")?;
    let method = opt_str(meta, "method")?;
    let url = opt_str(meta, "url")?;
    let signature_header = opt_str(meta, "signature_header")?;
    let digest_header = opt_str(meta, "digest_header")?;
    let date_header = opt_str(meta, "date_header")?;
    let body = req_bytes_or_b64(meta, "body", "body_b64")?;
    let expected_nonce = opt_i64(meta, "expected_nonce")?;
    let now_epoch_secs = opt_f64(meta, "now_epoch_secs")?;

    let verifier = LicenseResponseVerifier::new(
        account_id,
        public_key_hex,
        expected_host,
        freshness_tolerance_secs,
    );
    let result = verifier.verify_response(&ResponseVerificationInput {
        method,
        url,
        signature_header,
        digest_header,
        date_header,
        body: &body,
        expected_nonce,
        now_epoch_secs,
    });
    Ok(verification_result_json(result))
}

fn verification_result_json(
    result: Result<crate::verifier::AuthoritativeEvidence, crate::verifier::VerificationFailure>,
) -> Value {
    match result {
        Ok(evidence) => json!({
            "valid": true,
            "failure": Value::Null,
            "failure_detail": Value::Null,
            "server_time_epoch_secs": evidence.server_time(),
            "request_target": evidence.request_target(),
            "has_receipt": evidence.receipt().is_some(),
        }),
        Err(failure) => json!({
            "valid": false,
            "failure": failure.tag(),
            "failure_detail": failure.detail(),
            "server_time_epoch_secs": Value::Null,
            "request_target": Value::Null,
            "has_receipt": Value::Null,
        }),
    }
}

fn op_request_budget_constants() -> Value {
    json!({
        "per_request_secs": budget::PER_REQUEST_SECS,
        "max_requests_per_operation": budget::MAX_REQUESTS_PER_OPERATION,
        "local_work_secs": budget::LOCAL_WORK_SECS,
        "operation_secs": budget::OPERATION_SECS,
    })
}

fn op_app_fallback_load_path(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
    let path = req_str(meta, "path")?;
    let now_unix = opt_f64(meta, "now_epoch_secs")?.unwrap_or_else(current_unix_secs);
    let outcome = store::app_fallback_load(Path::new(path), now_unix);
    let info_json_b64 = match &outcome.info {
        Some(info) => {
            let bytes = serde_json::to_vec(info).map_err(|err| {
                ProtocolErr::invalid_arg(format!("encode LicenseInfo failed: {err}"))
            })?;
            Some(base64::encode(&bytes))
        }
        None => None,
    };
    Ok(json!({
        "has_info": outcome.info.is_some(),
        "info_json_b64": info_json_b64,
        "failure_description": outcome.failure_description,
    }))
}

fn op_enable_gate(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
    let agent_installed = req_bool(meta, "agent_installed")?;
    let license = match meta.get("license") {
        None => {
            return Err(ProtocolErr::invalid_arg(
                "meta.license must be an object or null",
            ))
        }
        Some(Value::Null) => None,
        Some(_) => Some(req_license_snapshot(meta, "license")?),
    };
    Ok(json!({ "blocks_enable": app_decisions::blocks_enable(license.as_ref(), agent_installed) }))
}

fn op_first_run_enable_gate(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
    let license = req_license_snapshot(meta, "license")?;
    let now_epoch_secs = req_f64(meta, "now_epoch_secs")?;
    Ok(json!({
        "blocks_enable": app_decisions::first_run_blocks_enable(&license, now_epoch_secs),
    }))
}

fn op_activation_feedback(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
    let raw = req_str(meta, "outcome")?;
    let outcome = ActivationOutcome::parse(raw)
        .ok_or_else(|| ProtocolErr::invalid_arg(format!("unknown activation outcome: {raw}")))?;
    let feedback = app_decisions::activation_feedback(outcome);
    Ok(json!({
        "succeeded": feedback.succeeded,
        "reload_license": feedback.reload_license,
    }))
}

fn op_license_attention(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
    let status = match meta.get("status") {
        None => {
            return Err(ProtocolErr::invalid_arg(
                "meta.status must be a string or null",
            ))
        }
        Some(Value::Null) => None,
        Some(_) => Some(req_status(meta, "status")?),
    };
    Ok(json!({ "needs_attention": app_decisions::needs_attention(status) }))
}

fn op_load_failure_resolution(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
    let action = app_decisions::load_failure_resolution(
        req_bool(meta, "has_refreshed")?,
        req_bool(meta, "has_last_authoritative")?,
        req_bool(meta, "can_use_file_fallback")?,
    );
    Ok(json!({ "action": action.as_str() }))
}

fn op_wake_lifecycle_action(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
    let decision = app_decisions::wake_lifecycle_action(
        req_bool(meta, "is_service_allowed")?,
        req_bool(meta, "is_enabled")?,
        req_bool(meta, "is_stopping_dns")?,
        req_bool(meta, "generations_current")?,
        req_bool(meta, "allows_lifecycle_actions")?,
    );
    Ok(json!({
        "should_apply": decision.should_apply,
        "action": decision.action.as_str(),
    }))
}

fn op_expiration_notification_plan(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
    let status = match meta.get("status") {
        None => {
            return Err(ProtocolErr::invalid_arg(
                "meta.status must be a string or null",
            ))
        }
        Some(Value::Null) => None,
        Some(_) => Some(req_status(meta, "status")?),
    };
    let expires_at = match meta.get("expires_at") {
        None => {
            return Err(ProtocolErr::invalid_arg(
                "meta.expires_at must be a number or null",
            ))
        }
        Some(Value::Null) => None,
        Some(_) => Some(req_f64(meta, "expires_at")?),
    };
    let now = req_f64(meta, "now")?;
    let plan = app_decisions::expiration_notification_plan(status, expires_at, now);
    let notifications: Vec<Value> = plan
        .notifications
        .into_iter()
        .map(|item| {
            json!({
                "id": item.id,
                "kind": item.kind,
                "threshold": item.threshold,
                "time_interval": item.time_interval,
            })
        })
        .collect();
    Ok(json!({
        "remove_ids": plan.remove_ids,
        "notifications": notifications,
    }))
}

// MARK: - Argument helpers

fn req_str<'a>(meta: &'a Map<String, Value>, key: &str) -> Result<&'a str, ProtocolErr> {
    meta.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| ProtocolErr::invalid_arg(format!("meta.{key} must be a string")))
}

fn opt_str<'a>(meta: &'a Map<String, Value>, key: &str) -> Result<Option<&'a str>, ProtocolErr> {
    match meta.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(ProtocolErr::invalid_arg(format!(
            "meta.{key} must be a string or null"
        ))),
    }
}

fn req_bool(meta: &Map<String, Value>, key: &str) -> Result<bool, ProtocolErr> {
    meta.get(key)
        .and_then(Value::as_bool)
        .ok_or_else(|| ProtocolErr::invalid_arg(format!("meta.{key} must be a boolean")))
}

fn opt_i64(meta: &Map<String, Value>, key: &str) -> Result<Option<i64>, ProtocolErr> {
    match meta.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(val) => val.as_i64().map(Some).ok_or_else(|| {
            ProtocolErr::invalid_arg(format!("meta.{key} must be an integer or null"))
        }),
    }
}

fn req_f64(meta: &Map<String, Value>, key: &str) -> Result<f64, ProtocolErr> {
    let val = meta
        .get(key)
        .and_then(Value::as_f64)
        .ok_or_else(|| ProtocolErr::invalid_arg(format!("meta.{key} must be a number")))?;
    if !val.is_finite() {
        return Err(ProtocolErr::invalid_arg(format!(
            "meta.{key} must be a finite number"
        )));
    }
    Ok(val)
}

fn opt_f64(meta: &Map<String, Value>, key: &str) -> Result<Option<f64>, ProtocolErr> {
    match meta.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(val) => {
            let num = val.as_f64().ok_or_else(|| {
                ProtocolErr::invalid_arg(format!("meta.{key} must be a number or null"))
            })?;
            if !num.is_finite() {
                return Err(ProtocolErr::invalid_arg(format!(
                    "meta.{key} must be a finite number"
                )));
            }
            Ok(Some(num))
        }
    }
}

fn req_status(meta: &Map<String, Value>, key: &str) -> Result<LicenseStatus, ProtocolErr> {
    let raw = req_str(meta, key)?;
    LicenseStatus::parse(raw)
        .ok_or_else(|| ProtocolErr::invalid_arg(format!("unknown license status: {raw}")))
}

fn req_license_snapshot(
    meta: &Map<String, Value>,
    key: &str,
) -> Result<LicenseSnapshot, ProtocolErr> {
    let obj = meta
        .get(key)
        .and_then(Value::as_object)
        .ok_or_else(|| ProtocolErr::invalid_arg(format!("meta.{key} must be an object")))?;
    Ok(LicenseSnapshot {
        status: req_status(obj, "status")?,
        is_service_allowed: req_bool(obj, "is_service_allowed")?,
        expires_at: opt_f64(obj, "expires_at_epoch_secs")?,
    })
}

fn req_bytes_or_b64(
    meta: &Map<String, Value>,
    text_key: &str,
    b64_key: &str,
) -> Result<Vec<u8>, ProtocolErr> {
    if let Some(val) = meta.get(b64_key) {
        if !val.is_null() {
            let encoded = val.as_str().ok_or_else(|| {
                ProtocolErr::invalid_arg(format!("meta.{b64_key} must be a string"))
            })?;
            return base64::decode(encoded).ok_or_else(|| {
                ProtocolErr::invalid_arg(format!("meta.{b64_key} is not valid base64"))
            });
        }
    }
    let text = req_str(meta, text_key)?;
    Ok(text.as_bytes().to_vec())
}

fn current_unix_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn value_depth(value: &Value) -> usize {
    let mut deepest = 0usize;
    let mut stack = vec![(value, 0usize)];
    while let Some((node, depth)) = stack.pop() {
        match node {
            Value::Array(items) => {
                deepest = deepest.max(depth + 1);
                for item in items {
                    stack.push((item, depth + 1));
                }
            }
            Value::Object(map) => {
                deepest = deepest.max(depth + 1);
                for val in map.values() {
                    stack.push((val, depth + 1));
                }
            }
            _ => {}
        }
    }
    deepest
}
