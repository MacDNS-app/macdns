// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! JSON ABI dispatcher for `macdns-captive`.
//!
//! `macdns-resolver` owns the C FFI symbols (`dns_captive_eval_json` and
//! `dns_captive_free_json`) and delegates raw bytes here.

use crate::decision::CaptivePortalCompatibilityMode;
use serde_json::{json, Map, Value};

#[cfg(test)]
mod fixture_tests;
#[cfg(test)]
mod test_ops;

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
        #[cfg(test)]
        "connectivity_decide" => test_ops::op_connectivity_decide(obj),
        #[cfg(test)]
        "connectivity_needs_network_dns_probe" => {
            test_ops::op_connectivity_needs_network_dns_probe(obj)
        }
        #[cfg(test)]
        "connectivity_tracker_step" => test_ops::op_connectivity_tracker_step(obj),
        #[cfg(test)]
        "polling_confirm_captive_step" => test_ops::op_polling_confirm_captive_step(obj),
        #[cfg(test)]
        "polling_record_attempt_step" => test_ops::op_polling_record_attempt_step(obj),
        "compatibility_mode_from_flags" => op_compatibility_mode_from_flags(obj),
        #[cfg(test)]
        "approval_grant" => test_ops::op_approval_grant(obj),
        #[cfg(test)]
        "approval_authorizes" => test_ops::op_approval_authorizes(obj),
        #[cfg(test)]
        "decision_policy_mode" => test_ops::op_decision_policy_mode(obj),
        #[cfg(test)]
        "decision_policy_continuation" => test_ops::op_decision_policy_continuation(obj),
        #[cfg(test)]
        "approval_activation_applies_immediately" => {
            test_ops::op_approval_activation_applies_immediately(obj)
        }
        #[cfg(test)]
        "approval_activation_needs_constrained_forwarding" => {
            test_ops::op_approval_activation_needs_constrained_forwarding(obj)
        }
        #[cfg(test)]
        "compatibility_transition_action" => test_ops::op_compatibility_transition_action(obj),
        #[cfg(test)]
        "forwarding_next_intent" => test_ops::op_forwarding_next_intent(obj),
        #[cfg(test)]
        "forwarding_next_approval_restoration_intent" => {
            test_ops::op_forwarding_next_approval_restoration_intent(obj)
        }
        #[cfg(test)]
        "forwarding_is_current_intent" => test_ops::op_forwarding_is_current_intent(obj),
        #[cfg(test)]
        "forwarding_may_publish" => test_ops::op_forwarding_may_publish(obj),
        #[cfg(test)]
        "forwarding_generation_after_fail_safe" => {
            test_ops::op_forwarding_generation_after_fail_safe(obj)
        }
        #[cfg(test)]
        "forwarding_fail_safe_authorization" => {
            test_ops::op_forwarding_fail_safe_authorization(obj)
        }
        #[cfg(test)]
        "forwarding_orchestrate_restart_step" => {
            test_ops::op_forwarding_orchestrate_restart_step(obj)
        }
        #[cfg(test)]
        "forwarding_orchestrate_finish_captive_resolution" => {
            test_ops::op_forwarding_orchestrate_finish_captive_resolution(obj)
        }
        #[cfg(test)]
        "forwarding_orchestrate_fail_safe_bypass_step" => {
            test_ops::op_forwarding_orchestrate_fail_safe_bypass_step(obj)
        }
        #[cfg(test)]
        "forwarding_orchestrate_enter_fail_safe_step" => {
            test_ops::op_forwarding_orchestrate_enter_fail_safe_step(obj)
        }
        #[cfg(test)]
        "forwarding_orchestrate_direct_doh_recovery_step" => {
            test_ops::op_forwarding_orchestrate_direct_doh_recovery_step(obj)
        }
        #[cfg(test)]
        "forwarding_orchestrate_disable_and_publish_step" => {
            test_ops::op_forwarding_orchestrate_disable_and_publish_step(obj)
        }
        #[cfg(test)]
        "http_probe_classify" => test_ops::op_http_probe_classify(obj),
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

fn req_bool(meta: &Map<String, Value>, key: &str) -> Result<bool, ProtocolError> {
    req_value(meta, key)?
        .as_bool()
        .ok_or_else(|| ProtocolError::invalid_argument(format!("meta.{key} must be a boolean")))
}

fn op_compatibility_mode_from_flags(meta: &Map<String, Value>) -> Result<Value, ProtocolError> {
    check_allowed_keys(meta, &["op", "full_bypass_active", "forwarding"])?;
    let full_bypass_active = req_bool(meta, "full_bypass_active")?;
    let forwarding = req_bool(meta, "forwarding")?;

    let mode = CaptivePortalCompatibilityMode::from_flags(full_bypass_active, forwarding);
    Ok(json!({ "mode": mode.as_str() }))
}
