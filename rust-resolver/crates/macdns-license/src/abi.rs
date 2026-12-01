// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! JSON C-ABI dispatcher for `macdns-license`.
//!
//! `macdns-resolver/src/license_ffi.rs` exports the C ABI symbols and
//! forwards raw bytes to [`eval_json_bytes`]. Every operational outcome
//! (verification failure, policy denial, clock distrust, store failure) is
//! returned inside `{"ok": true, "data": {...}}`. Only malformed ABI calls
//! produce `{"ok": false, "error": {"code": "...", "message": "..."}}`.

use crate::budget;
use crate::clock::{self, ClockReading, LicenseClockDistrust};
use crate::fail_closed::{self, LicenseOfflineProof};
use crate::fingerprint::{self, HardwareIdentityReading, MachineIdentityResolution, Serial};
use crate::models::{
    unix_to_apple_ref, KeygenApiError, LicenseAdmissionJournalEntry, LicenseFailClosedReason,
    LicenseFailClosedState, LicenseState, LicenseStatus, LicenseTrustedTimeMark,
    LicenseValidationReceipt,
};
use crate::retry::LicenseRetryPolicy;
use crate::store::{
    self, LicenseStateFileStore, LicenseStateLoadResult, SidecarLoadResult,
    TrustedTimeMarkLoadResult,
};
use crate::verdict::{self, KeyValidationVerdict, TrialLookupVerdict};
use crate::verifier::{LicenseResponseVerifier, ResponseVerificationInput};
use macdns_config::base64;
use macdns_config::json_codec::{self, ParseError};
use serde_json::{json, Map, Value};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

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
        "fingerprint_compute" => op_fingerprint_compute(obj),
        "fingerprint_resolve_sequence" => op_fingerprint_resolve_sequence(obj),
        "verify_response" => op_verify_response(obj),
        "verify_stored_receipt" => op_verify_stored_receipt(obj),
        "fail_closed_is_runnable_status" => op_fail_closed_is_runnable_status(obj),
        "fail_closed_effective_deadline" => op_fail_closed_effective_deadline(obj),
        "fail_closed_grace_hours_remaining" => op_fail_closed_grace_hours_remaining(obj),
        "fail_closed_allows_service" => op_fail_closed_allows_service(obj),
        "validation_schedule_next_interval" => op_validation_schedule_next_interval(obj),
        "block_reason_message" => op_block_reason_message(obj),
        "keygen_api_error_parse" => op_keygen_api_error_parse(obj),
        "keygen_api_error_list" => op_keygen_api_error_list(obj),
        "retry_policy_delay" => op_retry_policy_delay(obj),
        "request_budget_constants" => Ok(op_request_budget_constants()),
        "store_json_roundtrip" => op_store_json_roundtrip(obj),
        "info_file_fallback" => op_info_file_fallback(obj),
        "store_load_license" => op_store_load_license(obj),
        "store_save_license" => op_store_save_license(obj),
        "store_load_fail_closed" => op_store_load_fail_closed(obj),
        "store_save_fail_closed" => op_store_save_fail_closed(obj),
        "store_clear_fail_closed" => op_store_clear_fail_closed(obj),
        "store_load_admission_journal" => op_store_load_admission_journal(obj),
        "store_save_admission_journal" => op_store_save_admission_journal(obj),
        "store_clear_admission_journal" => op_store_clear_admission_journal(obj),
        "store_load_trusted_time_mark" => op_store_load_trusted_time_mark(obj),
        "store_save_trusted_time_mark" => op_store_save_trusted_time_mark(obj),
        "app_fallback_load_path" => op_app_fallback_load_path(obj),
        "trusted_clock_evaluate" => op_trusted_clock_evaluate(obj),
        "parse_key_validation_verdict" => op_parse_key_validation_verdict(obj),
        "parse_trial_lookup_verdict" => op_parse_trial_lookup_verdict(obj),
        "offline_proof" => op_offline_proof(obj),
        "offline_proof_from_body" => op_offline_proof_from_body(obj),
        _ => Err(ProtocolErr::new("unknown_op", "meta.op names no operation")),
    }
}

// MARK: - Ops

fn op_fingerprint_compute(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
    let platform_uuid = req_str(meta, "platform_uuid")?;
    let serial = opt_str(meta, "serial")?;
    let model_identifier = req_str(meta, "model_identifier")?;

    let reading = HardwareIdentityReading {
        platform_uuid: platform_uuid.to_string(),
        serial: match serial {
            Some(s) => Serial::Present(s.to_string()),
            None => Serial::Absent,
        },
        model_identifier: model_identifier.to_string(),
    };
    let fp = fingerprint::fingerprint(&reading);
    Ok(json!({ "fingerprint": fp }))
}

fn op_fingerprint_resolve_sequence(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
    let samples_val = meta
        .get("samples")
        .and_then(Value::as_array)
        .ok_or_else(|| ProtocolErr::invalid_arg("samples must be an array"))?;

    let mut parsed_samples = Vec::with_capacity(samples_val.len());
    for item in samples_val {
        let obj = item
            .as_object()
            .ok_or_else(|| ProtocolErr::invalid_arg("each sample must be an object"))?;
        let readable = req_bool(obj, "readable")?;
        if !readable {
            parsed_samples.push(None);
        } else {
            let platform_uuid = req_str(obj, "platform_uuid")?;
            let serial = opt_str(obj, "serial")?;
            let model_identifier = req_str(obj, "model_identifier")?;
            parsed_samples.push(Some(HardwareIdentityReading {
                platform_uuid: platform_uuid.to_string(),
                serial: match serial {
                    Some(s) => Serial::Present(s.to_string()),
                    None => Serial::Absent,
                },
                model_identifier: model_identifier.to_string(),
            }));
        }
    }

    let mut read_count: usize = 0;
    let mut sleep_count: usize = 0;
    let resolution = fingerprint::resolve(
        || {
            let idx = read_count;
            read_count += 1;
            parsed_samples.get(idx).cloned().flatten()
        },
        |_| {
            sleep_count += 1;
        },
    );

    let (status, fp) = match resolution {
        MachineIdentityResolution::Fingerprint(fp) => ("fingerprint", Some(fp)),
        MachineIdentityResolution::Unreadable => ("unreadable", None),
        MachineIdentityResolution::Unstable => ("unstable", None),
    };
    Ok(json!({
        "status": status,
        "fingerprint": fp,
        "read_count": read_count,
        "sleep_count": sleep_count,
    }))
}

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

fn op_verify_stored_receipt(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
    let account_id = req_str(meta, "account_id")?;
    let public_key_hex = req_str(meta, "public_key_hex")?;
    let expected_host = req_str(meta, "expected_host")?;
    let method = req_str(meta, "method")?;
    let url = req_str(meta, "url")?;
    let receipt_body = req_bytes_or_b64(meta, "receipt_body", "receipt_body_b64")?;
    let receipt_date = req_str(meta, "receipt_date")?;
    let receipt_signature = req_str(meta, "receipt_signature")?;

    let verifier = LicenseResponseVerifier::new(
        account_id,
        public_key_hex,
        expected_host,
        crate::verifier::DEFAULT_FRESHNESS_TOLERANCE_SECS,
    );
    let receipt = LicenseValidationReceipt {
        body: receipt_body,
        date: receipt_date.to_string(),
        signature: receipt_signature.to_string(),
    };
    let result = verifier.verify_stored_receipt(&receipt, method, url);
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

fn op_fail_closed_is_runnable_status(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
    let status = req_status(meta, "status")?;
    Ok(json!({ "runnable": fail_closed::is_runnable_status(status) }))
}

fn op_fail_closed_effective_deadline(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
    let (state, proof) = parse_deadline_inputs(meta)?;
    let deadline = fail_closed::effective_deadline(&state, proof.as_ref());
    Ok(json!({
        "deadline_epoch_secs": deadline,
        "grace_period_secs": fail_closed::GRACE_PERIOD_SECS,
    }))
}

fn op_fail_closed_grace_hours_remaining(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
    let (state, proof) = parse_deadline_inputs(meta)?;
    let now_epoch_secs = req_f64(meta, "now_epoch_secs")?;
    let hours = fail_closed::grace_hours_remaining(&state, proof.as_ref(), now_epoch_secs);
    Ok(json!({ "hours": hours }))
}

fn parse_deadline_inputs(
    meta: &Map<String, Value>,
) -> Result<(LicenseState, Option<LicenseOfflineProof>), ProtocolErr> {
    let status = req_status(meta, "status")?;
    let machine_reactivation_pending = opt_bool(meta, "machine_reactivation_pending")?;
    let state_expires_at = opt_f64(meta, "state_expires_at_epoch_secs")?;
    let proof_validated_at = opt_f64(meta, "proof_validated_at_epoch_secs")?;
    let proof_expires_at = opt_f64(meta, "proof_expires_at_epoch_secs")?;

    let state = LicenseState {
        status,
        expires_at: state_expires_at,
        machine_reactivation_pending,
        ..LicenseState::default()
    };
    let proof = proof_validated_at.map(|validated_at| LicenseOfflineProof {
        validated_at,
        expires_at: proof_expires_at,
    });
    Ok((state, proof))
}

fn op_fail_closed_allows_service(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
    let status = req_status(meta, "status")?;
    let machine_reactivation_pending = opt_bool(meta, "machine_reactivation_pending")?;
    let expires_at = opt_f64(meta, "expires_at_epoch_secs")?;
    let now_epoch_secs = req_f64(meta, "now_epoch_secs")?;

    let state = LicenseState {
        status,
        expires_at,
        machine_reactivation_pending,
        ..LicenseState::default()
    };
    Ok(json!({ "allowed": fail_closed::allows_service(&state, now_epoch_secs) }))
}

fn op_validation_schedule_next_interval(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
    let now_epoch_secs = req_f64(meta, "now_epoch_secs")?;
    let deadline_epoch_secs = opt_f64(meta, "deadline_epoch_secs")?;
    let max_interval_secs = req_f64(meta, "max_interval_secs")?;
    let interval_secs = fail_closed::validation_schedule_next_interval(
        now_epoch_secs,
        deadline_epoch_secs,
        max_interval_secs,
    );
    Ok(json!({ "interval_secs": interval_secs }))
}

fn op_block_reason_message(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
    let latch = match opt_str(meta, "latch")? {
        None => None,
        Some(raw) => Some(
            LicenseFailClosedReason::parse(raw)
                .ok_or_else(|| ProtocolErr::invalid_arg(format!("unknown latch reason: {raw}")))?,
        ),
    };
    let clock_trusted = req_bool(meta, "clock_trusted")?;
    let license_file_exists = req_bool(meta, "license_file_exists")?;
    let operation_interrupted = req_bool(meta, "operation_interrupted")?;
    let machine_identity_unavailable = req_bool(meta, "machine_identity_unavailable")?;
    let check_unanswered = req_bool(meta, "check_unanswered")?;

    let message = fail_closed::block_reason_message(
        latch,
        clock_trusted,
        license_file_exists,
        operation_interrupted,
        machine_identity_unavailable,
        check_unanswered,
    );
    Ok(json!({ "message": message }))
}

fn op_keygen_api_error_parse(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
    let body = req_bytes_or_b64(meta, "body", "body_b64")?;
    let query_code = opt_str(meta, "query_code")?;
    let query_pointer = opt_str(meta, "query_pointer")?;

    let errors = KeygenApiError::errors_in(&body);
    let first = errors.first();
    let contains = match (query_code, query_pointer) {
        (Some(code), Some(pointer)) => Some(KeygenApiError::contains_code_pointer(
            &errors, code, pointer,
        )),
        _ => None,
    };

    Ok(json!({
        "count": errors.len(),
        "first_code": first.and_then(|e| e.code.as_deref()),
        "first_pointer": first.and_then(|e| e.pointer.as_deref()),
        "first_detail": first.and_then(|e| e.detail.as_deref()),
        "first_trailing_limit": first.and_then(KeygenApiError::trailing_limit),
        "contains_code_pointer": contains,
    }))
}

fn op_keygen_api_error_list(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
    let body = req_bytes_or_b64(meta, "body", "body_b64")?;
    let errors: Vec<Value> = KeygenApiError::errors_in(&body)
        .into_iter()
        .map(|err| {
            let limit = err.trailing_limit();
            json!({
                "code": err.code,
                "detail": err.detail,
                "pointer": err.pointer,
                "trailing_limit": limit,
            })
        })
        .collect();
    Ok(json!({ "errors": errors }))
}

fn op_retry_policy_delay(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
    let policy = LicenseRetryPolicy {
        base_delay_secs: req_f64(meta, "base_delay_secs")?,
        multiplier: req_f64(meta, "multiplier")?,
        max_delay_secs: req_f64(meta, "max_delay_secs")?,
        max_attempts: None,
    };
    let attempt = req_i64(meta, "attempt")?;
    Ok(json!({ "delay_secs": policy.delay_for_attempt(attempt) }))
}

fn op_request_budget_constants() -> Value {
    json!({
        "per_request_secs": budget::PER_REQUEST_SECS,
        "max_requests_per_operation": budget::MAX_REQUESTS_PER_OPERATION,
        "local_work_secs": budget::LOCAL_WORK_SECS,
        "operation_secs": budget::OPERATION_SECS,
    })
}

fn op_store_json_roundtrip(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
    let model = req_str(meta, "model")?;
    let json_text = req_str(meta, "json_text")?;

    match model {
        "license_state" => {
            let decoded: LicenseState = serde_json::from_str(json_text)
                .map_err(|err| ProtocolErr::invalid_arg(format!("invalid LicenseState: {err}")))?;
            let encoded = serde_json::to_vec(&decoded)
                .map_err(|err| ProtocolErr::invalid_arg(format!("encode failed: {err}")))?;
            let state: LicenseState = serde_json::from_slice(&encoded)
                .map_err(|err| ProtocolErr::invalid_arg(format!("re-decode failed: {err}")))?;
            Ok(json!({
                "status": state.status.as_str(),
                "license_key": state.license_key,
                "license_id": state.license_id,
                "machine_id": state.machine_id,
                "expires_at_ref_secs": state.expires_at.map(unix_to_apple_ref),
                "last_validated_at_ref_secs": state.last_validated_at.map(unix_to_apple_ref),
                "deactivation_pending": state.deactivation_pending,
                "machine_reactivation_pending": state.machine_reactivation_pending,
                "receipt_body_b64": state.validation_receipt.as_ref().map(|r| base64::encode(&r.body)),
                "receipt_date": state.validation_receipt.as_ref().map(|r| r.date.as_str()),
                "receipt_signature": state.validation_receipt.as_ref().map(|r| r.signature.as_str()),
            }))
        }
        "fail_closed_state" => {
            let decoded: LicenseFailClosedState =
                serde_json::from_str(json_text).map_err(|err| {
                    ProtocolErr::invalid_arg(format!("invalid LicenseFailClosedState: {err}"))
                })?;
            let encoded = serde_json::to_vec(&decoded)
                .map_err(|err| ProtocolErr::invalid_arg(format!("encode failed: {err}")))?;
            let state: LicenseFailClosedState = serde_json::from_slice(&encoded)
                .map_err(|err| ProtocolErr::invalid_arg(format!("re-decode failed: {err}")))?;
            Ok(json!({
                "reason": state.reason.as_str(),
                "engaged_at_ref_secs": state.engaged_at.map(unix_to_apple_ref),
            }))
        }
        "admission_journal_entry" => {
            let decoded: LicenseAdmissionJournalEntry =
                serde_json::from_str(json_text).map_err(|err| {
                    ProtocolErr::invalid_arg(format!("invalid LicenseAdmissionJournalEntry: {err}"))
                })?;
            let encoded = serde_json::to_vec(&decoded)
                .map_err(|err| ProtocolErr::invalid_arg(format!("encode failed: {err}")))?;
            let entry: LicenseAdmissionJournalEntry = serde_json::from_slice(&encoded)
                .map_err(|err| ProtocolErr::invalid_arg(format!("re-decode failed: {err}")))?;
            Ok(json!({
                "armed_at_ref_secs": unix_to_apple_ref(entry.armed_at),
            }))
        }
        "trusted_time_mark" => {
            let decoded: LicenseTrustedTimeMark =
                serde_json::from_str(json_text).map_err(|err| {
                    ProtocolErr::invalid_arg(format!("invalid LicenseTrustedTimeMark: {err}"))
                })?;
            let encoded = serde_json::to_vec(&decoded)
                .map_err(|err| ProtocolErr::invalid_arg(format!("encode failed: {err}")))?;
            let mark: LicenseTrustedTimeMark = serde_json::from_slice(&encoded)
                .map_err(|err| ProtocolErr::invalid_arg(format!("re-decode failed: {err}")))?;
            Ok(json!({
                "server_time_ref_secs": unix_to_apple_ref(mark.server_time),
            }))
        }
        _ => Err(ProtocolErr::invalid_arg(format!("unknown model: {model}"))),
    }
}

fn op_info_file_fallback(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
    let support_dir_exists = req_bool(meta, "support_dir_exists")?;
    let license_json = opt_str(meta, "license_json")?;
    let fail_closed_json = opt_str(meta, "fail_closed_json")?;
    let admission_journal_json = opt_str(meta, "admission_journal_json")?;
    let now_unix = opt_f64(meta, "now_epoch_secs")?.unwrap_or_else(current_unix_secs);

    if !support_dir_exists {
        return Ok(json!({
            "has_info": false,
            "status": Value::Null,
            "is_service_allowed": Value::Null,
            "failure_description": Value::Null,
            "failure_description_present": false,
        }));
    }

    let license = match license_json {
        None => LicenseStateLoadResult::Missing,
        Some(text) => match serde_json::from_str::<LicenseState>(text) {
            Ok(state) => LicenseStateLoadResult::Loaded(state),
            Err(err) => LicenseStateLoadResult::Invalid(err.to_string()),
        },
    };
    let fail_closed = match fail_closed_json {
        None => SidecarLoadResult::Missing,
        Some(text) => match serde_json::from_str::<LicenseFailClosedState>(text) {
            Ok(_) => SidecarLoadResult::Present,
            Err(err) => SidecarLoadResult::Invalid(err.to_string()),
        },
    };
    let admission_journal = match admission_journal_json {
        None => SidecarLoadResult::Missing,
        Some(text) => match serde_json::from_str::<LicenseAdmissionJournalEntry>(text) {
            Ok(_) => SidecarLoadResult::Present,
            Err(err) => SidecarLoadResult::Invalid(err.to_string()),
        },
    };

    let outcome = store::resolve_app_fallback(license, fail_closed, admission_journal, now_unix);
    Ok(json!({
        "has_info": outcome.info.is_some(),
        "status": outcome.info.as_ref().map(|i| i.status.as_str()),
        "is_service_allowed": outcome.info.as_ref().map(|i| i.is_service_allowed),
        "failure_description": outcome.failure_description,
        "failure_description_present": outcome.failure_description.is_some(),
    }))
}

fn format_raw_load_result(result: crate::store::RawValidatedLoadResult) -> Value {
    match result {
        crate::store::RawValidatedLoadResult::Missing => json!({
            "outcome": "missing",
            "json_b64": Value::Null,
            "reason": Value::Null,
        }),
        crate::store::RawValidatedLoadResult::Loaded(bytes) => json!({
            "outcome": "loaded",
            "json_b64": base64::encode(&bytes),
            "reason": Value::Null,
        }),
        crate::store::RawValidatedLoadResult::Invalid(reason) => json!({
            "outcome": "invalid",
            "json_b64": Value::Null,
            "reason": reason,
        }),
        crate::store::RawValidatedLoadResult::IoFailure(reason) => json!({
            "outcome": "io_failure",
            "json_b64": Value::Null,
            "reason": reason,
        }),
    }
}

fn op_store_load_license(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
    let store = LicenseStateFileStore::new(req_str(meta, "path")?);
    Ok(format_raw_load_result(
        store.load_validated_bytes::<LicenseState>(store.path(), "License path"),
    ))
}

fn op_store_save_license(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
    let store = LicenseStateFileStore::new(req_str(meta, "path")?);
    let bytes = req_b64(meta, "json_b64")?;
    let saved = store.save_validated_bytes::<LicenseState>(store.path(), &bytes, "license state");
    Ok(json!({ "saved": saved }))
}

fn op_store_load_fail_closed(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
    let store = LicenseStateFileStore::new(req_str(meta, "path")?);
    let target = store.fail_closed_path();
    Ok(format_raw_load_result(
        store.load_validated_bytes::<LicenseFailClosedState>(&target, "License fail-closed path"),
    ))
}

fn op_store_save_fail_closed(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
    let store = LicenseStateFileStore::new(req_str(meta, "path")?);
    let bytes = req_b64(meta, "json_b64")?;
    let target = store.fail_closed_path();
    let saved = store.save_validated_bytes::<LicenseFailClosedState>(
        &target,
        &bytes,
        "license fail-closed state",
    );
    Ok(json!({ "saved": saved }))
}

fn op_store_clear_fail_closed(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
    let store = LicenseStateFileStore::new(req_str(meta, "path")?);
    Ok(json!({ "cleared": store.clear_fail_closed_state() }))
}

fn op_store_load_admission_journal(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
    let store = LicenseStateFileStore::new(req_str(meta, "path")?);
    let target = store.admission_journal_path();
    Ok(format_raw_load_result(
        store.load_validated_bytes::<LicenseAdmissionJournalEntry>(
            &target,
            "License admission journal path",
        ),
    ))
}

fn op_store_save_admission_journal(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
    let store = LicenseStateFileStore::new(req_str(meta, "path")?);
    let bytes = req_b64(meta, "json_b64")?;
    let target = store.admission_journal_path();
    let saved = store.save_validated_bytes::<LicenseAdmissionJournalEntry>(
        &target,
        &bytes,
        "license admission journal",
    );
    Ok(json!({ "saved": saved }))
}

fn op_store_clear_admission_journal(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
    let store = LicenseStateFileStore::new(req_str(meta, "path")?);
    Ok(json!({ "cleared": store.clear_admission_journal() }))
}

fn op_store_load_trusted_time_mark(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
    let store = LicenseStateFileStore::new(req_str(meta, "path")?);
    let data = match store.load_trusted_time_mark() {
        TrustedTimeMarkLoadResult::Missing => json!({
            "outcome": "missing",
            "mark_epoch_secs": Value::Null,
            "last_validated_epoch_secs": Value::Null,
            "reason": Value::Null,
        }),
        TrustedTimeMarkLoadResult::MissingWithPersistedLicense { last_validated_at } => json!({
            "outcome": "missing_with_persisted_license",
            "mark_epoch_secs": Value::Null,
            "last_validated_epoch_secs": last_validated_at,
            "reason": Value::Null,
        }),
        TrustedTimeMarkLoadResult::Loaded(mark) => json!({
            "outcome": "loaded",
            "mark_epoch_secs": mark.server_time,
            "last_validated_epoch_secs": Value::Null,
            "reason": Value::Null,
        }),
        TrustedTimeMarkLoadResult::Invalid(reason) => json!({
            "outcome": "invalid",
            "mark_epoch_secs": Value::Null,
            "last_validated_epoch_secs": Value::Null,
            "reason": reason,
        }),
        TrustedTimeMarkLoadResult::IoFailure(reason) => json!({
            "outcome": "io_failure",
            "mark_epoch_secs": Value::Null,
            "last_validated_epoch_secs": Value::Null,
            "reason": reason,
        }),
        TrustedTimeMarkLoadResult::LockFailure(reason) => json!({
            "outcome": "lock_failure",
            "mark_epoch_secs": Value::Null,
            "last_validated_epoch_secs": Value::Null,
            "reason": reason,
        }),
    };
    Ok(data)
}

fn op_store_save_trusted_time_mark(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
    let store = LicenseStateFileStore::new(req_str(meta, "path")?);
    let server_time = req_f64(meta, "server_time_epoch_secs")?;
    let saved = store.save_trusted_time_mark(&LicenseTrustedTimeMark { server_time });
    Ok(json!({ "saved": saved }))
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

fn op_trusted_clock_evaluate(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
    let anchor_server = opt_f64(meta, "anchor_server_epoch_secs")?;
    let anchor_uptime = opt_f64(meta, "anchor_uptime_secs")?;
    let high_water_mark = opt_f64(meta, "high_water_mark_epoch_secs")?;
    let distrust = match opt_str(meta, "distrust")? {
        None => None,
        Some(raw) => Some(
            LicenseClockDistrust::parse(raw)
                .ok_or_else(|| ProtocolErr::invalid_arg(format!("unknown distrust: {raw}")))?,
        ),
    };
    let wall = req_f64(meta, "wall_epoch_secs")?;
    let uptime = req_f64(meta, "uptime_secs")?;
    let tolerance = req_f64(meta, "tolerance_secs")?;

    let reading = clock::evaluate(
        anchor_server,
        anchor_uptime,
        high_water_mark,
        distrust,
        wall,
        uptime,
        tolerance,
    );
    match reading {
        ClockReading::Trusted(date) => Ok(json!({
            "trusted": true,
            "date_epoch_secs": date,
            "distrust": Value::Null,
        })),
        ClockReading::Untrusted(reason) => Ok(json!({
            "trusted": false,
            "date_epoch_secs": Value::Null,
            "distrust": reason.as_str(),
        })),
    }
}

fn op_parse_key_validation_verdict(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
    let status_code = req_i64(meta, "status_code")?;
    let body = req_b64(meta, "body_b64")?;
    let is_trial = req_bool(meta, "is_trial")?;
    let expected_key = opt_str(meta, "expected_key")?;
    let trial_policy_id = req_str(meta, "trial_policy_id")?;
    let now_unix = opt_f64(meta, "now_epoch_secs")?.unwrap_or_else(current_unix_secs);

    let verdict = verdict::parse_key_validation_verdict_with_policy(
        &body,
        status_code,
        now_unix,
        is_trial,
        expected_key,
        trial_policy_id,
    );
    Ok(match verdict {
        KeyValidationVerdict::Valid {
            license_id,
            expires_at,
        } => json!({
            "kind": "valid",
            "license_id": license_id,
            "expires_at_epoch_secs": expires_at,
            "reason": Value::Null,
        }),
        KeyValidationVerdict::MachineActivationRequired {
            license_id,
            expires_at,
        } => json!({
            "kind": "needs_machine_activation",
            "license_id": license_id,
            "expires_at_epoch_secs": expires_at,
            "reason": Value::Null,
        }),
        KeyValidationVerdict::Expired => json!({
            "kind": "expired",
            "license_id": Value::Null,
            "expires_at_epoch_secs": Value::Null,
            "reason": Value::Null,
        }),
        KeyValidationVerdict::Suspended => json!({
            "kind": "suspended",
            "license_id": Value::Null,
            "expires_at_epoch_secs": Value::Null,
            "reason": Value::Null,
        }),
        KeyValidationVerdict::Invalid => json!({
            "kind": "invalid",
            "license_id": Value::Null,
            "expires_at_epoch_secs": Value::Null,
            "reason": Value::Null,
        }),
        KeyValidationVerdict::ProtocolFailure(reason) => json!({
            "kind": "unusable",
            "license_id": Value::Null,
            "expires_at_epoch_secs": Value::Null,
            "reason": reason,
        }),
    })
}

fn op_parse_trial_lookup_verdict(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
    let status_code = req_i64(meta, "status_code")?;
    let body = req_b64(meta, "body_b64")?;
    let expected_key = req_str(meta, "expected_key")?;
    let trial_policy_id = req_str(meta, "trial_policy_id")?;
    let now_unix = opt_f64(meta, "now_epoch_secs")?.unwrap_or_else(current_unix_secs);

    let verdict = verdict::parse_trial_lookup_verdict(
        &body,
        status_code,
        now_unix,
        expected_key,
        trial_policy_id,
    );
    Ok(match verdict {
        TrialLookupVerdict::Active {
            license_id,
            expires_at,
        } => json!({
            "kind": "active",
            "license_id": license_id,
            "expires_at_epoch_secs": expires_at,
            "reason": Value::Null,
        }),
        TrialLookupVerdict::Expired { license_id } => json!({
            "kind": "expired",
            "license_id": license_id,
            "expires_at_epoch_secs": Value::Null,
            "reason": Value::Null,
        }),
        TrialLookupVerdict::Revoked { license_id } => json!({
            "kind": "revoked",
            "license_id": license_id,
            "expires_at_epoch_secs": Value::Null,
            "reason": Value::Null,
        }),
        TrialLookupVerdict::NotFound => json!({
            "kind": "not_found",
            "license_id": Value::Null,
            "expires_at_epoch_secs": Value::Null,
            "reason": Value::Null,
        }),
        TrialLookupVerdict::ProtocolFailure(reason) => json!({
            "kind": "unusable",
            "license_id": Value::Null,
            "expires_at_epoch_secs": Value::Null,
            "reason": reason,
        }),
    })
}

fn op_offline_proof(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
    let receipt_body = req_b64(meta, "receipt_body_b64")?;
    let receipt_date = req_str(meta, "receipt_date")?;
    let receipt_signature = req_str(meta, "receipt_signature")?;
    let account_id = req_str(meta, "account_id")?;
    let public_key_hex = req_str(meta, "public_key_hex")?;
    let expected_host = req_str(meta, "expected_host")?;
    let expected_fingerprint = req_str(meta, "expected_fingerprint")?;
    let is_trial = req_bool(meta, "is_trial")?;
    let expected_key = opt_str(meta, "expected_key")?;
    let trial_policy_id = req_str(meta, "trial_policy_id")?;
    let product_id = req_str(meta, "product_id")?;
    let validate_key_url = req_str(meta, "validate_key_url")?;

    if !is_trial && expected_key.is_none() {
        return Ok(json!({
            "valid": false,
            "validated_at_epoch_secs": Value::Null,
            "expires_at_epoch_secs": Value::Null,
        }));
    }

    let verifier = LicenseResponseVerifier::new(
        account_id,
        public_key_hex,
        expected_host,
        crate::verifier::DEFAULT_FRESHNESS_TOLERANCE_SECS,
    );
    let receipt = LicenseValidationReceipt {
        body: receipt_body,
        date: receipt_date.to_string(),
        signature: receipt_signature.to_string(),
    };
    let license_key = if is_trial { None } else { expected_key };

    match verdict::verify_and_extract_offline_proof(
        &verifier,
        &receipt,
        validate_key_url,
        license_key,
        expected_fingerprint,
        trial_policy_id,
        product_id,
    ) {
        Ok((_, Some(proof))) => Ok(json!({
            "valid": true,
            "validated_at_epoch_secs": proof.validated_at,
            "expires_at_epoch_secs": proof.expires_at,
        })),
        _ => Ok(json!({
            "valid": false,
            "validated_at_epoch_secs": Value::Null,
            "expires_at_epoch_secs": Value::Null,
        })),
    }
}

fn op_offline_proof_from_body(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
    let body = req_b64(meta, "body_b64")?;
    let validated_at = req_f64(meta, "validated_at_epoch_secs")?;
    let license_key = opt_str(meta, "license_key")?;
    let fingerprint = req_str(meta, "fingerprint")?;
    let trial_policy_id = req_str(meta, "trial_policy_id")?;
    let product_id = req_str(meta, "product_id")?;

    match verdict::offline_proof_from_body(
        &body,
        validated_at,
        license_key,
        fingerprint,
        trial_policy_id,
        product_id,
    ) {
        Some(proof) => Ok(json!({
            "valid": true,
            "validated_at_epoch_secs": proof.validated_at,
            "expires_at_epoch_secs": proof.expires_at,
        })),
        None => Ok(json!({
            "valid": false,
            "validated_at_epoch_secs": Value::Null,
            "expires_at_epoch_secs": Value::Null,
        })),
    }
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

fn opt_bool(meta: &Map<String, Value>, key: &str) -> Result<Option<bool>, ProtocolErr> {
    match meta.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(ProtocolErr::invalid_arg(format!(
            "meta.{key} must be a boolean or null"
        ))),
    }
}

fn req_i64(meta: &Map<String, Value>, key: &str) -> Result<i64, ProtocolErr> {
    meta.get(key)
        .and_then(Value::as_i64)
        .ok_or_else(|| ProtocolErr::invalid_arg(format!("meta.{key} must be an integer")))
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

fn req_b64(meta: &Map<String, Value>, key: &str) -> Result<Vec<u8>, ProtocolErr> {
    let encoded = req_str(meta, key)?;
    base64::decode(encoded)
        .ok_or_else(|| ProtocolErr::invalid_arg(format!("meta.{key} is not valid base64")))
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
