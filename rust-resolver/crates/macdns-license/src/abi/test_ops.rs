// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Ops only the fixture runner calls. They expose license rules that the
//! Agent runs in-process, so the vectors under `Tests/Fixtures/license-abi/`
//! keep pinning them. Compiled only for tests: the export never serves them.

use super::*;
use crate::clock::{self, ClockReading, LicenseClockDistrust};
use crate::fail_closed::{self, LicenseOfflineProof};
use crate::fingerprint::{self, HardwareIdentityReading, MachineIdentityResolution, Serial};
use crate::models::{
    unix_to_apple_ref, KeygenApiError, LicenseAdmissionJournalEntry, LicenseFailClosedReason,
    LicenseFailClosedState, LicenseState, LicenseTrustedTimeMark, LicenseValidationReceipt,
};
use crate::retry::LicenseRetryPolicy;
use crate::store::{
    LicenseStateFileStore, LicenseStateLoadResult, SidecarLoadResult, TrustedTimeMarkLoadResult,
};

pub(super) fn op_fingerprint_compute(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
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

pub(super) fn op_fingerprint_resolve_sequence(
    meta: &Map<String, Value>,
) -> Result<Value, ProtocolErr> {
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

pub(super) fn op_verify_stored_receipt(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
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

pub(super) fn op_fail_closed_is_runnable_status(
    meta: &Map<String, Value>,
) -> Result<Value, ProtocolErr> {
    let status = req_status(meta, "status")?;
    Ok(json!({ "runnable": fail_closed::is_runnable_status(status) }))
}

pub(super) fn op_fail_closed_effective_deadline(
    meta: &Map<String, Value>,
) -> Result<Value, ProtocolErr> {
    let (state, proof) = parse_deadline_inputs(meta)?;
    let deadline = fail_closed::effective_deadline(&state, proof.as_ref());
    Ok(json!({
        "deadline_epoch_secs": deadline,
        "grace_period_secs": fail_closed::GRACE_PERIOD_SECS,
    }))
}

pub(super) fn op_fail_closed_grace_hours_remaining(
    meta: &Map<String, Value>,
) -> Result<Value, ProtocolErr> {
    let (state, proof) = parse_deadline_inputs(meta)?;
    let now_epoch_secs = req_f64(meta, "now_epoch_secs")?;
    let hours = fail_closed::grace_hours_remaining(&state, proof.as_ref(), now_epoch_secs);
    Ok(json!({ "hours": hours }))
}

pub(super) fn op_fail_closed_allows_service(
    meta: &Map<String, Value>,
) -> Result<Value, ProtocolErr> {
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

pub(super) fn op_validation_schedule_next_interval(
    meta: &Map<String, Value>,
) -> Result<Value, ProtocolErr> {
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

pub(super) fn op_block_reason_message(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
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

pub(super) fn op_keygen_api_error_parse(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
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

pub(super) fn op_keygen_api_error_list(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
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

pub(super) fn op_retry_policy_delay(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
    let policy = LicenseRetryPolicy {
        base_delay_secs: req_f64(meta, "base_delay_secs")?,
        multiplier: req_f64(meta, "multiplier")?,
        max_delay_secs: req_f64(meta, "max_delay_secs")?,
        max_attempts: None,
    };
    let attempt = req_i64(meta, "attempt")?;
    Ok(json!({ "delay_secs": policy.delay_for_attempt(attempt) }))
}

pub(super) fn op_store_json_roundtrip(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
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

pub(super) fn op_info_file_fallback(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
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

pub(super) fn op_store_load_license(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
    let store = LicenseStateFileStore::new(req_str(meta, "path")?);
    Ok(format_raw_load_result(
        store.load_validated_bytes::<LicenseState>(store.path(), "License path"),
    ))
}

pub(super) fn op_store_load_trusted_time_mark(
    meta: &Map<String, Value>,
) -> Result<Value, ProtocolErr> {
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

pub(super) fn op_store_save_trusted_time_mark(
    meta: &Map<String, Value>,
) -> Result<Value, ProtocolErr> {
    let store = LicenseStateFileStore::new(req_str(meta, "path")?);
    let server_time = req_f64(meta, "server_time_epoch_secs")?;
    let saved = store.save_trusted_time_mark(&LicenseTrustedTimeMark { server_time });
    Ok(json!({ "saved": saved }))
}

pub(super) fn op_trusted_clock_evaluate(meta: &Map<String, Value>) -> Result<Value, ProtocolErr> {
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

pub(super) fn parse_deadline_inputs(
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

pub(super) fn format_raw_load_result(result: crate::store::RawValidatedLoadResult) -> Value {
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

pub(super) fn opt_bool(meta: &Map<String, Value>, key: &str) -> Result<Option<bool>, ProtocolErr> {
    match meta.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(ProtocolErr::invalid_arg(format!(
            "meta.{key} must be a boolean or null"
        ))),
    }
}

pub(super) fn req_i64(meta: &Map<String, Value>, key: &str) -> Result<i64, ProtocolErr> {
    meta.get(key)
        .and_then(Value::as_i64)
        .ok_or_else(|| ProtocolErr::invalid_arg(format!("meta.{key} must be an integer")))
}
