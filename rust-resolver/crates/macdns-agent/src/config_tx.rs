// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Transactional `readFullConfig` and `saveFullConfig` orchestration for
//! [`AgentEngine`]: `state.json.lock` acquisition (`J07`), payload admission,
//! prepared transaction guard (`discard_full_config_tx`), live apply vs.
//! DNSSEC/provider backend bounce, policy snapshot replay (`J19`), history
//! apply last, and rollback with fail-closed escalation.

use crate::allowlist_ops::{self, AllowlistClassification, AllowlistEntry};
use crate::engine::AgentEngine;
use crate::policies::{self, HistorySettingsOutcome, IncompleteRollbackOutcome};
use crate::traits::{
    FullConfigReadResponse, FullConfigSaveRejectionReason, FullConfigSaveResponse, ResolverOptions,
};
use macdns_config::abi::{self as config_abi, AbiPart};
use macdns_config::base64;
use macdns_config::file_lock;
use macdns_config::json_codec::{self, JsonObject, RawJsonValue, RawNumber};
use macdns_config::normalization::{self, AllowedDomain, HistoryError, HistorySettings};
use macdns_config::policy_semantic::{OverrideInput, RuntimeSnapshot, ZoneInput};
use macdns_config::policy_structural::{self, Uuid};
use macdns_config::state_file;
use macdns_config::store_revision;
use serde_json::{json, Value};

/// Builds the JSON bytes of `RuntimeSnapshot` (`overrides` + `forwardZones`)
/// for a candidate configuration document, matching `policy_build_runtime_snapshot`.
pub(crate) fn build_runtime_policy_snapshot(document: &JsonObject) -> Result<Vec<u8>, String> {
    let policy = policy_structural::validate(document).map_err(|err| err.to_string())?;
    let overrides: Vec<OverrideInput<'_>> = policy
        .dns_overrides
        .iter()
        .map(|entry| OverrideInput {
            domain: &entry.domain,
            qtype: &entry.qtype,
            value: &entry.value,
            enabled: entry.enabled,
        })
        .collect();
    let zones: Vec<ZoneInput<'_>> = policy
        .custom_zones
        .iter()
        .map(|entry| ZoneInput {
            domain: &entry.domain,
            forward_ip: &entry.forward_ip,
            enabled: entry.enabled,
        })
        .collect();
    let snapshot = RuntimeSnapshot::from_entries(&overrides, &zones);
    serde_json::to_vec(&snapshot).map_err(|err| err.to_string())
}

/// Validates `customZones` and `dnsOverrides` structurally and semantically
/// via `macdns-config`.
pub(crate) fn validate_dns_policy(document: &JsonObject) -> Result<(), String> {
    let policy = policy_structural::validate(document)
        .map_err(|_| "malformed customZones or dnsOverrides".to_owned())?;
    let overrides: Vec<OverrideInput<'_>> = policy
        .dns_overrides
        .iter()
        .map(|entry| OverrideInput {
            domain: &entry.domain,
            qtype: &entry.qtype,
            value: &entry.value,
            enabled: entry.enabled,
        })
        .collect();
    let zones: Vec<ZoneInput<'_>> = policy
        .custom_zones
        .iter()
        .map(|entry| ZoneInput {
            domain: &entry.domain,
            forward_ip: &entry.forward_ip,
            enabled: entry.enabled,
        })
        .collect();
    if let Some(rejection) = RuntimeSnapshot::from_entries(&overrides, &zones).first_rejection() {
        return Err(rejection.to_string());
    }
    Ok(())
}

/// Returns the first integer lookup-history key whose JSON number was written
/// with a fraction or exponent (e.g. `30.0`, `3e1`).
pub fn history_integer_written_as_float(document: &JsonObject) -> Option<&'static str> {
    for key in [
        normalization::HISTORY_RETENTION_DAYS_KEY,
        normalization::HISTORY_POPULAR_COUNT_KEY,
        normalization::HISTORY_POPULAR_DAYS_KEY,
    ] {
        if let Some(RawJsonValue::Number(num)) = document.get(key) {
            if num.as_str().contains(['.', 'e', 'E']) {
                return Some(key);
            }
        }
    }
    None
}

/// Admission check for a client `saveFullConfig` payload before preparing the
/// save against `state.json`.
pub fn full_config_admission_failure(payload_bytes: &[u8]) -> Result<JsonObject, String> {
    let document = parse_json_object(payload_bytes)?;
    if let Some(key) = history_integer_written_as_float(&document) {
        return Err(HistoryError::WrongType { key }.to_string());
    }
    validate_dns_policy(&document)?;
    Ok(document)
}

fn parse_json_object(bytes: &[u8]) -> Result<JsonObject, String> {
    if bytes.len() > config_abi::MAX_DOC_BYTES {
        return Err("payload exceeds maximum document size".to_owned());
    }
    if bytes.contains(&0) {
        return Err("payload contains a raw NUL byte".to_owned());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "payload is not valid UTF-8".to_owned())?;
    let value = json_codec::parse(text, state_file::MAX_READ_CONTAINERS)
        .map_err(|_| "payload is not JSON-serializable".to_owned())?;
    if !state_file::within_read_depth(&value) {
        return Err("payload nests deeper than allowed".to_owned());
    }
    match value {
        RawJsonValue::Object(obj) => Ok(obj),
        _ => Err("payload root must be a JSON object".to_owned()),
    }
}

/// RAII guard that discards a prepared `macdns-config` save transaction before
/// `state.json.lock` is released (`J07` check 6).
struct PreparedTxGuard {
    tx_id: String,
}

impl Drop for PreparedTxGuard {
    fn drop(&mut self) {
        let meta = json!({
            "op": "discard_full_config_tx",
            "tx_id": self.tx_id,
        })
        .to_string();
        let _ = config_abi::store_json(
            AbiPart::Bytes(meta.as_bytes()),
            AbiPart::Absent,
            AbiPart::Absent,
        );
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PolicySnapshotBuildError {
    Rejected(String),
    Unavailable(String),
}

impl PolicySnapshotBuildError {
    pub(crate) fn reason(&self) -> &str {
        match self {
            Self::Rejected(reason) | Self::Unavailable(reason) => reason,
        }
    }
}

enum AdmissionError {
    Rejected(String),
    Unavailable(String),
}

fn project_keys_json(document: &JsonObject, keys: &[&str]) -> Vec<u8> {
    let mut projected = JsonObject::default();
    for key in keys {
        if let Some(value) = document.get(key) {
            projected.set(key, value.clone());
        }
    }
    json_codec::to_lexeme_json_text(
        &RawJsonValue::Object(projected),
        config_abi::MAX_DOC_BYTES,
        false,
    )
    .unwrap_or_else(|| "{}".to_owned())
    .into_bytes()
}

fn parse_host_envelope(raw: &str, op: &str) -> Result<Value, String> {
    let envelope: Value =
        serde_json::from_str(raw).map_err(|err| format!("{op} returned malformed JSON: {err}"))?;
    if envelope["ok"] != json!(true) {
        let msg = envelope["error"]["message"]
            .as_str()
            .unwrap_or("unknown protocol error");
        return Err(format!("{op} protocol error: {msg}"));
    }
    Ok(envelope["data"].clone())
}

fn parse_host_history_verdict(raw: &str) -> Result<Result<HistorySettings, String>, String> {
    let data = parse_host_envelope(raw, "validate_history_settings")?;
    let Some(obj) = data.as_object() else {
        return Err("validate_history_settings answered outside its schema".to_owned());
    };
    let (Some(err_val), Some(settings_val)) = (obj.get("error"), obj.get("settings")) else {
        return Err("validate_history_settings answered outside its schema".to_owned());
    };
    match (err_val, settings_val) {
        (Value::String(msg), Value::Null) => Ok(Err(msg.clone())),
        (Value::Null, Value::Object(settings)) => {
            let (Some(enabled), Some(retention_days), Some(popular_count), Some(popular_days)) = (
                settings.get("enabled").and_then(Value::as_bool),
                settings.get("retention_days").and_then(Value::as_i64),
                settings.get("popular_count").and_then(Value::as_i64),
                settings.get("popular_days").and_then(Value::as_i64),
            ) else {
                return Err("validate_history_settings answered outside its schema".to_owned());
            };
            Ok(Ok(HistorySettings {
                enabled,
                retention_days,
                popular_count,
                popular_days,
            }))
        }
        _ => Err("validate_history_settings answered outside its schema".to_owned()),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransactionWriteOp {
    Commit,
    Rollback,
}

impl TransactionWriteOp {
    const fn op_name(self) -> &'static str {
        match self {
            Self::Commit => "commit_full_config_write",
            Self::Rollback => "rollback_full_config_write",
        }
    }
}

impl AgentEngine {
    /// Serves `readFullConfig` via `macdns-config`'s `build_full_config_read_response`.
    pub fn read_full_config(&self) -> FullConfigReadResponse {
        let meta = json!({
            "op": "build_full_config_read_response",
            "state_path": self.state_file_str,
        })
        .to_string();
        let raw = match config_abi::store_json(
            AbiPart::Bytes(meta.as_bytes()),
            AbiPart::Absent,
            AbiPart::Absent,
        ) {
            Ok(raw) => raw,
            Err(err) => {
                log::error!("Configuration read failed in config core: {err}");
                return FullConfigReadResponse::io_failure();
            }
        };
        let envelope: Value = match serde_json::from_str(&raw) {
            Ok(v) => v,
            Err(err) => {
                log::error!("Configuration read returned malformed JSON: {err}");
                return FullConfigReadResponse::io_failure();
            }
        };
        if envelope["ok"] != json!(true) {
            let msg = envelope["error"]["message"]
                .as_str()
                .unwrap_or("unknown protocol error");
            log::error!("Configuration read protocol failure: {msg}");
            return FullConfigReadResponse::io_failure();
        }
        let data = &envelope["data"];
        let status = data["status"].as_str();
        if status != Some("loaded") {
            let reason = data["reason"]
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| {
                    data["version"]
                        .as_i64()
                        .map(|v| format!("schema version {v}"))
                        .unwrap_or_else(|| "unknown".to_owned())
                });
            log::error!(
                "Configuration not served to the App: {}: {reason}",
                status.unwrap_or("no status")
            );
        }
        match status {
            Some("loaded") => {
                let Some(revision) = data["extracted_revision"].as_i64() else {
                    log::error!("build_full_config_read_response missing extracted_revision");
                    return FullConfigReadResponse::io_failure();
                };
                let Some(ui_b64) = data["ui_document_b64"].as_str() else {
                    log::error!("build_full_config_read_response missing ui_document_b64");
                    return FullConfigReadResponse::io_failure();
                };
                let Some(config_json) = base64::decode(ui_b64) else {
                    log::error!("build_full_config_read_response returned invalid ui_document_b64");
                    return FullConfigReadResponse::io_failure();
                };
                let Some(canonical) = data["canonical_document_b64"].as_str() else {
                    log::error!("build_full_config_read_response missing canonical_document_b64");
                    return FullConfigReadResponse::io_failure();
                };
                FullConfigReadResponse::loaded(config_json, revision, canonical.to_owned())
            }
            Some("incompatible_schema") => FullConfigReadResponse::incompatible_schema(),
            Some("invalid") => FullConfigReadResponse::invalid(),
            _ => FullConfigReadResponse::io_failure(),
        }
    }

    /// Reads `state.json` via `macdns_config::build_full_config_read_wire_json`
    /// and returns the exact wire JSON for `Shared.FullConfigReadResponse` in a
    /// single pass without intermediate JSON serialization or base64 round-trips.
    pub fn read_full_config_wire_json(&self) -> String {
        let (log_detail, wire_json) =
            macdns_config::build_full_config_read_wire_json(&self.config.state_file);
        if let Some((status, reason)) = log_detail {
            log::error!("Configuration not served to the App: {status}: {reason}");
        }
        wire_json
    }

    /// Returns the normalized, Foundation-compatible configuration without
    /// `blocklist` for legacy `getFullConfig` (decoded with `StateDocumentDecoder`).
    pub fn get_full_config_json(&self) -> Option<String> {
        let config = self.load_full_config_for_mutation()?;
        let stripped = normalization::strip_blocklist(&config);
        let projected = macdns_config::foundation_project(&stripped);
        json_codec::to_lexeme_json_text(
            &RawJsonValue::Object(projected),
            config_abi::MAX_DOC_BYTES,
            true,
        )
    }

    /// Executes a transactional `saveFullConfig` under `state.json.lock` (`J07`).
    pub fn save_full_config(&self, payload_bytes: &[u8]) -> FullConfigSaveResponse {
        let _state_lock = match file_lock::acquire(&self.config.state_file) {
            Ok(guard) => guard,
            Err(err) => {
                log::error!("Configuration save rejected: state lock failed: {err}");
                return FullConfigSaveResponse::rejected(
                    FullConfigSaveRejectionReason::PersistenceFailure,
                    None,
                );
            }
        };
        self.save_full_config_locked(payload_bytes)
    }

    fn save_full_config_locked(&self, payload_bytes: &[u8]) -> FullConfigSaveResponse {
        let client_doc = match self.validate_admission_with_host(payload_bytes) {
            Ok(doc) => doc,
            Err(AdmissionError::Rejected(reason)) => {
                log::warn!("Configuration save rejected: {reason}");
                return FullConfigSaveResponse::rejected(
                    FullConfigSaveRejectionReason::InvalidConfiguration,
                    None,
                );
            }
            Err(AdmissionError::Unavailable(reason)) => {
                log::error!("Configuration save refused: {reason}");
                return FullConfigSaveResponse::rejected(
                    FullConfigSaveRejectionReason::PersistenceFailure,
                    None,
                );
            }
        };

        let meta = json!({
            "op": "prepare_full_config_save",
            "state_path": self.state_file_str,
        })
        .to_string();
        let raw = match config_abi::store_json(
            AbiPart::Bytes(meta.as_bytes()),
            AbiPart::Bytes(payload_bytes),
            AbiPart::Absent,
        ) {
            Ok(raw) => raw,
            Err(err) => {
                log::error!("Configuration save refused: not prepared: {err}");
                return FullConfigSaveResponse::rejected(
                    FullConfigSaveRejectionReason::PersistenceFailure,
                    None,
                );
            }
        };
        let envelope: Value = match serde_json::from_str(&raw) {
            Ok(v) => v,
            Err(err) => {
                log::error!("Configuration save refused: malformed prepare response: {err}");
                return FullConfigSaveResponse::rejected(
                    FullConfigSaveRejectionReason::PersistenceFailure,
                    None,
                );
            }
        };
        if envelope["ok"] != json!(true) {
            let msg = envelope["error"]["message"]
                .as_str()
                .unwrap_or("unknown protocol error");
            log::error!("Configuration save refused: prepare protocol failure: {msg}");
            return FullConfigSaveResponse::rejected(
                FullConfigSaveRejectionReason::PersistenceFailure,
                None,
            );
        }

        let data = &envelope["data"];
        let status = data["status"].as_str().unwrap_or("persistence_failure");
        let authoritative_revision = data["authoritative_revision"].as_i64();

        if let Some(tx_id) = data["tx_id"].as_str() {
            let _tx_guard = PreparedTxGuard {
                tx_id: tx_id.to_owned(),
            };
            return self.save_full_config_prepared(data, tx_id);
        }

        match status {
            "already_committed" => {
                FullConfigSaveResponse::already_committed(authoritative_revision)
            }
            "conflict" => {
                let expected = store_revision::revision(&client_doc);
                let current = authoritative_revision
                    .map(|r| r.to_string())
                    .unwrap_or_else(|| "unknown".to_owned());
                log::warn!(
                    "Configuration save rejected: expected revision {expected}, current {current}"
                );
                FullConfigSaveResponse::conflict(authoritative_revision)
            }
            "invalid_configuration" => {
                log::warn!("Configuration save rejected: the merged configuration is invalid");
                FullConfigSaveResponse::rejected(
                    FullConfigSaveRejectionReason::InvalidConfiguration,
                    None,
                )
            }
            _ => {
                let detail = data["detail"].as_str().unwrap_or("unreadable");
                log::error!(
                    "Configuration save rejected: state.json is invalid, unreadable or over its size limits ({detail})"
                );
                FullConfigSaveResponse::rejected(
                    FullConfigSaveRejectionReason::PersistenceFailure,
                    authoritative_revision,
                )
            }
        }
    }

    fn save_full_config_prepared(&self, data: &Value, tx_id: &str) -> FullConfigSaveResponse {
        let (Some(next_revision), Some(persisted_revision), Some(accepted_b64), Some(rollback_b64)) = (
            data["next_revision"].as_i64(),
            data["authoritative_revision"].as_i64(),
            data["accepted_document_b64"].as_str(),
            data["rollback_document_b64"].as_str(),
        ) else {
            log::error!("Configuration save refused: the accepted save is incomplete");
            return FullConfigSaveResponse::rejected(
                FullConfigSaveRejectionReason::PersistenceFailure,
                None,
            );
        };

        let (Some(accepted_bytes), Some(rollback_bytes)) =
            (base64::decode(accepted_b64), base64::decode(rollback_b64))
        else {
            log::error!("Configuration save refused: invalid base64 in prepared documents");
            return FullConfigSaveResponse::rejected(
                FullConfigSaveRejectionReason::PersistenceFailure,
                None,
            );
        };

        let (Ok(mut accepted_config), Ok(mut old_config)) = (
            parse_json_object(&accepted_bytes),
            parse_json_object(&rollback_bytes),
        ) else {
            log::error!("Configuration save refused: malformed prepared documents");
            return FullConfigSaveResponse::rejected(
                FullConfigSaveRejectionReason::PersistenceFailure,
                None,
            );
        };
        if normalization::blocklist_holds_number_beyond_f64(&accepted_config)
            || normalization::blocklist_holds_number_beyond_f64(&old_config)
        {
            log::error!("Configuration save refused: blocklist holds a number beyond f64");
            return FullConfigSaveResponse::rejected(
                FullConfigSaveRejectionReason::PersistenceFailure,
                None,
            );
        }

        // Until something is written, the persisted revision is the one a busy
        // or refused save reports.
        old_config.set(
            "configRevision",
            RawJsonValue::Number(RawNumber::from(persisted_revision)),
        );
        accepted_config.set(
            "configRevision",
            RawJsonValue::Number(RawNumber::from(next_revision)),
        );

        let candidate_allowlist = match self.classify_allowlist_with_host(&accepted_config) {
            Ok(classification) => classification,
            Err(reason) => {
                log::error!(
                    "Configuration save refused: candidate allowlist not validated: {reason}"
                );
                return FullConfigSaveResponse::rejected(
                    FullConfigSaveRejectionReason::PersistenceFailure,
                    Some(persisted_revision),
                );
            }
        };
        let previous_allowlist = match self.classify_allowlist_with_host(&old_config) {
            Ok(classification) => classification,
            Err(reason) => {
                log::error!(
                    "Configuration save refused: persisted allowlist not validated: {reason}"
                );
                return FullConfigSaveResponse::rejected(
                    FullConfigSaveRejectionReason::PersistenceFailure,
                    Some(persisted_revision),
                );
            }
        };

        let (snap_lifecycle, snap_stop, transition_in_progress, resolver_running) = {
            let state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
            (
                state.lifecycle_generation,
                state.stop_generation,
                state.is_starting_services || state.is_stopping_services,
                self.resolver.is_running(),
            )
        };
        if transition_in_progress {
            log::warn!("Configuration save rejected: lifecycle transition in progress");
            return FullConfigSaveResponse::lifecycle_busy(Some(persisted_revision));
        }

        let old_options = policies::resolver_options_from_config(&old_config);
        let pending_options = policies::resolver_options_from_config(&accepted_config);

        let history_change =
            match self.history_settings_outcome_with_host(&old_config, &accepted_config) {
                HistorySettingsOutcome::Unchanged => None,
                HistorySettingsOutcome::Apply(settings) => Some(settings),
                HistorySettingsOutcome::Rejected { reason } => {
                    log::warn!("Configuration save rejected: {reason}");
                    return FullConfigSaveResponse::rejected(
                        FullConfigSaveRejectionReason::InvalidConfiguration,
                        Some(persisted_revision),
                    );
                }
                HistorySettingsOutcome::Unavailable { reason } => {
                    log::error!(
                    "Configuration save refused: lookup history settings not validated: {reason}"
                );
                    return FullConfigSaveResponse::rejected(
                        FullConfigSaveRejectionReason::PersistenceFailure,
                        Some(persisted_revision),
                    );
                }
            };

        let provider_knob_changed = policies::provider_knob_differs(&old_config, &accepted_config);

        if !self.resolver.can_apply_resolver_options(&pending_options) {
            log::error!(
                "Configuration save rejected: resolver dylib cannot apply requested options"
            );
            return FullConfigSaveResponse::rejected(
                FullConfigSaveRejectionReason::InvalidConfiguration,
                Some(persisted_revision),
            );
        }

        let generations_still_match = {
            let state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
            policies::generations_match(
                state.lifecycle_generation,
                state.stop_generation,
                snap_lifecycle,
                snap_stop,
            )
        };
        if !generations_still_match {
            log::warn!("Configuration save rejected: lifecycle changed before apply");
            return FullConfigSaveResponse::lifecycle_busy(Some(persisted_revision));
        }

        // Build both policy snapshots before writing `state.json`.
        let previous_policy = match self.build_runtime_policy_snapshot_with_host(&old_config) {
            Ok(snapshot) => Some(snapshot),
            Err(PolicySnapshotBuildError::Rejected(reason)) => {
                log::error!("Persisted overrides/zones have no runtime snapshot: {reason}");
                None
            }
            Err(PolicySnapshotBuildError::Unavailable(reason)) => {
                log::error!("Configuration save refused: persisted DNS policy not built: {reason}");
                return FullConfigSaveResponse::rejected(
                    FullConfigSaveRejectionReason::PersistenceFailure,
                    Some(persisted_revision),
                );
            }
        };
        let candidate_policy = match self.build_runtime_policy_snapshot_with_host(&accepted_config)
        {
            Ok(snapshot) => Some(snapshot),
            Err(PolicySnapshotBuildError::Rejected(reason)) => {
                log::error!(
                    "resolver: overrides/zones candidate rejected — previous overrides and zones retained: {reason}"
                );
                None
            }
            Err(PolicySnapshotBuildError::Unavailable(reason)) => {
                log::error!("Configuration save refused: DNS policy snapshot not built: {reason}");
                return FullConfigSaveResponse::rejected(
                    FullConfigSaveRejectionReason::PersistenceFailure,
                    Some(persisted_revision),
                );
            }
        };

        if let Err(err) = self.write_transaction_document(TransactionWriteOp::Commit, tx_id) {
            log::error!("Error saving/applying full configuration: {err}");
            return FullConfigSaveResponse::rejected(
                FullConfigSaveRejectionReason::PersistenceFailure,
                Some(persisted_revision),
            );
        }

        let mut rollback_result: Option<bool> = None;
        let mut rollback_once = || -> bool {
            if let Some(result) = rollback_result {
                return result;
            }
            let result = self.rollback_full_config(
                tx_id,
                previous_policy.as_deref(),
                &previous_allowlist,
                &old_options,
            );
            rollback_result = Some(result);
            result
        };

        let backend_bounce_required = resolver_running && provider_knob_changed;

        if resolver_running && !backend_bounce_required {
            if !self.resolver.update_resolver_options(&pending_options) {
                log::error!("Configuration save rejected: live resolver option apply failed");
                let _ = rollback_once();
                return FullConfigSaveResponse::rejected(
                    FullConfigSaveRejectionReason::RuntimeApplyFailure,
                    Some(next_revision),
                );
            }
            let still_same_gen = {
                let state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
                state.lifecycle_generation == snap_lifecycle && state.stop_generation == snap_stop
            };
            if !still_same_gen {
                log::warn!("Configuration save rejected: lifecycle changed after live apply");
                if self.resolver.is_running() {
                    let _ = self.resolver.update_resolver_options(&old_options);
                }
                let _ = rollback_once();
                return FullConfigSaveResponse::lifecycle_busy(Some(next_revision));
            }
        }

        if !self.sync_allowlist_strict(&candidate_allowlist) {
            let _ = rollback_once();
            return FullConfigSaveResponse::rejected(
                FullConfigSaveRejectionReason::RuntimeApplyFailure,
                Some(next_revision),
            );
        }

        if backend_bounce_required {
            if !self.save_full_config_with_bounce(snap_lifecycle, snap_stop, &mut rollback_once) {
                let _ = rollback_once();
                return FullConfigSaveResponse::rejected(
                    FullConfigSaveRejectionReason::RuntimeApplyFailure,
                    Some(next_revision),
                );
            }
        } else if resolver_running {
            let applied_policy = candidate_policy
                .as_deref()
                .is_some_and(|snapshot| self.publish_policy_snapshot(snapshot));
            if !applied_policy {
                let _ = rollback_once();
                return FullConfigSaveResponse::rejected(
                    FullConfigSaveRejectionReason::RuntimeApplyFailure,
                    Some(next_revision),
                );
            }
            if !self.reload_blocklist_for_current_session() {
                log::error!("resolver: reloadBlocklist failed after full configuration save");
                let _ = rollback_once();
                return FullConfigSaveResponse::rejected(
                    FullConfigSaveRejectionReason::RuntimeApplyFailure,
                    Some(next_revision),
                );
            }
        }

        // Lookup history runs LAST, because rollback does not reapply history settings.
        if let Some(settings) = history_change {
            if !self.resolver.configure_history(
                settings.enabled,
                settings.retention_days as u32,
                settings.popular_count as u32,
                settings.popular_days as u32,
            ) {
                log::error!("Configuration save rejected: lookup history settings apply failed");
                let _ = rollback_once();
                return FullConfigSaveResponse::rejected(
                    FullConfigSaveRejectionReason::RuntimeApplyFailure,
                    Some(next_revision),
                );
            }
        }

        if !backend_bounce_required {
            let still_same_gen = {
                let state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
                state.lifecycle_generation == snap_lifecycle && state.stop_generation == snap_stop
            };
            if !still_same_gen {
                log::warn!("Configuration save accepted on disk; lifecycle changed before reply");
            }
        }

        FullConfigSaveResponse::committed(next_revision)
    }

    fn save_full_config_with_bounce(
        &self,
        expected_lifecycle_generation: u64,
        expected_stop_generation: u64,
        rollback: &mut dyn FnMut() -> bool,
    ) -> bool {
        let matches_before_stop = {
            let state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
            policies::generations_match(
                state.lifecycle_generation,
                state.stop_generation,
                expected_lifecycle_generation,
                expected_stop_generation,
            )
        };
        if !matches_before_stop {
            log::error!("Backend bounce aborted: lifecycle changed before stop — rolling back");
            let _ = rollback();
            return false;
        }

        log::info!("Backend bounce required (DNSSEC/provider policy changed)");
        let _ = self.stop_all_services(false, false, None, false);
        if !self.resolver.is_stopped() {
            log::error!("Backend bounce failed: resolver did not stop");
            let _ = rollback();
            return false;
        }

        let (after_stop_lifecycle, after_stop_stop) = {
            let state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
            (state.lifecycle_generation, state.stop_generation)
        };
        if after_stop_lifecycle != expected_lifecycle_generation.wrapping_add(1)
            || after_stop_stop != expected_stop_generation.wrapping_add(1)
        {
            log::error!("Backend bounce cancelled by a concurrent stop request");
            let _ = rollback();
            return false;
        }

        if !self.start_services(
            true,
            Some(after_stop_lifecycle),
            Some(after_stop_stop),
            false,
        ) {
            log::error!("Backend bounce restart failed; attempting restored config restart");
            self.attempt_rollback_restart(
                rollback,
                after_stop_lifecycle.wrapping_add(2),
                after_stop_stop.wrapping_add(1),
            );
            return false;
        }

        let (after_start_lifecycle, after_start_stop) = {
            let state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
            (state.lifecycle_generation, state.stop_generation)
        };
        if after_start_stop != after_stop_stop {
            log::error!("Backend bounce restart cancelled by a concurrent stop request");
            let _ = rollback();
            let _ = self.stop_all_services(false, false, None, false);
            return false;
        }
        if after_start_lifecycle != after_stop_lifecycle.wrapping_add(1) {
            log::error!("Backend bounce restart cancelled by a concurrent lifecycle request");
            let _ = rollback();
            let _ = self.stop_all_services(false, false, None, false);
            return false;
        }

        if !self.reload_blocklist_for_current_session() {
            log::error!("Backend bounce failed: blocklist reload rejected after restart");
            self.attempt_rollback_restart(rollback, after_start_lifecycle, after_start_stop);
            return false;
        }

        true
    }

    fn rollback_full_config(
        &self,
        tx_id: &str,
        previous_policy: Option<&[u8]>,
        previous_allowlist: &AllowlistClassification,
        old_options: &ResolverOptions,
    ) -> bool {
        let mut fully_restored = true;

        if let Err(err) = self.write_transaction_document(TransactionWriteOp::Rollback, tx_id) {
            log::error!("Rollback failed writing state.json: {err}");
            fully_restored = false;
        }

        if self.resolver.is_running() {
            if !self.resolver.update_resolver_options(old_options) {
                log::error!("Rollback failed restoring resolver options");
                fully_restored = false;
            }
            if !previous_policy.is_some_and(|snapshot| self.publish_policy_snapshot(snapshot)) {
                log::error!("Rollback failed restoring overrides/zones");
                fully_restored = false;
            }
            if !self.reload_blocklist_for_current_session() {
                log::error!("Rollback failed reloading blocklist");
                fully_restored = false;
            }
        }

        if !self.sync_allowlist_strict(previous_allowlist) {
            log::error!("Rollback failed restoring allowlist LMDB");
            fully_restored = false;
        }

        if !fully_restored {
            log::error!("Rollback incomplete; stopping DNS to avoid divergent policy");
        }

        match policies::incomplete_rollback_recovery(
            fully_restored,
            || self.stop_all_services(false, false, None, false),
            || self.stop_all_services(true, false, None, false),
            || self.request_fail_closed_bypass(),
        ) {
            IncompleteRollbackOutcome::Restored | IncompleteRollbackOutcome::Stopped => {}
            IncompleteRollbackOutcome::ForcedStop => {
                log::error!(
                    "Rollback teardown was not confirmed; interception bypassed and DNS force-stopped"
                );
            }
            IncompleteRollbackOutcome::Bypassed => {
                log::error!(
                    "Rollback teardown could not be confirmed even forced; interception stays bypassed"
                );
            }
        }

        fully_restored
    }

    fn attempt_rollback_restart(
        &self,
        rollback: &mut dyn FnMut() -> bool,
        expected_lifecycle_generation: u64,
        expected_stop_generation: u64,
    ) {
        let matches_entry = {
            let state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
            policies::generations_match(
                state.lifecycle_generation,
                state.stop_generation,
                expected_lifecycle_generation,
                expected_stop_generation,
            )
        };
        if !matches_entry {
            log::error!(
                "DNS remains stopped: rollback restart cancelled by a concurrent lifecycle request"
            );
            let _ = rollback();
            let _ = self.stop_all_services(false, false, None, false);
            return;
        }

        let _ = self.stop_all_services(false, false, None, false);
        if !self.resolver.is_stopped() {
            log::error!(
                "DNS remains stopped: rollback restart aborted because resolver did not confirm Stopped"
            );
            let _ = rollback();
            return;
        }

        let stopped_lifecycle_generation = expected_lifecycle_generation.wrapping_add(1);
        let rollback_stop_generation = expected_stop_generation.wrapping_add(1);
        let matches_after_stop = {
            let state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
            policies::generations_match(
                state.lifecycle_generation,
                state.stop_generation,
                stopped_lifecycle_generation,
                rollback_stop_generation,
            )
        };
        if !matches_after_stop {
            log::error!("DNS remains stopped: rollback restart cancelled while stopping");
            let _ = rollback();
            return;
        }

        let persisted_restored = rollback();
        if !persisted_restored {
            log::error!(
                "DNS remains stopped: rollback failed restoring state.json or allowlist LMDB; refusing to restart with divergent persisted state"
            );
            return;
        }

        let matches_before_start = {
            let state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
            policies::generations_match(
                state.lifecycle_generation,
                state.stop_generation,
                stopped_lifecycle_generation,
                rollback_stop_generation,
            )
        };
        if !matches_before_start {
            log::error!("DNS remains stopped: rollback restart cancelled before start");
            return;
        }

        if !self.start_services(
            true,
            Some(stopped_lifecycle_generation),
            Some(rollback_stop_generation),
            false,
        ) {
            log::error!("DNS remains stopped: rollback restart failed after bounce error");
            return;
        }

        let matches_after_start = {
            let state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
            policies::generations_match(
                state.lifecycle_generation,
                state.stop_generation,
                stopped_lifecycle_generation.wrapping_add(1),
                rollback_stop_generation,
            )
        };
        if !matches_after_start {
            log::error!(
                "DNS remains stopped: concurrent lifecycle request interrupted rollback restart"
            );
            let _ = self.stop_all_services(false, false, None, false);
        }
    }

    pub(crate) fn build_runtime_policy_snapshot_with_host(
        &self,
        document: &JsonObject,
    ) -> Result<Vec<u8>, PolicySnapshotBuildError> {
        let doc1 = project_keys_json(document, &["customZones", "dnsOverrides"]);
        let Some(host_result) = self.host.config_validate_override(
            br#"{"op":"policy_build_runtime_snapshot"}"#,
            Some(&doc1),
            None,
        ) else {
            return build_runtime_policy_snapshot(document)
                .map_err(PolicySnapshotBuildError::Rejected);
        };
        let raw = host_result.map_err(PolicySnapshotBuildError::Unavailable)?;
        let data = parse_host_envelope(&raw, "policy_build_runtime_snapshot")
            .map_err(PolicySnapshotBuildError::Unavailable)?;
        let Some(obj) = data.as_object() else {
            return Err(PolicySnapshotBuildError::Unavailable(
                "policy_build_runtime_snapshot answered outside its schema".to_owned(),
            ));
        };
        match (obj.get("error"), obj.get("document_b64")) {
            (Some(Value::String(reason)), Some(Value::Null)) => {
                Err(PolicySnapshotBuildError::Rejected(reason.clone()))
            }
            (Some(Value::Null), Some(Value::String(encoded))) => base64::decode(encoded)
                .ok_or_else(|| {
                    PolicySnapshotBuildError::Unavailable(
                        "policy_build_runtime_snapshot returned invalid base64".to_owned(),
                    )
                }),
            _ => Err(PolicySnapshotBuildError::Unavailable(
                "policy_build_runtime_snapshot answered outside its schema".to_owned(),
            )),
        }
    }

    fn validate_admission_with_host(
        &self,
        payload_bytes: &[u8],
    ) -> Result<JsonObject, AdmissionError> {
        let document = parse_json_object(payload_bytes).map_err(AdmissionError::Rejected)?;
        if let Some(key) = history_integer_written_as_float(&document) {
            return Err(AdmissionError::Rejected(
                HistoryError::WrongType { key }.to_string(),
            ));
        }

        let doc1 = project_keys_json(&document, &["customZones", "dnsOverrides"]);
        let Some(structural_result) = self.host.config_validate_override(
            br#"{"op":"policy_validate_structural"}"#,
            Some(&doc1),
            None,
        ) else {
            validate_dns_policy(&document).map_err(AdmissionError::Rejected)?;
            return Ok(document);
        };

        let raw = structural_result.map_err(AdmissionError::Unavailable)?;
        let data = parse_host_envelope(&raw, "policy_validate_structural")
            .map_err(AdmissionError::Unavailable)?;
        let Some(obj) = data.as_object() else {
            return Err(AdmissionError::Unavailable(
                "policy_validate_structural answered outside its schema".to_owned(),
            ));
        };
        let encoded = match (obj.get("error"), obj.get("document_b64")) {
            (Some(Value::String(_)), Some(Value::Null)) => {
                return Err(AdmissionError::Rejected(
                    "malformed customZones or dnsOverrides".to_owned(),
                ));
            }
            (Some(Value::Null), Some(Value::String(encoded))) => encoded,
            _ => {
                return Err(AdmissionError::Unavailable(
                    "policy_validate_structural answered outside its schema".to_owned(),
                ));
            }
        };
        let canonical_bytes = base64::decode(encoded).ok_or_else(|| {
            AdmissionError::Unavailable("policy_validate_structural returned bad base64".to_owned())
        })?;
        let canonical: Value = serde_json::from_slice(&canonical_bytes).map_err(|_| {
            AdmissionError::Unavailable("policy_validate_structural returned bad JSON".to_owned())
        })?;
        let zones: Vec<Value> = canonical["customZones"]
            .as_array()
            .ok_or_else(|| {
                AdmissionError::Unavailable(
                    "policy_validate_structural missing customZones".to_owned(),
                )
            })?
            .iter()
            .map(|entry| {
                json!({
                    "domain": entry["domain"],
                    "forwardIP": entry["forwardIP"],
                    "enabled": entry["enabled"],
                })
            })
            .collect();
        let overrides: Vec<Value> = canonical["dnsOverrides"]
            .as_array()
            .ok_or_else(|| {
                AdmissionError::Unavailable(
                    "policy_validate_structural missing dnsOverrides".to_owned(),
                )
            })?
            .iter()
            .map(|entry| {
                json!({
                    "domain": entry["domain"],
                    "qtype": entry["qtype"],
                    "value": entry["value"],
                    "enabled": entry["enabled"],
                })
            })
            .collect();
        let sem_doc = json!({
            "customZones": zones,
            "dnsOverrides": overrides,
        })
        .to_string();

        let Some(semantic_result) = self.host.config_validate_override(
            br#"{"op":"policy_validate_semantic_entries"}"#,
            Some(sem_doc.as_bytes()),
            None,
        ) else {
            validate_dns_policy(&document).map_err(AdmissionError::Rejected)?;
            return Ok(document);
        };
        let sem_raw = semantic_result.map_err(AdmissionError::Unavailable)?;
        let sem_data = parse_host_envelope(&sem_raw, "policy_validate_semantic_entries")
            .map_err(AdmissionError::Unavailable)?;
        let Some(sem_obj) = sem_data.as_object() else {
            return Err(AdmissionError::Unavailable(
                "policy_validate_semantic_entries answered outside its schema".to_owned(),
            ));
        };
        match sem_obj.get("error") {
            Some(Value::Null) => Ok(document),
            Some(Value::String(reason)) => Err(AdmissionError::Rejected(reason.clone())),
            _ => Err(AdmissionError::Unavailable(
                "policy_validate_semantic_entries answered outside its schema".to_owned(),
            )),
        }
    }

    fn classify_allowlist_with_host(
        &self,
        document: &JsonObject,
    ) -> Result<AllowlistClassification, String> {
        let doc1 = project_keys_json(document, &["allowlist"]);
        let Some(host_result) =
            self.host
                .config_store_override(br#"{"op":"validate_allowlist"}"#, Some(&doc1), None)
        else {
            return Ok(allowlist_ops::classify_allowlist(document));
        };
        let raw = host_result?;
        let data = parse_host_envelope(&raw, "validate_allowlist")?;
        let Some(obj) = data.as_object() else {
            return Err("validate_allowlist answered outside its schema".to_owned());
        };
        let (Some(status_val), Some(domains_val)) = (obj.get("status"), obj.get("domains")) else {
            return Err("validate_allowlist answered outside its schema".to_owned());
        };
        match (status_val.as_str(), domains_val) {
            (Some("missing"), Value::Null) => Ok(AllowlistClassification::Missing),
            (Some("invalid"), Value::Null) => Ok(AllowlistClassification::Invalid),
            (Some("valid"), Value::Array(entries)) => {
                let mut domains = Vec::with_capacity(entries.len());
                for entry in entries {
                    let (Some(raw_id), Some(domain), Some(enabled)) = (
                        entry.get("id").and_then(Value::as_str),
                        entry.get("domain").and_then(Value::as_str),
                        entry.get("enabled").and_then(Value::as_bool),
                    ) else {
                        return Err("validate_allowlist answered outside its schema".to_owned());
                    };
                    let Some(id) = Uuid::parse(raw_id) else {
                        return Err("validate_allowlist answered outside its schema".to_owned());
                    };
                    domains.push(AllowedDomain {
                        id,
                        domain: domain.to_owned(),
                        enabled,
                    });
                }
                Ok(AllowlistClassification::Valid(domains))
            }
            _ => Err("validate_allowlist answered outside its schema".to_owned()),
        }
    }

    fn history_settings_outcome_with_host(
        &self,
        old: &JsonObject,
        new: &JsonObject,
    ) -> HistorySettingsOutcome {
        const KEYS: &[&str] = &[
            normalization::HISTORY_ENABLED_KEY,
            normalization::HISTORY_RETENTION_DAYS_KEY,
            normalization::HISTORY_POPULAR_COUNT_KEY,
            normalization::HISTORY_POPULAR_DAYS_KEY,
        ];
        let new_doc = project_keys_json(new, KEYS);
        let Some(new_res) = self.host.config_store_override(
            br#"{"op":"validate_history_settings"}"#,
            Some(&new_doc),
            None,
        ) else {
            return policies::history_settings_outcome(old, new);
        };
        let pending = match new_res.and_then(|raw| parse_host_history_verdict(&raw)) {
            Ok(Ok(settings)) => settings,
            Ok(Err(reason)) => return HistorySettingsOutcome::Rejected { reason },
            Err(reason) => return HistorySettingsOutcome::Unavailable { reason },
        };

        let old_doc = project_keys_json(old, KEYS);
        let Some(old_res) = self.host.config_store_override(
            br#"{"op":"validate_history_settings"}"#,
            Some(&old_doc),
            None,
        ) else {
            return policies::history_settings_outcome(old, new);
        };
        let previous = match old_res.and_then(|raw| parse_host_history_verdict(&raw)) {
            Ok(Ok(settings)) => Some(settings),
            Ok(Err(_)) => None,
            Err(reason) => {
                return HistorySettingsOutcome::Unavailable {
                    reason: format!("previous settings: {reason}"),
                };
            }
        };
        if previous == Some(pending) {
            HistorySettingsOutcome::Unchanged
        } else {
            HistorySettingsOutcome::Apply(pending)
        }
    }

    fn sync_allowlist_strict(&self, classification: &AllowlistClassification) -> bool {
        let AllowlistClassification::Valid(domains) = classification else {
            return false;
        };
        let entries: Vec<AllowlistEntry> = domains.iter().map(AllowlistEntry::from).collect();
        self.allowlist.sync_to_lmdb_strict(&entries).success
    }

    fn reload_blocklist_for_current_session(&self) -> bool {
        let session = self.resolver.current_session_generation();
        self.resolver
            .reload_blocklist(None, None, session)
            .is_applied()
    }

    fn write_transaction_document(
        &self,
        op: TransactionWriteOp,
        tx_id: &str,
    ) -> Result<(), String> {
        let meta = json!({
            "op": op.op_name(),
            "tx_id": tx_id,
            "timestamp": self.clock.now_cf_absolute_secs(),
        })
        .to_string();
        let raw = config_abi::store_json(
            AbiPart::Bytes(meta.as_bytes()),
            AbiPart::Absent,
            AbiPart::Absent,
        )
        .map_err(|err| err.to_string())?;
        let envelope: Value = serde_json::from_str(&raw).map_err(|err| err.to_string())?;
        if envelope["ok"] != json!(true) {
            let msg = envelope["error"]["message"]
                .as_str()
                .unwrap_or("unknown protocol error");
            return Err(msg.to_owned());
        }
        let data = &envelope["data"];
        match data["status"].as_str() {
            Some("written") => Ok(()),
            Some(status) => {
                let reason = data["reason"].as_str().unwrap_or(status);
                Err(format!("{status}: {reason}"))
            }
            None => Err("missing status in write response".to_owned()),
        }
    }
}
