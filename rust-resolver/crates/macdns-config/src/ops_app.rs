// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! The App's decision ops of `dns_config_validate_json`: how a persisted
//! state load ends, where blocklist settings load from, and the Local Record
//! shortcuts of the Queries page ([`crate::local_records`]). Inputs are plain
//! facts the App observed. Answers are codes the App maps to its own state
//! and text. Shapes: `Tests/Fixtures/config-abi/README.md`.

use crate::abi::Part;
use crate::json_codec::RawJsonValue;
use crate::local_records::{self, Block};
use crate::normalization::{self, HistorySettings};
use crate::op_meta;
use crate::ops::{DocUse, OpError, OpRequest, OpSpec};
use crate::ops_policy::overrides_document;
use crate::policy_metadata as policy;
use serde_json::{json, Value};

pub(crate) const PERSISTED_STATE_LOAD_DECISION: OpSpec = meta_only(
    "persisted_state_load_decision",
    persisted_state_load_decision,
);
pub(crate) const STATE_FILE_FALLBACK_OUTCOME: OpSpec =
    meta_only("state_file_fallback_outcome", state_file_fallback_outcome);
pub(crate) const BLOCKLIST_SETTINGS_LOAD_SOURCE: OpSpec = meta_only(
    "blocklist_settings_load_source",
    blocklist_settings_load_source,
);
pub(crate) const LOCAL_RECORD_BLOCK: OpSpec = with_doc1("local_record_block", local_record_block);
pub(crate) const LOCAL_RECORD_UNBLOCK: OpSpec =
    with_doc1("local_record_unblock", local_record_unblock);
pub(crate) const LOCAL_RECORD_ADD: OpSpec = with_doc1("local_record_add", local_record_add);
pub(crate) const LOCAL_RECORD_INITIAL_TYPE: OpSpec =
    meta_only("local_record_initial_type", local_record_initial_type);
pub(crate) const HISTORY_SETTINGS_PARSE: OpSpec =
    with_doc1("history_settings_parse", history_settings_parse);
pub(crate) const HISTORY_SETTINGS_SET_RETENTION: OpSpec = meta_only(
    "history_settings_set_retention",
    history_settings_set_retention,
);
pub(crate) const DOH_TOGGLE_PROVIDER: OpSpec =
    meta_only("doh_toggle_provider", doh_toggle_provider);
pub(crate) const ALLOWLIST_DOMAIN_STATUS: OpSpec =
    with_doc1("allowlist_domain_status", allowlist_domain_status);

const fn meta_only(
    name: &'static str,
    run: fn(&OpRequest<'_>) -> Result<Value, OpError>,
) -> OpSpec {
    OpSpec {
        name,
        doc1: DocUse::Unused,
        doc2: DocUse::Unused,
        run,
    }
}

const fn with_doc1(
    name: &'static str,
    run: fn(&OpRequest<'_>) -> Result<Value, OpError>,
) -> OpSpec {
    OpSpec {
        name,
        doc1: DocUse::Required,
        doc2: DocUse::Unused,
        run,
    }
}

/// What an Agent load that failed with `error` leads to. The App reads
/// `state.json` itself only when no Agent can run, and only when the Agent
/// did not answer: an Agent that answered owns the file.
fn persisted_state_load_decision(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &["error", "can_use_state_file_fallback"])?;
    let error = op_meta::choice(
        request.meta,
        "error",
        &[
            "timeout",
            "agent_not_responding",
            "connection_interrupted",
            "agent_state_unreadable",
            "decoding_failed",
            "agent_error",
        ],
    )?;
    let can_use_fallback = op_meta::boolean(request.meta, "can_use_state_file_fallback")?;
    let (decision, reason) = match error {
        "timeout" => ("retry", Some("timeout")),
        "agent_not_responding" | "connection_interrupted" if can_use_fallback => {
            ("use_state_file_fallback", Some(error))
        }
        "agent_not_responding" | "connection_interrupted" => ("retry", Some(error)),
        "agent_state_unreadable" => ("retry", Some("state_read_failure")),
        _ => ("invalid_configuration", None),
    };
    Ok(json!({ "decision": decision, "unavailable_reason": reason }))
}

/// What the App's own read of `state.json` leads to once no Agent can run.
/// A fresh install is a missing file, or a file that cannot be opened
/// because the support directory does not exist yet. Any other I/O failure
/// stays unavailable and is never replaced by defaults.
fn state_file_fallback_outcome(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &["state_file", "support_directory_exists"])?;
    let state_file = op_meta::choice(
        request.meta,
        "state_file",
        &["valid", "missing", "invalid_configuration", "io_failure"],
    )?;
    let support_directory_exists = op_meta::boolean(request.meta, "support_directory_exists")?;
    let outcome = match state_file {
        "valid" => "apply_file",
        "missing" => "agent_setup_required",
        "io_failure" if !support_directory_exists => "agent_setup_required",
        "io_failure" => "unavailable",
        _ => "invalid_configuration",
    };
    Ok(json!({ "outcome": outcome }))
}

/// The Agent's blocklist settings first, then the App's read of
/// `state.json`. When both fail, settings stay unavailable, so in-memory
/// defaults never overwrite the user's categories. `file_has_settings` is
/// null until the App has read the file, which it does only when asked to.
fn blocklist_settings_load_source(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &["agent_has_settings", "file_has_settings"])?;
    let agent = op_meta::boolean(request.meta, "agent_has_settings")?;
    let file = op_meta::nullable_boolean(request.meta, "file_has_settings")?;
    let resolution = match (agent, file) {
        (true, _) => "apply_agent",
        (false, None) => "read_file",
        (false, Some(true)) => "apply_file",
        (false, Some(false)) => "keep_unavailable",
    };
    Ok(json!({ "resolution": resolution }))
}

fn local_record_block(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &["host"])?;
    let host = op_meta::string(request.meta, "host")?;
    let overrides = overrides_document(request)?;
    Ok(match local_records::block(host, &overrides) {
        Block::Available { enable, add } => json!({
            "status": "available",
            "reason": null,
            "enable": enable,
            "add": add
                .iter()
                .map(|record| json!({"qtype": record.qtype, "value": record.value}))
                .collect::<Vec<_>>(),
        }),
        Block::Blocked => json!({"status": "blocked", "reason": null, "enable": [], "add": []}),
        Block::Unavailable(reason) => {
            json!({"status": "unavailable", "reason": reason, "enable": [], "add": []})
        }
    })
}

fn local_record_unblock(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &["host"])?;
    let host = op_meta::string(request.meta, "host")?;
    let overrides = overrides_document(request)?;
    Ok(json!({ "remove": local_records::unblock(host, &overrides) }))
}

fn local_record_add(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &["host", "qtype", "value"])?;
    let host = op_meta::string(request.meta, "host")?;
    let qtype = op_meta::string(request.meta, "qtype")?;
    let value = op_meta::string(request.meta, "value")?;
    let overrides = overrides_document(request)?;
    let error = local_records::add_error(host, qtype, value, &overrides);
    let can_add = !value.is_empty() && error.is_none();
    Ok(json!({ "error": error, "can_add": can_add }))
}

fn local_record_initial_type(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &["lookup_type"])?;
    let lookup_type = op_meta::nullable_string(request.meta, "lookup_type")?;
    Ok(json!({ "qtype": local_records::initial_type(lookup_type) }))
}

fn history_settings_parse(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &[])?;
    let document = request
        .doc1
        .and_then(RawJsonValue::as_object)
        .ok_or_else(|| OpError::InvalidArgument {
            part: Part::Doc1,
            message: "doc1 must be a JSON object".to_owned(),
        })?;
    let parsed = normalization::parse_history_settings(document);
    Ok(json!({
        "enabled": parsed.enabled,
        "retention_days": parsed.retention_days,
        "popular_count": parsed.popular_count,
        "popular_days": parsed.popular_days,
    }))
}

fn history_settings_set_retention(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(
        request.meta,
        &[
            "enabled",
            "retention_days",
            "popular_count",
            "popular_days",
            "new_retention_days",
        ],
    )?;
    let settings = HistorySettings {
        enabled: op_meta::boolean(request.meta, "enabled")?,
        retention_days: op_meta::integer(request.meta, "retention_days")?,
        popular_count: op_meta::integer(request.meta, "popular_count")?,
        popular_days: op_meta::integer(request.meta, "popular_days")?,
    };
    let new_retention_days = op_meta::integer(request.meta, "new_retention_days")?;
    let updated = normalization::set_history_retention(settings, new_retention_days);
    Ok(json!({
        "enabled": updated.settings.enabled,
        "retention_days": updated.settings.retention_days,
        "popular_count": updated.settings.popular_count,
        "popular_days": updated.settings.popular_days,
        "popular_day_choices": updated.popular_day_choices,
    }))
}

fn doh_toggle_provider(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &["selected", "provider"])?;
    let selected = op_meta::string_array(request.meta, "selected")?;
    let provider = op_meta::choice(request.meta, "provider", &policy::DOH_PROVIDER_IDS)?;
    let result = policy::toggle_doh_provider(&selected, provider);
    Ok(json!({
        "providers": result.providers,
        "changed": result.changed,
        "can_deselect": result.can_deselect,
    }))
}

fn allowlist_domain_status(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &["domain"])?;
    let domain = op_meta::string(request.meta, "domain")?;
    let document = request
        .doc1
        .and_then(RawJsonValue::as_object)
        .ok_or_else(|| OpError::InvalidArgument {
            part: Part::Doc1,
            message: "doc1 must be a JSON object".to_owned(),
        })?;
    let entries = match document.get("entries") {
        Some(RawJsonValue::Array(items)) => items
            .iter()
            .map(|item| {
                let obj = item.as_object().ok_or_else(|| OpError::InvalidArgument {
                    part: Part::Doc1,
                    message: "doc1.entries items must be objects".to_owned(),
                })?;
                let d = obj
                    .get("domain")
                    .and_then(RawJsonValue::as_str)
                    .ok_or_else(|| OpError::InvalidArgument {
                        part: Part::Doc1,
                        message: "doc1.entries[].domain must be a string".to_owned(),
                    })?;
                let enabled = match obj.get("enabled") {
                    Some(RawJsonValue::Bool(v)) => *v,
                    _ => {
                        return Err(OpError::InvalidArgument {
                            part: Part::Doc1,
                            message: "doc1.entries[].enabled must be a boolean".to_owned(),
                        })
                    }
                };
                Ok((d.to_owned(), enabled))
            })
            .collect::<Result<Vec<_>, OpError>>()?,
        _ => {
            return Err(OpError::InvalidArgument {
                part: Part::Doc1,
                message: "doc1.entries must be an array".to_owned(),
            })
        }
    };
    let status = normalization::allowlist_domain_status(domain, &entries);
    Ok(json!({
        "valid": status.valid,
        "is_covered": status.is_covered,
        "matching_entry_index": status.matching_entry_index,
    }))
}

#[cfg(test)]
mod tests;
