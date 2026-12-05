// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Pure Agent decisions the App asks for through `dns_agent_eval_json`.
//!
//! Stateless and without an engine handle, like `dns_captive_eval_json`: the
//! App passes every input, including the Agent snapshot it holds and the
//! current time. The contract is `Tests/Fixtures/agent-abi/agent-eval.json`.
//! The policy ops of `abi.rs` are pinned by fixtures but have no App caller,
//! so they stay out of this export.

use crate::abi::{error_envelope, parse_part, value_depth, ProtocolError, ProtocolErrorCode};
use crate::history_view::{
    self, ActivityEntryInput, HistoryRange, LogFilter, ProviderCountInput, ResultFilter, Zoom,
    ZoomSpan,
};
use crate::policies;
use crate::protection_status::{
    self, ConfigurationAvailability, ProtectionStatusInput, ProviderState,
};
use macdns_captive::decision::CaptivePortalCompatibilityMode;
use macdns_config::json_codec::{JsonObject, RawJsonValue};
use serde_json::{json, Value};

pub use crate::abi::{MAX_ENVELOPE_DEPTH, MAX_META_BYTES, MAX_META_DEPTH};

type OpResult = Result<Value, ProtocolError>;

/// Every op this export answers.
#[cfg(feature = "test-hooks")]
pub const OPS: [&str; 14] = [
    "protection_status",
    "history_zoom_into",
    "history_single_lookups_expired",
    "history_bucket_range",
    "history_next_host_limit",
    "history_merge_newest_log",
    "history_adds_newer_log",
    "history_older_log_request",
    "history_classify_outcomes",
    "history_dominant_outcome",
    "history_answer_sources",
    "history_activity_summary",
    "content_filter_should_keep_enabled",
    "runtime_state_needs_refresh",
];

/// Answers one `{"op": ...}` call with `{"ok": true, "data": ...}`, or
/// `{"ok": false, "error": {"code", "message"}}` for a malformed one. `None`
/// is a NULL input pointer.
pub fn eval_json_bytes(meta: Option<&[u8]>) -> String {
    match eval(meta) {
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

fn eval(meta: Option<&[u8]>) -> OpResult {
    let bytes =
        meta.ok_or_else(|| ProtocolError::new(ProtocolErrorCode::NullInput, "meta is required"))?;
    let parsed = parse_part("meta", bytes, MAX_META_BYTES, MAX_META_DEPTH)?;
    let meta = parsed
        .as_object()
        .ok_or_else(|| ProtocolError::invalid_argument("meta must be a JSON object"))?;
    let op = meta
        .get("op")
        .and_then(RawJsonValue::as_str)
        .ok_or_else(|| ProtocolError::invalid_argument("meta.op must be a string"))?;
    let (fields, handler): (&[&str], fn(&JsonObject) -> OpResult) = match op {
        "protection_status" => (
            &[
                "is_enabled",
                "dns_proxy_enabled",
                "extension_active",
                "availability",
                "services_running",
                "captive_portal_detected",
                "forwarding",
                "proxy_interception_state",
                "proxy_interception_reason",
            ],
            op_protection_status,
        ),
        "history_zoom_into" => (&["range", "zoom", "bucket_start", "now"], op_zoom_into),
        "history_single_lookups_expired" => (&["zoom", "now"], op_single_lookups_expired),
        "history_bucket_range" => (&["range", "zoom"], op_bucket_range),
        "history_next_host_limit" => (&["shown", "total_hosts"], op_next_host_limit),
        "history_merge_newest_log" => (&["newest_ids", "loaded_newest_id"], op_merge_newest_log),
        "history_adds_newer_log" => (
            &[
                "is_automatic",
                "loaded_count",
                "page_size",
                "loaded_with",
                "current",
            ],
            op_adds_newer_log,
        ),
        "history_older_log_request" => (
            &["before_id", "page_size", "loaded_with", "current"],
            op_older_log_request,
        ),
        "history_classify_outcomes" => (&["entries"], op_classify_outcomes),
        "history_dominant_outcome" => (
            &["count", "blocked", "not_found", "failed"],
            op_dominant_outcome,
        ),
        "history_answer_sources" => (&["routes", "providers"], op_answer_sources),
        "history_activity_summary" => (&["category_filter", "entries"], op_activity_summary),
        "content_filter_should_keep_enabled" => (
            &[
                "block_doh_dot_enabled",
                "is_enabled",
                "services_running",
                "dns_proxy_enabled",
                "captive_mode",
                "license_valid",
            ],
            op_content_filter_should_keep_enabled,
        ),
        "runtime_state_needs_refresh" => (
            &[
                "has_state",
                "transition_in_progress",
                "services_running",
                "captive_portal_detected",
                "proxy_interception_state",
                "proxy_interception_reason",
            ],
            op_runtime_state_needs_refresh,
        ),
        _ => {
            return Err(ProtocolError::new(
                ProtocolErrorCode::UnknownOp,
                "meta.op names no operation",
            ))
        }
    };
    expect_fields(meta, fields)?;
    handler(meta)
}

// ---- Field readers -----------------------------------------------------------

/// Exactly `op` and `fields`: a missing or an unexpected key is a caller bug.
fn expect_fields(meta: &JsonObject, fields: &[&str]) -> Result<(), ProtocolError> {
    if let Some((key, _)) = meta
        .iter()
        .find(|(key, _)| *key != "op" && !fields.contains(key))
    {
        return Err(ProtocolError::invalid_argument(format!(
            "unexpected key in meta: {key}"
        )));
    }
    if let Some(missing) = fields.iter().find(|field| meta.get(field).is_none()) {
        return Err(ProtocolError::invalid_argument(format!(
            "meta.{missing} is required"
        )));
    }
    Ok(())
}

fn field<'a>(obj: &'a JsonObject, key: &str) -> Result<&'a RawJsonValue, ProtocolError> {
    obj.get(key)
        .ok_or_else(|| ProtocolError::invalid_argument(format!("{key} is required")))
}

fn boolean(obj: &JsonObject, key: &str) -> Result<bool, ProtocolError> {
    match field(obj, key)? {
        RawJsonValue::Bool(value) => Ok(*value),
        _ => Err(ProtocolError::invalid_argument(format!(
            "{key} must be a boolean"
        ))),
    }
}

fn integer_value(value: &RawJsonValue, key: &str) -> Result<i64, ProtocolError> {
    match value {
        RawJsonValue::Number(number) => number.as_str().parse::<i64>().ok(),
        _ => None,
    }
    .ok_or_else(|| ProtocolError::invalid_argument(format!("{key} must be an integer")))
}

fn integer(obj: &JsonObject, key: &str) -> Result<i64, ProtocolError> {
    integer_value(field(obj, key)?, key)
}

fn nullable_integer(obj: &JsonObject, key: &str) -> Result<Option<i64>, ProtocolError> {
    match field(obj, key)? {
        RawJsonValue::Null => Ok(None),
        value => integer_value(value, key).map(Some),
    }
}

/// Exactly `fields`: used for nested objects where `"op"` is not special.
fn expect_exact_fields(
    obj: &JsonObject,
    fields: &[&str],
    context: &str,
) -> Result<(), ProtocolError> {
    if let Some((key, _)) = obj.iter().find(|(key, _)| !fields.contains(key)) {
        return Err(ProtocolError::invalid_argument(format!(
            "unexpected key in {context}: {key}"
        )));
    }
    if let Some(missing) = fields.iter().find(|field| obj.get(field).is_none()) {
        return Err(ProtocolError::invalid_argument(format!(
            "{context}.{missing} is required"
        )));
    }
    Ok(())
}

fn string<'a>(obj: &'a JsonObject, key: &str) -> Result<&'a str, ProtocolError> {
    match field(obj, key)? {
        RawJsonValue::String(value) => Ok(value.as_str()),
        _ => Err(ProtocolError::invalid_argument(format!(
            "{key} must be a string"
        ))),
    }
}

fn array<'a>(obj: &'a JsonObject, key: &str) -> Result<&'a [RawJsonValue], ProtocolError> {
    match field(obj, key)? {
        RawJsonValue::Array(items) => Ok(items.as_slice()),
        _ => Err(ProtocolError::invalid_argument(format!(
            "{key} must be an array"
        ))),
    }
}

fn parse_captive_mode(raw: &str) -> Option<CaptivePortalCompatibilityMode> {
    match raw {
        "none" => Some(CaptivePortalCompatibilityMode::None),
        "scoped_forwarding" => Some(CaptivePortalCompatibilityMode::ScopedForwarding),
        "approved_full_bypass" => Some(CaptivePortalCompatibilityMode::ApprovedFullBypass),
        _ => None,
    }
}

fn nullable_string<'a>(obj: &'a JsonObject, key: &str) -> Result<Option<&'a str>, ProtocolError> {
    match field(obj, key)? {
        RawJsonValue::Null => Ok(None),
        RawJsonValue::String(value) => Ok(Some(value)),
        _ => Err(ProtocolError::invalid_argument(format!(
            "{key} must be a string or null"
        ))),
    }
}

fn choice<T>(
    obj: &JsonObject,
    key: &str,
    parse: fn(&str) -> Option<T>,
) -> Result<T, ProtocolError> {
    field(obj, key)?
        .as_str()
        .and_then(parse)
        .ok_or_else(|| ProtocolError::invalid_argument(format!("{key} names no known value")))
}

fn object<'a>(value: &'a RawJsonValue, key: &str) -> Result<&'a JsonObject, ProtocolError> {
    value
        .as_object()
        .ok_or_else(|| ProtocolError::invalid_argument(format!("{key} must be an object")))
}

fn nullable_object<'a>(
    obj: &'a JsonObject,
    key: &str,
) -> Result<Option<&'a JsonObject>, ProtocolError> {
    match field(obj, key)? {
        RawJsonValue::Null => Ok(None),
        value => object(value, key).map(Some),
    }
}

fn zoom_from(obj: &JsonObject) -> Result<Zoom, ProtocolError> {
    expect_fields(obj, &["span", "start"])?;
    Ok(Zoom {
        span: choice(obj, "span", ZoomSpan::from_wire)?,
        start: integer(obj, "start")?,
    })
}

fn nullable_zoom(obj: &JsonObject, key: &str) -> Result<Option<Zoom>, ProtocolError> {
    nullable_object(obj, key)?.map(zoom_from).transpose()
}

fn filter_from(obj: &JsonObject) -> Result<LogFilter, ProtocolError> {
    expect_fields(obj, &["result", "query", "zoom"])?;
    let query = match field(obj, "query")? {
        RawJsonValue::String(query) => query.clone(),
        _ => return Err(ProtocolError::invalid_argument("query must be a string")),
    };
    Ok(LogFilter {
        result: choice(obj, "result", ResultFilter::from_wire)?,
        query,
        zoom: nullable_zoom(obj, "zoom")?,
    })
}

fn zoom_json(zoom: Option<Zoom>) -> Value {
    zoom.map_or(
        Value::Null,
        |zoom| json!({ "span": zoom.span.as_str(), "start": zoom.start }),
    )
}

// ---- Ops -------------------------------------------------------------------

fn op_protection_status(meta: &JsonObject) -> OpResult {
    let input = ProtectionStatusInput {
        is_enabled: boolean(meta, "is_enabled")?,
        dns_proxy_enabled: boolean(meta, "dns_proxy_enabled")?,
        extension_active: boolean(meta, "extension_active")?,
        availability: choice(meta, "availability", ConfigurationAvailability::from_wire)?,
        services_running: boolean(meta, "services_running")?,
        captive_portal_detected: boolean(meta, "captive_portal_detected")?,
        forwarding: boolean(meta, "forwarding")?,
        provider: ProviderState::from_snapshot(
            nullable_string(meta, "proxy_interception_state")?,
            nullable_string(meta, "proxy_interception_reason")?,
        ),
    };
    let status = protection_status::protection_status(&input);
    Ok(json!({
        "status": status.as_str(),
        "bypass_reason": input.provider.bypass_reason().map(|reason| reason.as_str()),
        "protection_active": status.is_protection_active(),
        "tone": protection_status::status_tone(input.availability, status),
        "resolver_mode": protection_status::resolver_mode(input.provider, input.forwarding),
        "health_interception": protection_status::health_interception(&input),
        "health_system_extension": protection_status::health_system_extension(&input),
        "health_resolver_mode": protection_status::health_resolver_mode(&input),
    }))
}

fn op_zoom_into(meta: &JsonObject) -> OpResult {
    let zoom = history_view::zoom_into(
        choice(meta, "range", HistoryRange::from_wire)?,
        nullable_zoom(meta, "zoom")?,
        integer(meta, "bucket_start")?,
        integer(meta, "now")?,
    );
    Ok(json!({ "zoom": zoom_json(zoom) }))
}

fn op_single_lookups_expired(meta: &JsonObject) -> OpResult {
    let expired =
        history_view::single_lookups_expired(nullable_zoom(meta, "zoom")?, integer(meta, "now")?);
    Ok(json!({ "expired": expired }))
}

fn op_bucket_range(meta: &JsonObject) -> OpResult {
    let range = history_view::bucket_range(
        choice(meta, "range", HistoryRange::from_wire)?,
        nullable_zoom(meta, "zoom")?,
    );
    Ok(json!({ "bucket_range": range.as_str() }))
}

fn op_next_host_limit(meta: &JsonObject) -> OpResult {
    let limit =
        history_view::next_host_limit(integer(meta, "shown")?, integer(meta, "total_hosts")?);
    Ok(json!({ "limit": limit }))
}

fn op_merge_newest_log(meta: &JsonObject) -> OpResult {
    let RawJsonValue::Array(items) = field(meta, "newest_ids")? else {
        return Err(ProtocolError::invalid_argument(
            "newest_ids must be an array of integers",
        ));
    };
    let newest_ids = items
        .iter()
        .map(|item| integer_value(item, "newest_ids"))
        .collect::<Result<Vec<i64>, _>>()?;
    let count = history_view::newest_log_prepend_count(
        &newest_ids,
        nullable_integer(meta, "loaded_newest_id")?,
    );
    Ok(json!({ "prepend_count": count }))
}

fn op_adds_newer_log(meta: &JsonObject) -> OpResult {
    let loaded_with = nullable_object(meta, "loaded_with")?
        .map(filter_from)
        .transpose()?;
    let current = filter_from(object(field(meta, "current")?, "current")?)?;
    let adds = history_view::adds_newer_log(
        boolean(meta, "is_automatic")?,
        integer(meta, "loaded_count")?,
        integer(meta, "page_size")?,
        loaded_with.as_ref(),
        &current,
    );
    Ok(json!({ "adds_newer": adds }))
}

fn op_older_log_request(meta: &JsonObject) -> OpResult {
    let before_id = integer(meta, "before_id")?;
    let page_size = integer(meta, "page_size")?;
    let loaded_with = nullable_object(meta, "loaded_with")?
        .map(filter_from)
        .transpose()?;
    let current = filter_from(object(field(meta, "current")?, "current")?)?;
    let request = history_view::older_log_filter(loaded_with.as_ref(), &current).map(|filter| {
        json!({
            "result": filter.result.as_str(),
            "query": filter.query,
            "zoom": zoom_json(filter.zoom),
            "limit": page_size,
            "before_id": before_id,
        })
    });
    Ok(json!({ "request": request }))
}

fn op_classify_outcomes(meta: &JsonObject) -> OpResult {
    let items = array(meta, "entries")?;
    let mut outcomes = Vec::with_capacity(items.len());
    for item in items {
        let entry = object(item, "entries[]")?;
        expect_exact_fields(entry, &["route", "rcode"], "entries[]")?;
        let route = string(entry, "route")?;
        let rcode = integer(entry, "rcode")?;
        outcomes.push(history_view::classify_outcome(route, rcode));
    }
    Ok(json!({ "outcomes": outcomes }))
}

fn op_dominant_outcome(meta: &JsonObject) -> OpResult {
    let outcome = history_view::dominant_outcome(
        integer(meta, "count")?,
        integer(meta, "blocked")?,
        integer(meta, "not_found")?,
        integer(meta, "failed")?,
    );
    Ok(json!({ "outcome": outcome }))
}

fn op_answer_sources(meta: &JsonObject) -> OpResult {
    let routes_obj = object(field(meta, "routes")?, "routes")?;
    let mut routes = Vec::with_capacity(routes_obj.len());
    for (route, value) in routes_obj.iter() {
        routes.push(((*route).to_owned(), integer_value(value, "routes")?));
    }
    let provider_items = array(meta, "providers")?;
    let mut providers = Vec::with_capacity(provider_items.len());
    for item in provider_items {
        let provider = object(item, "providers[]")?;
        expect_exact_fields(provider, &["name", "count"], "providers[]")?;
        providers.push(ProviderCountInput {
            name: string(provider, "name")?.to_owned(),
            count: integer(provider, "count")?,
        });
    }
    let summary = history_view::answer_sources(&routes, &providers);
    let sources: Vec<Value> = summary
        .sources
        .into_iter()
        .map(|source| {
            json!({
                "kind": source.kind.as_str(),
                "name": source.name,
                "count": source.count,
                "percent": source.percent,
                "under_one_percent": source.under_one_percent,
            })
        })
        .collect();
    Ok(json!({
        "total": summary.total,
        "sources": sources,
    }))
}

fn op_activity_summary(meta: &JsonObject) -> OpResult {
    let category_filter = nullable_string(meta, "category_filter")?;
    let entry_items = array(meta, "entries")?;
    let mut entries = Vec::with_capacity(entry_items.len());
    for item in entry_items {
        let entry = object(item, "entries[]")?;
        expect_exact_fields(entry, &["domain", "category", "block_count"], "entries[]")?;
        entries.push(ActivityEntryInput {
            domain: string(entry, "domain")?.to_owned(),
            category: string(entry, "category")?.to_owned(),
            block_count: integer(entry, "block_count")?,
        });
    }
    let summary = history_view::activity_summary(category_filter, &entries);
    Ok(json!({
        "filtered_indices": summary.filtered_indices,
        "domain_count": summary.domain_count,
        "total_blocks": summary.total_blocks,
        "top_category": summary.top_category,
    }))
}

fn op_content_filter_should_keep_enabled(meta: &JsonObject) -> OpResult {
    let keep_enabled = policies::content_filter_should_keep_enabled(
        boolean(meta, "block_doh_dot_enabled")?,
        boolean(meta, "is_enabled")?,
        boolean(meta, "services_running")?,
        boolean(meta, "dns_proxy_enabled")?,
        choice(meta, "captive_mode", parse_captive_mode)?,
        boolean(meta, "license_valid")?,
    );
    Ok(json!({ "keep_enabled": keep_enabled }))
}

fn op_runtime_state_needs_refresh(meta: &JsonObject) -> OpResult {
    let provider = ProviderState::from_snapshot(
        nullable_string(meta, "proxy_interception_state")?,
        nullable_string(meta, "proxy_interception_reason")?,
    );
    let needs_refresh = protection_status::runtime_state_needs_refresh(
        boolean(meta, "has_state")?,
        boolean(meta, "transition_in_progress")?,
        boolean(meta, "services_running")?,
        boolean(meta, "captive_portal_detected")?,
        provider,
    );
    Ok(json!({ "needs_refresh": needs_refresh }))
}
