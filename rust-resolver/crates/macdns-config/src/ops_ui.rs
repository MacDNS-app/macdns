// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! The Settings ops of `dns_config_validate_json`: `ui_*` over
//! [`crate::ui_validation`], `policy_metadata` over
//! [`crate::policy_metadata`] and [`crate::blocklist_catalog`], and
//! `canonicalize_doh_providers`. Shapes and
//! expected answers: `Tests/Fixtures/config-abi/README.md` and the
//! `validate-<op>.json` fixtures. Error texts are user-visible.

use crate::blocklist_catalog::Category;
#[cfg(test)]
use crate::domain_name::RESERVED_TLDS;
use crate::op_meta;
use crate::ops::{DocUse, OpError, OpRequest, OpSpec};
use crate::policy_metadata as policy;
use crate::ui_validation;
use serde_json::{json, Value};

pub(crate) const UI_VALIDATE_DOMAIN: OpSpec = doc_less("ui_validate_domain", validate_domain);
pub(crate) const UI_VALIDATE_IP: OpSpec = doc_less("ui_validate_ip", validate_ip);
pub(crate) const UI_PUBLIC_TLD_WARNING: OpSpec =
    doc_less("ui_public_tld_warning", public_tld_warning);
#[cfg(test)]
pub(crate) const UI_RESERVED_TLDS: OpSpec = doc_less("ui_reserved_tlds", reserved_tlds);
pub(crate) const POLICY_METADATA: OpSpec = doc_less("policy_metadata", policy_metadata);
pub(crate) const CANONICALIZE_DOH_PROVIDERS: OpSpec =
    doc_less("canonicalize_doh_providers", canonicalize_doh_providers);
pub(crate) const REBINDING_PARSE_SETTINGS: OpSpec = OpSpec {
    name: "rebinding_parse_settings",
    doc1: DocUse::Required,
    doc2: DocUse::Unused,
    run: rebinding_parse_settings,
};
pub(crate) const REBINDING_DOMAIN_STATUS: OpSpec = OpSpec {
    name: "rebinding_domain_status",
    doc1: DocUse::Required,
    doc2: DocUse::Unused,
    run: rebinding_domain_status,
};

const fn doc_less(name: &'static str, run: fn(&OpRequest<'_>) -> Result<Value, OpError>) -> OpSpec {
    OpSpec {
        name,
        doc1: DocUse::Unused,
        doc2: DocUse::Unused,
        run,
    }
}

fn validate_domain(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &["domain", "allows_single_label_host"])?;
    let domain = op_meta::string(request.meta, "domain")?;
    let single_label = op_meta::boolean(request.meta, "allows_single_label_host")?;
    Ok(json!({
        "error": ui_validation::validate_domain(domain, single_label).err(),
        "canonical_host": ui_validation::canonical_host(domain),
        "comparable_domain": ui_validation::comparable_domain(domain),
    }))
}

fn validate_ip(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &["value", "family"])?;
    let value = op_meta::string(request.meta, "value")?;
    let result = match op_meta::string(request.meta, "family")? {
        "ipv4" => ui_validation::validate_ipv4(value),
        "ipv6" => ui_validation::validate_ipv6(value),
        "forward_target" => ui_validation::validate_forward_target(value),
        _ => {
            return Err(op_meta::invalid(
                "meta.family must be ipv4, ipv6 or forward_target",
            ))
        }
    };
    Ok(json!({ "error": result.err() }))
}

fn public_tld_warning(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &["domain"])?;
    let domain = op_meta::string(request.meta, "domain")?;
    Ok(json!({ "warning": ui_validation::public_tld_warning(domain) }))
}

#[cfg(test)]
fn reserved_tlds(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &[])?;
    Ok(json!({ "tlds": RESERVED_TLDS }))
}

fn policy_metadata(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &[])?;
    let doh_provider_hosts: serde_json::Map<String, Value> = policy::DOH_PROVIDER_HOSTS
        .into_iter()
        .map(|(id, host)| (id.to_owned(), Value::String(host.to_owned())))
        .collect();
    Ok(json!({
        "config_defaults": {
            "is_enabled": policy::DEFAULT_IS_ENABLED,
            "dnssec_enabled": policy::DEFAULT_DNSSEC_ENABLED,
            "log_queries_enabled": policy::DEFAULT_LOG_QUERIES_ENABLED,
            "log_replies_enabled": policy::DEFAULT_LOG_REPLIES_ENABLED,
            "prefetch_enabled": policy::DEFAULT_PREFETCH_ENABLED,
            "serve_expired_enabled": policy::DEFAULT_SERVE_EXPIRED_ENABLED,
            "dns_answer_refinement_enabled": policy::DEFAULT_DNS_ANSWER_REFINEMENT_ENABLED,
            "block_doh_dot_enabled": policy::DEFAULT_BLOCK_DOH_DOT_ENABLED,
        },
        "history_retention_day_choices": policy::HISTORY_RETENTION_DAY_CHOICES,
        "history_popular_count_choices": policy::HISTORY_POPULAR_COUNT_CHOICES,
        "history_popular_day_choices": policy::HISTORY_POPULAR_DAY_CHOICES,
        "history_default_enabled": policy::HISTORY_DEFAULT_ENABLED,
        "history_default_retention_days": policy::HISTORY_DEFAULT_RETENTION_DAYS,
        "history_default_popular_count": policy::HISTORY_DEFAULT_POPULAR_COUNT,
        "history_default_popular_days": policy::HISTORY_DEFAULT_POPULAR_DAYS,
        "history_single_lookup_days": policy::HISTORY_SINGLE_LOOKUP_DAYS,
        "history_host_page_size": policy::HISTORY_HOST_PAGE_SIZE,
        "history_log_page_size": policy::HISTORY_LOG_PAGE_SIZE,
        "history_top_blocked_limit": policy::HISTORY_TOP_BLOCKED_LIMIT,
        "doh_provider_ids": policy::DOH_PROVIDER_IDS,
        "doh_default_provider_ids": policy::DOH_DEFAULT_PROVIDER_IDS,
        "doh_provider_hosts": doh_provider_hosts,
        "doh_dispatch_mode_ids": policy::DOH_DISPATCH_MODE_IDS,
        "doh_default_dispatch_mode": policy::DOH_DEFAULT_DISPATCH_MODE,
        "blocklist_categories": blocklist_categories(),
        "blocklist_levels": blocklist_levels(),
        "local_record_types": policy::LOCAL_RECORD_TYPES,
        "rebinding_default_enabled": policy::REBINDING_DEFAULT_ENABLED,
        "rebinding_range_ids": policy::REBINDING_RANGE_IDS,
        "rebinding_default_blocked_range_ids": policy::REBINDING_DEFAULT_BLOCKED_RANGE_IDS,
    }))
}

/// One row per category, in App order. The levels a category offers are its
/// rows of [`blocklist_levels`], plus `disabled`, which every category offers.
fn blocklist_categories() -> Vec<Value> {
    Category::ALL
        .into_iter()
        .map(|category| {
            json!({
                "identifier": category.identifier(),
                "name": category.name(),
                "default_level": category.default_level().code(),
                "is_binary": category.is_binary(),
            })
        })
        .collect()
}

/// One flat row per offered level, so `data` stays at depth 3: category
/// order, then lightest level first.
fn blocklist_levels() -> Vec<Value> {
    Category::ALL
        .into_iter()
        .flat_map(|category| {
            category.levels().iter().map(move |entry| {
                json!({
                    "category": category.identifier(),
                    "level": entry.level.code(),
                    "list_id": entry.list_id,
                    "entry_name": category.entry_name(entry.level),
                })
            })
        })
        .collect()
}

fn canonicalize_doh_providers(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &["providers"])?;
    let providers = op_meta::string_array(request.meta, "providers")?;
    Ok(json!({ "providers": policy::canonicalize_doh_providers(&providers) }))
}

fn rebinding_parse_settings(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &[])?;
    let document = request
        .doc1
        .and_then(crate::json_codec::RawJsonValue::as_object)
        .ok_or_else(|| OpError::InvalidArgument {
            part: crate::abi::Part::Doc1,
            message: "doc1 must be a JSON object".to_owned(),
        })?;
    let parsed = crate::rebinding::parse_settings(document);
    let allowed_domains: Vec<Value> = parsed
        .allowed_domains
        .into_iter()
        .map(|entry| {
            json!({
                "id": entry.id.to_string(),
                "domain": entry.domain,
                "enabled": entry.enabled,
            })
        })
        .collect();
    Ok(json!({
        "enabled": parsed.enabled,
        "blocked_ranges": parsed.blocked_ranges,
        "allowed_domains": allowed_domains,
    }))
}

fn rebinding_domain_status(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &["domain", "block_rule"])?;
    let domain = op_meta::string(request.meta, "domain")?;
    let block_rule = op_meta::string(request.meta, "block_rule")?;
    let document = request
        .doc1
        .and_then(crate::json_codec::RawJsonValue::as_object)
        .ok_or_else(|| OpError::InvalidArgument {
            part: crate::abi::Part::Doc1,
            message: "doc1 must be a JSON object".to_owned(),
        })?;
    let entries = match document.get("entries") {
        Some(crate::json_codec::RawJsonValue::Array(items)) => items
            .iter()
            .map(|item| {
                let obj = item.as_object().ok_or_else(|| OpError::InvalidArgument {
                    part: crate::abi::Part::Doc1,
                    message: "doc1.entries items must be objects".to_owned(),
                })?;
                let d = obj
                    .get("domain")
                    .and_then(crate::json_codec::RawJsonValue::as_str)
                    .ok_or_else(|| OpError::InvalidArgument {
                        part: crate::abi::Part::Doc1,
                        message: "doc1.entries[].domain must be a string".to_owned(),
                    })?;
                let enabled = match obj.get("enabled") {
                    Some(crate::json_codec::RawJsonValue::Bool(v)) => *v,
                    _ => {
                        return Err(OpError::InvalidArgument {
                            part: crate::abi::Part::Doc1,
                            message: "doc1.entries[].enabled must be a boolean".to_owned(),
                        })
                    }
                };
                Ok((d.to_owned(), enabled))
            })
            .collect::<Result<Vec<_>, OpError>>()?,
        _ => {
            return Err(OpError::InvalidArgument {
                part: crate::abi::Part::Doc1,
                message: "doc1.entries must be an array".to_owned(),
            })
        }
    };
    let status = crate::rebinding::domain_status_with_rule(domain, block_rule, &entries);
    Ok(json!({
        "valid": status.valid,
        "is_covered": status.is_covered,
        "matching_entry_index": status.matching_entry_index,
        "target_domain": status.target_domain,
        "next_domain_to_allow": status.next_domain_to_allow,
    }))
}

#[cfg(test)]
mod tests;
