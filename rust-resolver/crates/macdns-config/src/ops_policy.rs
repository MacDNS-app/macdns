// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! The semantic policy ops of `dns_config_validate_json` over
//! [`crate::policy_semantic`], and the two Settings checks that share its
//! record rules. Shapes and expected answers:
//! `Tests/Fixtures/config-abi/README.md` and the `validate-<op>.json`
//! fixtures.

use crate::abi::Part;
use crate::domain_name;
use crate::json_codec::{JsonObject, RawJsonValue};
use crate::op_meta;
use crate::ops::{DocUse, OpError, OpRequest, OpSpec};
use crate::policy_semantic::{self, OverrideInput, RuntimeSnapshot, ZoneInput, MAX_TXT_BYTES};
use crate::policy_structural::{self, OverrideEntry, Uuid, ValidatedPolicy, ZoneEntry};
use crate::ui_validation;
use serde_json::{json, Value};

#[cfg(test)]
pub(crate) const POLICY_VALIDATE_SEMANTIC: OpSpec =
    with_document("policy_validate_semantic", validate_semantic);
pub(crate) const POLICY_VALIDATE_SEMANTIC_ENTRIES: OpSpec = with_document(
    "policy_validate_semantic_entries",
    validate_semantic_entries,
);
#[cfg(test)]
pub(crate) const POLICY_BUILD_RUNTIME_SNAPSHOT: OpSpec =
    with_document("policy_build_runtime_snapshot", build_runtime_snapshot);
pub(crate) const UI_VALIDATE_CNAME_EXCLUSIVITY: OpSpec =
    with_document("ui_validate_cname_exclusivity", cname_exclusivity);
pub(crate) const UI_VALIDATE_OVERRIDE_VALUE: OpSpec = OpSpec {
    name: "ui_validate_override_value",
    doc1: DocUse::Unused,
    doc2: DocUse::Unused,
    run: override_value,
};

const fn with_document(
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

/// `{stage, error}`: structural validation, then the semantic rules, the
/// order every writer applies.
#[cfg(test)]
fn validate_semantic(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &[])?;
    let policy = match policy_structural::validate(document(request)?) {
        Ok(policy) => policy,
        Err(rejection) => {
            return Ok(json!({ "stage": "structural", "error": rejection.to_string() }));
        }
    };
    let rejection = runtime_snapshot(&policy).first_rejection();
    Ok(json!({
        "stage": rejection.as_ref().map(|_| "semantic"),
        "error": rejection.map(|rejection| rejection.to_string()),
    }))
}

/// `{error}`: the semantic rules alone, over entries the caller already holds
/// as typed values (`DNSPolicySemanticPolicy.rejection` in Swift). A document
/// outside the entry shape is a malformed request, not a policy verdict.
fn validate_semantic_entries(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &[])?;
    let document = document(request)?;
    expect_keys(document, &["customZones", "dnsOverrides"], "doc1")?;
    let zones = entries(document, "customZones", &["domain", "forwardIP", "enabled"])?
        .into_iter()
        .map(|entry| {
            Ok(ZoneInput {
                domain: entry_string(entry, "domain")?,
                forward_ip: entry_string(entry, "forwardIP")?,
                enabled: entry_bool(entry, "enabled")?,
            })
        })
        .collect::<Result<Vec<_>, OpError>>()?;
    let overrides = entries(
        document,
        "dnsOverrides",
        &["domain", "qtype", "value", "enabled"],
    )?
    .into_iter()
    .map(|entry| {
        Ok(OverrideInput {
            domain: entry_string(entry, "domain")?,
            qtype: entry_string(entry, "qtype")?,
            value: entry_string(entry, "value")?,
            enabled: entry_bool(entry, "enabled")?,
        })
    })
    .collect::<Result<Vec<_>, OpError>>()?;
    let rejection = policy_semantic::first_rejection(&overrides, &zones);
    Ok(json!({ "error": rejection.map(|rejection| rejection.to_string()) }))
}

/// `{error, document_b64}`: the document the resolver applies. Structural
/// validation only; the resolver runs the semantic rules when it applies it.
#[cfg(test)]
fn build_runtime_snapshot(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &[])?;
    let policy = match policy_structural::validate(document(request)?) {
        Ok(policy) => policy,
        Err(rejection) => {
            return Ok(json!({ "error": rejection.to_string(), "document_b64": null }));
        }
    };
    let bytes = serde_json::to_vec(&runtime_snapshot(&policy))
        .expect("a snapshot of strings always serializes");
    Ok(json!({ "error": null, "document_b64": crate::base64::encode(&bytes) }))
}

/// `{error}`: whether Settings may add an override of `qtype` at `domain`
/// next to the existing ones. Duplicates, CNAME exclusivity and a wildcard
/// beside a specific name are refused. Names compare by
/// `ui_validation::comparable_domain`, messages quote the stored entry.
fn cname_exclusivity(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &["domain", "qtype", "exclude_id"])?;
    let domain = op_meta::string(request.meta, "domain")?;
    let qtype = op_meta::string(request.meta, "qtype")?;
    let exclude_id = op_meta::nullable_string(request.meta, "exclude_id")?
        .map(|raw| {
            Uuid::parse(raw).ok_or_else(|| op_meta::invalid("meta.exclude_id must be a UUID"))
        })
        .transpose()?;
    let overrides = overrides_document(request)?;
    Ok(json!({ "error": cname_exclusivity_error(domain, qtype, &overrides, exclude_id) }))
}

/// `doc1` as `{"dnsOverrides": [...]}` in the structural shape, in document
/// order. Anything else is a malformed request.
pub(crate) fn overrides_document(request: &OpRequest<'_>) -> Result<Vec<OverrideEntry>, OpError> {
    let document = document(request)?;
    expect_keys(document, &["dnsOverrides"], "doc1")?;
    policy_structural::validate(document)
        .map(|policy| policy.dns_overrides)
        .map_err(|rejection| doc1_invalid(format!("doc1.dnsOverrides: {rejection}")))
}

/// Why an override of `qtype` at `domain` cannot join the enabled entries of
/// `overrides` other than `exclude_id`, or `None`.
pub(crate) fn cname_exclusivity_error(
    domain: &str,
    qtype: &str,
    overrides: &[OverrideEntry],
    exclude_id: Option<Uuid>,
) -> Option<String> {
    let considered: Vec<(&OverrideEntry, String)> = overrides
        .iter()
        .filter(|entry| entry.enabled && Some(entry.id) != exclude_id)
        .map(|entry| (entry, ui_validation::comparable_domain(&entry.domain)))
        .collect();
    exclusivity_conflict(domain, qtype, &considered)
}

fn exclusivity_conflict(
    domain: &str,
    qtype: &str,
    existing: &[(&OverrideEntry, String)],
) -> Option<String> {
    let normalized = ui_validation::comparable_domain(domain);
    let same_name: Vec<&OverrideEntry> = existing
        .iter()
        .filter(|(_, comparable)| *comparable == normalized)
        .map(|(entry, _)| *entry)
        .collect();
    if let Some(duplicate) = same_name.iter().find(|entry| entry.qtype == qtype) {
        return Some(format!(
            "Cannot add {qtype}: '{}' already has a {qtype} override",
            duplicate.domain
        ));
    }
    let mut other_types: Vec<&str> = same_name
        .iter()
        .filter(|entry| entry.qtype != "CNAME")
        .map(|entry| entry.qtype.as_str())
        .collect();
    other_types.sort_unstable();
    other_types.dedup();
    if qtype == "CNAME" && !other_types.is_empty() {
        return Some(format!(
            "CNAME cannot coexist with {} records",
            other_types.join(", ")
        ));
    }
    if qtype != "CNAME" && same_name.iter().any(|entry| entry.qtype == "CNAME") {
        return Some(format!(
            "Cannot add {qtype}: CNAME already exists for this domain"
        ));
    }

    if let Some(base) = normalized.strip_prefix("*.") {
        // *.test conflicts with test, a.test and b.c.test.
        let suffix = format!(".{base}");
        return existing
            .iter()
            .find(|(entry, comparable)| {
                !entry.domain.starts_with("*.")
                    && (comparable == base || comparable.ends_with(&suffix))
            })
            .map(|(entry, _)| {
                format!(
                    "Cannot add wildcard: override for '{}' already exists",
                    entry.domain
                )
            });
    }
    // a.b.test conflicts with *.a.b.test, *.b.test and *.test.
    let labels: Vec<&str> = normalized
        .split('.')
        .filter(|label| !label.is_empty())
        .collect();
    (0..labels.len()).find_map(|start| {
        let parent = labels[start..].join(".");
        let wildcard = format!("*.{parent}");
        existing
            .iter()
            .any(|(_, comparable)| *comparable == wildcard)
            .then(|| format!("Cannot add override: wildcard '{wildcard}' already exists"))
    })
}

/// `{error}`: the Settings check of one override value as it is typed. Unlike
/// the save gate it has no rule for `SRV` or an unknown type, so it accepts
/// them, and it refuses TXT characters the editor cannot round-trip.
fn override_value(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &["value", "qtype"])?;
    let value = op_meta::string(request.meta, "value")?;
    let qtype = op_meta::string(request.meta, "qtype")?;
    Ok(json!({ "error": override_value_error(value, qtype).err() }))
}

pub(crate) fn override_value_error(value: &str, qtype: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err("Value cannot be empty".to_string());
    }
    match qtype {
        "A" => ui_validation::validate_ipv4(value),
        "AAAA" => ui_validation::validate_ipv6(value),
        "CNAME" | "NS" | "PTR" => hostname_error(value),
        "MX" => match priority_and_host(value) {
            Some((priority, host)) => {
                if policy_semantic::parse_mx_preference(priority).is_none() {
                    return Err("MX priority must be 0-65535".to_string());
                }
                hostname_error(host)
            }
            None => hostname_error(value),
        },
        "TXT" => {
            for (character, name) in [
                ('"', "quotes"),
                ('\\', "backslashes"),
                ('\n', "newlines"),
                ('\r', "carriage returns"),
            ] {
                if value.contains(character) {
                    return Err(format!("TXT value cannot contain {name}"));
                }
            }
            if value.len() > MAX_TXT_BYTES {
                return Err(format!(
                    "TXT value too long (max {MAX_TXT_BYTES} UTF-8 bytes)"
                ));
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Splits `priority host` at the first space after any leading spaces, the
/// way the editor always has. The host keeps whatever follows that space, so
/// a second space is refused by the host check. `None` means a bare host.
fn priority_and_host(value: &str) -> Option<(&str, &str)> {
    let (priority, host) = value.trim_start_matches(' ').split_once(' ')?;
    (!host.is_empty()).then_some((priority, host))
}

fn hostname_error(host: &str) -> Result<(), String> {
    domain_name::validate_rdata_target(host)
        .map(|_| ())
        .map_err(|error| error.to_string())
}

pub(crate) fn runtime_snapshot(policy: &ValidatedPolicy) -> RuntimeSnapshot {
    let overrides: Vec<OverrideInput<'_>> = policy
        .dns_overrides
        .iter()
        .map(|entry: &OverrideEntry| OverrideInput {
            domain: &entry.domain,
            qtype: &entry.qtype,
            value: &entry.value,
            enabled: entry.enabled,
        })
        .collect();
    let zones: Vec<ZoneInput<'_>> = policy
        .custom_zones
        .iter()
        .map(|entry: &ZoneEntry| ZoneInput {
            domain: &entry.domain,
            forward_ip: &entry.forward_ip,
            enabled: entry.enabled,
        })
        .collect();
    RuntimeSnapshot::from_entries(&overrides, &zones)
}

fn document<'a>(request: &OpRequest<'a>) -> Result<&'a JsonObject, OpError> {
    request
        .doc1
        .and_then(RawJsonValue::as_object)
        .ok_or_else(|| doc1_invalid("doc1 must be a JSON object"))
}

fn expect_keys(object: &JsonObject, keys: &[&str], at: &str) -> Result<(), OpError> {
    if object.iter().all(|(key, _)| keys.contains(&key))
        && keys.iter().all(|key| object.get(key).is_some())
    {
        Ok(())
    } else {
        Err(doc1_invalid(format!(
            "{at} must hold exactly {}",
            keys.join(", ")
        )))
    }
}

fn entries<'a>(
    document: &'a JsonObject,
    collection: &str,
    fields: &[&str],
) -> Result<Vec<&'a JsonObject>, OpError> {
    let Some(RawJsonValue::Array(items)) = document.get(collection) else {
        return Err(doc1_invalid(format!("doc1.{collection} must be an array")));
    };
    items
        .iter()
        .map(|item| {
            let entry = item
                .as_object()
                .ok_or_else(|| doc1_invalid(format!("doc1.{collection} must hold objects")))?;
            expect_keys(entry, fields, &format!("each doc1.{collection} entry"))?;
            Ok(entry)
        })
        .collect()
}

fn entry_string<'a>(entry: &'a JsonObject, field: &str) -> Result<&'a str, OpError> {
    entry
        .get(field)
        .and_then(RawJsonValue::as_str)
        .ok_or_else(|| doc1_invalid(format!("entry field {field} must be a string")))
}

fn entry_bool(entry: &JsonObject, field: &str) -> Result<bool, OpError> {
    match entry.get(field) {
        Some(RawJsonValue::Bool(value)) => Ok(*value),
        _ => Err(doc1_invalid(format!(
            "entry field {field} must be a boolean"
        ))),
    }
}

fn doc1_invalid(message: impl Into<String>) -> OpError {
    OpError::InvalidArgument {
        part: Part::Doc1,
        message: message.into(),
    }
}

#[cfg(test)]
mod tests;
