// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! The name and address ops of `dns_config_validate_json`: `domain_*` over
//! [`crate::domain_name`] and `address_*` over [`crate::address`]. Shapes and
//! expected answers: `Tests/Fixtures/config-abi/README.md` and the
//! `validate-<op>.json` fixtures.
//!
//! Rejection texts are the App's (`DomainNameError::app_reason`), because the
//! Swift facades show them in Settings and in save rejections.

use crate::address;
use crate::domain_name::{self, NameRole};
use crate::op_meta;
use crate::ops::{DocUse, OpError, OpRequest, OpSpec};
use serde_json::{json, Value};

pub(crate) const DOMAIN_CANONICALIZE: OpSpec = doc_less("domain_canonicalize", canonicalize);
pub(crate) const DOMAIN_CLAIMS_SUBNAMES: OpSpec =
    doc_less("domain_claims_subnames", claims_subnames);
pub(crate) const ADDRESS_INSPECT: OpSpec = doc_less("address_inspect", inspect);
pub(crate) const ADDRESS_PARSE_DHCP_OPTION6: OpSpec =
    doc_less("address_parse_dhcp_option6", parse_dhcp_option6);
pub(crate) const ADDRESS_MERGE_SERVERS: OpSpec = doc_less("address_merge_servers", merge_servers);

const fn doc_less(name: &'static str, run: fn(&OpRequest<'_>) -> Result<Value, OpError>) -> OpSpec {
    OpSpec {
        name,
        doc1: DocUse::Unused,
        doc2: DocUse::Unused,
        run,
    }
}

/// `{canonical, error}`. An `rdata_target` is only validated, so its
/// `canonical` is always null.
fn canonicalize(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &["name", "role"])?;
    let name = op_meta::string(request.meta, "name")?;
    let role = NameRole::from_wire(op_meta::string(request.meta, "role")?).ok_or_else(|| {
        op_meta::invalid("meta.role must be override_owner, forward_zone or rdata_target")
    })?;
    let (canonical, error) = match role {
        NameRole::RdataTarget => (
            None,
            domain_name::validate_rdata_target(name)
                .err()
                .map(|error| error.app_reason()),
        ),
        NameRole::OverrideOwner | NameRole::ForwardZone => {
            match domain_name::canonicalize(name, role) {
                Ok(canonical) => (Some(canonical), None),
                Err(error) => (None, Some(error.app_reason())),
            }
        }
    };
    Ok(json!({ "canonical": canonical, "error": error }))
}

fn claims_subnames(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &["apex"])?;
    let apex = op_meta::string(request.meta, "apex")?;
    Ok(json!({ "claims_subnames": domain_name::claims_subnames(apex) }))
}

fn inspect(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &["value"])?;
    let value = op_meta::string(request.meta, "value")?;
    let ip = address::parse_ip_address(value);
    let kind = ip.and_then(address::unusable_kind);
    Ok(json!({
        "is_ip_address": ip.is_some(),
        "unusable_kind": kind.map(|kind| kind.as_str()),
        "usable_forward_target": ip.is_some() && kind.is_none(),
    }))
}

fn parse_dhcp_option6(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &["option6_b64"])?;
    let option6 = decode_option6(op_meta::string(request.meta, "option6_b64")?)?;
    Ok(json!({ "servers": address::ipv4_addresses_from_dhcp_option6(&option6) }))
}

fn merge_servers(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &["global_servers", "option6_b64"])?;
    let global = op_meta::nullable_string_array(request.meta, "global_servers")?;
    let option6 = op_meta::nullable_string(request.meta, "option6_b64")?
        .map(decode_option6)
        .transpose()?;
    Ok(json!({
        "servers": address::server_addresses(global.as_deref(), option6.as_deref()),
    }))
}

/// Standard base64 with canonical padding. Anything else is a malformed
/// request, never a payload to repair.
fn decode_option6(text: &str) -> Result<Vec<u8>, OpError> {
    crate::base64::decode(text)
        .ok_or_else(|| op_meta::invalid("meta.option6_b64 must be standard base64"))
}

#[cfg(test)]
mod tests;
