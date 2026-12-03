// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! The name op of `dns_config_validate_json`, `domain_canonicalize` over
//! [`crate::domain_name`]. Shape and expected answers:
//! `Tests/Fixtures/config-abi/README.md` and `validate-domain_canonicalize.json`.
//!
//! Rejection texts are the App's (`DomainNameError::app_reason`), because the
//! Swift facades show them in Settings and in save rejections.

use crate::domain_name::{self, NameRole};
use crate::op_meta;
use crate::ops::{DocUse, OpError, OpRequest, OpSpec};
use serde_json::{json, Value};

pub(crate) const DOMAIN_CANONICALIZE: OpSpec = doc_less("domain_canonicalize", canonicalize);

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

#[cfg(test)]
mod tests;
