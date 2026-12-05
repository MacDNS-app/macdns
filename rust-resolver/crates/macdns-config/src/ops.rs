// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Operation registries behind `dns_config_validate_json` (`VALIDATE_OPS`)
//! and `dns_config_store_json` (`STORE_OPS`).
//!
//! An op is wired by adding one `OpSpec` to its table. The ABI layer has
//! already checked every limit, parsed `meta` and the documents the spec
//! accepts, and rejected documents the spec does not accept, so `run` only
//! reads its typed inputs. A name missing from the table answers `unknown_op`.
//!
//! `run` returns the `data` member of the success envelope. A configuration
//! that fails validation is a successful call whose `data` says so: only a
//! malformed request (`OpError::InvalidArgument`) becomes a protocol error.
//! `data` is at most depth 3, so the envelope stays at depth 4. Return whole
//! documents base64-encoded in a `"document_b64"` string member instead of
//! nesting them.
//!
//! A store op reads and writes files. Everything that can go wrong after the
//! request was understood is an outcome in `data`, never `OpError`: a lock
//! that cannot be taken, an I/O error, a file over its size limit, a result
//! over its size limit. Build those with [`operational_failure`]. `OpError`
//! stays for a `meta` the op cannot read, such as a missing `state_path`.

use crate::abi::Part;
use crate::json_codec::{JsonObject, RawJsonValue};

/// Whether an op reads a document slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocUse {
    /// The slot must be `NULL, 0`.
    Unused,
    /// The slot must hold a document.
    Required,
    /// The slot holds a document or is `NULL, 0`.
    Optional,
}

/// The parsed inputs of one call.
#[derive(Debug)]
pub struct OpRequest<'a> {
    /// The whole `meta` object, including its `op` member.
    pub meta: &'a JsonObject,
    /// Present when the spec declares `doc1: DocUse::Required`, and when the
    /// caller sent one for `DocUse::Optional`.
    pub doc1: Option<&'a RawJsonValue>,
    /// As `doc1`, for `doc2`.
    pub doc2: Option<&'a RawJsonValue>,
}

/// A request the op cannot run, reported as `invalid_argument`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpError {
    InvalidArgument { part: Part, message: String },
}

/// One registered op.
#[derive(Debug, Clone, Copy)]
pub struct OpSpec {
    pub name: &'static str,
    pub doc1: DocUse,
    pub doc2: DocUse,
    pub run: fn(&OpRequest<'_>) -> Result<serde_json::Value, OpError>,
}

/// The ops `dns_config_validate_json` answers. Section 2.3 of the Wave 1 plan
/// lists the names that belong here.
pub const VALIDATE_OPS: &[OpSpec] = &[
    crate::ops_domain::DOMAIN_CANONICALIZE,
    crate::policy_structural::POLICY_VALIDATE_STRUCTURAL,
    crate::ops_policy::POLICY_VALIDATE_SEMANTIC_ENTRIES,
    crate::ops_policy::UI_VALIDATE_CNAME_EXCLUSIVITY,
    crate::ops_policy::UI_VALIDATE_OVERRIDE_VALUE,
    crate::ops_ui::UI_VALIDATE_DOMAIN,
    crate::ops_ui::UI_VALIDATE_IP,
    crate::ops_ui::UI_PUBLIC_TLD_WARNING,
    crate::ops_ui::POLICY_METADATA,
    crate::ops_ui::CANONICALIZE_DOH_PROVIDERS,
    crate::ops_ui::REBINDING_PARSE_SETTINGS,
    crate::ops_ui::REBINDING_DOMAIN_STATUS,
    crate::ops_app::PERSISTED_STATE_LOAD_DECISION,
    crate::ops_app::STATE_FILE_FALLBACK_OUTCOME,
    crate::ops_app::BLOCKLIST_SETTINGS_LOAD_SOURCE,
    crate::ops_app::LOCAL_RECORD_BLOCK,
    crate::ops_app::LOCAL_RECORD_UNBLOCK,
    crate::ops_app::LOCAL_RECORD_ADD,
    crate::ops_app::LOCAL_RECORD_INITIAL_TYPE,
    crate::ops_app::HISTORY_SETTINGS_PARSE,
    crate::ops_app::HISTORY_SETTINGS_SET_RETENTION,
    crate::ops_app::DOH_TOGGLE_PROVIDER,
    crate::ops_app::ALLOWLIST_DOMAIN_STATUS,
];

/// The ops `dns_config_store_json` answers. Section 2.3 of the Wave 1 plan
/// lists the names that belong here.
pub const STORE_OPS: &[OpSpec] = &[
    crate::store_revision::REVISION_EXTRACT,
    crate::store_revision::COMPARE_KEY_SUBSET,
    crate::save_decision::FULL_CONFIG_REBASE,
    crate::save_decision::FULL_CONFIG_WRITE_LANDING,
    crate::save_decision::FULL_CONFIG_CHANGED_KEYS,
    crate::store_recovery::BOOTSTRAP_STATE,
    crate::store_read::LOAD_AND_VALIDATE_STATE_FILE,
    crate::store_write::CAS_SAVE_APP_FALLBACK,
    crate::store_write::PREPARE_FULL_CONFIG_SAVE,
    crate::store_write::COMMIT_FULL_CONFIG_WRITE,
    crate::store_write::ROLLBACK_FULL_CONFIG_WRITE,
    crate::store_write::DISCARD_FULL_CONFIG_TX,
    crate::blocklist::BLOCKLIST_BOOTSTRAP,
    crate::blocklist::BLOCKLIST_MUTATE,
];

/// Validate ops only the fixture runners call. `cargo test` serves them so
/// the vectors under `Tests/Fixtures/config-abi/` keep pinning the rules they
/// expose, and `dns_config_validate_json` answers them `unknown_op`.
#[cfg(test)]
pub(crate) const FIXTURE_VALIDATE_OPS: &[OpSpec] = &[
    crate::ops_policy::POLICY_VALIDATE_SEMANTIC,
    crate::ops_policy::POLICY_BUILD_RUNTIME_SNAPSHOT,
    crate::ops_ui::UI_RESERVED_TLDS,
];
#[cfg(not(test))]
pub(crate) const FIXTURE_VALIDATE_OPS: &[OpSpec] = &[];

/// Store ops only the fixture runners call, served like
/// `FIXTURE_VALIDATE_OPS`.
#[cfg(test)]
pub(crate) const FIXTURE_STORE_OPS: &[OpSpec] = &[
    crate::store_read::BUILD_FULL_CONFIG_READ_RESPONSE,
    crate::store_revision::SCHEMA_COMPATIBILITY,
    crate::store_normalization::NORMALIZE_FULL_CONFIG,
    crate::store_normalization::VALIDATE_HISTORY_SETTINGS,
    crate::store_normalization::VALIDATE_ALLOWLIST,
    crate::store_recovery::LOAD_RAW,
    crate::blocklist::BLOCKLIST_READ,
];
#[cfg(not(test))]
pub(crate) const FIXTURE_STORE_OPS: &[OpSpec] = &[];

/// The `data` of a store op that understood its request and could not carry
/// it out: `{"status": <status>, "reason": <reason>}`. `status` is the op's
/// own outcome name (`io_failure`, `file_too_large`, `refused_unreadable`).
pub fn operational_failure(status: &str, reason: impl std::fmt::Display) -> serde_json::Value {
    serde_json::json!({ "status": status, "reason": reason.to_string() })
}

pub(crate) fn find<'a>(registry: &'a [OpSpec], name: &str) -> Option<&'a OpSpec> {
    registry.iter().find(|spec| spec.name == name)
}
