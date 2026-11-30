// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! The `blocklist` fragment of `state.json`, its only persisted home.
//!
//! The fragment holds `enabled`, `categories` (each with `name`,
//! `identifier`, `level`, `action` and `enabled`) and an optional
//! `last_updated`, a `CFAbsoluteTime`. `db_base_path` is a machine path, never
//! user configuration. The grammar is the one of Swift's
//! `BlocklistSettingsTransactionPolicy.persisted`. A fragment is usable only
//! within its limits: at most [`MAX_BLOCKLIST_CATEGORIES`] categories and
//! [`MAX_BLOCKLIST_BYTES`] of compact JSON.
//!
//! - [`read`] judges the fragment of one file, for the scheduler and for
//!   `blocklist_read`.
//! - [`mutate`] writes the fragment of an Agent edit (`blocklist_mutate`),
//!   [`stamp_last_updated`] the time of a completed refresh.
//! - `blocklist_bootstrap` runs once per Agent launch and is the only reader
//!   of the `blocklist_settings.json` earlier builds wrote: it adopts that
//!   file only when the fragment is malformed ([`decode_legacy_projection`]),
//!   and removes it once `state.json` holds a usable fragment (decision 4).
//!
//! Every writer takes `state.json.lock` itself (reentrant, so a caller that
//! already holds it keeps one hold), keeps every other key of the file as it
//! was written, never adds a key the file does not hold besides `blocklist`,
//! `configRevision`, `schemaVersion` and `timestamp`, and never creates a
//! directory.

use crate::json_codec::{self, JsonObject, RawJsonValue, RawNumber};
use crate::normalization::BLOCKLIST_KEY;
use crate::op_meta;
use crate::ops::{DocUse, OpError, OpRequest, OpSpec};
use crate::state_file::{self, StateRead};
use crate::store_recovery::{lock, state_path, too_large_reason};
use crate::store_revision::{self, SchemaCompatibility};
use crate::store_write::{self, Refusal, REVISION_KEY};
use serde_json::{json, Value};
use std::path::Path;

/// Largest `blocklist` fragment, compact.
pub const MAX_BLOCKLIST_BYTES: usize = 1_048_576;
/// Most categories a `blocklist` fragment may hold.
pub const MAX_BLOCKLIST_CATEGORIES: usize = 128;

const LAST_UPDATED_KEY: &str = "last_updated";

// ---- The fragment ------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlocklistCategory {
    pub name: String,
    pub identifier: String,
    pub level: String,
    pub action: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct BlocklistFragment {
    pub enabled: bool,
    pub categories: Vec<BlocklistCategory>,
    /// Seconds since 2001-01-01. A persisted value `f64` cannot hold reads as
    /// absent: the refresh time is advisory and the next refresh stamps it.
    pub last_updated: Option<f64>,
}

impl BlocklistFragment {
    /// The profile of a fresh install, the one Swift's `BlocklistSettings()`
    /// builds.
    pub fn default_profile() -> Self {
        let category = |name: &str, identifier: &str, level: &str| BlocklistCategory {
            name: name.to_owned(),
            identifier: identifier.to_owned(),
            level: level.to_owned(),
            action: "null".to_owned(),
            enabled: true,
        };
        Self {
            enabled: true,
            categories: vec![
                category("Ads & Tracking Normal", "ads_tracking", "multi"),
                category("Malware & Security Pro", "malware_security", "tif.medium"),
                category("Adult Content", "adult", "nsfw"),
                category("Gambling Pro", "gambling", "gambling"),
                category("Miscellaneous Light", "misc", "popupads"),
            ],
            last_updated: None,
        }
    }

    /// The fragment as `state.json` holds it.
    pub fn to_value(&self) -> RawJsonValue {
        let string = |text: &str| RawJsonValue::String(text.to_owned());
        let categories = self
            .categories
            .iter()
            .map(|category| {
                let mut object = JsonObject::default();
                object.set("name", string(&category.name));
                object.set("identifier", string(&category.identifier));
                object.set("level", string(&category.level));
                object.set("action", string(&category.action));
                object.set("enabled", RawJsonValue::Bool(category.enabled));
                RawJsonValue::Object(object)
            })
            .collect();
        let mut object = JsonObject::default();
        object.set("enabled", RawJsonValue::Bool(self.enabled));
        object.set("categories", RawJsonValue::Array(categories));
        if let Some(seconds) = self.last_updated.and_then(finite_number) {
            object.set(LAST_UPDATED_KEY, RawJsonValue::Number(seconds));
        }
        RawJsonValue::Object(object)
    }
}

/// `value` as a JSON number, `None` for NaN and the infinities.
fn finite_number(value: f64) -> Option<RawNumber> {
    if !value.is_finite() {
        return None;
    }
    // `Display` writes every finite f64 as a plain decimal JSON accepts.
    match json_codec::parse(&format!("{value}"), 1) {
        Ok(RawJsonValue::Number(number)) => Some(number),
        _ => None,
    }
}

/// Refuses a fragment above [`MAX_BLOCKLIST_CATEGORIES`] categories or
/// [`MAX_BLOCKLIST_BYTES`] of compact JSON, naming the limit.
pub(crate) fn check_limits(fragment: &RawJsonValue) -> Result<(), String> {
    let categories = fragment
        .as_object()
        .and_then(|object| object.get("categories"));
    if let Some(RawJsonValue::Array(categories)) = categories {
        if categories.len() > MAX_BLOCKLIST_CATEGORIES {
            return Err(format!(
                "{} blocklist categories, above the {MAX_BLOCKLIST_CATEGORIES} allowed",
                categories.len()
            ));
        }
    }
    if json_codec::to_json_text(fragment, MAX_BLOCKLIST_BYTES).is_none() {
        return Err(format!(
            "the blocklist fragment exceeds {MAX_BLOCKLIST_BYTES} bytes"
        ));
    }
    Ok(())
}

/// The fragment in the grammar of `BlocklistSettingsTransactionPolicy
/// .persisted`. Members outside the grammar are not part of the settings.
pub(crate) fn decode_fragment(raw: &RawJsonValue) -> Option<BlocklistFragment> {
    let object = raw.as_object()?;
    let enabled = boolean(object, "enabled")?;
    let categories = categories(object)?;
    let last_updated = match object.get(LAST_UPDATED_KEY) {
        None => None,
        Some(RawJsonValue::Number(number)) => number
            .as_str()
            .parse::<f64>()
            .ok()
            .filter(|s| s.is_finite()),
        Some(_) => return None,
    };
    Some(BlocklistFragment {
        enabled,
        categories,
        last_updated,
    })
}

fn boolean(object: &JsonObject, key: &str) -> Option<bool> {
    match object.get(key)? {
        RawJsonValue::Bool(value) => Some(*value),
        _ => None,
    }
}

fn string(object: &JsonObject, key: &str) -> Option<String> {
    object.get(key)?.as_str().map(str::to_owned)
}

fn categories(object: &JsonObject) -> Option<Vec<BlocklistCategory>> {
    let RawJsonValue::Array(raw) = object.get("categories")? else {
        return None;
    };
    raw.iter()
        .map(|raw| {
            let category = raw.as_object()?;
            Some(BlocklistCategory {
                name: string(category, "name")?,
                identifier: string(category, "identifier")?,
                level: string(category, "level")?,
                action: string(category, "action")?,
                enabled: boolean(category, "enabled")?,
            })
        })
        .collect()
}

/// Whether a category's action is the retired `nxdomain`, in any case.
/// Positive address answers avoid the search-suffix retries that disclose
/// blocked names, so every launch turns it into `null`.
fn is_nxdomain(action: &str) -> bool {
    action.eq_ignore_ascii_case("nxdomain")
}

/// The `blocklist_settings.json` an earlier build wrote, decoded as Swift's
/// `JSONDecoder` decodes `BlocklistSettings`, with no default for a missing
/// member: `enabled` a JSON bool, `db_base_path` a string (read and
/// discarded), `categories` objects whose `name`, `identifier`, `level` and
/// `action` are strings and `enabled` a bool, `last_updated` absent, `null`
/// or a finite number. Unknown members are ignored. `None` above
/// [`MAX_BLOCKLIST_BYTES`] of file, [`MAX_BLOCKLIST_CATEGORIES`] categories,
/// or a fragment above the limits of [`check_limits`]. Every `nxdomain`
/// action becomes `null`, disabled categories included.
pub fn decode_legacy_projection(bytes: &[u8]) -> Option<BlocklistFragment> {
    if bytes.len() > MAX_BLOCKLIST_BYTES {
        return None;
    }
    let value = json_codec::parse_disk(bytes, json_codec::MAX_JSON_DEPTH).ok()?;
    let object = value.as_object()?;
    let enabled = boolean(object, "enabled")?;
    object.get("db_base_path")?.as_str()?;
    let mut categories = categories(object)?;
    if categories.len() > MAX_BLOCKLIST_CATEGORIES {
        return None;
    }
    let last_updated = match object.get(LAST_UPDATED_KEY) {
        None | Some(RawJsonValue::Null) => None,
        Some(RawJsonValue::Number(number)) => Some(
            number
                .as_str()
                .parse::<f64>()
                .ok()
                .filter(|s| s.is_finite())?,
        ),
        Some(_) => return None,
    };
    for category in &mut categories {
        if is_nxdomain(&category.action) {
            category.action = "null".to_owned();
        }
    }
    let fragment = BlocklistFragment {
        enabled,
        categories,
        last_updated,
    };
    check_limits(&fragment.to_value()).ok()?;
    Some(fragment)
}

// ---- read ----------------------------------------------------------------------

/// What one `state.json` holds under `blocklist`.
#[derive(Debug, Clone, PartialEq)]
pub enum FragmentRead {
    Valid(BlocklistFragment),
    /// No `blocklist` key, or no `state.json`.
    Missing,
    /// A `blocklist` outside the grammar.
    Malformed,
    /// A `blocklist` above its limits, which is never read as malformed.
    TooLarge(String),
    /// Written by a newer build.
    IncompatibleSchema(i64),
    /// A file this build cannot parse, or whose `schemaVersion` is unreadable.
    InvalidState(String),
    /// The file is above 16 MiB, never parsed.
    FileTooLarge(u64),
    Io(String),
}

impl FragmentRead {
    fn status(&self) -> &'static str {
        match self {
            Self::Valid(_) => "valid",
            Self::Missing => "missing",
            Self::Malformed => "malformed",
            Self::TooLarge(_) => "blocklist_too_large",
            Self::IncompatibleSchema(_) => "incompatible_schema",
            Self::InvalidState(_) => "invalid_state",
            Self::FileTooLarge(_) => "file_too_large",
            Self::Io(_) => "io_failure",
        }
    }
}

/// The fragment of the `state.json` at `state_path`. Takes no lock: the
/// file is only ever replaced by rename, so the read is one whole version,
/// and a caller that acts on the answer holds `state.json.lock` around it.
pub fn read(state_path: &Path) -> FragmentRead {
    match state_file::read(state_path) {
        StateRead::Missing => FragmentRead::Missing,
        StateRead::TooLarge(bytes) => FragmentRead::FileTooLarge(bytes),
        StateRead::Io(reason) => FragmentRead::Io(reason),
        StateRead::Invalid(reason) => FragmentRead::InvalidState(reason),
        StateRead::Valid(document) => match store_revision::schema_compatibility(&document) {
            SchemaCompatibility::Current => match document.get(BLOCKLIST_KEY) {
                None => FragmentRead::Missing,
                Some(raw) => classify(raw),
            },
            SchemaCompatibility::Incompatible { version } => {
                FragmentRead::IncompatibleSchema(version)
            }
            SchemaCompatibility::Malformed => {
                FragmentRead::InvalidState("unreadable schemaVersion".to_owned())
            }
        },
    }
}

fn classify(raw: &RawJsonValue) -> FragmentRead {
    if let Err(reason) = check_limits(raw) {
        return FragmentRead::TooLarge(reason);
    }
    decode_fragment(raw).map_or(FragmentRead::Malformed, FragmentRead::Valid)
}

// ---- mutate and stamp ----------------------------------------------------------

/// Which `last_updated` an edit writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LastUpdatedPolicy {
    /// The one the file holds, or none when it holds none, whatever the
    /// fragment sent carries: a refresh stamped since the edit read the
    /// settings is kept. Every normal edit.
    PreservePersisted,
    /// The one of the fragment sent, or none. A rollback to settings read
    /// earlier.
    Replace,
}

/// [`LastUpdatedPolicy`] plus the stamp of a completed refresh, which only
/// [`stamp_last_updated`] may write.
#[derive(Debug, Clone, Copy)]
enum LastUpdated<'a> {
    Policy(LastUpdatedPolicy),
    Set(&'a RawNumber),
}

#[derive(Debug, Clone, PartialEq)]
pub enum MutateOutcome {
    /// `state.json` now holds the new fragment at `revision`. `previous` is
    /// the `blocklist` value the file held before, `None` when it held none.
    Written {
        revision: i64,
        previous: Option<RawJsonValue>,
    },
    /// The file already held the fragment: nothing written, the revision
    /// kept.
    Unchanged {
        revision: i64,
        previous: Option<RawJsonValue>,
    },
    Refused(MutateRefusal),
}

pub type StampOutcome = MutateOutcome;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MutateRefusal {
    /// The fragment sent is not in the grammar of the module docs.
    InvalidFragment(String),
    /// A timestamp that is not a finite number.
    InvalidTimestamp,
    /// The stamp has no usable fragment to stamp: the file holds none, a
    /// malformed one or one above its limits.
    NoUsableFragment,
    /// A file this build does not rewrite: unparseable, an unreadable
    /// `schemaVersion`, a known key beyond `f64` or a malformed policy.
    InvalidState(String),
    IncompatibleSchema,
    RevisionExhausted,
    FileTooLarge(String),
    BlocklistTooLarge(String),
    Io(String),
}

impl MutateRefusal {
    fn status(&self) -> &'static str {
        match self {
            Self::InvalidFragment(_) | Self::InvalidTimestamp => "invalid_argument",
            Self::NoUsableFragment => "no_usable_fragment",
            Self::InvalidState(_) => "invalid_state",
            Self::IncompatibleSchema => "incompatible_schema",
            Self::RevisionExhausted => "revision_exhausted",
            Self::FileTooLarge(_) => "file_too_large",
            Self::BlocklistTooLarge(_) => "blocklist_too_large",
            Self::Io(_) => "io_failure",
        }
    }

    fn reason(&self) -> Option<&str> {
        match self {
            Self::InvalidFragment(reason)
            | Self::InvalidState(reason)
            | Self::FileTooLarge(reason)
            | Self::BlocklistTooLarge(reason)
            | Self::Io(reason) => Some(reason),
            Self::InvalidTimestamp | Self::NoUsableFragment => None,
            Self::IncompatibleSchema | Self::RevisionExhausted => None,
        }
    }
}

impl From<Refusal> for MutateRefusal {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::IncompatibleSchema => Self::IncompatibleSchema,
            Refusal::RevisionExhausted => Self::RevisionExhausted,
            Refusal::FileTooLarge(reason) => Self::FileTooLarge(reason),
            Refusal::BlocklistTooLarge(reason) => Self::BlocklistTooLarge(reason),
            Refusal::Io(reason) => Self::Io(reason),
            Refusal::Invalid(reason) | Refusal::InvalidConfiguration(reason) => {
                Self::InvalidState(reason)
            }
            Refusal::Conflict => Self::InvalidState("revision conflict".to_owned()),
        }
    }
}

/// An Agent edit: `fragment` replaces the persisted `blocklist`, with the
/// `last_updated` `policy` names, and the revision moves on by one. A file
/// that already holds the result is left alone. A missing `state.json` gets
/// one holding only the fragment, a missing directory is never created.
/// `timestamp` is the `timestamp` the file is stamped with.
pub fn mutate(
    state_path: &Path,
    fragment: &RawJsonValue,
    policy: LastUpdatedPolicy,
    timestamp: f64,
) -> MutateOutcome {
    let Some(timestamp) = finite_number(timestamp) else {
        return MutateOutcome::Refused(MutateRefusal::InvalidTimestamp);
    };
    if decode_fragment(fragment).is_none() {
        return MutateOutcome::Refused(MutateRefusal::InvalidFragment(
            "the fragment is not blocklist settings".to_owned(),
        ));
    }
    write_fragment(
        state_path,
        Some(fragment),
        LastUpdated::Policy(policy),
        &timestamp,
    )
}

/// The completion of a refresh: `last_updated = cf_time` on the persisted
/// fragment, every other member of it kept as written, members this build
/// does not know included. Only a usable fragment is stamped: a stamp never
/// writes the default profile over a missing or malformed one.
pub fn stamp_last_updated(state_path: &Path, cf_time: f64, timestamp: f64) -> StampOutcome {
    let (Some(stamp), Some(timestamp)) = (finite_number(cf_time), finite_number(timestamp)) else {
        return MutateOutcome::Refused(MutateRefusal::InvalidTimestamp);
    };
    write_fragment(state_path, None, LastUpdated::Set(&stamp), &timestamp)
}

fn write_fragment(
    state_path: &Path,
    sent: Option<&RawJsonValue>,
    last_updated: LastUpdated<'_>,
    timestamp: &RawNumber,
) -> MutateOutcome {
    match try_write_fragment(state_path, sent, last_updated, timestamp) {
        Ok(outcome) => outcome,
        Err(refusal) => MutateOutcome::Refused(refusal),
    }
}

fn try_write_fragment(
    state_path: &Path,
    sent: Option<&RawJsonValue>,
    last_updated: LastUpdated<'_>,
    timestamp: &RawNumber,
) -> Result<MutateOutcome, MutateRefusal> {
    let _guard = lock(state_path, false).map_err(|error| MutateRefusal::Io(error.to_string()))?;
    let mut document = store_write::read_writable(state_path)?;
    let previous = document.get(BLOCKLIST_KEY).cloned();
    let persisted_last_updated = persisted_last_updated(&document);
    let next = match (last_updated, sent) {
        (LastUpdated::Policy(policy), Some(sent)) => {
            let mut next = sent.clone();
            // The values an edit sets are written as exact decimals.
            if !json_codec::normalize_numbers(&mut next, MAX_BLOCKLIST_BYTES) {
                return Err(MutateRefusal::BlocklistTooLarge(format!(
                    "the blocklist fragment exceeds {MAX_BLOCKLIST_BYTES} bytes"
                )));
            }
            if policy == LastUpdatedPolicy::PreservePersisted {
                set_last_updated(&mut next, persisted_last_updated);
            }
            next
        }
        (LastUpdated::Set(stamp), None) => {
            let Some(previous) = previous.as_ref() else {
                return Err(MutateRefusal::NoUsableFragment);
            };
            if !matches!(classify(previous), FragmentRead::Valid(_)) {
                return Err(MutateRefusal::NoUsableFragment);
            }
            let mut stamp = RawJsonValue::Number(stamp.clone());
            json_codec::normalize_numbers(&mut stamp, MAX_BLOCKLIST_BYTES);
            let mut next = previous.clone();
            set_last_updated(&mut next, Some(stamp));
            next
        }
        _ => unreachable!("an edit sends a fragment, a stamp does not"),
    };
    check_limits(&next).map_err(MutateRefusal::BlocklistTooLarge)?;
    let revision = store_revision::revision(&document);
    if previous
        .as_ref()
        .is_some_and(|held| json_codec::same_value(held, &next))
    {
        return Ok(MutateOutcome::Unchanged { revision, previous });
    }
    if revision == i64::MAX {
        return Err(MutateRefusal::RevisionExhausted);
    }
    let next_revision = revision + 1;
    document.set(BLOCKLIST_KEY, next);
    document.set(
        REVISION_KEY,
        RawJsonValue::Number(RawNumber::from(next_revision)),
    );
    store_write::write(state_path, &store_write::file_text(&document, timestamp)?)?;
    Ok(MutateOutcome::Written {
        revision: next_revision,
        previous,
    })
}

/// The `last_updated` value of the `blocklist` `document` holds, as written.
pub(crate) fn persisted_last_updated(document: &JsonObject) -> Option<RawJsonValue> {
    document
        .get(BLOCKLIST_KEY)
        .and_then(RawJsonValue::as_object)
        .and_then(|object| object.get(LAST_UPDATED_KEY))
        .cloned()
}

/// Sets or removes `last_updated` on a fragment object. A fragment that is
/// not an object was refused before.
pub(crate) fn set_last_updated(fragment: &mut RawJsonValue, value: Option<RawJsonValue>) {
    if let RawJsonValue::Object(object) = fragment {
        match value {
            Some(value) => object.set(LAST_UPDATED_KEY, value),
            None => {
                object.remove(LAST_UPDATED_KEY);
            }
        }
    }
}

// ---- blocklist_read --------------------------------------------------------------

pub(crate) const BLOCKLIST_READ: OpSpec = OpSpec {
    name: "blocklist_read",
    doc1: DocUse::Unused,
    doc2: DocUse::Unused,
    run: run_blocklist_read,
};

fn run_blocklist_read(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &["state_path", "assume_locked"])?;
    let path = state_path(request.meta)?;
    let assume_locked = op_meta::boolean(request.meta, "assume_locked")?;
    let read = match lock(path, assume_locked) {
        Ok(_guard) => read(path),
        Err(error) => FragmentRead::Io(error.to_string()),
    };
    let status = read.status();
    Ok(match read {
        FragmentRead::Valid(fragment) => {
            let text = json_codec::to_lexeme_json_text(&fragment.to_value(), usize::MAX, true)
                .expect("an unbounded text always fits");
            json!({
                "status": status,
                "blocklist_settings_b64": crate::base64::encode(text.as_bytes()),
            })
        }
        FragmentRead::Missing | FragmentRead::Malformed => json!({"status": status}),
        FragmentRead::IncompatibleSchema(version) => json!({"status": status, "version": version}),
        FragmentRead::FileTooLarge(bytes) => {
            json!({"status": status, "reason": too_large_reason(bytes)})
        }
        FragmentRead::TooLarge(reason)
        | FragmentRead::InvalidState(reason)
        | FragmentRead::Io(reason) => json!({"status": status, "reason": reason}),
    })
}

// ---- blocklist_mutate ------------------------------------------------------------

pub(crate) const BLOCKLIST_MUTATE: OpSpec = OpSpec {
    name: "blocklist_mutate",
    doc1: DocUse::Required,
    doc2: DocUse::Unused,
    run: run_blocklist_mutate,
};

/// [`mutate`] for the C ABI. `meta.expected_session` is the resolver's to
/// check (`dns_config_store_json` in `macdns-resolver`), which removes it
/// before the call reaches this op: here it is a field the op does not take.
fn run_blocklist_mutate(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(
        request.meta,
        &["state_path", "timestamp", "last_updated_policy"],
    )?;
    let path = state_path(request.meta)?;
    let timestamp = store_write::timestamp(request.meta)?;
    let policy = match op_meta::string(request.meta, "last_updated_policy")? {
        "preserve_persisted" => LastUpdatedPolicy::PreservePersisted,
        "replace" => LastUpdatedPolicy::Replace,
        _ => {
            return Err(op_meta::invalid(
                "meta.last_updated_policy must be \"preserve_persisted\" or \"replace\"",
            ))
        }
    };
    let fragment = request.doc1.expect("doc1 is required");
    if decode_fragment(fragment).is_none() {
        return Err(OpError::InvalidArgument {
            part: crate::abi::Part::Doc1,
            message: "doc1 must be blocklist settings".to_owned(),
        });
    }
    let outcome = write_fragment(
        path,
        Some(fragment),
        LastUpdated::Policy(policy),
        &timestamp,
    );
    Ok(outcome_data(&outcome))
}

/// `{status, extracted_revision?, previous_b64?, reason?}` of a write.
fn outcome_data(outcome: &MutateOutcome) -> Value {
    let (status, revision, previous) = match outcome {
        MutateOutcome::Written { revision, previous } => ("written", revision, previous),
        MutateOutcome::Unchanged { revision, previous } => ("unchanged", revision, previous),
        MutateOutcome::Refused(refusal) => {
            let mut data = json!({"status": refusal.status()});
            if let Some(reason) = refusal.reason() {
                data["reason"] = json!(reason);
            }
            return data;
        }
    };
    let mut data = json!({"status": status, "extracted_revision": revision});
    if let Some(previous) = previous {
        // A value the file held: its text never grows past the file.
        let text = json_codec::to_lexeme_json_text(previous, usize::MAX, true)
            .expect("an unbounded text always fits");
        data["previous_b64"] = json!(crate::base64::encode(text.as_bytes()));
    }
    data
}

// ---- blocklist_bootstrap ---------------------------------------------------------

pub(crate) const BLOCKLIST_BOOTSTRAP: OpSpec = OpSpec {
    name: "blocklist_bootstrap",
    doc1: DocUse::Unused,
    doc2: DocUse::Unused,
    run: run_blocklist_bootstrap,
};

/// Where the fragment a bootstrap settles on came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    Fragment,
    LegacyProjection,
    Defaults,
}

impl Source {
    fn as_str(self) -> &'static str {
        match self {
            Self::Fragment => "fragment",
            Self::LegacyProjection => "legacy_projection",
            Self::Defaults => "defaults",
        }
    }
}

/// Decision 4, once per Agent launch, under one hold of `state.json.lock`:
///
/// - no `blocklist`: the default profile is written, and a legacy file is
///   never adopted;
/// - a usable `blocklist`: every `nxdomain` action becomes `null` in place,
///   every other member kept, and a fragment that needs no change is not
///   rewritten;
/// - a malformed `blocklist`: the legacy file is adopted when
///   [`decode_legacy_projection`] accepts it, else the default profile;
/// - a `blocklist` above its limits, a newer schema, a file above 16 MiB, a
///   file this build does not rewrite, or an I/O failure: both files are left
///   as they are.
///
/// The legacy file is removed only once `state.json` holds a usable fragment,
/// written now or already there, and only when it is a regular file or a
/// symlink.
fn run_blocklist_bootstrap(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(
        request.meta,
        &["state_path", "legacy_projection_path", "timestamp"],
    )?;
    let path = state_path(request.meta)?;
    let legacy = Path::new(op_meta::string(request.meta, "legacy_projection_path")?);
    if !legacy.is_absolute() || legacy.file_name().is_none() {
        return Err(op_meta::invalid(
            "meta.legacy_projection_path must be an absolute file path",
        ));
    }
    let timestamp = store_write::timestamp(request.meta)?;
    let _guard = match lock(path, false) {
        Ok(guard) => guard,
        Err(error) => {
            return Ok(bootstrap_refused(
                "io_failure",
                None,
                Some(&error.to_string()),
            ))
        }
    };
    Ok(match bootstrap(path, legacy, &timestamp) {
        Ok((status, source, revision)) => json!({
            "status": status,
            "source": source.as_str(),
            "legacy_removed": remove_legacy(legacy),
            "extracted_revision": revision,
        }),
        Err((refusal, source)) => {
            let status = match &refusal {
                Refusal::IncompatibleSchema => "refused_incompatible",
                Refusal::Invalid(_) | Refusal::InvalidConfiguration(_) | Refusal::Conflict => {
                    "invalid_state"
                }
                other => other.status(),
            };
            let reason = match &refusal {
                Refusal::Invalid(reason) | Refusal::Io(reason) | Refusal::FileTooLarge(reason) => {
                    Some(reason.as_str())
                }
                _ => None,
            };
            bootstrap_refused(status, source, reason)
        }
    })
}

fn bootstrap_refused(status: &str, source: Option<Source>, reason: Option<&str>) -> Value {
    let mut data = json!({
        "status": status,
        "source": source.map(Source::as_str),
        "legacy_removed": false,
    });
    if let Some(reason) = reason {
        data["reason"] = json!(reason);
    }
    data
}

/// The status, source and revision of a usable bootstrap, or why it left both
/// files alone and, once the fragment was judged, which one it judged.
fn bootstrap(
    state_path: &Path,
    legacy: &Path,
    timestamp: &RawNumber,
) -> Result<(&'static str, Source, i64), (Refusal, Option<Source>)> {
    let mut document = store_write::read_writable(state_path).map_err(|refusal| (refusal, None))?;
    let revision = store_revision::revision(&document);
    let held = document.get(BLOCKLIST_KEY);
    let (source, target) = match held.map(|raw| (raw, classify(raw))) {
        None => (
            Source::Defaults,
            BlocklistFragment::default_profile().to_value(),
        ),
        Some((raw, FragmentRead::Valid(_))) => (Source::Fragment, without_nxdomain(raw)),
        Some((_, FragmentRead::TooLarge(reason))) => {
            return Err((Refusal::BlocklistTooLarge(reason), Some(Source::Fragment)))
        }
        Some(_) => match read_legacy(legacy)
            .as_deref()
            .and_then(decode_legacy_projection)
        {
            Some(adopted) => {
                let mut value = adopted.to_value();
                json_codec::normalize_numbers(&mut value, MAX_BLOCKLIST_BYTES);
                (Source::LegacyProjection, value)
            }
            None => (
                Source::Defaults,
                BlocklistFragment::default_profile().to_value(),
            ),
        },
    };
    if held.is_some_and(|held| json_codec::same_value(held, &target)) {
        return Ok(("unchanged", source, revision));
    }
    let fail = |refusal| (refusal, Some(source));
    if revision == i64::MAX {
        return Err(fail(Refusal::RevisionExhausted));
    }
    document.set(BLOCKLIST_KEY, target);
    document.set(
        REVISION_KEY,
        RawJsonValue::Number(RawNumber::from(revision + 1)),
    );
    let text = store_write::file_text(&document, timestamp).map_err(fail)?;
    store_write::write(state_path, &text).map_err(fail)?;
    Ok(("written", source, revision + 1))
}

/// A usable fragment with every `nxdomain` action set to `null`, each
/// member it does not change kept as written.
fn without_nxdomain(raw: &RawJsonValue) -> RawJsonValue {
    let mut migrated = raw.clone();
    let RawJsonValue::Object(fragment) = &mut migrated else {
        return migrated;
    };
    let Some(RawJsonValue::Array(categories)) = fragment.remove("categories") else {
        return raw.clone();
    };
    let categories = categories
        .into_iter()
        .map(|category| match category {
            RawJsonValue::Object(mut object)
                if object
                    .get("action")
                    .and_then(RawJsonValue::as_str)
                    .is_some_and(is_nxdomain) =>
            {
                object.set("action", RawJsonValue::String("null".to_owned()));
                RawJsonValue::Object(object)
            }
            other => other,
        })
        .collect();
    fragment.set("categories", RawJsonValue::Array(categories));
    migrated
}

/// The bytes of the legacy file, `None` when it is missing, unreadable, not a
/// regular file, a symlink, or above [`MAX_BLOCKLIST_BYTES`]. Opened without
/// following a symlink and without waiting on a FIFO.
fn read_legacy(path: &Path) -> Option<Vec<u8>> {
    use std::io::Read;
    let file = open_legacy(path)?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(MAX_BLOCKLIST_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() <= MAX_BLOCKLIST_BYTES).then_some(bytes)
}

#[cfg(unix)]
fn open_legacy(path: &Path) -> Option<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()
}

#[cfg(not(unix))]
fn open_legacy(path: &Path) -> Option<std::fs::File> {
    if std::fs::symlink_metadata(path)
        .ok()?
        .file_type()
        .is_symlink()
    {
        return None;
    }
    std::fs::File::open(path).ok()
}

/// Removes the legacy file when it is a regular file or a symlink. Whether
/// it was removed now.
fn remove_legacy(path: &Path) -> bool {
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return false;
    };
    let kind = metadata.file_type();
    (kind.is_file() || kind.is_symlink()) && std::fs::remove_file(path).is_ok()
}

#[cfg(all(test, unix))]
mod tests;
