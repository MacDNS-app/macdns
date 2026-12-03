// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! The App's save decisions over `state.json` documents, the store ops
//! `full_config_rebase`, `full_config_write_landing` and
//! `full_config_changed_keys` (`Tests/Fixtures/config-abi/README.md`, "Pure
//! ops"). The App keeps the save state (pending, stalled and refused
//! writes, the revision it holds) and asks these ops what a reload means for
//! it. Values compare as [`store_revision::same_key_subset`] compares them.
//!
//! The rule they share: an edit is sent again on a newer revision at most
//! once, and only when every value it writes still holds the value the edit
//! started from. Otherwise the authoritative configuration replaces it.

use serde_json::{json, Value};

use crate::abi::Part;
use crate::json_codec::{JsonObject, RawJsonValue};
use crate::op_meta;
use crate::ops::{DocUse, OpError, OpRequest, OpSpec};
use crate::store_revision::{revision, same_key_subset};

/// Where a configuration the App holds came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provenance {
    /// Read by this crate from the Agent or from `state.json`: every value is
    /// exactly as the file holds it.
    RustExact,
    /// Served by an Agent built before this crate read `state.json`. Its
    /// numbers went through Foundation, so it proves neither that an edit
    /// still applies nor that an unanswered write landed.
    LegacyAgent,
    /// A dictionary the App built itself, whose encoding is exact.
    InMemory,
}

impl Provenance {
    const NAMES: [&'static str; 3] = ["rust_exact", "legacy_agent", "in_memory"];

    fn from_meta(meta: &JsonObject, field: &str) -> Result<Self, OpError> {
        Ok(match op_meta::choice(meta, field, &Self::NAMES)? {
            "rust_exact" => Self::RustExact,
            "legacy_agent" => Self::LegacyAgent,
            _ => Self::InMemory,
        })
    }

    fn proves_values(self) -> bool {
        self != Self::LegacyAgent
    }
}

/// What happens to an edit that could not be written on the revision the App
/// held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rebase {
    /// Send it again on the authoritative revision.
    Resend,
    /// Another writer changed what it writes, or nothing proves otherwise.
    DropConflict,
    /// It still applies but was already sent again once.
    DropExhausted,
}

impl Rebase {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Resend => "resend",
            Self::DropConflict => "drop_conflict",
            Self::DropExhausted => "drop_exhausted",
        }
    }
}

/// Decides an edit writing `keys`, made on `edit_base`, against
/// `authoritative`. A missing document proves nothing, so the edit is
/// dropped as a conflict.
pub fn rebase(
    keys: &[String],
    edit_base: Option<(&JsonObject, Provenance)>,
    authoritative: Option<(&JsonObject, Provenance)>,
    already_rebased: bool,
) -> Rebase {
    let still_applies = match (edit_base, authoritative) {
        (Some((base, base_provenance)), Some((current, current_provenance))) => {
            base_provenance.proves_values()
                && current_provenance.proves_values()
                && same_key_subset(keys, base, current)
        }
        _ => false,
    };
    match (still_applies, already_rebased) {
        (true, false) => Rebase::Resend,
        (true, true) => Rebase::DropExhausted,
        (false, _) => Rebase::DropConflict,
    }
}

/// Whether a write the Agent never answered is in the authoritative
/// configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Landing {
    /// The revision moved past the one the write was sent on and every value
    /// it writes holds. The Agent may have consumed more revisions for state
    /// of its own, which the App never writes.
    Landed,
    /// Nothing consumed the revision the write was sent on.
    NotLanded,
    /// The revision moved without the write, or the answer cannot prove
    /// either: handled like a conflict.
    Overtaken,
}

impl Landing {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Landed => "landed",
            Self::NotLanded => "not_landed",
            Self::Overtaken => "overtaken",
        }
    }
}

pub fn landing(
    snapshot: Option<&JsonObject>,
    expected_revision: i64,
    authoritative: Option<(&JsonObject, Provenance)>,
) -> Landing {
    let Some((current, provenance)) = authoritative else {
        return Landing::Overtaken;
    };
    if !provenance.proves_values() {
        return Landing::Overtaken;
    }
    let current_revision = revision(current);
    if current_revision == expected_revision {
        return Landing::NotLanded;
    }
    let holds = snapshot.is_some_and(|snapshot| {
        let keys: Vec<String> = snapshot.iter().map(|(key, _)| key.to_owned()).collect();
        same_key_subset(&keys, snapshot, current)
    });
    if current_revision > expected_revision && holds {
        Landing::Landed
    } else {
        Landing::Overtaken
    }
}

/// The keys of `edit` whose value differs from `refused`, in byte order.
/// `configRevision` and `timestamp` never count.
pub fn changed_keys(edit: &JsonObject, refused: &JsonObject) -> Vec<String> {
    let mut keys: Vec<String> = edit
        .iter()
        .map(|(key, _)| key.to_owned())
        .filter(|key| !same_key_subset(std::slice::from_ref(key), edit, refused))
        .collect();
    keys.sort_unstable();
    keys.dedup();
    keys
}

pub(crate) const FULL_CONFIG_REBASE: OpSpec = OpSpec {
    name: "full_config_rebase",
    doc1: DocUse::Optional,
    doc2: DocUse::Optional,
    run: run_rebase,
};

fn run_rebase(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(
        request.meta,
        &[
            "keys",
            "already_rebased",
            "edit_base_provenance",
            "authoritative_provenance",
        ],
    )?;
    let keys = op_meta::string_array(request.meta, "keys")?;
    let already_rebased = op_meta::boolean(request.meta, "already_rebased")?;
    let base_provenance = Provenance::from_meta(request.meta, "edit_base_provenance")?;
    let current_provenance = Provenance::from_meta(request.meta, "authoritative_provenance")?;
    let edit_base = optional_document(request.doc1, Part::Doc1)?;
    let authoritative = optional_document(request.doc2, Part::Doc2)?;
    let decision = rebase(
        &keys,
        edit_base.map(|document| (document, base_provenance)),
        authoritative.map(|document| (document, current_provenance)),
        already_rebased,
    );
    Ok(json!({ "decision": decision.as_str() }))
}

pub(crate) const FULL_CONFIG_WRITE_LANDING: OpSpec = OpSpec {
    name: "full_config_write_landing",
    doc1: DocUse::Optional,
    doc2: DocUse::Optional,
    run: run_landing,
};

fn run_landing(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(
        request.meta,
        &["expected_revision", "authoritative_provenance"],
    )?;
    let expected = op_meta::non_negative_integer(request.meta, "expected_revision")?;
    let provenance = Provenance::from_meta(request.meta, "authoritative_provenance")?;
    let snapshot = optional_document(request.doc1, Part::Doc1)?;
    let authoritative = optional_document(request.doc2, Part::Doc2)?;
    let verdict = landing(
        snapshot,
        expected,
        authoritative.map(|document| (document, provenance)),
    );
    Ok(json!({ "verdict": verdict.as_str() }))
}

pub(crate) const FULL_CONFIG_CHANGED_KEYS: OpSpec = OpSpec {
    name: "full_config_changed_keys",
    doc1: DocUse::Required,
    doc2: DocUse::Required,
    run: run_changed_keys,
};

fn run_changed_keys(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &[])?;
    let edit = optional_document(request.doc1, Part::Doc1)?;
    let refused = optional_document(request.doc2, Part::Doc2)?;
    match (edit, refused) {
        (Some(edit), Some(refused)) => Ok(json!({ "keys": changed_keys(edit, refused) })),
        (None, _) => Err(not_an_object(Part::Doc1)),
        (_, None) => Err(not_an_object(Part::Doc2)),
    }
}

/// The document in a slot, `None` when the caller sent none.
fn optional_document(
    value: Option<&RawJsonValue>,
    part: Part,
) -> Result<Option<&JsonObject>, OpError> {
    value
        .map(|value| value.as_object().ok_or_else(|| not_an_object(part)))
        .transpose()
}

fn not_an_object(part: Part) -> OpError {
    OpError::InvalidArgument {
        part,
        message: format!("{} must be a JSON object", part.as_str()),
    }
}
