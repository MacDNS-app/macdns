// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! The writers of `state.json` (`Tests/Fixtures/config-abi/README.md`,
//! "Writes"). Every one reads the original bytes, keeps every value it does
//! not replace exactly as written, each number with the file's own text, and
//! writes the values it sets (`configRevision`, `timestamp`, the caller's
//! keys) as exact decimals. Comparisons never depend on that spelling: they
//! normalize to exact decimals (`store_revision`). Each writer checks the
//! limits of the Wave 1 plan before the first rename:
//!
//! - the file it would write is at most 16 MiB, pretty-printed and stamped;
//! - a `blocklist` fragment it writes holds at most 128 categories and is at
//!   most 1 MiB compact;
//! - `prepare_full_config_save` checks the accepted document and the rollback
//!   document, so a rollback after the commit can always be written.
//!
//! Every op takes `state.json.lock` itself. The lock is reentrant on the
//! calling thread, so a caller that holds it through `dns_config_lock_acquire`
//! (the Agent's save transaction) calls these ops inside its hold.

use crate::abi::MAX_DOC_BYTES;
use crate::json_codec::{self, JsonObject, RawJsonValue, RawNumber};
use crate::normalization::{self, Allowlist, BLOCKLIST_KEY};
use crate::op_meta;
use crate::ops::{DocUse, OpError, OpRequest, OpSpec};
use crate::policy_structural;
use crate::state_file::{self, StateRead, MAX_STATE_FILE_BYTES};
use crate::store_read;
use crate::store_recovery::{lock, state_path, too_large_reason};
use crate::store_revision::{self, Classification, SchemaCompatibility};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

pub use crate::blocklist::{MAX_BLOCKLIST_BYTES, MAX_BLOCKLIST_CATEGORIES};
/// Longest `meta.timestamp` a writer stamps, as its exact decimal. A
/// `CFAbsoluteTime` needs about 20 bytes. The bound lets
/// `prepare_full_config_save` size the documents before the timestamp of
/// their write is known.
pub const MAX_TIMESTAMP_BYTES: usize = 32;
/// Transactions kept at once. The Agent runs one save at a time and discards
/// each when it ends, so the oldest is only ever a leaked one.
const MAX_HELD: usize = 4;

pub(crate) const REVISION_KEY: &str = "configRevision";
const SCHEMA_VERSION_KEY: &str = "schemaVersion";
const TIMESTAMP_KEY: &str = "timestamp";

/// Why a writer left `state.json` as it was. `status` is the outcome name of
/// the README.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Refusal {
    Conflict,
    IncompatibleSchema,
    /// The persisted file is not one this build rewrites.
    Invalid(String),
    /// The document the caller sent is refused.
    InvalidConfiguration(String),
    RevisionExhausted,
    FileTooLarge(String),
    BlocklistTooLarge(String),
    Io(String),
}

impl Refusal {
    pub(crate) fn status(&self) -> &'static str {
        match self {
            Self::Conflict => "conflict",
            Self::IncompatibleSchema => "incompatible_schema",
            Self::Invalid(_) => "invalid",
            Self::InvalidConfiguration(_) => "invalid_configuration",
            Self::RevisionExhausted => "revision_exhausted",
            Self::FileTooLarge(_) => "file_too_large",
            Self::BlocklistTooLarge(_) => "blocklist_too_large",
            Self::Io(_) => "io_failure",
        }
    }
}

// ---- Shared checks -------------------------------------------------------------

/// The `state.json` a writer may rewrite: missing (an empty document), or
/// readable, of the current schema, with every known key representable in
/// `f64` and both policy collections structurally valid.
pub(crate) fn read_writable(path: &Path) -> Result<JsonObject, Refusal> {
    match state_file::read(path) {
        StateRead::Missing => Ok(JsonObject::default()),
        StateRead::Valid(document) => {
            check_writable(&document)?;
            Ok(document)
        }
        StateRead::Invalid(reason) => Err(Refusal::Invalid(reason)),
        StateRead::TooLarge(bytes) => Err(Refusal::FileTooLarge(too_large_reason(bytes))),
        StateRead::Io(reason) => Err(Refusal::Io(reason)),
    }
}

fn check_writable(document: &JsonObject) -> Result<(), Refusal> {
    match store_revision::schema_compatibility(document) {
        SchemaCompatibility::Current => {}
        SchemaCompatibility::Incompatible { .. } => return Err(Refusal::IncompatibleSchema),
        SchemaCompatibility::Malformed => {
            return Err(Refusal::Invalid("unreadable schemaVersion".to_owned()))
        }
    }
    if let Some(key) = normalization::known_key_beyond_f64(document) {
        return Err(Refusal::Invalid(format!("{key} holds a number beyond f64")));
    }
    policy_structural::validate(document)
        .map(|_| ())
        .map_err(|rejection| Refusal::Invalid(rejection.to_string()))
}

/// `document` with both policy collections normalized, or why it is refused.
fn normalized(document: &JsonObject) -> Result<JsonObject, String> {
    match policy_structural::normalized_document(document) {
        Ok((_, RawJsonValue::Object(normalized))) => Ok(normalized),
        Ok(_) => Err("document is not an object".to_owned()),
        Err(rejection) => Err(rejection.to_string()),
    }
}

/// The structural and semantic verdict on a document a caller sends.
fn admit_policy(document: &JsonObject) -> Result<JsonObject, Refusal> {
    let normalized = normalized(document).map_err(Refusal::InvalidConfiguration)?;
    let policy = policy_structural::validate(&normalized)
        .map_err(|rejection| Refusal::InvalidConfiguration(rejection.to_string()))?;
    if let Some(rejection) = crate::ops_policy::runtime_snapshot(&policy).first_rejection() {
        return Err(Refusal::InvalidConfiguration(rejection.to_string()));
    }
    Ok(normalized)
}

/// The text a writer renames over `state.json`: `document` stamped with
/// schema version 1 and `timestamp` ([`state_file::file_text`]).
pub(crate) fn file_text(document: &JsonObject, timestamp: &RawNumber) -> Result<String, Refusal> {
    let mut stamped = document.clone();
    stamped.set(SCHEMA_VERSION_KEY, RawJsonValue::Number(RawNumber::from(1)));
    let mut timestamp = RawJsonValue::Number(timestamp.clone());
    // `timestamp(meta)` admitted it at most this long as an exact decimal.
    json_codec::normalize_numbers(&mut timestamp, MAX_TIMESTAMP_BYTES);
    stamped.set(TIMESTAMP_KEY, timestamp);
    state_file::file_text(&RawJsonValue::Object(stamped)).ok_or_else(|| {
        Refusal::FileTooLarge(format!(
            "the new state.json would exceed {MAX_STATE_FILE_BYTES} bytes"
        ))
    })
}

/// The values a caller sends, spelled as this writer spells the values it
/// sets (exact decimals), so only what the file already held keeps its
/// lexeme. Over 16 MiB of decimals cannot fit the file.
fn with_writer_numbers(document: &JsonObject) -> Result<JsonObject, Refusal> {
    let mut value = RawJsonValue::Object(document.clone());
    if !json_codec::normalize_numbers(&mut value, MAX_STATE_FILE_BYTES as usize) {
        return Err(Refusal::FileTooLarge(format!(
            "the values sent exceed {MAX_STATE_FILE_BYTES} bytes as exact decimals"
        )));
    }
    match value {
        RawJsonValue::Object(object) => Ok(object),
        _ => unreachable!("normalize_numbers keeps the object"),
    }
}

/// The widest timestamp [`MAX_TIMESTAMP_BYTES`] allows, for sizing a document
/// before its write.
fn widest_timestamp() -> RawNumber {
    match json_codec::parse(&"9".repeat(MAX_TIMESTAMP_BYTES), 1) {
        Ok(RawJsonValue::Number(number)) => number,
        _ => unreachable!("a run of digits is a JSON number"),
    }
}

pub(crate) fn write(path: &Path, text: &str) -> Result<(), Refusal> {
    state_file::write_atomic(path, text.as_bytes()).map_err(|error| io_refusal(path, &error))
}

fn io_refusal(path: &Path, error: &io::Error) -> Refusal {
    Refusal::Io(format!("cannot write {}: {error}", path.display()))
}

/// `meta.timestamp`: a finite number whose exact decimal fits
/// [`MAX_TIMESTAMP_BYTES`].
pub(crate) fn timestamp(meta: &JsonObject) -> Result<RawNumber, OpError> {
    match meta.get(TIMESTAMP_KEY) {
        Some(RawJsonValue::Number(number))
            if number.as_str().parse::<f64>().is_ok_and(f64::is_finite)
                && number.to_exact_decimal(MAX_TIMESTAMP_BYTES).is_some() =>
        {
            Ok(number.clone())
        }
        Some(_) => Err(op_meta::invalid(format!(
            "meta.timestamp must be a finite number of at most {MAX_TIMESTAMP_BYTES} digits"
        ))),
        None => Err(op_meta::invalid("meta.timestamp is required")),
    }
}

fn integer(meta: &JsonObject, field: &str) -> Result<i64, OpError> {
    match meta.get(field) {
        Some(RawJsonValue::Number(number)) => number
            .to_exact_i64()
            .filter(|value| *value >= 0)
            .ok_or_else(|| op_meta::invalid(format!("meta.{field} must be an integer >= 0"))),
        Some(_) => Err(op_meta::invalid(format!("meta.{field} must be an integer"))),
        None => Err(op_meta::invalid(format!("meta.{field} is required"))),
    }
}

fn doc1(request: &OpRequest<'_>) -> Result<JsonObject, OpError> {
    request
        .doc1
        .and_then(RawJsonValue::as_object)
        .cloned()
        .ok_or_else(|| OpError::InvalidArgument {
            part: crate::abi::Part::Doc1,
            message: "doc1 must be a JSON object".to_owned(),
        })
}

fn revision_value(revision: i64) -> RawJsonValue {
    RawJsonValue::Number(RawNumber::from(revision))
}

// ---- Blocklist limits ----------------------------------------------------------

/// Refuses a `blocklist` fragment above the limits of the module docs.
fn check_blocklist(fragment: &RawJsonValue) -> Result<(), Refusal> {
    crate::blocklist::check_limits(fragment).map_err(Refusal::BlocklistTooLarge)
}

// ---- Held transactions ---------------------------------------------------------

#[derive(Debug, Clone)]
struct Transaction {
    state_path: PathBuf,
    accepted: JsonObject,
    rollback: JsonObject,
}

/// Values handed out by id, the oldest dropped beyond [`MAX_HELD`].
struct Held<T> {
    prefix: &'static str,
    next: u64,
    items: VecDeque<(String, T)>,
}

impl<T> Held<T> {
    const fn new(prefix: &'static str) -> Self {
        Self {
            prefix,
            next: 0,
            items: VecDeque::new(),
        }
    }

    fn insert(&mut self, value: T) -> String {
        self.next += 1;
        let id = format!("{}-{}-{}", self.prefix, std::process::id(), self.next);
        if self.items.len() == MAX_HELD {
            self.items.pop_front();
        }
        self.items.push_back((id.clone(), value));
        id
    }

    fn get(&self, id: &str) -> Option<&T> {
        self.items.iter().find(|(key, _)| key == id).map(|(_, v)| v)
    }

    fn remove(&mut self, id: &str) -> Option<T> {
        let index = self.items.iter().position(|(key, _)| key == id)?;
        self.items.remove(index).map(|(_, value)| value)
    }
}

static TRANSACTIONS: Mutex<Held<Transaction>> = Mutex::new(Held::new("tx"));

fn held<T>(mutex: &Mutex<Held<T>>) -> MutexGuard<'_, Held<T>> {
    // Every critical section only moves whole values.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

// ---- write_atomic --------------------------------------------------------------

pub(crate) const WRITE_ATOMIC: OpSpec = OpSpec {
    name: "write_atomic",
    doc1: DocUse::Required,
    doc2: DocUse::Unused,
    run: run_write_atomic,
};

/// Replaces `state.json` with `doc1` as it is, every number as `doc1` spells
/// it ([`state_file::file_text`]), under the limits every writer applies: an
/// existing file above 16 MiB is kept, and a `blocklist` fragment above its
/// limits is refused.
fn run_write_atomic(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &["state_path"])?;
    let path = state_path(request.meta)?;
    let document = doc1(request)?;
    Ok(match write_document(path, &document) {
        Ok(()) => json!({"status": "written", "reason": null}),
        Err(refusal) => written_failure(&refusal),
    })
}

fn write_document(path: &Path, document: &JsonObject) -> Result<(), Refusal> {
    let text = state_file::file_text(&RawJsonValue::Object(document.clone())).ok_or_else(|| {
        Refusal::FileTooLarge(format!(
            "the new state.json would exceed {MAX_STATE_FILE_BYTES} bytes"
        ))
    })?;
    if let Some(fragment) = document.get(BLOCKLIST_KEY) {
        check_blocklist(fragment)?;
    }
    let _guard = lock(path, false).map_err(|error| Refusal::Io(error.to_string()))?;
    match state_file::read_raw(path) {
        Ok(_) => {}
        Err(StateRead::TooLarge(bytes)) => {
            return Err(Refusal::FileTooLarge(too_large_reason(bytes)))
        }
        Err(StateRead::Io(reason) | StateRead::Invalid(reason)) => return Err(Refusal::Io(reason)),
        Err(StateRead::Missing | StateRead::Valid(_)) => {
            unreachable!("read_raw reports a missing file as Ok(None)")
        }
    }
    write(path, &text)
}

/// `{status, reason}` of a write that did not happen. A size refusal needs no
/// reason beyond its status.
fn written_failure(refusal: &Refusal) -> Value {
    match refusal {
        Refusal::Io(reason) => json!({"status": "io_failure", "reason": reason}),
        other => json!({"status": other.status(), "reason": null}),
    }
}

// ---- cas_save_app_fallback -----------------------------------------------------

pub(crate) const CAS_SAVE_APP_FALLBACK: OpSpec = OpSpec {
    name: "cas_save_app_fallback",
    doc1: DocUse::Required,
    doc2: DocUse::Unused,
    run: run_cas_save_app_fallback,
};

/// The App's save while the Agent is unavailable: `doc1` over the persisted
/// document when the file is still at `expected_revision`. With
/// `preserve_persisted_blocklist_last_updated`, a `blocklist` the snapshot
/// carries keeps the `last_updated` the file holds, or none when it holds
/// none: the App never moves the refresh time the Agent stamped (F1D-02).
fn run_cas_save_app_fallback(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(
        request.meta,
        &[
            "state_path",
            "expected_revision",
            "timestamp",
            "preserve_persisted_blocklist_last_updated",
        ],
    )?;
    let path = state_path(request.meta)?;
    let expected = integer(request.meta, "expected_revision")?;
    let timestamp = timestamp(request.meta)?;
    let preserve_last_updated =
        op_meta::boolean(request.meta, "preserve_persisted_blocklist_last_updated")?;
    let snapshot = doc1(request)?;
    Ok(revision_outcome(cas_save(
        path,
        expected,
        &timestamp,
        preserve_last_updated,
        &snapshot,
    )))
}

fn cas_save(
    path: &Path,
    expected: i64,
    timestamp: &RawNumber,
    preserve_last_updated: bool,
    snapshot: &JsonObject,
) -> Result<i64, Refusal> {
    if expected == i64::MAX {
        return Err(Refusal::RevisionExhausted);
    }
    let snapshot = with_writer_numbers(&admit_policy(snapshot)?)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|error| Refusal::Io(format!("cannot create {}: {error}", parent.display())))?;
    }
    let _guard = lock(path, false).map_err(|error| Refusal::Io(error.to_string()))?;
    let mut document = read_writable(path)?;
    if store_revision::revision(&document) != expected {
        return Err(Refusal::Conflict);
    }
    let persisted_last_updated = crate::blocklist::persisted_last_updated(&document);
    for (key, value) in snapshot.iter() {
        document.set(key, value.clone());
    }
    // The Agent refuses a save whose merged document holds either, so the
    // fallback must not commit one the next Agent save could not keep.
    if normalization::allowlist(&document) == Allowlist::Invalid {
        return Err(Refusal::InvalidConfiguration(
            "allowlist is malformed".to_owned(),
        ));
    }
    if let Err(error) = normalization::history_settings(&document) {
        return Err(Refusal::InvalidConfiguration(error.to_string()));
    }
    let next = expected + 1;
    document.set(REVISION_KEY, revision_value(next));
    if let Some(mut fragment) = snapshot.get(BLOCKLIST_KEY).cloned() {
        if preserve_last_updated {
            crate::blocklist::set_last_updated(&mut fragment, persisted_last_updated);
        }
        check_blocklist(&fragment)?;
        document.set(BLOCKLIST_KEY, fragment);
    }
    write(path, &file_text(&document, timestamp)?)?;
    Ok(next)
}

/// `{status, revision}` of `cas_save_app_fallback`.
fn revision_outcome(result: Result<i64, Refusal>) -> Value {
    match result {
        Ok(revision) => json!({"status": "written", "revision": revision}),
        Err(refusal) => json!({"status": refusal.status(), "revision": null}),
    }
}

// ---- prepare_full_config_save --------------------------------------------------

pub(crate) const PREPARE_FULL_CONFIG_SAVE: OpSpec = OpSpec {
    name: "prepare_full_config_save",
    doc1: DocUse::Required,
    doc2: DocUse::Unused,
    run: run_prepare_full_config_save,
};

/// The answer of `prepare_full_config_save`, every member present.
#[derive(Default)]
struct Prepared {
    status: &'static str,
    next_revision: Option<i64>,
    authoritative_revision: Option<i64>,
    accepted: Option<String>,
    rollback: Option<String>,
    detail: Option<&'static str>,
    tx_id: Option<String>,
}

impl Prepared {
    fn refused(status: &'static str) -> Self {
        Self {
            status,
            ..Self::default()
        }
    }

    fn data(self) -> Value {
        let encode = |text: Option<String>| text.map(|text| crate::base64::encode(text.as_bytes()));
        let mut data = json!({
            "status": self.status,
            "next_revision": self.next_revision,
            "authoritative_revision": self.authoritative_revision,
            "accepted_document_b64": encode(self.accepted),
            "rollback_document_b64": encode(self.rollback),
            "detail": self.detail,
        });
        if let Some(tx_id) = self.tx_id {
            data["tx_id"] = Value::String(tx_id);
        }
        data
    }
}

/// Admission and classification of an Agent save, before anything is
/// written: `MacDNSAgent.saveFullConfigTransactionLocked` up to its first
/// write. An accepted save holds its documents under `tx_id` for
/// `commit_full_config_write` and `rollback_full_config_write`. The caller
/// keeps `state.json.lock` from this call until the transaction ends.
fn run_prepare_full_config_save(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &["state_path"])?;
    let path = state_path(request.meta)?;
    let client = doc1(request)?;
    Ok(prepare(path, &client).data())
}

fn prepare(path: &Path, client: &JsonObject) -> Prepared {
    if admit_policy(client).is_err() {
        return Prepared::refused("invalid_configuration");
    }
    let Ok(_guard) = lock(path, false) else {
        return Prepared::refused("persistence_failure");
    };
    let persisted = match state_file::read(path) {
        StateRead::Missing => normalization::defaults(),
        StateRead::Valid(document) => {
            if store_revision::schema_compatibility(&document) != SchemaCompatibility::Current {
                return Prepared::refused("persistence_failure");
            }
            match normalization::normalize_full_config(&document, None) {
                Ok(normalized) => normalized,
                Err(_) => return Prepared::refused("persistence_failure"),
            }
        }
        StateRead::TooLarge(_) => {
            return Prepared {
                detail: Some("file_too_large"),
                ..Prepared::refused("persistence_failure")
            }
        }
        StateRead::Invalid(_) | StateRead::Io(_) => {
            return Prepared::refused("persistence_failure")
        }
    };
    // The Agent owns the persisted fragment: a client never writes it.
    let Ok(candidate) = with_writer_numbers(&normalization::strip_blocklist(client)) else {
        return Prepared {
            authoritative_revision: Some(store_revision::revision(&persisted)),
            detail: Some("too_large"),
            ..Prepared::refused("persistence_failure")
        };
    };
    let Ok(full) = normalization::normalize_full_config(&candidate, Some(&persisted)) else {
        return Prepared::refused("invalid_configuration");
    };
    if !matches!(normalization::allowlist(&full), Allowlist::Valid(_))
        || normalization::history_settings(&full).is_err()
    {
        return Prepared::refused("invalid_configuration");
    }

    let authoritative = store_revision::revision(&persisted);
    let next = match store_revision::classify_documents(&full, &persisted) {
        Classification::Accept { next_revision } => next_revision,
        Classification::Idempotent => {
            return Prepared {
                authoritative_revision: Some(authoritative),
                ..Prepared::refused("already_committed")
            }
        }
        Classification::Conflict => {
            return Prepared {
                authoritative_revision: Some(authoritative),
                ..Prepared::refused("conflict")
            }
        }
    };
    let mut accepted = full;
    accepted.set(REVISION_KEY, revision_value(next));
    let mut rollback = persisted;
    rollback.set(REVISION_KEY, revision_value(next));

    let failure = |detail: &'static str| Prepared {
        authoritative_revision: Some(authoritative),
        detail: Some(detail),
        ..Prepared::refused("persistence_failure")
    };
    let widest = widest_timestamp();
    if file_text(&accepted, &widest).is_err() || file_text(&rollback, &widest).is_err() {
        return failure("too_large");
    }
    if let Some(fragment) = accepted.get(BLOCKLIST_KEY) {
        if check_blocklist(fragment).is_err() {
            return failure("blocklist_too_large");
        }
    }
    // Swift decodes both with Foundation, so it gets the view Foundation can
    // hold. The transaction keeps the documents themselves: the commit and the
    // rollback write every key the file held.
    let (Some(accepted_text), Some(rollback_text)) = (
        answer_text(&store_read::foundation_view(&accepted).0),
        answer_text(&store_read::foundation_view(&rollback).0),
    ) else {
        return failure("too_large");
    };
    let tx_id = held(&TRANSACTIONS).insert(Transaction {
        state_path: path.to_owned(),
        accepted,
        rollback,
    });
    Prepared {
        status: "accepted",
        next_revision: Some(next),
        authoritative_revision: Some(authoritative),
        accepted: Some(accepted_text),
        rollback: Some(rollback_text),
        detail: None,
        tx_id: Some(tx_id),
    }
}

/// A document as an answer carries it: keys sorted, every number as it was
/// written, so the text never grows past what was read or sent. Readers
/// decode it as a value.
fn answer_text(document: &JsonObject) -> Option<String> {
    json_codec::to_lexeme_json_text(&RawJsonValue::Object(document.clone()), MAX_DOC_BYTES, true)
}

// ---- commit / rollback / discard -----------------------------------------------

pub(crate) const COMMIT_FULL_CONFIG_WRITE: OpSpec = OpSpec {
    name: "commit_full_config_write",
    doc1: DocUse::Unused,
    doc2: DocUse::Unused,
    run: run_commit,
};

pub(crate) const ROLLBACK_FULL_CONFIG_WRITE: OpSpec = OpSpec {
    name: "rollback_full_config_write",
    doc1: DocUse::Unused,
    doc2: DocUse::Unused,
    run: run_rollback,
};

pub(crate) const DISCARD_FULL_CONFIG_TX: OpSpec = OpSpec {
    name: "discard_full_config_tx",
    doc1: DocUse::Unused,
    doc2: DocUse::Unused,
    run: run_discard_tx,
};

fn run_commit(request: &OpRequest<'_>) -> Result<Value, OpError> {
    write_transaction(request, |tx| &tx.accepted)
}

fn run_rollback(request: &OpRequest<'_>) -> Result<Value, OpError> {
    write_transaction(request, |tx| &tx.rollback)
}

/// Writes one document of a prepared transaction. The transaction stays
/// held, so a commit can still be rolled back.
fn write_transaction(
    request: &OpRequest<'_>,
    document: fn(&Transaction) -> &JsonObject,
) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &["tx_id", "timestamp"])?;
    let tx_id = op_meta::string(request.meta, "tx_id")?;
    let timestamp = timestamp(request.meta)?;
    let Some((path, text)) = held(&TRANSACTIONS)
        .get(tx_id)
        .map(|tx| (tx.state_path.clone(), file_text(document(tx), &timestamp)))
    else {
        return Ok(json!({"status": "unknown_transaction"}));
    };
    let result = text.and_then(|text| {
        let _guard = lock(&path, false).map_err(|error| Refusal::Io(error.to_string()))?;
        write(&path, &text)
    });
    Ok(match result {
        Ok(()) => json!({"status": "written", "reason": null}),
        Err(refusal) => written_failure(&refusal),
    })
}

fn run_discard_tx(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &["tx_id"])?;
    held(&TRANSACTIONS).remove(op_meta::string(request.meta, "tx_id")?);
    Ok(json!({"status": "discarded"}))
}

// ---- rollback_config -----------------------------------------------------------

pub(crate) const ROLLBACK_CONFIG: OpSpec = OpSpec {
    name: "rollback_config",
    doc1: DocUse::Required,
    doc2: DocUse::Unused,
    run: run_rollback_config,
};

/// The previous document at the revision the failed save consumed, so a
/// retry of that save is a conflict instead of a silent overwrite.
fn run_rollback_config(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &["consumed_revision"])?;
    let consumed = integer(request.meta, "consumed_revision")?;
    let mut document = doc1(request)?;
    document.set(REVISION_KEY, revision_value(consumed));
    let text = answer_text(&document).ok_or_else(|| OpError::InvalidArgument {
        part: crate::abi::Part::Doc1,
        message: format!("doc1 exceeds {MAX_DOC_BYTES} bytes once written out"),
    })?;
    Ok(json!({"document_b64": crate::base64::encode(text.as_bytes())}))
}

#[cfg(test)]
mod tests;
