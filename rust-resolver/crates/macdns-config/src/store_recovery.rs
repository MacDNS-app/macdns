// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! The raw read of `state.json` and what the Agent does with the file it
//! finds at launch (`Tests/Fixtures/config-abi/README.md`, "Store ops").
//!
//! - `load_raw` returns the document as read, in the view Foundation can
//!   decode (`store_read::foundation_view`), under the lock unless the caller
//!   already holds it. A file recovery would move aside for its schema or
//!   settings is `invalid`.
//! - `recovery_decision` judges the file without changing it.
//! - `bootstrap_state` judges it and acts under one hold of the lock: a
//!   missing file gets the defaults, an unusable one is moved aside verbatim
//!   and replaced by the defaults, and every other file is left untouched.
//!
//! The file is moved aside only when this build read it and found it
//! unusable. A newer schema, a file above 16 MiB, an I/O failure and a lock
//! that cannot be taken all leave it exactly as it was.

use crate::abi::MAX_DOC_BYTES;
use crate::file_lock::{self, StateLockGuard};
use crate::json_codec::{self, JsonObject, RawJsonValue, RawNumber};
use crate::normalization;
use crate::op_meta;
use crate::ops::{DocUse, OpError, OpRequest, OpSpec};
use crate::policy_structural;
use crate::state_file::{self, StateRead, MAX_STATE_FILE_BYTES};
use crate::store_read;
use crate::store_revision::{self, SchemaCompatibility};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::io;
use std::path::Path;

/// What to do with the `state.json` found at launch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recovery {
    UseExisting,
    CreateDefaults,
    /// Move the file to `quarantine_name` beside it, then write the defaults.
    QuarantineThenCreateDefaults {
        quarantine_name: String,
        reason: String,
    },
    /// Written by a newer build: keep it.
    RefuseIncompatible {
        version: i64,
    },
    /// Not judged (unreadable, too large, lock or I/O failure), or an action
    /// that failed: keep what is on disk.
    RefuseUnreadable {
        reason: String,
    },
}

/// The decision for one read of the file. `existing_names` lists the
/// directory, so a quarantine never takes the name of an earlier one.
pub fn decide(read: &StateRead, existing_names: &HashSet<String>, file_name: &str) -> Recovery {
    let quarantine = |reason: String| Recovery::QuarantineThenCreateDefaults {
        quarantine_name: quarantine_name(file_name, quarantine_revision(read), existing_names),
        reason,
    };
    let document = match read {
        StateRead::Missing => return Recovery::CreateDefaults,
        StateRead::TooLarge(bytes) => {
            return Recovery::RefuseUnreadable {
                reason: too_large_reason(*bytes),
            }
        }
        StateRead::Io(reason) => {
            return Recovery::RefuseUnreadable {
                reason: reason.clone(),
            }
        }
        StateRead::Invalid(reason) => return quarantine(reason.clone()),
        StateRead::Valid(document) => document,
    };
    match judge_schema_and_settings(document) {
        Judgement::Incompatible { version } => return Recovery::RefuseIncompatible { version },
        Judgement::Unusable(reason) => return quarantine(reason),
        Judgement::Current => {}
    }
    match policy_structural::validate(document) {
        Ok(_) => Recovery::UseExisting,
        Err(_) => quarantine("malformed customZones or dnsOverrides".to_owned()),
    }
}

/// The verdict on a document's schema and settings, before its policy.
enum Judgement {
    Current,
    /// Written by a newer build: kept, and refused by every writer.
    Incompatible {
        version: i64,
    },
    /// A malformed `schemaVersion` or a setting holding a number `f64`
    /// cannot hold.
    Unusable(String),
}

/// Judged on the file's own text, never on a Foundation view of it:
/// Foundation reads `schemaVersion` `1.0000000000000001` as 1, and the view
/// leaves out a setting beyond `f64`. Recovery and `load_raw` share it, so
/// the Agent never applies a file its bootstrap moves aside.
fn judge_schema_and_settings(document: &JsonObject) -> Judgement {
    match store_revision::schema_compatibility(document) {
        SchemaCompatibility::Incompatible { version } => Judgement::Incompatible { version },
        SchemaCompatibility::Malformed => {
            Judgement::Unusable("unreadable schemaVersion".to_owned())
        }
        SchemaCompatibility::Current => match normalization::known_key_beyond_f64(document) {
            Some(key) => Judgement::Unusable(format!("{key} holds a number beyond f64")),
            None => Judgement::Current,
        },
    }
}

/// The revision a quarantine is named after: the file's revision when it
/// parsed, 0 when it did not.
fn quarantine_revision(read: &StateRead) -> i64 {
    match read {
        StateRead::Valid(document) => store_revision::revision(document),
        _ => 0,
    }
}

/// `<file_name>.quarantine-<revision>`, or the first `-2`, `-3`, ... suffix
/// of it that `existing_names` does not hold.
pub fn quarantine_name(file_name: &str, revision: i64, existing_names: &HashSet<String>) -> String {
    let base = format!("{file_name}.quarantine-{revision}");
    if !existing_names.contains(&base) {
        return base;
    }
    (2u64..)
        .map(|attempt| format!("{base}-{attempt}"))
        .find(|name| !existing_names.contains(name))
        .expect("a finite set leaves a free suffix")
}

pub(crate) fn too_large_reason(bytes: u64) -> String {
    format!("state.json is {bytes} bytes, above the {MAX_STATE_FILE_BYTES}-byte limit")
}

/// The `state_path` of `meta`: absolute and naming a file, as the lock
/// requires. Anything else is the caller's error, not an outcome.
pub(crate) fn state_path(meta: &JsonObject) -> Result<&Path, OpError> {
    let path = Path::new(op_meta::string(meta, "state_path")?);
    match file_lock::lock_path_for(path) {
        Ok(_) => Ok(path),
        Err(error) => Err(op_meta::invalid(format!("meta.state_path: {error}"))),
    }
}

/// The lock for `path`, unless the caller says it holds it.
pub(crate) fn lock(
    path: &Path,
    assume_locked: bool,
) -> Result<Option<StateLockGuard>, file_lock::LockError> {
    if assume_locked {
        return Ok(None);
    }
    file_lock::acquire(path).map(Some)
}

/// The names in the directory of `state_path`. A directory that cannot be
/// listed yields none: the no-replace rename still protects every name.
fn directory_names(state_path: &Path) -> HashSet<String> {
    std::fs::read_dir(directory(state_path))
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default()
}

fn directory(state_path: &Path) -> &Path {
    state_path.parent().unwrap_or(Path::new("/"))
}

fn file_name(state_path: &Path) -> String {
    state_path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn decision_data(recovery: &Recovery) -> Value {
    let (decision, quarantine_name, version, reason) = match recovery {
        Recovery::UseExisting => ("use_existing", None, None, None),
        Recovery::CreateDefaults => ("create_defaults", None, None, None),
        Recovery::QuarantineThenCreateDefaults {
            quarantine_name,
            reason,
        } => (
            "quarantine_then_create_defaults",
            Some(quarantine_name),
            None,
            Some(reason),
        ),
        Recovery::RefuseIncompatible { version } => {
            ("refuse_incompatible", None, Some(*version), None)
        }
        Recovery::RefuseUnreadable { reason } => ("refuse_unreadable", None, None, Some(reason)),
    };
    json!({
        "decision": decision,
        "quarantine_name": quarantine_name,
        "version": version,
        "reason": reason,
    })
}

// ---- load_raw ----------------------------------------------------------------

pub(crate) const LOAD_RAW: OpSpec = OpSpec {
    name: "load_raw",
    doc1: DocUse::Unused,
    doc2: DocUse::Unused,
    run: run_load_raw,
};

fn run_load_raw(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &["state_path", "assume_locked"])?;
    let path = state_path(request.meta)?;
    let assume_locked = op_meta::boolean(request.meta, "assume_locked")?;
    let read = match lock(path, assume_locked) {
        Ok(_guard) => state_file::read(path),
        Err(error) => return Ok(status("io_failure", &error.to_string())),
    };
    Ok(match read {
        StateRead::Missing => json!({"status": "missing"}),
        StateRead::Valid(document) => {
            if let Judgement::Unusable(reason) = judge_schema_and_settings(&document) {
                return Ok(status("invalid", &reason));
            }
            let revision = store_revision::revision(&document);
            // Sorted keys, every number as the file wrote it: the text never
            // grows past the file, so another op takes it back as a document.
            // The Agent decodes it with Foundation, so it gets the view
            // Foundation can hold. Every writer reads the file itself.
            let text = json_codec::to_lexeme_json_text(
                &RawJsonValue::Object(store_read::foundation_view(&document).0),
                MAX_DOC_BYTES,
                true,
            );
            match text {
                Some(text) => json!({
                    "status": "valid",
                    "document_b64": crate::base64::encode(text.as_bytes()),
                    "extracted_revision": revision,
                }),
                None => status(
                    "file_too_large",
                    &format!("state.json holds more than {MAX_DOC_BYTES} bytes as UTF-8"),
                ),
            }
        }
        StateRead::Invalid(reason) => status("invalid", &reason),
        StateRead::TooLarge(bytes) => status("file_too_large", &too_large_reason(bytes)),
        StateRead::Io(reason) => status("io_failure", &reason),
    })
}

fn status(status: &str, reason: &str) -> Value {
    json!({"status": status, "reason": reason})
}

// ---- recovery_decision -------------------------------------------------------

pub(crate) const RECOVERY_DECISION: OpSpec = OpSpec {
    name: "recovery_decision",
    doc1: DocUse::Unused,
    doc2: DocUse::Unused,
    run: run_recovery_decision,
};

fn run_recovery_decision(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &["state_path"])?;
    let path = state_path(request.meta)?;
    let recovery = match file_lock::acquire(path) {
        Ok(_guard) => decide(
            &state_file::read(path),
            &directory_names(path),
            &file_name(path),
        ),
        Err(error) => Recovery::RefuseUnreadable {
            reason: error.to_string(),
        },
    };
    Ok(decision_data(&recovery))
}

// ---- bootstrap_state ---------------------------------------------------------

pub(crate) const BOOTSTRAP_STATE: OpSpec = OpSpec {
    name: "bootstrap_state",
    doc1: DocUse::Unused,
    doc2: DocUse::Unused,
    run: run_bootstrap_state,
};

/// The defaults hold no `blocklist`: the Agent's `blocklist_bootstrap`
/// writes the fragment next.
fn run_bootstrap_state(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &["state_path", "timestamp"])?;
    let path = state_path(request.meta)?;
    let timestamp = match request.meta.get("timestamp") {
        Some(RawJsonValue::Number(number))
            if number.as_str().parse::<f64>().is_ok_and(f64::is_finite) =>
        {
            number.clone()
        }
        Some(_) => return Err(op_meta::invalid("meta.timestamp must be a finite number")),
        None => return Err(op_meta::invalid("meta.timestamp is required")),
    };
    let recovery = match file_lock::acquire(path) {
        Ok(_guard) => bootstrap(path, timestamp),
        Err(error) => Recovery::RefuseUnreadable {
            reason: error.to_string(),
        },
    };
    Ok(decision_data(&recovery))
}

/// [`decide`], then the action it names. Runs under the lock. An action
/// that fails is reported as `RefuseUnreadable`, naming what was done.
fn bootstrap(path: &Path, timestamp: RawNumber) -> Recovery {
    let read = state_file::read(path);
    let mut existing = directory_names(path);
    let name = file_name(path);
    let mut recovery = decide(&read, &existing, &name);
    match &mut recovery {
        Recovery::CreateDefaults => {
            if let Err(error) = write_defaults(path, timestamp) {
                return Recovery::RefuseUnreadable {
                    reason: format!("cannot write the default state.json: {error}"),
                };
            }
        }
        Recovery::QuarantineThenCreateDefaults {
            quarantine_name, ..
        } => {
            // A name taken since the listing moves on to the next suffix.
            loop {
                let target = directory(path).join(&*quarantine_name);
                match state_file::rename_no_replace(path, &target) {
                    Ok(()) => break,
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                        existing.insert(std::mem::take(quarantine_name));
                        *quarantine_name =
                            self::quarantine_name(&name, quarantine_revision(&read), &existing);
                    }
                    Err(error) => {
                        return Recovery::RefuseUnreadable {
                            reason: format!("cannot move state.json to {quarantine_name}: {error}"),
                        }
                    }
                }
            }
            if let Err(error) = write_defaults(path, timestamp) {
                return Recovery::RefuseUnreadable {
                    reason: format!(
                        "moved state.json to {quarantine_name} but cannot write the defaults: {error}"
                    ),
                };
            }
        }
        Recovery::UseExisting
        | Recovery::RefuseIncompatible { .. }
        | Recovery::RefuseUnreadable { .. } => {}
    }
    recovery
}

/// The defaults stamped with schema version 1 and `timestamp`, in the layout
/// every MacDNS build writes. The timestamp is the writer's own value, so it
/// is written as its exact decimal.
fn write_defaults(path: &Path, timestamp: RawNumber) -> io::Result<()> {
    let too_large = || io::Error::new(io::ErrorKind::InvalidData, "the defaults exceed 16 MiB");
    let mut document = normalization::defaults();
    document.set("schemaVersion", RawJsonValue::Number(RawNumber::from(1)));
    let mut timestamp = RawJsonValue::Number(timestamp);
    if !json_codec::normalize_numbers(&mut timestamp, MAX_STATE_FILE_BYTES as usize) {
        return Err(too_large());
    }
    document.set("timestamp", timestamp);
    let text = state_file::file_text(&RawJsonValue::Object(document)).ok_or_else(too_large)?;
    state_file::write_atomic(path, text.as_bytes())
}

#[cfg(test)]
mod tests;
