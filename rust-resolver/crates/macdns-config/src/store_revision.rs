// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Revisions, schema versions and the key-subset comparison of `state.json`
//! (decision 6 of the Wave 1 plan: exact RFC 8259 decimals, never `f64`).
//!
//! The store ops here (`Tests/Fixtures/config-abi/README.md`, "Pure ops" and
//! "Reads") are the only implementation of these rules. The Swift
//! `ConfigRevisionPolicy`, `ConfigSchemaPolicy` and
//! `FullConfigSaveCoordinator` only forward to them.

use std::collections::{HashMap, HashSet};

use serde_json::{json, Value};

use crate::abi::{Part, MAX_DOC_BYTES};
use crate::json_codec::{self, IntegerField, JsonObject, RawJsonValue};
use crate::op_meta;
use crate::ops::{operational_failure, DocUse, OpError, OpRequest, OpSpec};

const REVISION_KEY: &str = "configRevision";
const TIMESTAMP_KEY: &str = "timestamp";

/// The schema version this build writes.
const CURRENT_SCHEMA_VERSION: i64 = 1;

/// The outcome of a save sent on `expected` against a file at `current`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Classification {
    /// The save applies and produces `next_revision`.
    Accept { next_revision: i64 },
    /// The save is a retry of the one that produced `current`.
    Idempotent,
    /// The file moved on without this save. It is never overwritten.
    Conflict,
}

/// Classifies a save of `incoming` against `persisted`: each revision is
/// [`revision`], and a retry is idempotent when both documents hold the same exact value under
/// every key but `configRevision` and `timestamp` ([`json_codec::same_value`]).
/// The values are compared directly, never as text, so a document whose
/// exact decimals would pass any size limit still compares.
pub fn classify_documents(incoming: &JsonObject, persisted: &JsonObject) -> Classification {
    classify_with(revision(incoming), revision(persisted), || {
        same_payload(incoming, persisted)
    })
}

fn same_payload(incoming: &JsonObject, persisted: &JsonObject) -> bool {
    let counted = |(key, _): &(&str, &RawJsonValue)| *key != REVISION_KEY && *key != TIMESTAMP_KEY;
    let mut pending = Vec::new();
    json_codec::same_members(
        incoming.iter().filter(counted),
        persisted.iter().filter(counted),
        &mut pending,
    ) && pending
        .into_iter()
        .all(|(a, b)| json_codec::same_value(a, b))
}

fn classify_with(
    expected: i64,
    current: i64,
    same_payload: impl FnOnce() -> bool,
) -> Classification {
    if expected == current && current < i64::MAX {
        return Classification::Accept {
            next_revision: current + 1,
        };
    }
    if expected < i64::MAX && expected + 1 == current && same_payload() {
        return Classification::Idempotent;
    }
    Classification::Conflict
}

/// `configRevision` as an exact integer in `0..=i64::MAX`. Absent and every
/// other value (a real fraction, a negative, a bool, a string, `null`,
/// `9223372036854775808` or more) is 0.
pub fn revision(document: &JsonObject) -> i64 {
    match json_codec::config_revision_field(document) {
        IntegerField::Value(revision) => revision,
        IntegerField::Absent | IntegerField::Invalid => 0,
    }
}

/// The document without `configRevision` and `timestamp`, keys sorted by
/// byte at every level, numbers as normalized exact decimals. `None` when
/// that text would exceed the 96 MiB a document may have.
pub fn canonical_payload(document: &JsonObject) -> Option<String> {
    let mut payload = document.clone();
    payload.remove(REVISION_KEY);
    payload.remove(TIMESTAMP_KEY);
    json_codec::to_canonical_json_text(&RawJsonValue::Object(payload), MAX_DOC_BYTES)
}

/// Whether `first` and `second` hold the same exact value under every key of
/// `keys` (both lacking a key counts as the same), compared as
/// [`json_codec::same_value`]. `configRevision` and `timestamp` never count.
pub fn same_key_subset(keys: &[String], first: &JsonObject, second: &JsonObject) -> bool {
    let first: HashMap<&str, &RawJsonValue> = first.iter().collect();
    let second: HashMap<&str, &RawJsonValue> = second.iter().collect();
    let keys: HashSet<&str> = keys
        .iter()
        .map(String::as_str)
        .filter(|key| *key != REVISION_KEY && *key != TIMESTAMP_KEY)
        .collect();
    keys.into_iter()
        .all(|key| match (first.get(key), second.get(key)) {
            (None, None) => true,
            (Some(a), Some(b)) => json_codec::same_value(a, b),
            _ => false,
        })
}

/// How a document's `schemaVersion` reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemaCompatibility {
    /// Absent or exactly 1.
    Current,
    /// An exact integer in `2..=i64::MAX`: written by a newer build.
    Incompatible { version: i64 },
    /// Anything else, 0 and real fractions included.
    Malformed,
}

pub fn schema_compatibility(document: &JsonObject) -> SchemaCompatibility {
    match json_codec::schema_version_field(document) {
        IntegerField::Absent => SchemaCompatibility::Current,
        IntegerField::Value(CURRENT_SCHEMA_VERSION) => SchemaCompatibility::Current,
        IntegerField::Value(version) => SchemaCompatibility::Incompatible { version },
        IntegerField::Invalid => SchemaCompatibility::Malformed,
    }
}

fn document(value: Option<&RawJsonValue>, part: Part) -> Result<&JsonObject, OpError> {
    value
        .and_then(RawJsonValue::as_object)
        .ok_or_else(|| OpError::InvalidArgument {
            part,
            message: format!("{} must be a JSON object", part.as_str()),
        })
}

pub(crate) const REVISION_EXTRACT: OpSpec = OpSpec {
    name: "revision_extract",
    doc1: DocUse::Required,
    doc2: DocUse::Unused,
    run: run_revision_extract,
};

fn run_revision_extract(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &[])?;
    let document = document(request.doc1, Part::Doc1)?;
    Ok(json!({"revision": revision(document)}))
}

pub(crate) const REVISION_CANONICAL_PAYLOAD: OpSpec = OpSpec {
    name: "revision_canonical_payload",
    doc1: DocUse::Required,
    doc2: DocUse::Unused,
    run: run_revision_canonical_payload,
};

fn run_revision_canonical_payload(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &[])?;
    let document = document(request.doc1, Part::Doc1)?;
    Ok(match canonical_payload(document) {
        Some(payload) => json!({"payload": payload}),
        None => operational_failure("too_large", "the canonical payload exceeds 96 MiB"),
    })
}

pub(crate) const COMPARE_KEY_SUBSET: OpSpec = OpSpec {
    name: "compare_key_subset",
    doc1: DocUse::Required,
    doc2: DocUse::Required,
    run: run_compare_key_subset,
};

fn run_compare_key_subset(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &["keys"])?;
    let keys = op_meta::string_array(request.meta, "keys")?;
    let first = document(request.doc1, Part::Doc1)?;
    let second = document(request.doc2, Part::Doc2)?;
    Ok(json!({"equal": same_key_subset(&keys, first, second)}))
}

pub(crate) const SCHEMA_COMPATIBILITY: OpSpec = OpSpec {
    name: "schema_compatibility",
    doc1: DocUse::Required,
    doc2: DocUse::Unused,
    run: run_schema_compatibility,
};

fn run_schema_compatibility(request: &OpRequest<'_>) -> Result<Value, OpError> {
    op_meta::expect_fields(request.meta, &[])?;
    let document = document(request.doc1, Part::Doc1)?;
    Ok(match schema_compatibility(document) {
        SchemaCompatibility::Current => json!({"compatibility": "current", "version": null}),
        SchemaCompatibility::Incompatible { version } => {
            json!({"compatibility": "incompatible", "version": version})
        }
        SchemaCompatibility::Malformed => json!({"compatibility": "malformed", "version": null}),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The revision rules with payloads that match when their bytes do.
    fn classify(expected: i64, current: i64, incoming: &[u8], persisted: &[u8]) -> Classification {
        classify_with(expected, current, || incoming == persisted)
    }

    fn object(text: &str) -> JsonObject {
        match json_codec::parse(text, json_codec::MAX_JSON_DEPTH).expect("valid JSON") {
            RawJsonValue::Object(object) => object,
            other => panic!("not an object: {other:?}"),
        }
    }

    #[test]
    fn accept_needs_the_current_revision_and_room_for_the_next() {
        assert_eq!(
            classify(4, 4, b"a", b"b"),
            Classification::Accept { next_revision: 5 }
        );
        assert_eq!(
            classify(i64::MAX - 1, i64::MAX - 1, b"", b""),
            Classification::Accept {
                next_revision: i64::MAX
            }
        );
        assert_eq!(
            classify(i64::MAX, i64::MAX, b"", b""),
            Classification::Conflict
        );
    }

    #[test]
    fn only_an_identical_retry_one_behind_is_idempotent() {
        assert_eq!(classify(4, 5, b"same", b"same"), Classification::Idempotent);
        assert_eq!(classify(4, 5, b"new", b"old"), Classification::Conflict);
        assert_eq!(classify(3, 5, b"same", b"same"), Classification::Conflict);
        assert_eq!(classify(6, 5, b"", b""), Classification::Conflict);
    }

    #[test]
    fn payloads_are_built_only_for_a_retry() {
        let mut compared = false;
        let accepted = classify_with(7, 7, || {
            compared = true;
            true
        });
        assert_eq!(accepted, Classification::Accept { next_revision: 8 });
        assert!(!compared);
    }

    #[test]
    fn revision_reads_exact_integers_only() {
        for (text, expected) in [
            ("{}", 0),
            (r#"{"configRevision":7.0}"#, 7),
            (r#"{"configRevision":1e16}"#, 10_000_000_000_000_000),
            (
                r#"{"configRevision":92233720368547758e2}"#,
                9_223_372_036_854_775_800,
            ),
            (r#"{"configRevision":2.0000000000000004}"#, 0),
            (r#"{"configRevision":-1}"#, 0),
            (r#"{"configRevision":true}"#, 0),
            (r#"{"configRevision":"7"}"#, 0),
            (r#"{"configRevision":9223372036854775808}"#, 0),
        ] {
            assert_eq!(revision(&object(text)), expected, "{text}");
        }
    }

    #[test]
    fn canonical_payload_drops_revision_and_timestamp_and_sorts() {
        let payload = canonical_payload(&object(
            r#"{"configRevision":7,"timestamp":1,"b":[1.200,7.0],"a":{"d":1,"c":"x/y"}}"#,
        ));
        assert_eq!(
            payload.as_deref(),
            Some(r#"{"a":{"c":"x/y","d":1},"b":[1.2,7]}"#)
        );
    }

    #[test]
    fn canonical_payload_refuses_a_text_beyond_the_document_limit() {
        assert_eq!(canonical_payload(&object(r#"{"n":1e200000000}"#)), None);
    }

    #[test]
    fn key_subset_compares_exact_values_of_the_listed_keys_only() {
        let keys = |list: &[&str]| list.iter().map(|k| (*k).to_owned()).collect::<Vec<_>>();
        assert!(same_key_subset(
            &keys(&["x"]),
            &object(r#"{"x":7.1,"y":1}"#),
            &object(r#"{"x":7.10000000000000000,"y":2}"#)
        ));
        assert!(!same_key_subset(
            &keys(&["x"]),
            &object(r#"{"x":2.0000000000000001}"#),
            &object(r#"{"x":2}"#)
        ));
        assert!(same_key_subset(
            &keys(&["gone", "configRevision"]),
            &object(r#"{"configRevision":1}"#),
            &object(r#"{"configRevision":2}"#)
        ));
        assert!(!same_key_subset(
            &keys(&["a"]),
            &object(r#"{"a":1}"#),
            &object(r#"{"b":1}"#)
        ));
        assert!(!same_key_subset(
            &keys(&["a"]),
            &object(r#"{"a":1e200000000}"#),
            &object(r#"{"a":1e200000001}"#)
        ));
    }

    /// Gate 8: equal decimals whose exact expansion would pass 96 MiB still
    /// compare equal, and a retry of such a save is idempotent.
    #[test]
    fn exact_values_compare_without_expanding_the_decimals() {
        let keys = vec!["a".to_owned()];
        assert!(same_key_subset(
            &keys,
            &object(r#"{"a":1e-100663297}"#),
            &object(r#"{"a":10e-100663298}"#)
        ));
        assert!(!same_key_subset(
            &keys,
            &object(r#"{"a":1e-100663297}"#),
            &object(r#"{"a":1e-100663298}"#)
        ));
        assert_eq!(
            classify_documents(
                &object(r#"{"configRevision":6,"a":[1e-100663297,{"b":1e200000000}]}"#),
                &object(r#"{"a":[10e-100663298,{"b":0.1e200000001}],"configRevision":7}"#),
            ),
            Classification::Idempotent
        );
    }

    /// The approved classification vectors of the former
    /// `revision_classify_documents` fixture, through the classification the
    /// writers run.
    #[test]
    fn documents_classify_by_exact_revision_and_payload() {
        let max = i64::MAX;
        for (incoming, persisted, expected) in [
            (
                r#"{"configRevision":7,"isEnabled":true}"#,
                r#"{"configRevision":7,"isEnabled":false}"#,
                Classification::Accept { next_revision: 8 },
            ),
            (
                r#"{"configRevision":7,"isEnabled":true,"timestamp":1}"#,
                r#"{"configRevision":8,"isEnabled":true,"timestamp":2}"#,
                Classification::Idempotent,
            ),
            (
                r#"{"configRevision":7,"isEnabled":true}"#,
                r#"{"configRevision":8,"isEnabled":false}"#,
                Classification::Conflict,
            ),
            (
                r#"{"configRevision":6}"#,
                r#"{"configRevision":8}"#,
                Classification::Conflict,
            ),
            (
                r#"{"configRevision":9223372036854775806}"#,
                r#"{"configRevision":9223372036854775806}"#,
                Classification::Accept { next_revision: max },
            ),
            (
                r#"{"configRevision":9223372036854775807}"#,
                r#"{"configRevision":9223372036854775807}"#,
                Classification::Conflict,
            ),
            (
                r#"{"configRevision":7,"x":7.1}"#,
                r#"{"configRevision":8,"x":7.10000000000000000}"#,
                Classification::Idempotent,
            ),
            (
                r#"{"configRevision":1e16}"#,
                r#"{"configRevision":1e16}"#,
                Classification::Accept {
                    next_revision: 10_000_000_000_000_001,
                },
            ),
        ] {
            assert_eq!(
                classify_documents(&object(incoming), &object(persisted)),
                expected,
                "{incoming} against {persisted}"
            );
        }
    }

    fn store(meta: Value, doc1: &str, doc2: &str) -> Value {
        let meta = meta.to_string();
        let answer = crate::abi::store_json(
            crate::abi::AbiPart::Bytes(meta.as_bytes()),
            crate::abi::AbiPart::Bytes(doc1.as_bytes()),
            crate::abi::AbiPart::Bytes(doc2.as_bytes()),
        )
        .expect("no internal fault");
        let envelope: Value = serde_json::from_str(&answer).expect("envelope is JSON");
        assert_eq!(envelope["ok"], json!(true), "{envelope}");
        envelope["data"].clone()
    }

    /// Gate 8: the 1B Gate 5 document (700 000 copies of
    /// `100000000000000000e127`, 102 MB as exact decimals) at revisions 0
    /// and 1 is the same payload through the store ops.
    #[test]
    fn the_seven_hundred_thousand_number_document_compares_equal() {
        let numbers = vec!["100000000000000000e127"; 700_000].join(",");
        let at = |revision: u8| format!(r#"{{"configRevision":{revision},"k":[{numbers}]}}"#);
        let (zero, one) = (at(0), at(1));
        assert_eq!(
            classify_documents(&object(&zero), &object(&one)),
            Classification::Idempotent
        );
        assert_eq!(
            store(
                json!({"op": "compare_key_subset", "keys": ["k", "configRevision"]}),
                &zero,
                &one
            ),
            json!({"equal": true})
        );
    }

    #[test]
    fn schema_version_is_an_exact_integer_from_one() {
        for (text, expected) in [
            ("{}", SchemaCompatibility::Current),
            (r#"{"schemaVersion":1.0}"#, SchemaCompatibility::Current),
            (
                r#"{"schemaVersion":2e0}"#,
                SchemaCompatibility::Incompatible { version: 2 },
            ),
            (r#"{"schemaVersion":0}"#, SchemaCompatibility::Malformed),
            (
                r#"{"schemaVersion":2.0000000000000001}"#,
                SchemaCompatibility::Malformed,
            ),
            (r#"{"schemaVersion":null}"#, SchemaCompatibility::Malformed),
        ] {
            assert_eq!(schema_compatibility(&object(text)), expected, "{text}");
        }
    }
}
