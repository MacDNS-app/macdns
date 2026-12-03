// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! `domain_canonicalize` through `abi::validate_json`: every fixture vector
//! answers its `approved` column, or `baseline` when it has none, inside a
//! success envelope, and every malformed `meta` is `invalid_argument`.

use crate::abi::{validate_json, AbiPart};
use serde_json::{json, Value};

const FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../Tests/Fixtures/config-abi"
);

const OPS: [&str; 1] = ["domain_canonicalize"];

fn call(meta: &Value, doc1: AbiPart<'_>, doc2: AbiPart<'_>) -> Value {
    let meta = meta.to_string();
    let text =
        validate_json(AbiPart::Bytes(meta.as_bytes()), doc1, doc2).expect("no internal fault");
    serde_json::from_str(&text).expect("envelope is JSON")
}

fn call_meta(meta: Value) -> Value {
    call(&meta, AbiPart::Absent, AbiPart::Absent)
}

#[track_caller]
fn assert_invalid(envelope: &Value, part: &str) {
    assert_eq!(envelope["ok"], json!(false), "{envelope}");
    assert_eq!(
        envelope["error"]["code"],
        json!("invalid_argument"),
        "{envelope}"
    );
    assert_eq!(envelope["error"]["part"], json!(part), "{envelope}");
}

#[track_caller]
fn data(envelope: Value) -> Value {
    assert_eq!(envelope["ok"], json!(true), "{envelope}");
    assert_eq!(envelope.as_object().map(|o| o.len()), Some(2), "{envelope}");
    envelope["data"].clone()
}

#[test]
fn fixture_vectors_answer_approved_else_baseline() {
    let mut failures = Vec::new();
    for op in OPS {
        let path = format!("{FIXTURES}/validate-{op}.json");
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
        let fixture: Value = serde_json::from_str(&text).expect("fixture JSON");
        let vectors = fixture["vectors"].as_array().expect("vectors");
        assert!(!vectors.is_empty(), "{path}");
        for vector in vectors {
            let expected = vector.get("approved").unwrap_or(&vector["baseline"]);
            let envelope = call(&vector["meta"], AbiPart::Absent, AbiPart::Absent);
            if envelope != json!({"ok": true, "data": expected}) {
                failures.push(format!("{op}/{}: got {envelope}", vector["name"]));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn every_op_rejects_a_document() {
    let metas = [json!({"op": "domain_canonicalize", "name": "a.test", "role": "override_owner"})];
    for meta in &metas {
        assert_eq!(
            call(meta, AbiPart::Absent, AbiPart::Absent)["ok"],
            json!(true)
        );
        assert_invalid(&call(meta, AbiPart::Bytes(b"{}"), AbiPart::Absent), "doc1");
        assert_invalid(&call(meta, AbiPart::Absent, AbiPart::Bytes(b"{}")), "doc2");
    }
}

#[test]
fn missing_extra_and_mistyped_fields_are_invalid_arguments() {
    for meta in [
        json!({"op": "domain_canonicalize", "name": "a.test"}),
        json!({"op": "domain_canonicalize", "role": "override_owner"}),
        json!({"op": "domain_canonicalize", "name": 1, "role": "override_owner"}),
        json!({"op": "domain_canonicalize", "name": null, "role": "override_owner"}),
        json!({"op": "domain_canonicalize", "name": "a.test", "role": "owner"}),
        json!({"op": "domain_canonicalize", "name": "a.test", "role": "OVERRIDE_OWNER"}),
        json!({"op": "domain_canonicalize", "name": "a.test", "role": "override_owner", "x": 1}),
    ] {
        assert_invalid(&call_meta(meta), "meta");
    }
}

#[test]
fn the_first_of_duplicate_meta_keys_is_read() {
    let meta =
        br#"{"op":"domain_canonicalize","name":"a..test","name":"a.test","role":"override_owner"}"#;
    let text = validate_json(AbiPart::Bytes(meta), AbiPart::Absent, AbiPart::Absent)
        .expect("no internal fault");
    let envelope: Value = serde_json::from_str(&text).expect("envelope is JSON");
    let answer = data(envelope);
    assert_eq!(answer["canonical"], Value::Null, "{answer}");
    assert!(answer["error"].is_string(), "{answer}");
}
