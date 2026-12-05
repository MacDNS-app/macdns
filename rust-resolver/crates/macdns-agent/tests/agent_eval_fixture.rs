// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Replays `Tests/Fixtures/agent-abi/agent-eval.json`, the contract of
//! `dns_agent_eval_json`, through [`macdns_agent::eval`], plus its protocol
//! errors.

use macdns_agent::eval;
use serde_json::{json, Value};
use std::collections::BTreeSet;

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../Tests/Fixtures/agent-abi/agent-eval.json"
);

fn fixture() -> Value {
    let text = std::fs::read_to_string(FIXTURE).unwrap_or_else(|e| panic!("{FIXTURE}: {e}"));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{FIXTURE}: {e}"))
}

fn call(meta: &[u8]) -> Value {
    serde_json::from_str(&eval::eval_json_bytes(Some(meta))).expect("the answer is JSON")
}

fn depth(value: &Value) -> usize {
    match value {
        Value::Array(items) => 1 + items.iter().map(depth).max().unwrap_or(0),
        Value::Object(map) => 1 + map.values().map(depth).max().unwrap_or(0),
        _ => 0,
    }
}

#[test]
fn every_vector_matches_its_baseline() {
    let fixture = fixture();
    assert_eq!(fixture["baseline_source"], json!("swift"));
    let vectors = fixture["vectors"].as_array().unwrap();
    let mut names = BTreeSet::new();
    let mut ops = BTreeSet::new();
    for vector in vectors {
        let name = vector["name"].as_str().unwrap();
        assert!(names.insert(name), "duplicate vector {name}");
        ops.insert(vector["meta"]["op"].as_str().unwrap().to_owned());
        let answer = call(vector["meta"].to_string().as_bytes());
        let expected = vector.get("approved").unwrap_or(&vector["baseline"]);
        assert_eq!(answer, json!({"ok": true, "data": expected}), "{name}");
        assert!(depth(&answer) <= eval::MAX_ENVELOPE_DEPTH, "{name}");
    }
    let served: BTreeSet<String> = eval::OPS.iter().map(|op| (*op).to_owned()).collect();
    assert_eq!(
        ops, served,
        "every op the export serves has vectors, and only those"
    );
}

fn error_code(answer: &Value) -> &str {
    assert_eq!(answer["ok"], json!(false), "{answer}");
    answer["error"]["code"].as_str().unwrap()
}

#[test]
fn malformed_calls_answer_a_protocol_error() {
    let null: Value = serde_json::from_str(&eval::eval_json_bytes(None)).unwrap();
    assert_eq!(error_code(&null), "null_input");
    assert_eq!(error_code(&call(b"\xff")), "invalid_utf8");
    assert_eq!(error_code(&call(b"{")), "invalid_json");
    assert_eq!(error_code(&call(b"[]")), "invalid_argument");
    assert_eq!(error_code(&call(br#"{"op": 1}"#)), "invalid_argument");
    assert_eq!(error_code(&call(br#"{"op": "nope"}"#)), "unknown_op");
    assert_eq!(
        error_code(&call(br#"{"op": "lifecycle_generations_match"}"#)),
        "unknown_op",
        "the fixture-only policy ops stay out of the App export"
    );
    let deep = format!("{}{}", "[".repeat(40), "]".repeat(40));
    assert_eq!(
        error_code(&call(
            format!(r#"{{"op": "protection_status", "x": {deep}}}"#).as_bytes()
        )),
        "depth_exceeded"
    );
    let big = vec![b' '; eval::MAX_META_BYTES + 1];
    assert_eq!(error_code(&call(&big)), "payload_too_large");
}

/// Each field is required with its one type, and nothing else is accepted.
#[test]
fn every_meta_field_is_required_typed_and_alone() {
    let fixture = fixture();
    let mut seen_ops = BTreeSet::new();
    for vector in fixture["vectors"].as_array().unwrap() {
        let op = vector["meta"]["op"].as_str().unwrap();
        if !seen_ops.insert(op.to_owned()) {
            continue;
        }
        let meta = vector["meta"].as_object().unwrap();
        for key in meta.keys().filter(|key| *key != "op") {
            let mut missing = meta.clone();
            missing.remove(key);
            let answer = call(Value::Object(missing).to_string().as_bytes());
            assert_eq!(
                error_code(&answer),
                "invalid_argument",
                "{op} without {key}"
            );

            let mut mistyped = meta.clone();
            mistyped.insert(key.clone(), json!({"wrong": true}));
            let answer = call(Value::Object(mistyped).to_string().as_bytes());
            assert_eq!(
                error_code(&answer),
                "invalid_argument",
                "{op} with a wrong {key}"
            );
        }
        let mut extra = meta.clone();
        extra.insert("unexpected".to_owned(), json!(true));
        let answer = call(Value::Object(extra).to_string().as_bytes());
        assert_eq!(
            error_code(&answer),
            "invalid_argument",
            "{op} with an extra key"
        );
    }
}

#[test]
fn enum_inputs_reject_unknown_values() {
    for meta in [
        json!({"op": "history_bucket_range", "range": "2h", "zoom": null}),
        json!({"op": "history_bucket_range", "range": "24h", "zoom": {"span": "7d", "start": 0}}),
        json!({"op": "history_bucket_range", "range": "24h", "zoom": {"span": "1h"}}),
        json!({"op": "history_bucket_range", "range": "24h", "zoom": {"span": "1h", "start": 1.5}}),
        json!({"op": "history_older_log_request", "before_id": 1, "page_size": 200,
            "loaded_with": null, "current": {"result": "everything", "query": "", "zoom": null}}),
        json!({"op": "history_merge_newest_log", "newest_ids": [3, "2"], "loaded_newest_id": null}),
        json!({"op": "history_classify_outcomes", "entries": [{"route": "cache"}]}),
        json!({"op": "history_classify_outcomes", "entries": [{"route": "cache", "rcode": "0"}]}),
        json!({"op": "history_classify_outcomes", "entries": [{"route": "cache", "rcode": 0, "extra": 1}]}),
        json!({"op": "history_answer_sources", "routes": {"cache": "10"}, "providers": []}),
        json!({"op": "history_answer_sources", "routes": {}, "providers": [{"name": "Quad9"}]}),
        json!({"op": "history_activity_summary", "category_filter": null, "entries": [{"domain": "a.example", "category": "misc"}]}),
        json!({"op": "content_filter_should_keep_enabled", "block_doh_dot_enabled": true, "is_enabled": true, "services_running": true, "dns_proxy_enabled": true, "captive_mode": "bypass", "license_valid": true}),
    ] {
        assert_eq!(
            error_code(&call(meta.to_string().as_bytes())),
            "invalid_argument",
            "{meta}"
        );
    }
    let mut status = fixture()["vectors"][0]["meta"].clone();
    status["availability"] = json!("ready");
    assert_eq!(
        error_code(&call(status.to_string().as_bytes())),
        "invalid_argument"
    );
}
