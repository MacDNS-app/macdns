// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! The semantic policy ops through `abi::validate_json`: every fixture vector
//! answers its `approved` column, or `baseline` when it has none, and every
//! malformed request is `invalid_argument` on the part at fault.

use crate::abi::{validate_json, AbiPart};
use serde_json::{json, Value};

const FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../Tests/Fixtures/config-abi"
);

const FIXTURE_OPS: [&str; 4] = [
    "policy_validate_semantic",
    "policy_build_runtime_snapshot",
    "ui_validate_cname_exclusivity",
    "ui_validate_override_value",
];

fn call(meta: &Value, doc1: Option<&[u8]>) -> Value {
    let meta = meta.to_string();
    let doc1 = doc1.map_or(AbiPart::Absent, AbiPart::Bytes);
    let text = validate_json(AbiPart::Bytes(meta.as_bytes()), doc1, AbiPart::Absent)
        .expect("no internal fault");
    serde_json::from_str(&text).expect("envelope is JSON")
}

fn call_doc(meta: Value, doc1: &Value) -> Value {
    call(&meta, Some(doc1.to_string().as_bytes()))
}

#[track_caller]
fn data(envelope: Value) -> Value {
    assert_eq!(envelope["ok"], json!(true), "{envelope}");
    envelope["data"].clone()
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

/// `"*"` stands for any non-empty string, and `document` for the decoded
/// `document_b64`.
fn matches(actual: &Value, expected: &Value) -> bool {
    match (actual, expected) {
        (Value::String(text), Value::String(star)) if star == "*" => !text.is_empty(),
        (Value::Object(actual), Value::Object(expected)) => {
            let mut actual = actual.clone();
            if let Some(encoded) = actual.remove("document_b64") {
                let decoded = match encoded {
                    Value::String(text) => serde_json::from_slice(
                        &crate::base64::decode(&text).expect("document_b64 is base64"),
                    )
                    .expect("document is JSON"),
                    other => other,
                };
                actual.insert("document".to_string(), decoded);
            }
            actual.len() == expected.len()
                && expected
                    .iter()
                    .all(|(key, value)| actual.get(key).is_some_and(|a| matches(a, value)))
        }
        (Value::Array(actual), Value::Array(expected)) => {
            actual.len() == expected.len()
                && actual.iter().zip(expected).all(|(a, e)| matches(a, e))
        }
        _ => actual == expected,
    }
}

#[test]
fn fixture_vectors_answer_approved_else_baseline() {
    let mut failures = Vec::new();
    for op in FIXTURE_OPS {
        let path = format!("{FIXTURES}/validate-{op}.json");
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
        let fixture: Value = serde_json::from_str(&text).expect("fixture JSON");
        let vectors = fixture["vectors"].as_array().expect("vectors");
        assert!(!vectors.is_empty(), "{path}");
        for vector in vectors {
            let expected = vector.get("approved").unwrap_or(&vector["baseline"]);
            let doc1 = vector.get("doc1").map(Value::to_string);
            let envelope = call(&vector["meta"], doc1.as_deref().map(str::as_bytes));
            let passed = envelope["ok"] == json!(true) && matches(&envelope["data"], expected);
            if !passed {
                failures.push(format!("{op}/{}: got {envelope}", vector["name"]));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

fn override_entry(domain: &str, qtype: &str, value: &str, enabled: bool) -> Value {
    json!({"domain": domain, "qtype": qtype, "value": value, "enabled": enabled})
}

fn entries_doc(overrides: Vec<Value>, zones: Vec<Value>) -> Value {
    json!({"customZones": zones, "dnsOverrides": overrides})
}

fn entries_error(overrides: Vec<Value>, zones: Vec<Value>) -> Value {
    data(call_doc(
        json!({"op": "policy_validate_semantic_entries"}),
        &entries_doc(overrides, zones),
    ))["error"]
        .clone()
}

/// The typed Swift entry point skips structural rules: an empty owner is a
/// semantic rejection that names the record.
#[test]
fn entries_op_runs_the_semantic_rules_without_the_structural_ones() {
    assert_eq!(
        entries_error(vec![override_entry("", "A", "10.0.0.1", true)], vec![]),
        json!("override  A: domain is empty")
    );
    assert_eq!(
        entries_error(
            vec![override_entry("host.example", "A", "not-an-ip", false)],
            vec![json!({"domain": "corp.example", "forwardIP": "nope", "enabled": false})],
        ),
        Value::Null
    );
    assert_eq!(
        entries_error(
            vec![],
            vec![json!({"domain": "corp.example", "forwardIP": "nope", "enabled": true})],
        ),
        json!("forward zone corp.example: invalid forward target nope")
    );
    assert_eq!(
        entries_error(
            vec![
                override_entry("a.example", "A", "10.0.0.1", true),
                override_entry("a.example", "CNAME", "target.example.", true),
            ],
            vec![],
        ),
        json!("override a.example CNAME: CNAME cannot coexist with other records at a.example")
    );
}

#[test]
fn entries_op_rejects_documents_outside_the_entry_shape() {
    let meta = json!({"op": "policy_validate_semantic_entries"});
    for doc in [
        json!([]),
        json!({"dnsOverrides": []}),
        json!({"customZones": [], "dnsOverrides": [], "x": 1}),
        json!({"customZones": {}, "dnsOverrides": []}),
        json!({"customZones": [], "dnsOverrides": [1]}),
        json!({"customZones": [], "dnsOverrides": [{"domain": "a", "qtype": "A", "value": "x"}]}),
        json!({"customZones": [], "dnsOverrides": [override_entry("a", "A", "x", true).as_object().map(|o| {
            let mut o = o.clone();
            o.insert("enabled".into(), json!(1));
            o
        })]}),
        json!({"customZones": [{"domain": "a", "forwardIP": "1.1.1.1", "enabled": true, "id": "x"}], "dnsOverrides": []}),
    ] {
        assert_invalid(&call_doc(meta.clone(), &doc), "doc1");
    }
    assert_invalid(
        &call_doc(
            json!({"op": "policy_validate_semantic_entries", "x": 1}),
            &entries_doc(vec![], vec![]),
        ),
        "meta",
    );
}

#[test]
fn document_ops_require_doc1_and_take_no_extra_meta() {
    for op in [
        "policy_validate_semantic",
        "policy_validate_semantic_entries",
        "policy_build_runtime_snapshot",
    ] {
        assert_invalid(&call(&json!({"op": op}), None), "doc1");
        assert_invalid(&call(&json!({"op": op}), Some(b"[]")), "doc1");
        assert_invalid(
            &call_doc(json!({"op": op, "extra": true}), &json!({})),
            "meta",
        );
    }
    assert_invalid(
        &call(
            &json!({"op": "ui_validate_override_value", "value": "x", "qtype": "TXT"}),
            Some(b"{}"),
        ),
        "doc1",
    );
}

#[test]
fn cname_exclusivity_rejects_malformed_requests() {
    let doc = json!({"dnsOverrides": []});
    let meta = |exclude: Value| json!({"op": "ui_validate_cname_exclusivity", "domain": "a.test", "qtype": "A", "exclude_id": exclude});
    assert_eq!(
        data(call_doc(meta(Value::Null), &doc)),
        json!({"error": null})
    );
    for exclude in [
        json!("not-a-uuid"),
        json!(1),
        json!("{ABCDEFAB-CDEF-ABCD-EFAB-000000000001}"),
    ] {
        assert_invalid(&call_doc(meta(exclude), &doc), "meta");
    }
    assert_invalid(
        &call_doc(
            json!({"op": "ui_validate_cname_exclusivity", "domain": "a.test", "qtype": "A"}),
            &doc,
        ),
        "meta",
    );
    for doc in [
        json!({}),
        json!({"dnsOverrides": [], "customZones": []}),
        json!({"dnsOverrides": [{"domain": "a.test", "qtype": "A", "value": "1.1.1.1", "enabled": true}]}),
        json!({"dnsOverrides": [{"id": "abcdefab-cdef-abcd-efab-000000000001", "domain": "a.test", "qtype": "A", "value": "1.1.1.1", "enabled": 1}]}),
    ] {
        assert_invalid(&call_doc(meta(Value::Null), &doc), "doc1");
    }
}

#[test]
fn override_value_rejects_malformed_meta() {
    for meta in [
        json!({"op": "ui_validate_override_value", "value": "x"}),
        json!({"op": "ui_validate_override_value", "qtype": "A"}),
        json!({"op": "ui_validate_override_value", "value": 1, "qtype": "A"}),
        json!({"op": "ui_validate_override_value", "value": "x", "qtype": "A", "domain": "a"}),
    ] {
        assert_invalid(&call(&meta, None), "meta");
    }
}

/// Splitting follows the editor: a leading space is skipped, the host keeps
/// what follows the first space after the priority.
#[test]
fn override_value_mx_split_matches_the_editor() {
    let error = |value: &str| {
        data(call(
            &json!({"op": "ui_validate_override_value", "value": value, "qtype": "MX"}),
            None,
        ))["error"]
            .clone()
    };
    assert_eq!(error("  10 mail.example"), Value::Null);
    assert_eq!(
        error("10 "),
        json!("target label 10  has characters the resolver cannot parse")
    );
    assert_eq!(
        error(" mail.example"),
        json!("target label  mail has characters the resolver cannot parse")
    );
    assert_eq!(error("0 mail.example"), Value::Null);
    assert_eq!(error("65535 mail.example"), Value::Null);
    assert_eq!(
        error("65536 mail.example"),
        json!("MX priority must be 0-65535")
    );
}

/// The editor, both save gates and the resolver read one preference grammar,
/// Swift's integer parsing, so a value the editor admits never blocks a later
/// save.
#[test]
fn editor_and_save_gates_agree_on_mx_preferences() {
    use crate::policy_semantic::tests::{SWIFT_MX_NON_PREFERENCES, SWIFT_MX_PREFERENCES};
    let editor = |value: &str| {
        data(call(
            &json!({"op": "ui_validate_override_value", "value": value, "qtype": "MX"}),
            None,
        ))["error"]
            .clone()
    };
    let document_gate = |value: &str| {
        data(call_doc(
            json!({"op": "policy_validate_semantic"}),
            &json!({"customZones": [], "dnsOverrides": [{
                "id": "abcdefab-cdef-abcd-efab-000000000001",
                "domain": "host.example",
                "qtype": "MX",
                "value": value,
                "enabled": true,
            }]}),
        ))["error"]
            .clone()
    };
    let entries_gate = |value: &str| {
        entries_error(
            vec![override_entry("host.example", "MX", value, true)],
            vec![],
        )
    };
    for (preference, _) in SWIFT_MX_PREFERENCES {
        let value = format!("{preference} mail.example");
        assert_eq!(editor(&value), Value::Null, "{value:?}");
        assert_eq!(document_gate(&value), Value::Null, "{value:?}");
        assert_eq!(entries_gate(&value), Value::Null, "{value:?}");
    }
    for preference in SWIFT_MX_NON_PREFERENCES {
        let value = format!("{preference} mail.example");
        let rejection = json!(format!(
            "override host.example MX: invalid MX preference {preference}"
        ));
        assert_eq!(
            editor(&value),
            json!("MX priority must be 0-65535"),
            "{value:?}"
        );
        assert_eq!(document_gate(&value), rejection, "{value:?}");
        assert_eq!(entries_gate(&value), rejection, "{value:?}");
    }
}
