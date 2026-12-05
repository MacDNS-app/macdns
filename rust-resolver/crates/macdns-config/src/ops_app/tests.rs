// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! The App decision ops through `abi::validate_json` and the save decision
//! ops through `abi::store_json`: every fixture vector answers its `baseline`,
//! and every malformed request is `invalid_argument` on the part at fault.

use crate::abi::{store_json, validate_json, AbiPart};
use serde_json::{json, Value};

const FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../Tests/Fixtures/config-abi"
);

const VALIDATE_FIXTURE_OPS: [&str; 11] = [
    "persisted_state_load_decision",
    "state_file_fallback_outcome",
    "blocklist_settings_load_source",
    "local_record_block",
    "local_record_unblock",
    "local_record_add",
    "local_record_initial_type",
    "history_settings_parse",
    "history_settings_set_retention",
    "doh_toggle_provider",
    "allowlist_domain_status",
];

const STORE_FIXTURE_OPS: [&str; 3] = [
    "full_config_rebase",
    "full_config_write_landing",
    "full_config_changed_keys",
];

fn validate(meta: &Value, doc1: Option<&Value>) -> Value {
    let meta = meta.to_string();
    let doc1 = doc1.map(Value::to_string);
    let text = validate_json(
        AbiPart::Bytes(meta.as_bytes()),
        doc1.as_deref()
            .map_or(AbiPart::Absent, |doc| AbiPart::Bytes(doc.as_bytes())),
        AbiPart::Absent,
    )
    .expect("no internal fault");
    serde_json::from_str(&text).expect("envelope is JSON")
}

fn part(doc: Option<&str>) -> AbiPart<'_> {
    doc.map_or(AbiPart::Absent, |doc| AbiPart::Bytes(doc.as_bytes()))
}

fn store(meta: &Value, doc1: Option<&str>, doc2: Option<&str>) -> Value {
    let meta = meta.to_string();
    let text = store_json(AbiPart::Bytes(meta.as_bytes()), part(doc1), part(doc2))
        .expect("no internal fault");
    serde_json::from_str(&text).expect("envelope is JSON")
}

/// `"*"` stands for any non-empty string.
fn matches(actual: &Value, expected: &Value) -> bool {
    match (actual, expected) {
        (Value::String(text), Value::String(star)) if star == "*" => !text.is_empty(),
        (Value::Object(actual), Value::Object(expected)) => {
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

fn vectors(prefix: &str, op: &str) -> Vec<Value> {
    let path = format!("{FIXTURES}/{prefix}-{op}.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let fixture: Value = serde_json::from_str(&text).expect("fixture JSON");
    assert_eq!(fixture["op"], json!(op), "{path}");
    let vectors = fixture["vectors"].as_array().expect("vectors").clone();
    assert!(!vectors.is_empty(), "{path}");
    vectors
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

#[test]
fn validate_fixture_vectors_answer_their_baseline() {
    let mut failures = Vec::new();
    for op in VALIDATE_FIXTURE_OPS {
        for vector in vectors("validate", op) {
            let envelope = validate(&vector["meta"], vector.get("doc1"));
            let expected = vector.get("approved").unwrap_or(&vector["baseline"]);
            if envelope["ok"] != json!(true) || !matches(&envelope["data"], expected) {
                failures.push(format!("{op}/{}: got {envelope}", vector["name"]));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// `store_fixture_tests.rs` runs these too, but only once an op is
/// registered. This one fails while it is not.
#[test]
fn store_fixture_vectors_answer_their_baseline() {
    let mut failures = Vec::new();
    for op in STORE_FIXTURE_OPS {
        for vector in vectors("store", op) {
            let doc1 = vector
                .get("doc1")
                .map(|spec| spec["text"].as_str().expect("text part"));
            let doc2 = vector
                .get("doc2")
                .map(|spec| spec["text"].as_str().expect("text part"));
            let envelope = store(&vector["meta"], doc1, doc2);
            let expected = vector.get("approved").unwrap_or(&vector["baseline"]);
            if envelope["ok"] != json!(true) || !matches(&envelope["data"], expected) {
                failures.push(format!("{op}/{}: got {envelope}", vector["name"]));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn enum_values_outside_their_set_are_invalid_arguments() {
    for meta in [
        json!({"op": "persisted_state_load_decision", "error": "Timeout", "can_use_state_file_fallback": true}),
        json!({"op": "persisted_state_load_decision", "error": "timeout", "can_use_state_file_fallback": 1}),
        json!({"op": "persisted_state_load_decision", "error": "timeout"}),
        json!({"op": "persisted_state_load_decision", "error": "timeout", "can_use_state_file_fallback": true, "attempt": 1}),
        json!({"op": "state_file_fallback_outcome", "state_file": "ioFailure", "support_directory_exists": true}),
        json!({"op": "state_file_fallback_outcome", "state_file": "missing", "support_directory_exists": null}),
        json!({"op": "blocklist_settings_load_source", "agent_has_settings": false}),
        json!({"op": "blocklist_settings_load_source", "agent_has_settings": null, "file_has_settings": null}),
        json!({"op": "blocklist_settings_load_source", "agent_has_settings": false, "file_has_settings": "yes"}),
        json!({"op": "local_record_initial_type"}),
        json!({"op": "local_record_initial_type", "lookup_type": 28}),
        json!({"op": "history_settings_set_retention", "enabled": true, "retention_days": 30, "popular_count": 0, "popular_days": 7}),
        json!({"op": "history_settings_set_retention", "enabled": 1, "retention_days": 30, "popular_count": 0, "popular_days": 7, "new_retention_days": 14}),
        json!({"op": "history_settings_set_retention", "enabled": true, "retention_days": 30.5, "popular_count": 0, "popular_days": 7, "new_retention_days": 14}),
        json!({"op": "history_settings_set_retention", "enabled": true, "retention_days": 30, "popular_count": 0, "popular_days": 7, "new_retention_days": "14"}),
        json!({"op": "doh_toggle_provider", "selected": ["cloudflare"]}),
        json!({"op": "doh_toggle_provider", "selected": ["cloudflare"], "provider": "Cloudflare"}),
        json!({"op": "doh_toggle_provider", "selected": ["cloudflare"], "provider": "unknown"}),
        json!({"op": "doh_toggle_provider", "selected": "cloudflare", "provider": "cloudflare"}),
        json!({"op": "doh_toggle_provider", "selected": ["cloudflare", 1], "provider": "cloudflare"}),
    ] {
        assert_invalid(&validate(&meta, None), "meta");
    }
    assert_invalid(
        &validate(
            &json!({"op": "history_settings_parse", "extra": 1}),
            Some(&json!({})),
        ),
        "meta",
    );
    for meta in [
        json!({"op": "allowlist_domain_status"}),
        json!({"op": "allowlist_domain_status", "domain": 42}),
        json!({"op": "allowlist_domain_status", "domain": "example.com", "extra": 1}),
    ] {
        assert_invalid(&validate(&meta, Some(&json!({"entries": []}))), "meta");
    }
    for (meta, doc1, doc2) in [
        (
            json!({"op": "full_config_rebase", "keys": ["a"], "already_rebased": false, "edit_base_provenance": "exact", "authoritative_provenance": "in_memory"}),
            Some("{}"),
            Some("{}"),
        ),
        (
            json!({"op": "full_config_rebase", "keys": ["a"], "edit_base_provenance": "in_memory", "authoritative_provenance": "in_memory"}),
            Some("{}"),
            Some("{}"),
        ),
        (
            json!({"op": "full_config_write_landing", "expected_revision": -1, "authoritative_provenance": "in_memory"}),
            Some("{}"),
            Some("{}"),
        ),
        (
            json!({"op": "full_config_write_landing", "expected_revision": 1.5, "authoritative_provenance": "in_memory"}),
            Some("{}"),
            Some("{}"),
        ),
        (
            json!({"op": "full_config_write_landing", "expected_revision": "1", "authoritative_provenance": "in_memory"}),
            Some("{}"),
            Some("{}"),
        ),
        (
            json!({"op": "full_config_changed_keys", "keys": []}),
            Some("{}"),
            Some("{}"),
        ),
    ] {
        assert_invalid(&store(&meta, doc1, doc2), "meta");
    }
}

#[test]
fn documents_outside_their_shape_are_invalid_arguments() {
    let host = |op: &str| json!({"op": op, "host": "a.example"});
    for op in ["local_record_block", "local_record_unblock"] {
        assert_invalid(&validate(&host(op), None), "doc1");
        assert_invalid(
            &validate(
                &host(op),
                Some(&json!({"dnsOverrides": [{"domain": "a.example"}]})),
            ),
            "doc1",
        );
        assert_invalid(
            &validate(
                &host(op),
                Some(&json!({"dnsOverrides": [], "customZones": []})),
            ),
            "doc1",
        );
        assert_invalid(&validate(&host(op), Some(&json!([]))), "doc1");
    }
    let add =
        json!({"op": "local_record_add", "host": "a.example", "qtype": "A", "value": "10.0.0.1"});
    assert_invalid(&validate(&add, None), "doc1");
    let parse_history = json!({"op": "history_settings_parse"});
    assert_invalid(&validate(&parse_history, None), "doc1");
    assert_invalid(&validate(&parse_history, Some(&json!([]))), "doc1");
    let set_retention = json!({
        "op": "history_settings_set_retention",
        "enabled": true,
        "retention_days": 30,
        "popular_count": 0,
        "popular_days": 7,
        "new_retention_days": 14,
    });
    assert_invalid(&validate(&set_retention, Some(&json!({}))), "doc1");
    let toggle_doh =
        json!({"op": "doh_toggle_provider", "selected": ["cloudflare"], "provider": "google"});
    assert_invalid(&validate(&toggle_doh, Some(&json!({}))), "doc1");
    let allowlist = json!({"op": "allowlist_domain_status", "domain": "example.com"});
    assert_invalid(&validate(&allowlist, None), "doc1");
    assert_invalid(&validate(&allowlist, Some(&json!([]))), "doc1");
    assert_invalid(&validate(&allowlist, Some(&json!({}))), "doc1");
    assert_invalid(
        &validate(&allowlist, Some(&json!({"entries": "nope"}))),
        "doc1",
    );
    assert_invalid(
        &validate(&allowlist, Some(&json!({"entries": ["example.com"]}))),
        "doc1",
    );
    assert_invalid(
        &validate(
            &allowlist,
            Some(&json!({"entries": [{"domain": "example.com", "enabled": 1}]})),
        ),
        "doc1",
    );
    assert_invalid(
        &validate(
            &allowlist,
            Some(&json!({"entries": [{"domain": 123, "enabled": true}]})),
        ),
        "doc1",
    );
    let changed = json!({"op": "full_config_changed_keys"});
    assert_invalid(&store(&changed, None, Some("{}")), "doc1");
    assert_invalid(&store(&changed, Some("{}"), None), "doc2");
    assert_invalid(&store(&changed, Some("[]"), Some("{}")), "doc1");
    let rebase = json!({"op": "full_config_rebase", "keys": [], "already_rebased": false, "edit_base_provenance": "in_memory", "authoritative_provenance": "in_memory"});
    assert_invalid(&store(&rebase, Some("1"), None), "doc1");
    assert_invalid(&store(&rebase, None, Some("[]")), "doc2");
}

/// The block plan applied to the overrides leaves the host blocked, and
/// unblocking removes what blocking wrote.
#[test]
fn applying_a_block_plan_blocks_and_unblock_undoes_it() {
    let record = |id: u32, domain: &str, qtype: &str, value: &str, enabled: bool| json!({"id": format!("ABCDEFAB-CDEF-ABCD-EFAB-{id:012}"), "domain": domain, "qtype": qtype, "value": value, "enabled": enabled});
    let mut overrides = vec![
        record(1, "nas.lan", "A", "10.0.0.5", true),
        record(2, "ads.example.com", "AAAA", "::", false),
    ];
    let plan = data(validate(
        &json!({"op": "local_record_block", "host": "ads.example.com"}),
        Some(&json!({"dnsOverrides": overrides})),
    ));
    assert_eq!(plan["status"], json!("available"));
    for index in plan["enable"].as_array().unwrap() {
        overrides[index.as_u64().unwrap() as usize]["enabled"] = json!(true);
    }
    for (offset, added) in plan["add"].as_array().unwrap().iter().enumerate() {
        overrides.push(record(
            10 + offset as u32,
            "ads.example.com",
            added["qtype"].as_str().unwrap(),
            added["value"].as_str().unwrap(),
            true,
        ));
    }
    let after = data(validate(
        &json!({"op": "local_record_block", "host": "ads.example.com"}),
        Some(&json!({"dnsOverrides": overrides})),
    ));
    assert_eq!(after["status"], json!("blocked"));

    let removed = data(validate(
        &json!({"op": "local_record_unblock", "host": "ads.example.com"}),
        Some(&json!({"dnsOverrides": overrides})),
    ));
    assert_eq!(removed["remove"], json!([1, 2]));
}
