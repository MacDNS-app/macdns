// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! The Settings ops through `abi::validate_json`: every fixture vector answers
//! its `approved` column, or `baseline` when it has none, inside a success
//! envelope, and every malformed `meta` is `invalid_argument`.

use crate::abi::{validate_json, AbiPart};
use serde_json::{json, Value};

const FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../Tests/Fixtures/config-abi"
);

const OPS: [&str; 6] = [
    "ui_validate_domain",
    "ui_validate_ip",
    "ui_public_tld_warning",
    "ui_reserved_tlds",
    "policy_metadata",
    "canonicalize_doh_providers",
];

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

/// The single-label rule is the reason `allows_single_label_host` exists, so
/// it is pinned here as well as in the fixture.
#[test]
fn single_label_host_only_when_allowed_and_never_as_a_wildcard() {
    let accepted = |domain: &str, allowed: bool| {
        data(call_meta(json!({
            "op": "ui_validate_domain",
            "domain": domain,
            "allows_single_label_host": allowed,
        })))["error"]
            .is_null()
    };
    assert!(accepted("server", true));
    assert!(!accepted("server", false));
    assert!(!accepted("*.server", true));
    assert!(!accepted("*.server", false));
    assert!(accepted("*.test", false));
}

#[test]
fn reserved_tlds_are_the_18_in_byte_order() {
    let tlds = data(call_meta(json!({"op": "ui_reserved_tlds"})))["tlds"].clone();
    let tlds: Vec<String> = serde_json::from_value(tlds).expect("strings");
    assert_eq!(tlds.len(), 18);
    let mut sorted = tlds.clone();
    sorted.sort();
    assert_eq!(tlds, sorted);
}

#[test]
fn every_op_rejects_a_document() {
    let metas = [
        json!({"op": "ui_validate_domain", "domain": "a.test", "allows_single_label_host": false}),
        json!({"op": "ui_validate_ip", "value": "1.1.1.1", "family": "ipv4"}),
        json!({"op": "ui_public_tld_warning", "domain": "dev"}),
        json!({"op": "ui_reserved_tlds"}),
        json!({"op": "policy_metadata"}),
        json!({"op": "canonicalize_doh_providers", "providers": []}),
    ];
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
        json!({"op": "ui_validate_domain", "domain": "a.test"}),
        json!({"op": "ui_validate_domain", "allows_single_label_host": true}),
        json!({"op": "ui_validate_domain", "domain": "a.test", "allows_single_label_host": 1}),
        json!({"op": "ui_validate_domain", "domain": "a.test", "allows_single_label_host": "true"}),
        json!({"op": "ui_validate_domain", "domain": "a.test", "allows_single_label_host": null}),
        json!({"op": "ui_validate_domain", "domain": 1, "allows_single_label_host": true}),
        json!({"op": "ui_validate_domain", "domain": "a.test", "allows_single_label_host": true, "x": 1}),
        json!({"op": "ui_validate_ip", "value": "1.1.1.1"}),
        json!({"op": "ui_validate_ip", "family": "ipv4"}),
        json!({"op": "ui_validate_ip", "value": "1.1.1.1", "family": "IPV4"}),
        json!({"op": "ui_validate_ip", "value": "1.1.1.1", "family": "ip"}),
        json!({"op": "ui_validate_ip", "value": null, "family": "ipv4"}),
        json!({"op": "ui_validate_ip", "value": "1.1.1.1", "family": "ipv4", "x": 1}),
        json!({"op": "ui_public_tld_warning"}),
        json!({"op": "ui_public_tld_warning", "domain": ["dev"]}),
        json!({"op": "ui_public_tld_warning", "domain": "dev", "x": 1}),
        json!({"op": "ui_reserved_tlds", "x": 1}),
        json!({"op": "policy_metadata", "x": 1}),
        json!({"op": "canonicalize_doh_providers"}),
        json!({"op": "canonicalize_doh_providers", "providers": null}),
        json!({"op": "canonicalize_doh_providers", "providers": "google"}),
        json!({"op": "canonicalize_doh_providers", "providers": ["google", 1]}),
        json!({"op": "canonicalize_doh_providers", "providers": [], "x": 1}),
    ] {
        assert_invalid(&call_meta(meta), "meta");
    }
}

/// An escaped NUL is a character the op sees, never a cut point.
#[test]
fn escaped_nul_reaches_the_op() {
    let answer = data(call_meta(json!({
        "op": "ui_validate_ip",
        "value": "1.2.3.4\u{0}x",
        "family": "forward_target",
    })));
    assert_eq!(answer["error"], json!("Invalid IPv4 address"));
}
