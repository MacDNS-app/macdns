// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! The name and address ops through `abi::validate_json`: every fixture vector
//! answers its `approved` column, or `baseline` when it has none, inside a
//! success envelope, and every malformed `meta` is `invalid_argument`.

use crate::abi::{validate_json, AbiPart};
use serde_json::{json, Value};

const FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../Tests/Fixtures/config-abi"
);

const OPS: [&str; 5] = [
    "domain_canonicalize",
    "domain_claims_subnames",
    "address_inspect",
    "address_parse_dhcp_option6",
    "address_merge_servers",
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
    let metas = [
        json!({"op": "domain_canonicalize", "name": "a.test", "role": "override_owner"}),
        json!({"op": "domain_claims_subnames", "apex": "a.test"}),
        json!({"op": "address_inspect", "value": "1.1.1.1"}),
        json!({"op": "address_parse_dhcp_option6", "option6_b64": ""}),
        json!({"op": "address_merge_servers", "global_servers": null, "option6_b64": null}),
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
        json!({"op": "domain_canonicalize", "name": "a.test"}),
        json!({"op": "domain_canonicalize", "role": "override_owner"}),
        json!({"op": "domain_canonicalize", "name": 1, "role": "override_owner"}),
        json!({"op": "domain_canonicalize", "name": null, "role": "override_owner"}),
        json!({"op": "domain_canonicalize", "name": "a.test", "role": "owner"}),
        json!({"op": "domain_canonicalize", "name": "a.test", "role": "OVERRIDE_OWNER"}),
        json!({"op": "domain_canonicalize", "name": "a.test", "role": "override_owner", "x": 1}),
        json!({"op": "domain_claims_subnames"}),
        json!({"op": "domain_claims_subnames", "apex": ["a"]}),
        json!({"op": "domain_claims_subnames", "apex": "a", "name": "a"}),
        json!({"op": "address_inspect"}),
        json!({"op": "address_inspect", "value": true}),
        json!({"op": "address_inspect", "value": "1.1.1.1", "family": "ipv4"}),
        json!({"op": "address_parse_dhcp_option6"}),
        json!({"op": "address_parse_dhcp_option6", "option6_b64": null}),
        json!({"op": "address_parse_dhcp_option6", "option6_b64": [8, 8, 8, 8]}),
        json!({"op": "address_merge_servers", "global_servers": null}),
        json!({"op": "address_merge_servers", "option6_b64": null}),
        json!({"op": "address_merge_servers", "global_servers": "1.1.1.1", "option6_b64": null}),
        json!({"op": "address_merge_servers", "global_servers": ["1.1.1.1", 1], "option6_b64": null}),
        json!({"op": "address_merge_servers", "global_servers": [null], "option6_b64": null}),
        json!({"op": "address_merge_servers", "global_servers": null, "option6_b64": 1}),
        json!({"op": "address_merge_servers", "global_servers": null, "option6_b64": null, "dhcp": 1}),
    ] {
        assert_invalid(&call_meta(meta), "meta");
    }
}

#[test]
fn option6_must_be_canonical_standard_base64() {
    for text in [
        "CAgICA",
        "CAgICA=",
        "CAgI CA==",
        "CAgICB==",
        "-_-_",
        "CAgICA==\n",
        "@@@@",
    ] {
        assert_invalid(
            &call_meta(json!({"op": "address_parse_dhcp_option6", "option6_b64": text})),
            "meta",
        );
        assert_invalid(
            &call_meta(json!({
                "op": "address_merge_servers",
                "global_servers": null,
                "option6_b64": text,
            })),
            "meta",
        );
    }
}

#[test]
fn an_escaped_nul_reaches_the_op_and_is_not_an_address() {
    assert_eq!(
        data(call_meta(
            json!({"op": "address_inspect", "value": "1.1.1.1\u{0}"})
        )),
        json!({"is_ip_address": false, "unusable_kind": null, "usable_forward_target": false})
    );
    assert_eq!(
        data(call_meta(json!({
            "op": "address_merge_servers",
            "global_servers": ["1.1.1.1\u{0}", "1.1.1.1"],
            "option6_b64": null,
        }))),
        json!({"servers": ["1.1.1.1"]})
    );
}

#[test]
fn the_first_of_duplicate_meta_keys_is_read() {
    let meta = br#"{"op":"address_inspect","value":"0.0.0.0","value":"1.1.1.1"}"#;
    let text = validate_json(AbiPart::Bytes(meta), AbiPart::Absent, AbiPart::Absent)
        .expect("no internal fault");
    let envelope: Value = serde_json::from_str(&text).expect("envelope is JSON");
    assert_eq!(data(envelope)["unusable_kind"], json!("unspecified"));
}
