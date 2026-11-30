// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! The name and address ops through the C export the App and the Agent call:
//! every vector of `Tests/Fixtures/config-abi/validate-<op>.json` answers
//! `{"ok": true, "data": <approved, else baseline>}` with both document slots
//! `NULL, 0`, and a document in either slot is `invalid_argument`.

use super::{dns_config_free_json, dns_config_validate_json};
use serde_json::{json, Value};
use std::ffi::CStr;

const OPS: [&str; 5] = [
    "domain_canonicalize",
    "domain_claims_subnames",
    "address_inspect",
    "address_parse_dhcp_option6",
    "address_merge_servers",
];

/// `None` is `NULL, 0`.
fn call(meta: &[u8], doc1: Option<&[u8]>, doc2: Option<&[u8]>) -> Value {
    let part =
        |slice: Option<&[u8]>| slice.map_or((std::ptr::null(), 0), |s| (s.as_ptr(), s.len()));
    let (meta_ptr, meta_len) = (meta.as_ptr(), meta.len());
    let (doc1_ptr, doc1_len) = part(doc1);
    let (doc2_ptr, doc2_len) = part(doc2);
    // SAFETY: every pointer is NULL with length 0 or a live slice.
    let raw = unsafe {
        dns_config_validate_json(meta_ptr, meta_len, doc1_ptr, doc1_len, doc2_ptr, doc2_len)
    };
    assert!(!raw.is_null(), "the export answered NULL");
    // SAFETY: a non-NULL answer is a NUL-terminated string the export owns.
    let text = unsafe { CStr::from_ptr(raw) }
        .to_str()
        .expect("answer is UTF-8")
        .to_owned();
    // SAFETY: `raw` came from `dns_config_validate_json` and is freed once.
    unsafe { dns_config_free_json(raw) };
    serde_json::from_str(&text).expect("answer is JSON")
}

fn vectors(op: &str) -> Vec<Value> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
        "../../../Tests/Fixtures/config-abi/validate-{op}.json"
    ));
    let fixture: Value =
        serde_json::from_slice(&std::fs::read(&path).expect("read fixture")).expect("fixture JSON");
    let vectors = fixture["vectors"].as_array().expect("vectors").clone();
    assert!(!vectors.is_empty(), "{}", path.display());
    vectors
}

#[test]
fn name_and_address_fixtures_cross_the_export() {
    let mut failures = Vec::new();
    for op in OPS {
        for vector in vectors(op) {
            let expected = vector.get("approved").unwrap_or(&vector["baseline"]);
            let meta = vector["meta"].to_string();
            let answer = call(meta.as_bytes(), None, None);
            if answer != json!({"ok": true, "data": expected}) {
                failures.push(format!("{op}/{}: got {answer}", vector["name"]));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn name_and_address_ops_take_no_document() {
    for op in OPS {
        let meta = vectors(op)[0]["meta"].to_string();
        for (doc1, doc2, part) in [
            (Some(&b"{}"[..]), None, "doc1"),
            (None, Some(&b"{}"[..]), "doc2"),
        ] {
            let answer = call(meta.as_bytes(), doc1, doc2);
            assert_eq!(answer["ok"], json!(false), "{op}: {answer}");
            assert_eq!(
                answer["error"]["code"],
                json!("invalid_argument"),
                "{op}: {answer}"
            );
            assert_eq!(answer["error"]["part"], json!(part), "{op}: {answer}");
        }
    }
}

#[test]
fn malformed_meta_is_invalid_argument_at_the_export() {
    for meta in [
        json!({"op": "domain_canonicalize", "name": "a.test", "role": "zone"}),
        json!({"op": "domain_claims_subnames", "apex": 1}),
        json!({"op": "address_inspect", "value": "1.1.1.1", "extra": true}),
        json!({"op": "address_parse_dhcp_option6", "option6_b64": "CAgICA"}),
        json!({"op": "address_merge_servers", "global_servers": null}),
    ] {
        let answer = call(meta.to_string().as_bytes(), None, None);
        assert_eq!(answer["ok"], json!(false), "{answer}");
        assert_eq!(
            answer["error"]["code"],
            json!("invalid_argument"),
            "{answer}"
        );
        assert_eq!(answer["error"]["part"], json!("meta"), "{answer}");
    }
}
