// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! FFI tests for the normalization store ops (`normalize_full_config`,
//! `strip_blocklist`, `validate_history_settings`, `validate_allowlist`)
//! reached through `dns_config_store_json`. Every vector of their fixtures
//! crosses the C boundary and must come back exactly as `abi::store_json`
//! answers it. The expected values are checked in
//! `macdns-config/tests/store_fixtures.rs`.

use super::{dns_config_free_json, dns_config_store_json};
use macdns_config::abi::{self, AbiPart};
use serde_json::{json, Value};
use std::ffi::CStr;

const FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../Tests/Fixtures/config-abi"
);

fn export(meta: &[u8], doc1: Option<&[u8]>, doc2: Option<&[u8]>) -> String {
    let part = |doc: Option<&[u8]>| doc.map_or((std::ptr::null(), 0), |d| (d.as_ptr(), d.len()));
    let ((doc1_ptr, doc1_len), (doc2_ptr, doc2_len)) = (part(doc1), part(doc2));
    // SAFETY: every pointer is NULL with length 0 or a live slice.
    let raw = unsafe {
        dns_config_store_json(
            meta.as_ptr(),
            meta.len(),
            doc1_ptr,
            doc1_len,
            doc2_ptr,
            doc2_len,
        )
    };
    assert!(!raw.is_null(), "no answer");
    // SAFETY: a non-NULL answer is a NUL-terminated string the export owns.
    let text = unsafe { CStr::from_ptr(raw) }
        .to_str()
        .expect("answer is UTF-8")
        .to_owned();
    // SAFETY: `raw` came from `dns_config_store_json` and is freed once.
    unsafe { dns_config_free_json(raw) };
    text
}

fn in_process(meta: &[u8], doc1: Option<&[u8]>, doc2: Option<&[u8]>) -> String {
    fn part(doc: Option<&[u8]>) -> AbiPart<'_> {
        doc.map_or(AbiPart::Absent, AbiPart::Bytes)
    }
    abi::store_json(AbiPart::Bytes(meta), part(doc1), part(doc2)).expect("no internal fault")
}

#[test]
fn every_fixture_vector_crosses_the_export_intact() {
    let mut checked = 0;
    for op in [
        "normalize_full_config",
        "strip_blocklist",
        "validate_history_settings",
        "validate_allowlist",
    ] {
        let path = format!("{FIXTURES}/store-{op}.json");
        let fixture: Value =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("fixture")).expect("JSON");
        for vector in fixture["vectors"].as_array().expect("vectors") {
            let meta = vector["meta"].to_string();
            let text = |slot: &str| vector[slot]["text"].as_str().map(str::as_bytes);
            let (doc1, doc2) = (text("doc1"), text("doc2"));
            let answer = export(meta.as_bytes(), doc1, doc2);
            assert_eq!(
                answer,
                in_process(meta.as_bytes(), doc1, doc2),
                "{op}/{}",
                vector["name"]
            );
            let envelope: Value = serde_json::from_str(&answer).expect("envelope is JSON");
            assert_eq!(envelope["ok"], json!(true), "{op}/{}", vector["name"]);
            checked += 1;
        }
    }
    assert!(checked > 30, "only {checked} vectors ran");
}

#[test]
fn normalize_takes_a_persisted_document_or_none() {
    let meta = br#"{"op":"normalize_full_config"}"#;
    let without: Value = serde_json::from_str(&export(meta, Some(b"{}"), None)).unwrap();
    assert_eq!(without["data"]["status"], json!("normalized"));
    let with: Value =
        serde_json::from_str(&export(meta, Some(b"{}"), Some(br#"{"isEnabled":true}"#))).unwrap();
    assert_eq!(with["data"]["status"], json!("normalized"));
    assert_ne!(
        with["data"]["document_b64"],
        without["data"]["document_b64"]
    );
    let not_an_object: Value =
        serde_json::from_str(&export(meta, Some(b"{}"), Some(b"[]"))).unwrap();
    assert_eq!(not_an_object["ok"], json!(false));
    assert_eq!(not_an_object["error"]["code"], json!("invalid_argument"));
    assert_eq!(not_an_object["error"]["part"], json!("doc2"));
}

#[test]
fn ops_without_a_second_document_refuse_one() {
    for op in [
        "strip_blocklist",
        "validate_history_settings",
        "validate_allowlist",
    ] {
        let meta = json!({ "op": op }).to_string();
        let answer: Value =
            serde_json::from_str(&export(meta.as_bytes(), Some(b"{}"), Some(b"{}"))).unwrap();
        assert_eq!(answer["error"]["code"], json!("invalid_argument"), "{op}");
        assert_eq!(answer["error"]["part"], json!("doc2"), "{op}");
    }
}
