// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! FFI tests for the revision store ops reached through
//! `dns_config_store_json`. The rules themselves are
//! tested in `macdns_config::store_revision` and over the fixtures in
//! `macdns-config/src/store_fixture_tests.rs`.

use super::{dns_config_free_json, dns_config_store_json};
use serde_json::{json, Value};
use std::ffi::CStr;

fn store(meta: &str, doc1: &str, doc2: Option<&str>) -> Value {
    let (doc2_ptr, doc2_len) = doc2.map_or((std::ptr::null(), 0), |d| (d.as_ptr(), d.len()));
    // SAFETY: every pointer is NULL or a live slice of the given length.
    let raw = unsafe {
        dns_config_store_json(
            meta.as_ptr(),
            meta.len(),
            doc1.as_ptr(),
            doc1.len(),
            doc2_ptr,
            doc2_len,
        )
    };
    assert!(!raw.is_null(), "{meta}: no answer");
    // SAFETY: a non-NULL answer is a NUL-terminated string the export owns.
    let text = unsafe { CStr::from_ptr(raw) }
        .to_str()
        .expect("answer is UTF-8")
        .to_owned();
    // SAFETY: `raw` came from `dns_config_store_json` and is freed once.
    unsafe { dns_config_free_json(raw) };
    serde_json::from_str(&text).expect("answer is JSON")
}

#[test]
fn revision_store_ops_answer_through_the_export() {
    let answer = store(
        r#"{"op":"revision_extract"}"#,
        r#"{"configRevision":1e16}"#,
        None,
    );
    assert_eq!(
        answer,
        json!({"ok": true, "data": {"revision": 10_000_000_000_000_000_i64}})
    );
    let answer = store(
        r#"{"op":"compare_key_subset","keys":["x"]}"#,
        r#"{"x":7.1,"y":1}"#,
        Some(r#"{"x":7.10000000000000000,"y":2}"#),
    );
    assert_eq!(answer, json!({"ok": true, "data": {"equal": true}}));
}
