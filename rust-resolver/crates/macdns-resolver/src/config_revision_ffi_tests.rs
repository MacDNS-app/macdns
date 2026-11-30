// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! FFI tests for `dns_config_classify_revision_bytes` and for the revision
//! store ops reached through `dns_config_store_json`. The rules themselves are
//! tested in `macdns_config::store_revision` and over the fixtures in
//! `macdns-config/tests/store_fixtures.rs`.

use super::{
    dns_config_classify_revision_bytes, dns_config_free_json, dns_config_store_json,
    CONFIG_ABI_PANIC_NEXT,
};
use macdns_config::abi::MAX_DOC_BYTES;
use serde_json::{json, Value};
use std::ffi::CStr;

const DANGLING: *const u8 = std::ptr::NonNull::<u8>::dangling().as_ptr();

fn classify(expected: i64, current: i64, incoming: &[u8], persisted: &[u8]) -> i32 {
    // SAFETY: both slices are live for the call.
    unsafe {
        dns_config_classify_revision_bytes(
            expected,
            current,
            incoming.as_ptr(),
            incoming.len(),
            persisted.as_ptr(),
            persisted.len(),
        )
    }
}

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
fn classify_revision_bytes_returns_the_three_classifications() {
    assert_eq!(classify(4, 4, b"incoming", b"persisted"), 1);
    assert_eq!(classify(4, 5, b"same", b"same"), 2);
    assert_eq!(classify(4, 5, b"new", b"old"), 3);
    assert_eq!(classify(6, 5, b"", b""), 3);
    assert_eq!(classify(i64::MAX - 1, i64::MAX - 1, b"", b""), 1);
    assert_eq!(classify(i64::MAX, i64::MAX, b"", b""), 3);
}

#[test]
fn classify_revision_bytes_takes_null_zero_as_an_empty_payload() {
    // SAFETY: NULL with length 0 is never read.
    let code = unsafe {
        dns_config_classify_revision_bytes(4, 5, std::ptr::null(), 0, std::ptr::null(), 0)
    };
    assert_eq!(code, 2);
}

#[test]
fn classify_revision_bytes_refuses_what_it_cannot_read() {
    assert_eq!(classify(-1, -1, b"", b""), -1);
    assert_eq!(classify(0, -1, b"", b""), -1);
    // SAFETY: a NULL pointer with a length and an oversized length are both
    // rejected before any slice is built.
    let (null_with_length, oversized) = unsafe {
        (
            dns_config_classify_revision_bytes(1, 1, std::ptr::null(), 4, DANGLING, 0),
            dns_config_classify_revision_bytes(1, 2, DANGLING, MAX_DOC_BYTES + 1, DANGLING, 0),
        )
    };
    assert_eq!(null_with_length, -1);
    assert_eq!(oversized, -1);
}

#[test]
fn classify_revision_bytes_panic_returns_the_sentinel() {
    CONFIG_ABI_PANIC_NEXT.with(|flag| flag.set(true));
    assert_eq!(classify(1, 1, b"", b""), -1);
    assert_eq!(classify(1, 1, b"", b""), 1);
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
    let answer = store(
        r#"{"op":"revision_classify_documents"}"#,
        r#"{"configRevision":1e16}"#,
        Some(r#"{"configRevision":1e16}"#),
    );
    assert_eq!(
        answer["data"],
        json!({"classification": "accept", "next_revision": 10_000_000_000_000_001_i64})
    );
}
