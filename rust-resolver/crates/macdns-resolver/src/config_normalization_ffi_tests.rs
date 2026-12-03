// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! The configuration ops only the `macdns-config` fixture runners call stay
//! out of the exports: `dns_config_validate_json` and `dns_config_store_json`
//! answer them `unknown_op`, so no production caller can come to depend on
//! one.

use super::{dns_config_free_json, dns_config_store_json, dns_config_validate_json};
use serde_json::{json, Value};
use std::ffi::{c_char, CStr};

type Export =
    unsafe extern "C" fn(*const u8, usize, *const u8, usize, *const u8, usize) -> *mut c_char;

fn call(export: Export, op: &str) -> Value {
    let meta = json!({ "op": op }).to_string();
    let doc = b"{}";
    // SAFETY: every pointer is a live slice for the duration of the call.
    let raw = unsafe {
        export(
            meta.as_ptr(),
            meta.len(),
            doc.as_ptr(),
            doc.len(),
            std::ptr::null(),
            0,
        )
    };
    assert!(!raw.is_null(), "no answer");
    // SAFETY: a non-NULL answer is a NUL-terminated string the export owns.
    let text = unsafe { CStr::from_ptr(raw) }
        .to_str()
        .expect("answer is UTF-8")
        .to_owned();
    // SAFETY: `raw` came from a `dns_config_*_json` export and is freed once.
    unsafe { dns_config_free_json(raw) };
    serde_json::from_str(&text).expect("answer is JSON")
}

#[test]
fn fixture_only_ops_are_not_served() {
    for op in [
        "policy_validate_semantic",
        "policy_build_runtime_snapshot",
        "ui_reserved_tlds",
    ] {
        let answer = call(dns_config_validate_json, op);
        assert_eq!(
            answer["error"]["code"],
            json!("unknown_op"),
            "{op}: {answer}"
        );
    }
    for op in [
        "build_full_config_read_response",
        "schema_compatibility",
        "normalize_full_config",
        "validate_history_settings",
        "validate_allowlist",
        "load_raw",
        "blocklist_read",
    ] {
        let answer = call(dns_config_store_json, op);
        assert_eq!(
            answer["error"]["code"],
            json!("unknown_op"),
            "{op}: {answer}"
        );
    }
}
