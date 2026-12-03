// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! FFI tests for `dns_config_validate_json` and `dns_config_free_json`: the
//! pointer and length handling the exports own, and that every answer crosses
//! the C boundary intact. The protocol itself is tested in `macdns_config::abi`.

use super::{
    config_abi_part, dns_config_free_json, dns_config_validate_json, CONFIG_ABI_PANIC_NEXT,
};
use macdns_config::abi::{AbiPart, Part, MAX_DOC_BYTES, MAX_META_BYTES};
use serde_json::{json, Value};
use std::ffi::CStr;

/// A pointer that is never read: oversized lengths must be rejected before
/// any slice is built from it.
const DANGLING: *const u8 = std::ptr::NonNull::<u8>::dangling().as_ptr();

/// Calls the export with raw `(ptr, len)` pairs and frees the answer the way
/// the agent and the App do.
fn call_raw(
    meta: (*const u8, usize),
    doc1: (*const u8, usize),
    doc2: (*const u8, usize),
) -> Option<Value> {
    // SAFETY: every test passes NULL, a live slice, or a length the export
    // rejects without reading.
    let raw = unsafe { dns_config_validate_json(meta.0, meta.1, doc1.0, doc1.1, doc2.0, doc2.1) };
    if raw.is_null() {
        return None;
    }
    // SAFETY: a non-NULL answer is a NUL-terminated string the export owns.
    let text = unsafe { CStr::from_ptr(raw) }
        .to_str()
        .expect("answer is UTF-8")
        .to_owned();
    // SAFETY: `raw` came from `dns_config_validate_json` and is freed once.
    unsafe { dns_config_free_json(raw) };
    Some(serde_json::from_str(&text).expect("answer is JSON"))
}

fn bytes(slice: &[u8]) -> (*const u8, usize) {
    (slice.as_ptr(), slice.len())
}

const NONE: (*const u8, usize) = (std::ptr::null(), 0);

#[track_caller]
fn assert_error(answer: Option<Value>, code: &str, part: &str) {
    let answer = answer.expect("a protocol error is an envelope, not NULL");
    assert_eq!(answer["ok"], json!(false), "{answer}");
    assert_eq!(answer["error"]["code"], json!(code), "{answer}");
    assert_eq!(answer["error"]["part"], json!(part), "{answer}");
}

#[test]
fn null_meta_is_null_input() {
    assert_error(call_raw(NONE, NONE, NONE), "null_input", "meta");
    assert_error(
        call_raw((std::ptr::null(), 4), NONE, NONE),
        "null_input",
        "meta",
    );
}

#[test]
fn document_pointers_map_to_the_slot_states() {
    // No production op reads a document yet, so the document slots are checked
    // at the pointer mapping. `macdns_config::abi` tests each state's answer.
    let doc = b"{}";
    for part in [Part::Doc1, Part::Doc2] {
        // SAFETY: NULL, a live slice, or lengths rejected before any read.
        unsafe {
            assert_eq!(config_abi_part(std::ptr::null(), 0, part), AbiPart::Absent);
            assert_eq!(
                config_abi_part(std::ptr::null(), 1, part),
                AbiPart::NullWithLength
            );
            assert_eq!(
                config_abi_part(DANGLING, MAX_DOC_BYTES + 1, part),
                AbiPart::Oversized
            );
            assert_eq!(
                config_abi_part(DANGLING, usize::MAX, part),
                AbiPart::Oversized
            );
            assert_eq!(config_abi_part(DANGLING, 0, part), AbiPart::Bytes(&[]));
            assert_eq!(
                config_abi_part(doc.as_ptr(), doc.len(), part),
                AbiPart::Bytes(doc)
            );
        }
    }
    // SAFETY: as above.
    unsafe {
        assert_eq!(
            config_abi_part(DANGLING, MAX_META_BYTES + 1, Part::Meta),
            AbiPart::Oversized
        );
    }
}

#[test]
fn non_null_empty_meta_is_invalid_json() {
    assert_error(call_raw((DANGLING, 0), NONE, NONE), "invalid_json", "meta");
}

#[test]
fn oversized_lengths_are_rejected_without_reading() {
    assert_error(
        call_raw((DANGLING, MAX_META_BYTES + 1), NONE, NONE),
        "payload_too_large",
        "meta",
    );
    assert_error(
        call_raw((DANGLING, usize::MAX), NONE, NONE),
        "payload_too_large",
        "meta",
    );
    assert!(MAX_DOC_BYTES < isize::MAX as usize);
}

#[test]
fn bytes_are_read_by_length_not_up_to_a_nul() {
    let meta = br#"{"op":"no_such_op"}garbage"#;
    let valid_prefix = br#"{"op":"no_such_op"}"#.len();
    assert_error(
        call_raw((meta.as_ptr(), valid_prefix), NONE, NONE),
        "unknown_op",
        "meta",
    );
    assert_error(call_raw(bytes(meta), NONE, NONE), "invalid_json", "meta");
}

#[test]
fn raw_nul_and_invalid_utf8_cross_the_boundary() {
    assert_error(
        call_raw(bytes(b"{\"op\":\"x\"}\0"), NONE, NONE),
        "invalid_argument",
        "meta",
    );
    assert_error(
        call_raw(bytes(b"{\"op\":\"\xff\"}"), NONE, NONE),
        "invalid_utf8",
        "meta",
    );
}

#[test]
fn depth_limit_crosses_the_boundary() {
    let deep = format!(
        r#"{{"op":"no_such_op","n":{}{}}}"#,
        "[".repeat(16),
        "]".repeat(16)
    );
    assert_error(
        call_raw(bytes(deep.as_bytes()), NONE, NONE),
        "depth_exceeded",
        "meta",
    );
}

#[test]
fn unknown_op_answers_before_dns_init() {
    assert_error(
        call_raw(bytes(br#"{"op":"no_such_op"}"#), NONE, NONE),
        "unknown_op",
        "meta",
    );
}

#[test]
fn panic_returns_null_and_the_next_call_still_answers() {
    CONFIG_ABI_PANIC_NEXT.with(|flag| flag.set(true));
    assert_eq!(call_raw(bytes(br#"{"op":"no_such_op"}"#), NONE, NONE), None);
    assert_error(
        call_raw(bytes(br#"{"op":"no_such_op"}"#), NONE, NONE),
        "unknown_op",
        "meta",
    );
}

#[test]
fn free_accepts_null() {
    // SAFETY: NULL is documented as a no-op.
    unsafe { dns_config_free_json(std::ptr::null_mut()) };
}

/// One fixture part as bytes: `None` is a NULL pointer with the given length.
fn fixture_part(spec: &Value) -> (Option<Vec<u8>>, usize) {
    if spec.is_null() {
        return (None, 0);
    }
    if let Some(len) = spec.get("null_with_length").and_then(Value::as_u64) {
        return (None, usize::try_from(len).expect("length fits usize"));
    }
    let bytes = if let Some(text) = spec.get("text").and_then(Value::as_str) {
        text.as_bytes().to_vec()
    } else if let Some(hex) = spec.get("hex").and_then(Value::as_str) {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex digits"))
            .collect()
    } else if let Some(padded) = spec.get("padded") {
        let prefix = padded["prefix"].as_str().expect("prefix").as_bytes();
        let fill = padded["fill"].as_str().expect("fill").as_bytes();
        let suffix = padded["suffix"].as_str().expect("suffix").as_bytes();
        let total =
            usize::try_from(padded["total_bytes"].as_u64().expect("total_bytes")).expect("fits");
        assert_eq!(fill.len(), 1, "fill is one byte");
        let mut out = prefix.to_vec();
        out.resize(total - suffix.len(), fill[0]);
        out.extend_from_slice(suffix);
        assert_eq!(out.len(), total);
        out
    } else {
        panic!("unknown fixture part {spec}");
    };
    let len = bytes.len();
    (Some(bytes), len)
}

#[test]
fn protocol_fixtures_match_the_export() {
    let dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../Tests/Fixtures/config-abi");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .expect("fixture directory")
        .map(|entry| entry.expect("entry").path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| {
                    name.starts_with("validate-protocol-") && name.ends_with(".json")
                })
        })
        .collect();
    files.sort();
    assert_eq!(files.len(), 7, "one fixture file per protocol error code");

    let mut codes = std::collections::BTreeSet::new();
    for path in files {
        let fixture: Value = serde_json::from_slice(&std::fs::read(&path).expect("read fixture"))
            .expect("fixture JSON");
        for case in fixture["cases"].as_array().expect("cases") {
            let name = format!("{}: {}", path.display(), case["name"]);
            let parts: Vec<_> = ["meta", "doc1", "doc2"]
                .iter()
                .map(|key| fixture_part(&case[*key]))
                .collect();
            let raw: Vec<(*const u8, usize)> = parts
                .iter()
                .map(|(bytes, len)| match bytes {
                    Some(bytes) if bytes.is_empty() => (DANGLING, 0),
                    Some(bytes) => (bytes.as_ptr(), *len),
                    None => (std::ptr::null(), *len),
                })
                .collect();
            let answer =
                call_raw(raw[0], raw[1], raw[2]).unwrap_or_else(|| panic!("{name}: NULL answer"));
            let expect = &case["expect"];
            assert_eq!(answer["ok"], expect["ok"], "{name}: {answer}");
            assert_eq!(answer["error"]["code"], expect["code"], "{name}: {answer}");
            assert_eq!(answer["error"]["part"], expect["part"], "{name}: {answer}");
            codes.insert(expect["code"].as_str().expect("code").to_owned());
        }
    }
    let all: std::collections::BTreeSet<String> = [
        "null_input",
        "invalid_utf8",
        "payload_too_large",
        "depth_exceeded",
        "invalid_json",
        "unknown_op",
        "invalid_argument",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    assert_eq!(codes, all, "the fixtures cover every protocol error code");
}

/// The Settings ops answer their `validate-<op>.json` vectors through the C
/// export exactly as through `macdns_config::abi`, before `dns_init_in_process`.
#[test]
fn settings_op_fixtures_match_the_export() {
    let dir = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../Tests/Fixtures/config-abi"
    );
    for op in [
        "ui_validate_domain",
        "ui_validate_ip",
        "ui_public_tld_warning",
        "ui_reserved_tlds",
        "policy_metadata",
        "canonicalize_doh_providers",
    ] {
        let path = format!("{dir}/validate-{op}.json");
        let fixture: Value = serde_json::from_slice(&std::fs::read(&path).expect("read fixture"))
            .expect("fixture JSON");
        for vector in fixture["vectors"].as_array().expect("vectors") {
            let meta = vector["meta"].to_string();
            let expected = vector.get("approved").unwrap_or(&vector["baseline"]);
            assert_eq!(
                call_raw(bytes(meta.as_bytes()), NONE, NONE),
                Some(json!({"ok": true, "data": expected})),
                "{op}/{}",
                vector["name"]
            );
        }
    }
}

/// The semantic policy ops answer every `validate-<op>.json` vector through
/// the C export, documents included, exactly as `macdns_config::abi` answers
/// it, before `dns_init_in_process`. `macdns_config` checks those answers against the
/// fixture columns.
#[test]
fn policy_op_fixtures_cross_the_export_intact() {
    let dir = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../Tests/Fixtures/config-abi"
    );
    for op in [
        "policy_validate_semantic",
        "policy_build_runtime_snapshot",
        "ui_validate_cname_exclusivity",
        "ui_validate_override_value",
    ] {
        let path = format!("{dir}/validate-{op}.json");
        let fixture: Value = serde_json::from_slice(&std::fs::read(&path).expect("read fixture"))
            .expect("fixture JSON");
        for vector in fixture["vectors"].as_array().expect("vectors") {
            let meta = vector["meta"].to_string();
            let doc1 = vector.get("doc1").map(Value::to_string);
            let (doc1_part, doc1_abi) = match &doc1 {
                Some(text) => (bytes(text.as_bytes()), AbiPart::Bytes(text.as_bytes())),
                None => (NONE, AbiPart::Absent),
            };
            let expected = macdns_config::abi::validate_json(
                AbiPart::Bytes(meta.as_bytes()),
                doc1_abi,
                AbiPart::Absent,
            )
            .expect("no internal fault");
            let answer = call_raw(bytes(meta.as_bytes()), doc1_part, NONE);
            assert_eq!(
                answer.as_ref().map(|a| a["ok"].clone()),
                Some(json!(true)),
                "{op}/{}",
                vector["name"]
            );
            assert_eq!(
                answer,
                Some(serde_json::from_str::<Value>(&expected).expect("envelope is JSON")),
                "{op}/{}",
                vector["name"]
            );
        }
    }
}

/// `policy_validate_structural` answers every fixture vector through the C
/// export exactly as through `macdns_config::abi`, the exact `doc1_text`
/// bytes and the base64 document included, before `dns_init_in_process`.
#[test]
fn structural_policy_fixtures_cross_the_export_intact() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../Tests/Fixtures/config-abi/validate-policy_validate_structural.json"
    );
    let fixture: Value =
        serde_json::from_slice(&std::fs::read(path).expect("read fixture")).expect("fixture JSON");
    let vectors = fixture["vectors"].as_array().expect("vectors");
    assert!(!vectors.is_empty());
    for vector in vectors {
        let meta = vector["meta"].to_string();
        let doc1 = match vector.get("doc1_text") {
            Some(Value::String(text)) => text.clone(),
            _ => vector["doc1"].to_string(),
        };
        let expected = macdns_config::abi::validate_json(
            AbiPart::Bytes(meta.as_bytes()),
            AbiPart::Bytes(doc1.as_bytes()),
            AbiPart::Absent,
        )
        .expect("no internal fault");
        let answer = call_raw(bytes(meta.as_bytes()), bytes(doc1.as_bytes()), NONE);
        let answer = answer.expect("an answer, not NULL");
        assert_eq!(answer["ok"], json!(true), "{}", vector["name"]);
        assert_eq!(
            answer,
            serde_json::from_str::<Value>(&expected).expect("envelope is JSON"),
            "{}",
            vector["name"]
        );
    }
}
