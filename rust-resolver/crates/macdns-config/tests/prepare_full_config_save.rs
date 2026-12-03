// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! `prepare_full_config_save`, the Agent's save admission, on text that
//! `String ==` or Foundation would change: the save keeps every spelling the
//! user typed, so a retry is idempotent only when its bytes match, and a value
//! that starts with U+FEFF reaches both documents of the transaction.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use macdns_config::abi::{self, AbiPart};
use macdns_config::base64;
use serde_json::{json, Value};

const OVERRIDE_ID: &str = "ABCDEFAB-CDEF-ABCD-EFAB-000000000002";
/// U+212A KELVIN SIGN, which `String ==` folds to ASCII `K`.
const KELVIN_NAME: &str = "\u{212A}.example";
const ASCII_NAME: &str = "K.example";
const COMPOSED_E: &str = "\u{E9}";
const DECOMPOSED_E: &str = "e\u{301}";

/// A fresh directory holding `state.json`, removed on drop.
struct StateDir(PathBuf);

impl StateDir {
    fn holding(persisted: &Value) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "macdns-prepare-save-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let dir = Self(dir.canonicalize().expect("canonical"));
        std::fs::write(dir.state(), persisted.to_string()).expect("write state.json");
        dir
    }

    fn state(&self) -> PathBuf {
        self.0.join("state.json")
    }
}

impl Drop for StateDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn store(meta: &Value, doc1: Option<&str>) -> Value {
    let meta = meta.to_string();
    let answer = abi::store_json(
        AbiPart::Bytes(meta.as_bytes()),
        doc1.map_or(AbiPart::Absent, |doc| AbiPart::Bytes(doc.as_bytes())),
        AbiPart::Absent,
    )
    .expect("no internal fault");
    let envelope: Value = serde_json::from_str(&answer).expect("envelope is JSON");
    assert_eq!(envelope["ok"], json!(true), "{envelope}");
    envelope["data"].clone()
}

/// The answer to `incoming` against a `state.json` holding `persisted`. An
/// accepted transaction is discarded, so nothing is written.
fn prepare(incoming: &Value, persisted: &Value) -> Value {
    prepare_text(&incoming.to_string(), persisted)
}

/// [`prepare`] on the exact bytes a client sends.
fn prepare_text(incoming: &str, persisted: &Value) -> Value {
    let dir = StateDir::holding(persisted);
    let prepared = store(
        &json!({
            "op": "prepare_full_config_save",
            "state_path": dir.state().to_str().expect("UTF-8 path"),
        }),
        Some(incoming),
    );
    if let Some(tx_id) = prepared["tx_id"].as_str() {
        let discarded = store(
            &json!({"op": "discard_full_config_tx", "tx_id": tx_id}),
            None,
        );
        assert_eq!(discarded["status"], json!("discarded"));
    }
    prepared
}

fn txt_override(revision: i64, domain: &str, value: &str) -> Value {
    json!({
        "configRevision": revision,
        "dnsOverrides": [{
            "id": OVERRIDE_ID,
            "domain": domain,
            "value": value,
            "qtype": "TXT",
            "enabled": true,
        }],
    })
}

fn override_value(prepared: &Value, field: &str) -> Value {
    let bytes = base64::decode(prepared[field].as_str().expect("document")).expect("base64");
    let document: Value = serde_json::from_slice(&bytes).expect("document is JSON");
    document["dnsOverrides"][0]["value"].clone()
}

/// Retyping a name or a value in another spelling is a different save, not
/// the one already committed.
#[test]
fn a_retry_is_idempotent_only_with_the_same_spelling() {
    let persisted = txt_override(5, KELVIN_NAME, DECOMPOSED_E);

    let same = prepare(&txt_override(4, KELVIN_NAME, DECOMPOSED_E), &persisted);
    assert_eq!(same["status"], json!("already_committed"), "{same}");

    let respelled = prepare(&txt_override(4, ASCII_NAME, COMPOSED_E), &persisted);
    assert_eq!(respelled["status"], json!("conflict"), "{respelled}");
}

#[test]
fn a_value_starting_with_a_byte_order_mark_reaches_both_documents() {
    let persisted = txt_override(1, "host.example", "\u{FEFF}txt");
    let mut incoming = persisted.clone();
    incoming["isEnabled"] = json!(false);

    let prepared = prepare(&incoming, &persisted);
    assert_eq!(prepared["status"], json!("accepted"), "{prepared}");
    for field in ["accepted_document_b64", "rollback_document_b64"] {
        assert_eq!(
            override_value(&prepared, field),
            json!("\u{FEFF}txt"),
            "{field}"
        );
    }
}

/// The raw-bytes save path (`saveFullConfigData`, whose bytes reach this op
/// untouched) refuses a history integer written with a fraction or an
/// exponent, the verdict `CFNumberIsFloatType` gives at the XPC boundary. A
/// persisted `30.0` stays readable (`history_settings`), so it never blocks a
/// save that does not send it.
#[test]
fn a_client_history_integer_written_as_a_float_is_invalid() {
    let persisted = json!({"configRevision": 3});
    for (key, spellings) in [
        ("queryHistoryRetentionDays", ["30.0", "3e1", "3E1"]),
        ("popularPrefetchCount", ["100.0", "1e2", "1E+2"]),
        ("popularPrefetchDays", ["7.0", "7e0", "70e-1"]),
    ] {
        for value in spellings {
            let incoming = format!(r#"{{"configRevision":3,"{key}":{value}}}"#);
            let prepared = prepare_text(&incoming, &persisted);
            assert_eq!(
                prepared["status"],
                json!("invalid_configuration"),
                "{incoming}: {prepared}"
            );
        }
    }

    let integer = prepare_text(
        r#"{"configRevision":3,"queryHistoryRetentionDays":30}"#,
        &persisted,
    );
    assert_eq!(integer["status"], json!("accepted"), "{integer}");

    let persisted_float = prepare_text(
        r#"{"configRevision":3,"isEnabled":false}"#,
        &serde_json::from_str(r#"{"configRevision":3,"queryHistoryRetentionDays":30.0}"#).unwrap(),
    );
    assert_eq!(
        persisted_float["status"],
        json!("accepted"),
        "{persisted_float}"
    );
}
