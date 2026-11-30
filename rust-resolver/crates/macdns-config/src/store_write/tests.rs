// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

use super::*;
use crate::abi::{self, AbiPart};
use crate::file_lock;

/// A fresh directory under the system temp dir, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("macdns-store-write-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path.canonicalize().expect("canonical"))
    }

    fn state(&self) -> PathBuf {
        self.0.join("state.json")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn call(meta: Value, doc1: Option<&str>) -> Value {
    let meta = meta.to_string();
    let answer = abi::store_json(
        AbiPart::Bytes(meta.as_bytes()),
        doc1.map_or(AbiPart::Absent, |doc| AbiPart::Bytes(doc.as_bytes())),
        AbiPart::Absent,
    )
    .expect("no internal fault");
    serde_json::from_str(&answer).expect("envelope is JSON")
}

fn data(meta: Value, doc1: Option<&str>) -> Value {
    let envelope = call(meta, doc1);
    assert_eq!(envelope["ok"], json!(true), "{envelope}");
    envelope["data"].clone()
}

fn object(text: &str) -> RawJsonValue {
    json_codec::parse(text, 16).expect("JSON")
}

fn category(name: &str) -> String {
    format!(r#"{{"name":"{name}","identifier":"c","level":"l","action":"null","enabled":true}}"#)
}

/// A fragment of 128 categories whose compact text passes 1 MiB.
fn over_one_mebibyte_fragment() -> String {
    let name = "x".repeat(8_200);
    let categories: Vec<String> = (0..128).map(|_| category(&name)).collect();
    let fragment = format!(
        r#"{{"enabled":true,"categories":[{}]}}"#,
        categories.join(",")
    );
    assert!(fragment.len() > MAX_BLOCKLIST_BYTES);
    fragment
}

#[test]
fn write_atomic_keeps_a_file_above_sixteen_mebibytes() {
    let dir = TempDir::new("write-atomic-existing-limit");
    let original = format!(
        r#"{{"configRevision":1,"pad":"{}"}}"#,
        "x".repeat(MAX_STATE_FILE_BYTES as usize + 1 - r#"{"configRevision":1,"pad":""}"#.len())
    );
    assert_eq!(original.len() as u64, MAX_STATE_FILE_BYTES + 1);
    std::fs::write(dir.state(), &original).unwrap();
    let answer = data(
        json!({"op": "write_atomic", "state_path": dir.state().to_str().unwrap()}),
        Some(r#"{"configRevision":2,"isEnabled":true}"#),
    );
    assert_eq!(answer, json!({"status": "file_too_large", "reason": null}));
    assert_eq!(std::fs::read_to_string(dir.state()).unwrap(), original);
}

#[test]
fn write_atomic_refuses_a_blocklist_above_the_limits() {
    let dir = TempDir::new("write-atomic-blocklist");
    let original = r#"{"schemaVersion":1,"configRevision":7}"#;
    let categories: Vec<String> = (0..129).map(|i| category(&format!("c{i}"))).collect();
    let too_many = format!(
        r#"{{"enabled":true,"categories":[{}]}}"#,
        categories.join(",")
    );
    for fragment in [too_many, over_one_mebibyte_fragment()] {
        std::fs::write(dir.state(), original).unwrap();
        let answer = data(
            json!({"op": "write_atomic", "state_path": dir.state().to_str().unwrap()}),
            Some(&format!(r#"{{"configRevision":8,"blocklist":{fragment}}}"#)),
        );
        assert_eq!(
            answer,
            json!({"status": "blocklist_too_large", "reason": null})
        );
        assert_eq!(std::fs::read_to_string(dir.state()).unwrap(), original);
    }
}

#[test]
fn cas_refuses_an_allowlist_or_history_the_agent_refuses() {
    let dir = TempDir::new("cas-allowlist-history");
    let original = r#"{"schemaVersion":1,"configRevision":0,"isEnabled":true}"#;
    let entry = |enabled: &str| {
        format!(
            r#"{{"allowlist":[{{"id":"ABCDEFAB-CDEF-ABCD-EFAB-000000000001","domain":"a.example","enabled":{enabled}}}]}}"#
        )
    };
    for (persisted, snapshot) in [
        (original.to_owned(), entry("1")),
        (
            original.to_owned(),
            r#"{"queryHistoryRetentionDays":31}"#.to_owned(),
        ),
        (
            original.to_owned(),
            r#"{"popularPrefetchDays":30,"queryHistoryRetentionDays":7}"#.to_owned(),
        ),
        // The persisted values the snapshot keeps are judged as well.
        (
            r#"{"schemaVersion":1,"configRevision":0,"allowlist":{"a":1}}"#.to_owned(),
            r#"{"isEnabled":false}"#.to_owned(),
        ),
        (
            r#"{"schemaVersion":1,"configRevision":0,"queryHistoryEnabled":1}"#.to_owned(),
            r#"{"isEnabled":false}"#.to_owned(),
        ),
    ] {
        std::fs::write(dir.state(), &persisted).unwrap();
        let answer = data(
            json!({
                "op": "cas_save_app_fallback",
                "state_path": dir.state().to_str().unwrap(),
                "expected_revision": 0,
                "timestamp": 800000000.25,
                "preserve_persisted_blocklist_last_updated": true,
            }),
            Some(&snapshot),
        );
        assert_eq!(
            answer,
            json!({"status": "invalid_configuration", "revision": null}),
            "{persisted} + {snapshot}"
        );
        assert_eq!(std::fs::read_to_string(dir.state()).unwrap(), persisted);
    }

    // The Agent's verdict on the same entry.
    std::fs::write(dir.state(), original).unwrap();
    let agent = data(
        json!({
            "op": "prepare_full_config_save",
            "state_path": dir.state().to_str().unwrap(),
        }),
        Some(&entry("1").replacen('{', r#"{"configRevision":0,"#, 1)),
    );
    assert_eq!(agent["status"], json!("invalid_configuration"));

    let accepted = data(
        json!({
            "op": "cas_save_app_fallback",
            "state_path": dir.state().to_str().unwrap(),
            "expected_revision": 0,
            "timestamp": 800000000.25,
            "preserve_persisted_blocklist_last_updated": true,
        }),
        Some(&entry("true")),
    );
    assert_eq!(accepted, json!({"status": "written", "revision": 1}));
}

#[test]
fn prepare_refuses_a_persisted_fragment_above_the_limits_before_any_write() {
    let dir = TempDir::new("prepare-fragment");
    let categories: Vec<String> = (0..129).map(|i| category(&format!("c{i}"))).collect();
    let original = format!(
        r#"{{"schemaVersion":1,"configRevision":3,"blocklist":{{"enabled":true,"categories":[{}]}}}}"#,
        categories.join(",")
    );
    std::fs::write(dir.state(), &original).unwrap();
    let answer = data(
        json!({
            "op": "prepare_full_config_save",
            "state_path": dir.state().to_str().unwrap(),
        }),
        Some(r#"{"configRevision":3,"isEnabled":true}"#),
    );
    assert_eq!(answer["status"], json!("persistence_failure"));
    assert_eq!(answer["detail"], json!("blocklist_too_large"));
    assert_eq!(answer["authoritative_revision"], json!(3));
    assert!(answer.get("tx_id").is_none());
    assert_eq!(std::fs::read_to_string(dir.state()).unwrap(), original);
}

#[test]
fn a_transaction_commits_rolls_back_and_ends_with_its_discard() {
    let dir = TempDir::new("transaction");
    std::fs::write(
        dir.state(),
        r#"{"schemaVersion":1,"configRevision":4,"future":12345678901234567890123456789012345678901234567890}"#,
    )
    .unwrap();
    let prepared = data(
        json!({
            "op": "prepare_full_config_save",
            "state_path": dir.state().to_str().unwrap(),
        }),
        Some(r#"{"configRevision":4,"isEnabled":true}"#),
    );
    assert_eq!(prepared["status"], json!("accepted"));
    let tx_id = prepared["tx_id"].as_str().unwrap().to_owned();
    let step = |op: &str| data(json!({"op": op, "tx_id": tx_id, "timestamp": 1.5}), None);
    let on_disk = || match state_file::read(&dir.state()) {
        StateRead::Valid(document) => document,
        other => panic!("{other:?}"),
    };

    assert_eq!(step("commit_full_config_write")["status"], json!("written"));
    let committed = on_disk();
    assert_eq!(committed.get("isEnabled"), Some(&RawJsonValue::Bool(true)));
    assert_eq!(store_revision::revision(&committed), 5);
    assert_eq!(
        committed.get("future"),
        Some(&object(
            "12345678901234567890123456789012345678901234567890"
        ))
    );

    assert_eq!(
        step("rollback_full_config_write")["status"],
        json!("written")
    );
    let rolled_back = on_disk();
    assert_eq!(
        rolled_back.get("isEnabled"),
        Some(&RawJsonValue::Bool(false))
    );
    // The consumed revision stays consumed: a retry of the save conflicts.
    assert_eq!(store_revision::revision(&rolled_back), 5);

    assert_eq!(
        data(
            json!({"op": "discard_full_config_tx", "tx_id": tx_id}),
            None
        ),
        json!({"status": "discarded"})
    );
    assert_eq!(
        step("commit_full_config_write"),
        json!({"status": "unknown_transaction"})
    );
}

/// Swift decodes the answer's documents with Foundation, so they carry the
/// view Foundation can hold, while the commit and the rollback write every
/// key the file held.
#[test]
fn prepare_answers_the_foundation_view_and_commits_the_file_s_keys() {
    let dir = TempDir::new("prepare-view");
    std::fs::write(
        dir.state(),
        "{\"schemaVersion\":1,\"configRevision\":4,\"future\":1e310,\"\u{FEFF}isEnabled\":true}",
    )
    .unwrap();
    let prepared = data(
        json!({
            "op": "prepare_full_config_save",
            "state_path": dir.state().to_str().unwrap(),
        }),
        Some(r#"{"configRevision":4,"isEnabled":true}"#),
    );
    assert_eq!(prepared["status"], json!("accepted"));
    for field in ["accepted_document_b64", "rollback_document_b64"] {
        let text =
            String::from_utf8(crate::base64::decode(prepared[field].as_str().unwrap()).unwrap())
                .unwrap();
        assert!(
            !text.contains("future") && !text.contains('\u{FEFF}'),
            "{field}: {text}"
        );
    }
    let tx_id = prepared["tx_id"].as_str().unwrap().to_owned();
    let step = |op: &str| data(json!({"op": op, "tx_id": tx_id, "timestamp": 1.5}), None);
    let on_disk = || match state_file::read(&dir.state()) {
        StateRead::Valid(document) => document,
        other => panic!("{other:?}"),
    };
    for op in ["commit_full_config_write", "rollback_full_config_write"] {
        assert_eq!(step(op)["status"], json!("written"), "{op}");
        let document = on_disk();
        assert_eq!(document.get("future"), Some(&object("1e310")), "{op}");
        assert_eq!(
            document.get("\u{FEFF}isEnabled"),
            Some(&RawJsonValue::Bool(true)),
            "{op}"
        );
    }
    data(
        json!({"op": "discard_full_config_tx", "tx_id": tx_id}),
        None,
    );
}

#[test]
fn held_values_are_bounded() {
    let mut held = Held::new("t");
    let first = held.insert(1);
    let later: Vec<String> = (0..MAX_HELD).map(|n| held.insert(n + 2)).collect();
    assert!(held.get(&first).is_none());
    assert!(later.iter().all(|id| held.get(id).is_some()));
}

#[test]
fn writers_refuse_a_timestamp_wider_than_the_margin() {
    let dir = TempDir::new("timestamp");
    let envelope = call(
        json!({
            "op": "cas_save_app_fallback",
            "state_path": dir.state().to_str().unwrap(),
            "expected_revision": 0,
            "timestamp": 1e300,
            "preserve_persisted_blocklist_last_updated": true,
        }),
        Some(r#"{"blocklist":{"enabled":false,"categories":[]}}"#),
    );
    assert_eq!(envelope["ok"], json!(false));
    assert_eq!(envelope["error"]["code"], json!("invalid_argument"));
    assert!(!dir.state().exists());
}

#[test]
fn writers_run_inside_a_lock_the_calling_thread_already_holds() {
    let dir = TempDir::new("reentrant");
    let _held = file_lock::acquire(&dir.state()).expect("lock");
    let answer = data(
        json!({
            "op": "cas_save_app_fallback",
            "state_path": dir.state().to_str().unwrap(),
            "expected_revision": 0,
            "timestamp": 1,
            "preserve_persisted_blocklist_last_updated": true,
        }),
        Some(r#"{"blocklist":{"enabled":false,"categories":[]}}"#),
    );
    assert_eq!(answer, json!({"status": "written", "revision": 1}));
}

/// A document an answer carries keeps each number as it was written, so its
/// text never grows past the input.
#[test]
fn rollback_config_keeps_each_number_as_written() {
    let answer = data(
        json!({"op": "rollback_config", "consumed_revision": 9}),
        Some(r#"{"n":1e400,"configRevision":8}"#),
    );
    let text =
        String::from_utf8(crate::base64::decode(answer["document_b64"].as_str().unwrap()).unwrap())
            .unwrap();
    assert_eq!(text, r#"{"configRevision":9,"n":1e400}"#);
}

/// The 1B Gate 5 document: 700 000 copies of `100000000000000000e127`, at the
/// top level or in an unknown key of a forward zone. 16.1 MB on disk, 102 MB
/// as exact decimals.
fn seven_hundred_thousand_numbers(inside_entry: bool) -> String {
    let numbers = vec!["100000000000000000e127"; 700_000].join(",");
    if inside_entry {
        format!(
            r#"{{"configRevision":7,"customZones":[{{"id":"abcdefab-cdef-abcd-efab-000000000001","domain":"corp.example","forwardIP":"10.0.0.53","enabled":true,"k":[{numbers}]}}]}}"#
        )
    } else {
        format!(r#"{{"configRevision":7,"k":[{numbers}]}}"#)
    }
}

/// CTO decision of 1C: a writer keeps each number it does not change as the
/// file wrote it, so a file this build reads stays writable. Spelled as exact
/// decimals the document would pass 16 MiB and every later save would be
/// refused, the Agent's included through its rollback document. The values
/// the writer sets are exact decimals. A save replaces both policy
/// collections, so numbers inside a zone leave with the zone, and the
/// rollback brings them back.
#[test]
fn every_writer_keeps_the_text_of_the_numbers_it_does_not_change() {
    let lexeme = "100000000000000000e127";
    for inside_entry in [false, true] {
        let dir = TempDir::new(&format!("lexeme-{inside_entry}"));
        let path = dir.state();
        let path = path.to_str().unwrap();
        let original = seven_hundred_thousand_numbers(inside_entry);
        let check = |what: &str, kept: bool| -> String {
            let text = std::fs::read_to_string(dir.state()).unwrap();
            assert!(
                text.len() as u64 <= MAX_STATE_FILE_BYTES,
                "{what}: {} bytes",
                text.len()
            );
            let expected = if kept { 700_000 } else { 0 };
            assert_eq!(
                text.matches(lexeme).count(),
                expected,
                "{what} {inside_entry}"
            );
            text
        };

        std::fs::write(dir.state(), &original).unwrap();
        let cas = data(
            json!({
                "op": "cas_save_app_fallback",
                "state_path": path,
                "expected_revision": 7,
                "timestamp": 8e8,
                "preserve_persisted_blocklist_last_updated": true,
            }),
            Some(r#"{"isEnabled":false,"queryHistoryRetentionDays":3e1}"#),
        );
        assert_eq!(cas, json!({"status": "written", "revision": 8}));
        let text = check("cas_save_app_fallback", !inside_entry);
        // Compact at the top level, where the indentation would pass 16 MiB.
        let member = |key: &str, value: &str| {
            text.contains(&format!("\"{key}\":{value}"))
                || text.contains(&format!("\"{key}\" : {value}"))
        };
        assert!(
            member("queryHistoryRetentionDays", "30,"),
            "the caller's value is an exact decimal"
        );
        assert!(
            member("timestamp", "800000000"),
            "the timestamp is an exact decimal"
        );

        std::fs::write(dir.state(), &original).unwrap();
        let mutate = data(
            json!({
                "op": "blocklist_mutate",
                "state_path": path,
                "timestamp": 8e8,
                "last_updated_policy": "replace",
            }),
            Some(r#"{"enabled":false,"categories":[],"last_updated":7.10}"#),
        );
        assert_eq!(
            mutate,
            json!({"status": "written", "extracted_revision": 8})
        );
        assert!(check("blocklist_mutate", true).contains(r#""last_updated":7.1}"#));

        std::fs::write(dir.state(), &original).unwrap();
        let prepared = data(
            json!({"op": "prepare_full_config_save", "state_path": path}),
            Some(r#"{"configRevision":7,"isEnabled":true}"#),
        );
        assert_eq!(prepared["status"], json!("accepted"), "{prepared}");
        let tx_id = prepared["tx_id"].as_str().unwrap().to_owned();
        for (op, kept) in [
            ("commit_full_config_write", !inside_entry),
            ("rollback_full_config_write", true),
        ] {
            let written = data(json!({"op": op, "tx_id": tx_id, "timestamp": 8e8}), None);
            assert_eq!(written["status"], json!("written"), "{op}");
            check(op, kept);
        }
        data(
            json!({"op": "discard_full_config_tx", "tx_id": tx_id}),
            None,
        );

        let written = data(
            json!({"op": "write_atomic", "state_path": path}),
            Some(&original),
        );
        assert_eq!(written["status"], json!("written"));
        check("write_atomic", true);
    }
}

/// A small document keeps the pretty layout and the file's number text.
#[test]
fn a_small_document_stays_pretty_and_keeps_its_number_text() {
    let dir = TempDir::new("pretty-lexeme");
    std::fs::write(dir.state(), r#"{"configRevision":1,"future":[1e16,7.10]}"#).unwrap();
    let cas = data(
        json!({
            "op": "cas_save_app_fallback",
            "state_path": dir.state().to_str().unwrap(),
            "expected_revision": 1,
            "timestamp": 1.5,
            "preserve_persisted_blocklist_last_updated": true,
        }),
        Some(r#"{"isEnabled":true}"#),
    );
    assert_eq!(cas["status"], json!("written"));
    let text = std::fs::read_to_string(dir.state()).unwrap();
    assert!(
        text.contains("  \"future\" : [\n    1e16,\n    7.10\n  ],"),
        "{text}"
    );
}

fn assert_same(actual: RawJsonValue, expected: RawJsonValue) {
    assert!(
        json_codec::same_value(&actual, &expected),
        "{actual:?} != {expected:?}"
    );
}

/// F1D-02: the App fallback never moves `blocklist.last_updated`. The refresh
/// time the Agent stamped stays as written, an absent one stays absent, and
/// every other member of the snapshot's fragment is written.
#[test]
fn the_app_fallback_keeps_the_persisted_refresh_time() {
    let dir = TempDir::new("cas-last-updated");
    let save = |preserve: bool, snapshot: &str| {
        data(
            json!({
                "op": "cas_save_app_fallback",
                "state_path": dir.state().to_str().unwrap(),
                "expected_revision": 3,
                "timestamp": 1.5,
                "preserve_persisted_blocklist_last_updated": preserve,
            }),
            Some(snapshot),
        )
    };
    let fragment = |doc: &str| match state_file::read(&dir.state()) {
        StateRead::Valid(document) => document
            .get(BLOCKLIST_KEY)
            .cloned()
            .unwrap_or_else(|| panic!("{doc}: no blocklist")),
        other => panic!("{doc}: {other:?}"),
    };
    let edited = format!(
        r#"{{"blocklist":{{"enabled":false,"categories":[{}],"last_updated":5}}}}"#,
        category("a")
    );

    std::fs::write(
        dir.state(),
        r#"{"configRevision":3,"blocklist":{"enabled":true,"categories":[],"last_updated":1e310}}"#,
    )
    .unwrap();
    assert_eq!(
        save(true, &edited),
        json!({"status": "written", "revision": 4})
    );
    assert_same(
        fragment("stamped"),
        object(&format!(
            r#"{{"enabled":false,"categories":[{}],"last_updated":1e310}}"#,
            category("a")
        )),
    );
    assert!(std::fs::read_to_string(dir.state())
        .unwrap()
        .contains("\"last_updated\" : 1e310"));

    std::fs::write(
        dir.state(),
        r#"{"configRevision":3,"blocklist":{"enabled":true,"categories":[]}}"#,
    )
    .unwrap();
    assert_eq!(
        save(true, &edited),
        json!({"status": "written", "revision": 4})
    );
    assert_same(
        fragment("never stamped"),
        object(&format!(
            r#"{{"enabled":false,"categories":[{}]}}"#,
            category("a")
        )),
    );

    std::fs::write(dir.state(), r#"{"configRevision":3,"isEnabled":true}"#).unwrap();
    assert_eq!(
        save(true, &edited),
        json!({"status": "written", "revision": 4})
    );
    assert_same(
        fragment("no fragment"),
        object(&format!(
            r#"{{"enabled":false,"categories":[{}]}}"#,
            category("a")
        )),
    );

    // Without the flag the snapshot's own value is written.
    std::fs::write(
        dir.state(),
        r#"{"configRevision":3,"blocklist":{"enabled":true,"categories":[],"last_updated":9}}"#,
    )
    .unwrap();
    assert_eq!(
        save(false, &edited),
        json!({"status": "written", "revision": 4})
    );
    assert_same(
        fragment("replace"),
        object(&format!(
            r#"{{"enabled":false,"categories":[{}],"last_updated":5}}"#,
            category("a")
        )),
    );

    // A snapshot without a fragment leaves the persisted one as written.
    let persisted = r#"{"enabled":true,"categories":[],"last_updated":7.10}"#;
    std::fs::write(
        dir.state(),
        format!(r#"{{"configRevision":3,"blocklist":{persisted}}}"#),
    )
    .unwrap();
    assert_eq!(
        save(true, r#"{"isEnabled":false}"#),
        json!({"status": "written", "revision": 4})
    );
    assert!(std::fs::read_to_string(dir.state())
        .unwrap()
        .contains("\"last_updated\" : 7.10"));
}

#[test]
fn the_app_fallback_requires_the_last_updated_flag() {
    let dir = TempDir::new("cas-flag");
    for meta in [
        json!({
            "op": "cas_save_app_fallback",
            "state_path": dir.state().to_str().unwrap(),
            "expected_revision": 0,
            "timestamp": 1.5,
        }),
        json!({
            "op": "cas_save_app_fallback",
            "state_path": dir.state().to_str().unwrap(),
            "expected_revision": 0,
            "timestamp": 1.5,
            "preserve_persisted_blocklist_last_updated": 1,
        }),
        json!({
            "op": "cas_save_app_fallback",
            "state_path": dir.state().to_str().unwrap(),
            "expected_revision": 0,
            "timestamp": 1.5,
            "preserve_persisted_blocklist_last_updated": true,
            "db_base_path": "/b",
        }),
    ] {
        let envelope = call(meta.clone(), Some(r#"{"isEnabled":false}"#));
        assert_eq!(
            envelope["error"]["code"],
            json!("invalid_argument"),
            "{meta}"
        );
    }
    assert!(!dir.state().exists());
}
