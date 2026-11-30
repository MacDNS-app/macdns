// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

use super::*;
use crate::abi::{self, AbiPart};
use std::path::PathBuf;
use std::time::SystemTime;

/// A fresh directory under the system temp dir, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "macdns-store-recovery-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path.canonicalize().expect("canonical"))
    }

    fn state(&self) -> PathBuf {
        self.0.join("state.json")
    }

    fn state_text(&self) -> &str {
        self.0.to_str().expect("UTF-8 temp path")
    }

    /// Every entry but the lock file, with its bytes and mtime.
    fn snapshot(&self) -> Vec<(String, Option<Vec<u8>>, SystemTime)> {
        let mut entries: Vec<_> = std::fs::read_dir(&self.0)
            .expect("list")
            .map(|entry| entry.expect("entry"))
            .filter(|entry| entry.file_name() != "state.json.lock")
            .map(|entry| {
                let path = entry.path();
                let metadata = std::fs::symlink_metadata(&path).expect("metadata");
                (
                    entry.file_name().into_string().expect("UTF-8"),
                    metadata
                        .is_file()
                        .then(|| std::fs::read(&path).expect("read")),
                    metadata.modified().expect("mtime"),
                )
            })
            .collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        entries
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn object(text: &str) -> JsonObject {
    match json_codec::parse(text, json_codec::MAX_JSON_DEPTH).expect("valid JSON") {
        RawJsonValue::Object(object) => object,
        other => panic!("not an object: {other:?}"),
    }
}

fn decision(text: &str) -> Recovery {
    decide(
        &StateRead::Valid(object(text)),
        &HashSet::new(),
        "state.json",
    )
}

fn quarantined(revision: i64) -> impl Fn(&Recovery) -> bool {
    move |recovery| {
        matches!(
            recovery,
            Recovery::QuarantineThenCreateDefaults { quarantine_name, .. }
                if *quarantine_name == format!("state.json.quarantine-{revision}")
        )
    }
}

fn store(meta: Value) -> Value {
    store_text(&meta.to_string())
}

fn store_text(meta: &str) -> Value {
    let answer = abi::store_json(
        AbiPart::Bytes(meta.as_bytes()),
        AbiPart::Absent,
        AbiPart::Absent,
    )
    .expect("no internal fault");
    serde_json::from_str(&answer).expect("envelope is JSON")
}

fn data(meta: Value) -> Value {
    let envelope = store(meta);
    assert_eq!(envelope["ok"], json!(true), "{envelope}");
    envelope["data"].clone()
}

fn bootstrap_meta(dir: &TempDir) -> Value {
    json!({
        "op": "bootstrap_state",
        "state_path": format!("{}/state.json", dir.state_text()),
        "timestamp": 800000000.25,
    })
}

#[test]
fn a_schema_version_is_an_exact_integer() {
    for (lexeme, version) in [
        ("2", 2),
        ("2.0", 2),
        ("2e0", 2),
        ("92233720368547758e2", 9_223_372_036_854_775_800),
        ("0.092233720368547758e20", 9_223_372_036_854_775_800),
        ("9223372036854775807.0", i64::MAX),
    ] {
        assert_eq!(
            decision(&format!(
                r#"{{"schemaVersion":{lexeme},"isEnabled":1e310}}"#
            )),
            Recovery::RefuseIncompatible { version },
            "{lexeme}: a newer schema is kept before anything else is judged"
        );
    }
    for lexeme in ["1", "1.0", "1e0", "10e-1"] {
        assert_eq!(
            decision(&format!(r#"{{"schemaVersion":{lexeme}}}"#)),
            Recovery::UseExisting,
            "{lexeme}"
        );
    }
    for lexeme in [
        "0",
        "-1",
        "1.5",
        "2.0000000000000001",
        "9223372036854775808",
        "true",
        "null",
        "\"1\"",
    ] {
        let recovery = decision(&format!(
            r#"{{"schemaVersion":{lexeme},"configRevision":6}}"#
        ));
        assert!(quarantined(6)(&recovery), "{lexeme}: {recovery:?}");
    }
}

#[test]
fn a_known_key_beyond_f64_quarantines_and_other_keys_keep_the_file() {
    for text in [
        r#"{"configRevision":3,"isEnabled":1e310}"#,
        r#"{"configRevision":3,"isEnabled":-1e310}"#,
        r#"{"configRevision":3,"queryHistoryRetentionDays":1e400}"#,
        r#"{"configRevision":3,"customZones":[{"k":[1e310]}]}"#,
    ] {
        let recovery = decision(text);
        assert!(quarantined(3)(&recovery), "{text}: {recovery:?}");
    }
    for text in [
        r#"{"configRevision":3,"timestamp":1e310}"#,
        r#"{"configRevision":3,"future":1e310}"#,
        r#"{"configRevision":3,"future":{"deep":[-1e310]}}"#,
        r#"{"configRevision":3,"blocklist":{"enabled":true,"categories":[],"last_updated":1e310}}"#,
        r#"{"configRevision":3,"queryHistoryRetentionDays":1e-400}"#,
        r#"{"configRevision":3,"futureOverrideField":12345678901234567890123456789012345678901234567890}"#,
    ] {
        assert_eq!(decision(text), Recovery::UseExisting, "{text}");
    }
}

#[test]
fn a_revision_out_of_range_is_revision_zero_and_keeps_the_file() {
    // Plan 1.1: `configRevision` has its own rule, an exact integer in
    // 0..=i64::MAX and 0 otherwise. Only the 17 settings refuse a value
    // beyond f64.
    for text in [
        r#"{"configRevision":1e310,"isEnabled":true}"#,
        r#"{"configRevision":-1e310,"isEnabled":true}"#,
        r#"{"configRevision":9223372036854775808,"isEnabled":true}"#,
    ] {
        assert_eq!(decision(text), Recovery::UseExisting, "{text}");
    }

    let dir = TempDir::new("revision-out-of-range");
    let original = r#"{"schemaVersion":1,"configRevision":1e310,"isEnabled":true}"#;
    std::fs::write(dir.state(), original).unwrap();
    let state_path = dir.state().to_str().unwrap().to_owned();
    assert_eq!(
        store(json!({"op": "recovery_decision", "state_path": state_path}))["data"]["decision"],
        json!("use_existing")
    );
    let read = store(json!({
        "op": "load_and_validate_state_file",
        "state_path": state_path,
        "assume_locked": false,
    }));
    assert_eq!(read["data"]["status"], json!("valid"), "{read}");
    assert_eq!(read["data"]["extracted_revision"], json!(0), "{read}");
    assert_eq!(std::fs::read_to_string(dir.state()).unwrap(), original);
}

#[test]
fn an_invalid_policy_quarantines_under_the_files_revision() {
    let recovery = decision(
        r#"{"configRevision":5,"dnsOverrides":[{"id":"abcdefab-cdef-abcd-efab-000000000002","domain":"host.example","value":"10.0.0.10","qtype":"A","enabled":1}]}"#,
    );
    assert_eq!(
        recovery,
        Recovery::QuarantineThenCreateDefaults {
            quarantine_name: "state.json.quarantine-5".to_owned(),
            reason: "malformed customZones or dnsOverrides".to_owned(),
        }
    );
}

#[test]
fn reads_that_are_not_documents_map_to_their_decision() {
    let none = HashSet::new();
    assert_eq!(
        decide(&StateRead::Missing, &none, "state.json"),
        Recovery::CreateDefaults
    );
    assert!(matches!(
        decide(
            &StateRead::TooLarge(MAX_STATE_FILE_BYTES + 1),
            &none,
            "state.json"
        ),
        Recovery::RefuseUnreadable { .. }
    ));
    assert_eq!(
        decide(&StateRead::Io("denied".to_owned()), &none, "state.json"),
        Recovery::RefuseUnreadable {
            reason: "denied".to_owned()
        }
    );
    assert!(quarantined(0)(&decide(
        &StateRead::Invalid("truncated".to_owned()),
        &none,
        "state.json"
    )));
}

#[test]
fn quarantine_names_never_reuse_an_earlier_one() {
    let taken: HashSet<String> = ["state.json.quarantine-0", "state.json.quarantine-0-2"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        quarantine_name("state.json", 0, &taken),
        "state.json.quarantine-0-3"
    );
    assert_eq!(
        quarantine_name("state.json", 7, &taken),
        "state.json.quarantine-7"
    );
}

#[test]
fn bootstrap_refusals_leave_the_state_and_the_projection_untouched() {
    let projection = br#"{"categories":[]}"#;
    let oversized = {
        let mut bytes = br#"{"schemaVersion":1,"pad":""#.to_vec();
        bytes.resize(MAX_STATE_FILE_BYTES as usize - 1, b'x');
        bytes.extend_from_slice(br#""}"#);
        bytes
    };
    for (label, state) in [
        ("16 MiB plus 1 byte", oversized),
        (
            "schema 2",
            br#"{"schemaVersion":2,"customZones":"future"}"#.to_vec(),
        ),
        (
            "schema 2 holding a known key beyond f64",
            br#"{"schemaVersion":2,"isEnabled":1e310}"#.to_vec(),
        ),
    ] {
        let dir = TempDir::new("refusals");
        std::fs::write(dir.state(), &state).expect("write");
        std::fs::write(dir.0.join("blocklist_settings.json"), projection).expect("write");
        let before = dir.snapshot();
        let answer = data(bootstrap_meta(&dir));
        assert!(
            matches!(
                answer["decision"].as_str(),
                Some("refuse_unreadable" | "refuse_incompatible")
            ),
            "{label}: {answer}"
        );
        assert_eq!(dir.snapshot(), before, "{label}");
    }
}

#[test]
fn a_lock_that_cannot_be_taken_refuses_and_touches_nothing() {
    let dir = TempDir::new("lock");
    std::fs::write(dir.state(), b"{\"configRevision\":4,").expect("write");
    std::fs::create_dir(dir.0.join("state.json.lock")).expect("lock path as a directory");
    let before = dir.snapshot();
    for op in ["recovery_decision", "bootstrap_state"] {
        let mut meta = bootstrap_meta(&dir);
        meta["op"] = json!(op);
        if op == "recovery_decision" {
            meta = json!({"op": op, "state_path": meta["state_path"]});
        }
        let answer = data(meta);
        assert_eq!(
            answer["decision"],
            json!("refuse_unreadable"),
            "{op}: {answer}"
        );
        assert!(answer["reason"].as_str().is_some_and(|r| !r.is_empty()));
    }
    assert_eq!(dir.snapshot(), before);
}

#[test]
fn bootstrap_moves_an_unreadable_file_aside_verbatim() {
    let dir = TempDir::new("quarantine");
    // UTF-16LE without a BOM, truncated: unreadable, kept byte for byte.
    let state: Vec<u8> =
        r#"{"configRevision":4,"#.encode_utf16().flat_map(u16::to_le_bytes).collect();
    std::fs::write(dir.state(), &state).expect("write");
    std::fs::write(dir.0.join("state.json.quarantine-0"), b"earlier").expect("write");

    let answer = data(bootstrap_meta(&dir));
    assert_eq!(answer["decision"], json!("quarantine_then_create_defaults"));
    assert_eq!(
        answer["quarantine_name"],
        json!("state.json.quarantine-0-2")
    );
    assert_eq!(
        std::fs::read(dir.0.join("state.json.quarantine-0-2")).expect("read"),
        state
    );
    assert_eq!(
        std::fs::read(dir.0.join("state.json.quarantine-0")).expect("read"),
        b"earlier"
    );
    let written = valid_state(&dir);
    assert_eq!(written.get("isEnabled"), Some(&RawJsonValue::Bool(false)));
    assert_eq!(
        json_codec::schema_version_field(&written),
        json_codec::IntegerField::Value(1)
    );
}

#[test]
fn bootstrap_creates_the_defaults_only_once() {
    let dir = TempDir::new("defaults");
    assert_eq!(
        data(bootstrap_meta(&dir))["decision"],
        json!("create_defaults")
    );
    let first = std::fs::read(dir.state()).expect("read");
    let text = String::from_utf8(first.clone()).expect("UTF-8");
    assert!(text.contains("  \"timestamp\" : 800000000.25\n}"), "{text}");

    assert_eq!(
        data(bootstrap_meta(&dir))["decision"],
        json!("use_existing")
    );
    assert_eq!(std::fs::read(dir.state()).expect("read"), first);
}

fn valid_state(dir: &TempDir) -> JsonObject {
    match state_file::read(&dir.state()) {
        StateRead::Valid(document) => document,
        other => panic!("expected a document, got {other:?}"),
    }
}

#[test]
fn recovery_decision_judges_without_writing() {
    let dir = TempDir::new("judge");
    let meta = json!({"op": "recovery_decision", "state_path": format!("{}/state.json", dir.state_text())});
    assert_eq!(data(meta.clone())["decision"], json!("create_defaults"));
    assert!(!dir.state().exists());

    std::fs::write(dir.state(), br#"{"configRevision":3,"isEnabled":1e310}"#).expect("write");
    let before = dir.snapshot();
    let answer = data(meta);
    assert_eq!(answer["decision"], json!("quarantine_then_create_defaults"));
    assert_eq!(answer["quarantine_name"], json!("state.json.quarantine-3"));
    assert_eq!(dir.snapshot(), before);
}

/// Keys sorted, each number as the file wrote it (the value is exact, the
/// text never grows), the revision as an exact integer.
#[test]
fn load_raw_returns_the_document_as_written_and_its_exact_revision() {
    let dir = TempDir::new("load");
    std::fs::write(
        dir.state(),
        "{\"schemaVersion\":1,\"configRevision\":7.0,\"z\":1e16,\"a\":\"\u{feff}x\",\"n\":2.0000000000000001}",
    )
    .expect("write");
    let answer = data(json!({
        "op": "load_raw",
        "state_path": format!("{}/state.json", dir.state_text()),
        "assume_locked": false,
    }));
    assert_eq!(answer["status"], json!("valid"));
    assert_eq!(answer["extracted_revision"], json!(7));
    let document =
        crate::base64::decode(answer["document_b64"].as_str().expect("b64")).expect("base64");
    assert_eq!(
        String::from_utf8(document).expect("UTF-8"),
        "{\"a\":\"\u{feff}x\",\"configRevision\":7.0,\"n\":2.0000000000000001,\"schemaVersion\":1,\"z\":1e16}"
    );
}

/// The Agent decodes the document with Foundation, which refuses a whole
/// document for one number beyond `f64` and reads `"\u{FEFF}isEnabled"` as
/// `isEnabled`. A `blocklist` beyond `f64` stays, so the Agent never reads it
/// as missing.
#[test]
fn load_raw_returns_the_view_foundation_can_decode() {
    let dir = TempDir::new("load-view");
    let text = concat!(
        "{\"configRevision\":2,\"timestamp\":1e310,\"future\":[1e310],",
        "\"\u{FEFF}isEnabled\":true,\"kept\":{\"\u{FEFF}k\":1,\"k\":2},",
        "\"blocklist\":{\"enabled\":true,\"categories\":[],\"last_updated\":1e310}}"
    );
    std::fs::write(dir.state(), text).expect("write");
    let answer = data(json!({
        "op": "load_raw",
        "state_path": format!("{}/state.json", dir.state_text()),
        "assume_locked": false,
    }));
    assert_eq!(answer["status"], json!("valid"));
    let document =
        crate::base64::decode(answer["document_b64"].as_str().expect("b64")).expect("base64");
    assert_eq!(
        String::from_utf8(document).expect("UTF-8"),
        concat!(
            "{\"blocklist\":{\"categories\":[],\"enabled\":true,\"last_updated\":1e310},",
            "\"configRevision\":2,\"kept\":{\"k\":2}}"
        )
    );
    assert_eq!(std::fs::read_to_string(dir.state()).expect("read"), text);
}

/// Gate 8: Foundation leaves `1e310` out of its view and rounds
/// `1.0000000000000001` to 1, so the Agent applied files recovery moves
/// aside. `load_raw` judges the schema and the settings on the file's own
/// text, as recovery does. A newer schema stays readable: the Agent refuses
/// it itself, and recovery keeps it.
#[test]
fn load_raw_refuses_what_recovery_quarantines_for_its_schema_or_settings() {
    let dir = TempDir::new("load-verdict");
    let state_path = format!("{}/state.json", dir.state_text());
    let load = json!({"op": "load_raw", "state_path": state_path, "assume_locked": false});
    let recovery = json!({"op": "recovery_decision", "state_path": state_path});
    for text in [
        r#"{"isEnabled":true,"queryHistoryEnabled":1e310}"#,
        r#"{"schemaVersion":1.0000000000000001,"isEnabled":true}"#,
        r#"{"schemaVersion":0,"isEnabled":true}"#,
    ] {
        std::fs::write(dir.state(), text).expect("write");
        let answer = data(load.clone());
        assert_eq!(answer["status"], json!("invalid"), "{text}: {answer}");
        assert!(
            answer["reason"].as_str().is_some_and(|r| !r.is_empty()),
            "{text}"
        );
        assert_eq!(
            data(recovery.clone())["decision"],
            json!("quarantine_then_create_defaults"),
            "{text}"
        );
        assert_eq!(std::fs::read_to_string(dir.state()).expect("read"), text);
    }
    for text in [
        r#"{"schemaVersion":2,"isEnabled":1e310}"#,
        r#"{"configRevision":1e310,"isEnabled":true}"#,
        r#"{"timestamp":1e310,"future":[1e310],"isEnabled":true}"#,
    ] {
        std::fs::write(dir.state(), text).expect("write");
        assert_eq!(data(load.clone())["status"], json!("valid"), "{text}");
        assert_ne!(
            data(recovery.clone())["decision"],
            json!("quarantine_then_create_defaults"),
            "{text}"
        );
    }
}

/// Gate 8: one exponent above `100000000000000000e127`, Foundation refuses
/// the whole document. The view spells such a number as its `f64`, and the
/// file keeps the text.
#[test]
fn load_raw_spells_a_number_foundation_refuses_as_its_f64() {
    let dir = TempDir::new("load-respelled");
    let text = r#"{"configRevision":1,"isEnabled":true,"future":100000000000000000e128}"#;
    std::fs::write(dir.state(), text).expect("write");
    let answer = data(json!({
        "op": "load_raw",
        "state_path": format!("{}/state.json", dir.state_text()),
        "assume_locked": false,
    }));
    assert_eq!(answer["status"], json!("valid"));
    let document =
        crate::base64::decode(answer["document_b64"].as_str().expect("b64")).expect("base64");
    assert_eq!(
        String::from_utf8(document).expect("UTF-8"),
        r#"{"configRevision":1,"future":1e145,"isEnabled":true}"#
    );
    assert_eq!(std::fs::read_to_string(dir.state()).expect("read"), text);
}

#[test]
fn load_raw_under_a_held_lock_does_not_wait_for_it() {
    let dir = TempDir::new("assume");
    std::fs::write(dir.state(), br#"{"configRevision":2}"#).expect("write");
    let state = dir.state();
    let (held_tx, held_rx) = std::sync::mpsc::channel();
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let holder = std::thread::spawn(move || {
        let _guard = file_lock::acquire(&state).expect("lock");
        held_tx.send(()).expect("send");
        let _ = done_rx.recv();
    });
    held_rx.recv().expect("held");
    let answer = data(json!({
        "op": "load_raw",
        "state_path": format!("{}/state.json", dir.state_text()),
        "assume_locked": true,
    }));
    assert_eq!(answer["extracted_revision"], json!(2));
    done_tx.send(()).expect("release");
    holder.join().expect("holder");
}

#[test]
fn load_raw_reports_every_read_outcome_inside_data() {
    let dir = TempDir::new("outcomes");
    let meta = json!({
        "op": "load_raw",
        "state_path": format!("{}/state.json", dir.state_text()),
        "assume_locked": true,
    });
    assert_eq!(data(meta.clone()), json!({"status": "missing"}));
    std::fs::write(dir.state(), b"[1]").expect("write");
    assert_eq!(data(meta.clone())["status"], json!("invalid"));
    std::fs::write(dir.state(), vec![b' '; MAX_STATE_FILE_BYTES as usize + 1]).expect("write");
    assert_eq!(data(meta.clone())["status"], json!("file_too_large"));
    std::fs::remove_file(dir.state()).expect("remove");
    std::fs::create_dir(dir.state()).expect("mkdir");
    assert_eq!(data(meta)["status"], json!("io_failure"));
}

#[test]
fn a_bad_meta_is_the_callers_error() {
    let dir = TempDir::new("meta");
    let state_path = format!("{}/state.json", dir.state_text());
    for meta in [
        json!({"op": "load_raw", "state_path": "state.json", "assume_locked": false}),
        json!({"op": "load_raw", "state_path": state_path, "assume_locked": 0}),
        json!({"op": "load_raw", "state_path": state_path}),
        json!({"op": "recovery_decision", "state_path": state_path, "assume_locked": true}),
        json!({"op": "bootstrap_state", "state_path": state_path, "timestamp": "now"}),
        json!({"op": "bootstrap_state", "state_path": state_path, "db_base_path": "/b", "timestamp": 1}),
        json!({"op": "bootstrap_state", "state_path": state_path}),
    ]
    .iter()
    .map(Value::to_string)
    .chain([format!(
        r#"{{"op":"bootstrap_state","state_path":"{state_path}","timestamp":1e310}}"#
    )]) {
        let envelope = store_text(&meta);
        assert_eq!(envelope["ok"], json!(false), "{meta}");
        assert_eq!(
            envelope["error"]["code"],
            json!("invalid_argument"),
            "{meta}"
        );
    }
    assert!(!dir.state().exists(), "a refused request writes nothing");
}
