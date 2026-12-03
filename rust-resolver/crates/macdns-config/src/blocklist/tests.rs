// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

use super::*;
use crate::abi::{self, AbiPart};
use crate::file_lock;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

/// A fresh directory under the system temp dir, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "macdns-blocklist-{name}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path.canonicalize().expect("canonical"))
    }

    fn state(&self) -> PathBuf {
        self.0.join("state.json")
    }

    fn legacy(&self) -> PathBuf {
        self.0.join("blocklist_settings.json")
    }

    fn write_state(&self, text: &str) {
        std::fs::write(self.state(), text).expect("write state.json");
    }

    fn state_bytes(&self) -> Vec<u8> {
        std::fs::read(self.state()).expect("read state.json")
    }

    fn document(&self) -> JsonObject {
        match state_file::read(&self.state()) {
            StateRead::Valid(document) => document,
            other => panic!("state.json is not a document: {other:?}"),
        }
    }

    fn fragment(&self) -> Option<RawJsonValue> {
        self.document().get(BLOCKLIST_KEY).cloned()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn value(text: &str) -> RawJsonValue {
    json_codec::parse(text, 64).expect("JSON")
}

fn same(actual: &RawJsonValue, expected: &str) -> bool {
    json_codec::same_value(actual, &value(expected))
}

fn category_text(identifier: &str, action: &str, enabled: bool) -> String {
    format!(
        r#"{{"name":"{identifier} name","identifier":"{identifier}","level":"multi","action":"{action}","enabled":{enabled}}}"#
    )
}

fn fragment_text(categories: &[String], extra: &str) -> String {
    format!(
        r#"{{"enabled":true,"categories":[{}]{extra}}}"#,
        categories.join(",")
    )
}

fn many_categories(count: usize) -> Vec<String> {
    (0..count)
        .map(|i| category_text(&format!("c{i}"), "null", true))
        .collect()
}

/// One category whose name makes the compact fragment just above 1 MiB.
fn oversized_fragment_text() -> String {
    let name = "x".repeat(MAX_BLOCKLIST_BYTES);
    format!(
        r#"{{"enabled":true,"categories":[{{"name":"{name}","identifier":"c","level":"l","action":"null","enabled":true}}]}}"#
    )
}

fn legacy_text(categories: &[String], extra: &str) -> String {
    format!(
        r#"{{"enabled":false,"db_base_path":"/legacy/blocklists","categories":[{}]{extra}}}"#,
        categories.join(",")
    )
}

fn store(meta: Value, doc1: Option<&str>) -> Value {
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
    let envelope = store(meta, doc1);
    assert_eq!(envelope["ok"], json!(true), "{envelope}");
    envelope["data"].clone()
}

fn decoded_b64(field: &Value) -> RawJsonValue {
    let bytes = crate::base64::decode(field.as_str().expect("b64 string")).expect("base64");
    value(std::str::from_utf8(&bytes).expect("UTF-8"))
}

fn bootstrap(dir: &TempDir) -> Value {
    data(
        json!({
            "op": "blocklist_bootstrap",
            "state_path": dir.state(),
            "legacy_projection_path": dir.legacy(),
            "timestamp": 800000000.25,
        }),
        None,
    )
}

fn mutate_op(dir: &TempDir, policy: &str, fragment: &str) -> Value {
    data(
        json!({
            "op": "blocklist_mutate",
            "state_path": dir.state(),
            "timestamp": 800000000.25,
            "last_updated_policy": policy,
        }),
        Some(fragment),
    )
}

/// An Agent edit as `blocklist_mutate` writes it, stamped at 800000000.
fn mutate(state_path: &Path, fragment: &RawJsonValue, policy: LastUpdatedPolicy) -> MutateOutcome {
    write_fragment(
        state_path,
        Some(fragment),
        LastUpdated::Policy(policy),
        &RawNumber::from(800_000_000),
    )
}

// ---- read --------------------------------------------------------------------

#[test]
fn read_reports_each_kind_of_file() {
    let dir = TempDir::new("read");
    assert_eq!(read(&dir.state()), FragmentRead::Missing, "no state.json");

    dir.write_state(r#"{"isEnabled":true}"#);
    assert_eq!(
        read(&dir.state()),
        FragmentRead::Missing,
        "no blocklist key"
    );

    dir.write_state(&format!(
        r#"{{"blocklist":{}}}"#,
        fragment_text(
            &[category_text("ads", "null", false)],
            r#","last_updated":786000000.25,"future":1"#
        )
    ));
    assert_eq!(
        read(&dir.state()),
        FragmentRead::Valid(BlocklistFragment {
            enabled: true,
            categories: vec![BlocklistCategory {
                name: "ads name".to_owned(),
                identifier: "ads".to_owned(),
                level: "multi".to_owned(),
                action: "null".to_owned(),
                enabled: false,
            }],
            last_updated: Some(786000000.25),
        })
    );

    dir.write_state(r#"{"blocklist":{"enabled":true,"categories":[],"last_updated":1e310}}"#);
    assert_eq!(
        read(&dir.state()),
        FragmentRead::Valid(BlocklistFragment {
            enabled: true,
            categories: vec![],
            last_updated: None,
        }),
        "a refresh time beyond f64 reads as absent"
    );

    dir.write_state(r#"{"schemaVersion":2,"blocklist":{"enabled":true,"categories":[]}}"#);
    assert_eq!(read(&dir.state()), FragmentRead::IncompatibleSchema(2));

    dir.write_state(r#"{"schemaVersion":0}"#);
    assert!(matches!(read(&dir.state()), FragmentRead::InvalidState(_)));

    dir.write_state("{not json");
    assert!(matches!(read(&dir.state()), FragmentRead::InvalidState(_)));

    let file = std::fs::File::create(dir.state()).expect("create");
    file.set_len(state_file::MAX_STATE_FILE_BYTES + 1)
        .expect("grow");
    assert_eq!(
        read(&dir.state()),
        FragmentRead::FileTooLarge(state_file::MAX_STATE_FILE_BYTES + 1)
    );
}

#[test]
fn read_refuses_every_fragment_outside_the_grammar() {
    let dir = TempDir::new("read-malformed");
    let category = category_text("ads", "null", true);
    let malformed = [
        "[]".to_owned(),
        r#"{"categories":[]}"#.to_owned(),
        r#"{"enabled":1,"categories":[]}"#.to_owned(),
        r#"{"enabled":true}"#.to_owned(),
        r#"{"enabled":true,"categories":{}}"#.to_owned(),
        r#"{"enabled":true,"categories":[{"name":"n","identifier":"i","level":"l","enabled":true}]}"#
            .to_owned(),
        r#"{"enabled":true,"categories":[{"name":"n","identifier":"i","level":"l","action":"null","enabled":0}]}"#
            .to_owned(),
        fragment_text(std::slice::from_ref(&category), r#","last_updated":null"#),
        fragment_text(std::slice::from_ref(&category), r#","last_updated":"786000000""#),
        fragment_text(std::slice::from_ref(&category), r#","last_updated":true"#),
    ];
    for fragment in malformed {
        dir.write_state(&format!(r#"{{"blocklist":{fragment}}}"#));
        assert_eq!(read(&dir.state()), FragmentRead::Malformed, "{fragment}");
    }
}

#[test]
fn read_reports_a_fragment_above_its_limits_apart_from_a_malformed_one() {
    let dir = TempDir::new("read-limits");
    dir.write_state(&format!(
        r#"{{"blocklist":{}}}"#,
        fragment_text(&many_categories(MAX_BLOCKLIST_CATEGORIES), "")
    ));
    assert!(
        matches!(read(&dir.state()), FragmentRead::Valid(_)),
        "128 categories"
    );

    dir.write_state(&format!(
        r#"{{"blocklist":{}}}"#,
        fragment_text(&many_categories(MAX_BLOCKLIST_CATEGORIES + 1), "")
    ));
    assert!(matches!(read(&dir.state()), FragmentRead::TooLarge(_)));

    dir.write_state(&format!(r#"{{"blocklist":{}}}"#, oversized_fragment_text()));
    assert!(matches!(read(&dir.state()), FragmentRead::TooLarge(_)));
}

#[test]
fn read_never_waits_for_the_lock() {
    let dir = TempDir::new("read-unlocked");
    dir.write_state(r#"{"blocklist":{"enabled":false,"categories":[]}}"#);
    let state = dir.state();
    let holder = std::thread::spawn({
        let state = state.clone();
        move || {
            let guard = file_lock::acquire(&state).expect("lock");
            std::thread::sleep(std::time::Duration::from_millis(300));
            drop(guard);
        }
    });
    std::thread::sleep(std::time::Duration::from_millis(50));
    let started = std::time::Instant::now();
    assert!(matches!(read(&state), FragmentRead::Valid(_)));
    assert!(started.elapsed() < std::time::Duration::from_millis(200));
    holder.join().expect("holder");
}

// ---- decode_legacy_projection --------------------------------------------------

#[test]
fn a_legacy_projection_decodes_with_the_swift_grammar() {
    let text = legacy_text(
        &[
            category_text("ads", "nxdomain", false),
            category_text("malware", "NXDomain", true),
            category_text("misc", "192.0.2.1", true),
        ],
        r#","last_updated":786000000.25,"version":1,"unknown":{"k":[1]}"#,
    );
    let fragment = decode_legacy_projection(text.as_bytes()).expect("valid projection");
    assert!(!fragment.enabled);
    assert_eq!(
        fragment
            .categories
            .iter()
            .map(|category| (category.action.as_str(), category.enabled))
            .collect::<Vec<_>>(),
        [("null", false), ("null", true), ("192.0.2.1", true)],
        "nxdomain becomes null in every category, disabled ones included"
    );
    assert_eq!(fragment.last_updated, Some(786000000.25));

    let null_time = legacy_text(&[], r#","last_updated":null"#);
    assert_eq!(
        decode_legacy_projection(null_time.as_bytes()).map(|f| f.last_updated),
        Some(None)
    );
}

#[test]
fn a_legacy_projection_without_a_required_member_or_above_its_limits_is_refused() {
    let category = category_text("ads", "null", true);
    let without_base = format!(r#"{{"enabled":true,"categories":[{category}]}}"#);
    let refused = [
        ("no db_base_path", without_base),
        (
            "no action",
            legacy_text(
                &[r#"{"name":"n","identifier":"i","level":"l","enabled":true}"#.to_owned()],
                "",
            ),
        ),
        (
            "no category enabled",
            legacy_text(
                &[r#"{"name":"n","identifier":"i","level":"l","action":"null"}"#.to_owned()],
                "",
            ),
        ),
        (
            "numeric enabled",
            r#"{"enabled":1,"db_base_path":"/b","categories":[]}"#.to_owned(),
        ),
        (
            "numeric db_base_path",
            r#"{"enabled":true,"db_base_path":7,"categories":[]}"#.to_owned(),
        ),
        (
            "string last_updated",
            legacy_text(&[], r#","last_updated":"786000000""#),
        ),
        (
            "last_updated beyond f64",
            legacy_text(&[], r#","last_updated":1e310"#),
        ),
        (
            "129 categories",
            legacy_text(&many_categories(MAX_BLOCKLIST_CATEGORIES + 1), ""),
        ),
        ("not an object", "[]".to_owned()),
        ("not JSON", "{".to_owned()),
    ];
    for (label, text) in refused {
        assert_eq!(decode_legacy_projection(text.as_bytes()), None, "{label}");
    }
    assert!(
        decode_legacy_projection(
            legacy_text(&many_categories(MAX_BLOCKLIST_CATEGORIES), "").as_bytes()
        )
        .is_some(),
        "128 categories"
    );
    let mut large = legacy_text(&[], "").into_bytes();
    large.splice(1..1, vec![b' '; MAX_BLOCKLIST_BYTES]);
    assert_eq!(
        decode_legacy_projection(&large),
        None,
        "above 1 MiB of file"
    );
}

// ---- mutate --------------------------------------------------------------------

#[test]
fn preserve_persisted_keeps_the_refresh_time_the_file_holds() {
    let dir = TempDir::new("mutate-preserve");
    dir.write_state(&format!(
        r#"{{"configRevision":4,"blocklist":{}}}"#,
        fragment_text(&[], r#","last_updated":1e310"#)
    ));
    let sent = value(&fragment_text(
        &[category_text("ads", "null", true)],
        r#","last_updated":1"#,
    ));
    let outcome = mutate(&dir.state(), &sent, LastUpdatedPolicy::PreservePersisted);
    assert!(
        matches!(outcome, MutateOutcome::Written { revision: 5, .. }),
        "{outcome:?}"
    );
    let fragment = dir.fragment().expect("fragment");
    assert!(same(
        &fragment,
        &fragment_text(
            &[category_text("ads", "null", true)],
            r#","last_updated":1e310"#
        )
    ));
    let text = String::from_utf8(dir.state_bytes()).expect("UTF-8");
    assert!(
        text.contains("1e310"),
        "a kept value keeps its lexeme: {text}"
    );

    dir.write_state(&format!(r#"{{"blocklist":{}}}"#, fragment_text(&[], "")));
    mutate(&dir.state(), &sent, LastUpdatedPolicy::PreservePersisted);
    assert!(
        same(
            &dir.fragment().unwrap(),
            &fragment_text(&[category_text("ads", "null", true)], "")
        ),
        "a file without a refresh time keeps none"
    );
}

#[test]
fn replace_writes_the_refresh_time_it_was_sent() {
    let dir = TempDir::new("mutate-replace");
    dir.write_state(&format!(
        r#"{{"blocklist":{}}}"#,
        fragment_text(&[], r#","last_updated":5"#)
    ));
    let without = value(&fragment_text(&[], ""));
    mutate(&dir.state(), &without, LastUpdatedPolicy::Replace);
    assert!(same(&dir.fragment().unwrap(), &fragment_text(&[], "")));

    let with = value(&fragment_text(&[], r#","last_updated":7.10"#));
    mutate(&dir.state(), &with, LastUpdatedPolicy::Replace);
    assert!(same(
        &dir.fragment().unwrap(),
        &fragment_text(&[], r#","last_updated":7.1"#)
    ));
}

#[test]
fn an_edit_the_file_already_holds_writes_nothing() {
    let dir = TempDir::new("mutate-unchanged");
    let text = format!(
        r#"{{"configRevision":9,"blocklist":{}}}"#,
        fragment_text(&[category_text("ads", "null", true)], "")
    );
    dir.write_state(&text);
    let sent = value(&fragment_text(&[category_text("ads", "null", true)], ""));
    let outcome = mutate(&dir.state(), &sent, LastUpdatedPolicy::PreservePersisted);
    assert!(matches!(
        outcome,
        MutateOutcome::Unchanged {
            revision: 9,
            previous: Some(_)
        }
    ));
    assert_eq!(dir.state_bytes(), text.as_bytes());
}

#[test]
fn an_edit_keeps_every_other_key_and_pins_none() {
    let dir = TempDir::new("mutate-lossless");
    dir.write_state(r#"{"isEnabled":true,"future":1e16,"customZones":[{"id":"abcdefab-cdef-abcd-efab-000000000001","domain":"corp.example","forwardIP":"10.0.0.53","enabled":true}]}"#);
    let outcome = mutate(
        &dir.state(),
        &value(&fragment_text(&[], "")),
        LastUpdatedPolicy::PreservePersisted,
    );
    assert!(matches!(
        outcome,
        MutateOutcome::Written {
            revision: 1,
            previous: None
        }
    ));
    let document = dir.document();
    let keys: Vec<&str> = document.iter().map(|(key, _)| key).collect();
    let mut keys = keys;
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "blocklist",
            "configRevision",
            "customZones",
            "future",
            "isEnabled",
            "schemaVersion",
            "timestamp"
        ]
    );
    let text = String::from_utf8(dir.state_bytes()).expect("UTF-8");
    assert!(text.contains("1e16"), "{text}");
    assert!(
        text.contains("abcdefab-cdef-abcd-efab-000000000001"),
        "the policy is kept as written"
    );
}

#[test]
fn an_edit_without_state_json_writes_only_the_fragment_and_never_a_directory() {
    let dir = TempDir::new("mutate-missing");
    let fragment = value(&fragment_text(&[], ""));
    let outcome = mutate(&dir.state(), &fragment, LastUpdatedPolicy::Replace);
    assert!(matches!(
        outcome,
        MutateOutcome::Written { revision: 1, .. }
    ));
    assert!(dir.document().get("blockDohDotEnabled").is_none());

    let missing = dir.0.join("missing");
    let outcome = mutate(
        &missing.join("state.json"),
        &fragment,
        LastUpdatedPolicy::Replace,
    );
    assert!(matches!(
        outcome,
        MutateOutcome::Refused(MutateRefusal::Io(_))
    ));
    assert!(!missing.exists(), "the parent directory is never created");
}

#[test]
fn an_edit_refuses_what_it_cannot_write_and_leaves_the_file() {
    let dir = TempDir::new("mutate-refusals");
    let small = value(&fragment_text(&[], ""));
    let cases: [(&str, String, RawJsonValue); 4] = [
        (
            "129 categories",
            r#"{"configRevision":1}"#.to_owned(),
            value(&fragment_text(
                &many_categories(MAX_BLOCKLIST_CATEGORIES + 1),
                "",
            )),
        ),
        (
            "above 1 MiB",
            r#"{"configRevision":1}"#.to_owned(),
            json_codec::parse(&oversized_fragment_text(), 16).unwrap(),
        ),
        (
            "newer schema",
            r#"{"schemaVersion":2}"#.to_owned(),
            small.clone(),
        ),
        (
            "malformed policy",
            r#"{"customZones":7}"#.to_owned(),
            small.clone(),
        ),
    ];
    for (label, state, fragment) in cases {
        dir.write_state(&state);
        let outcome = mutate(&dir.state(), &fragment, LastUpdatedPolicy::Replace);
        assert!(
            matches!(outcome, MutateOutcome::Refused(_)),
            "{label}: {outcome:?}"
        );
        assert_eq!(dir.state_bytes(), state.as_bytes(), "{label}");
    }

    let file = std::fs::File::create(dir.state()).expect("create");
    file.set_len(state_file::MAX_STATE_FILE_BYTES + 1)
        .expect("grow");
    drop(file);
    let outcome = mutate(&dir.state(), &small, LastUpdatedPolicy::Replace);
    assert!(matches!(
        outcome,
        MutateOutcome::Refused(MutateRefusal::FileTooLarge(_))
    ));
    assert_eq!(
        std::fs::metadata(dir.state()).unwrap().len(),
        state_file::MAX_STATE_FILE_BYTES + 1
    );
}

#[test]
fn an_edit_accepts_a_state_above_two_mebibytes() {
    let dir = TempDir::new("mutate-large-state");
    let padding = "p".repeat(3 * 1024 * 1024);
    dir.write_state(&format!(r#"{{"configRevision":2,"padding":"{padding}"}}"#));
    let outcome = mutate(
        &dir.state(),
        &value(&fragment_text(&[], "")),
        LastUpdatedPolicy::Replace,
    );
    assert!(
        matches!(outcome, MutateOutcome::Written { revision: 3, .. }),
        "{outcome:?}"
    );
}

// ---- stamp ---------------------------------------------------------------------

#[test]
fn a_stamp_sets_only_last_updated_on_a_usable_fragment() {
    let dir = TempDir::new("stamp");
    dir.write_state(&format!(
        r#"{{"configRevision":3,"blocklist":{}}}"#,
        fragment_text(
            &[category_text("ads", "nxdomain", true)],
            r#","futurePolicy":17"#
        )
    ));
    let outcome = stamp_last_updated(&dir.state(), 786000000.5, 8e8);
    assert!(matches!(
        outcome,
        MutateOutcome::Written { revision: 4, .. }
    ));
    assert!(same(
        &dir.fragment().unwrap(),
        &fragment_text(
            &[category_text("ads", "nxdomain", true)],
            r#","futurePolicy":17,"last_updated":786000000.5"#
        )
    ));
    let bytes = dir.state_bytes();
    assert!(matches!(
        stamp_last_updated(&dir.state(), 786000000.5, 9e8),
        MutateOutcome::Unchanged { revision: 4, .. }
    ));
    assert_eq!(dir.state_bytes(), bytes, "the same stamp writes nothing");
}

#[test]
fn a_stamp_never_writes_a_fragment_the_file_does_not_hold_usably() {
    let dir = TempDir::new("stamp-refused");
    for state in [
        r#"{"configRevision":1}"#.to_owned(),
        r#"{"blocklist":{"enabled":1,"categories":[]}}"#.to_owned(),
        format!(
            r#"{{"blocklist":{}}}"#,
            fragment_text(&many_categories(MAX_BLOCKLIST_CATEGORIES + 1), "")
        ),
    ] {
        dir.write_state(&state);
        assert_eq!(
            stamp_last_updated(&dir.state(), 1.0, 8e8),
            MutateOutcome::Refused(MutateRefusal::NoUsableFragment),
            "{state}"
        );
        assert_eq!(dir.state_bytes(), state.as_bytes());
    }
    let _ = std::fs::remove_file(dir.state());
    assert_eq!(
        stamp_last_updated(&dir.state(), 1.0, 8e8),
        MutateOutcome::Refused(MutateRefusal::NoUsableFragment)
    );
    assert!(!dir.state().exists(), "no state.json is created");
    assert_eq!(
        stamp_last_updated(&dir.state(), f64::INFINITY, 8e8),
        MutateOutcome::Refused(MutateRefusal::InvalidTimestamp)
    );
}

// ---- ops ---------------------------------------------------------------------

#[test]
fn blocklist_mutate_answers_the_revision_and_the_previous_fragment() {
    let dir = TempDir::new("op-mutate");
    let previous = fragment_text(&[], r#","last_updated":5"#);
    dir.write_state(&format!(r#"{{"configRevision":2,"blocklist":{previous}}}"#));
    let answer = mutate_op(
        &dir,
        "preserve_persisted",
        &fragment_text(&[category_text("ads", "null", true)], ""),
    );
    assert_eq!(answer["status"], json!("written"), "{answer}");
    assert_eq!(answer["extracted_revision"], json!(3));
    assert!(json_codec::same_value(
        &decoded_b64(&answer["previous_b64"]),
        &value(&previous)
    ));

    let missing = TempDir::new("op-mutate-missing");
    let answer = mutate_op(&missing, "replace", &fragment_text(&[], ""));
    assert_eq!(
        answer,
        json!({"status": "written", "extracted_revision": 1}),
        "no previous_b64 when the file held no fragment"
    );

    let unchanged = mutate_op(&missing, "replace", &fragment_text(&[], ""));
    assert_eq!(unchanged["status"], json!("unchanged"));
    assert_eq!(unchanged["extracted_revision"], json!(1));

    let large = mutate_op(
        &missing,
        "replace",
        &fragment_text(&many_categories(MAX_BLOCKLIST_CATEGORIES + 1), ""),
    );
    assert_eq!(large["status"], json!("blocklist_too_large"));
}

#[test]
fn blocklist_edit_keeps_a_fifty_digit_integer_it_does_not_replace() {
    const FIFTY_DIGITS: &str = "12345678901234567890123456789012345678901234567890";
    let dir = TempDir::new("op-mutate-fifty-digits");
    dir.write_state(&format!(
        r#"{{"schemaVersion":1,"configRevision":4,"future":{FIFTY_DIGITS}}}"#
    ));

    let answer = mutate_op(
        &dir,
        "preserve_persisted",
        r#"{"enabled":false,"categories":[]}"#,
    );
    assert_eq!(answer["status"], json!("written"), "{answer}");
    assert_eq!(answer["extracted_revision"], json!(5));

    let text = String::from_utf8(dir.state_bytes()).expect("UTF-8");
    assert!(
        text.contains(&format!("\"future\" : {FIFTY_DIGITS}")),
        "50-digit unknown integer must survive blocklist_mutate verbatim: {text}"
    );
    assert!(
        text.contains("\"configRevision\" : 5"),
        "revision must advance to 5: {text}"
    );
}

#[test]
fn blocklist_mutate_refuses_a_malformed_request() {
    let dir = TempDir::new("op-mutate-invalid");
    let meta = |policy: Value| {
        json!({
            "op": "blocklist_mutate",
            "state_path": dir.state(),
            "timestamp": 800000000.25,
            "last_updated_policy": policy,
        })
    };
    let fragment = fragment_text(&[], "");
    for policy in [json!("set"), json!("Replace"), json!(1)] {
        let envelope = store(meta(policy.clone()), Some(&fragment));
        assert_eq!(envelope["ok"], json!(false), "{policy}");
        assert_eq!(envelope["error"]["code"], json!("invalid_argument"));
        assert_eq!(envelope["error"]["part"], json!("meta"));
    }
    let mut with_session = meta(json!("replace"));
    with_session["expected_session"] = json!(7);
    let envelope = store(with_session, Some(&fragment));
    assert_eq!(envelope["error"]["code"], json!("invalid_argument"));

    let envelope = store(meta(json!("replace")), Some(r#"{"enabled":true}"#));
    assert_eq!(envelope["error"]["code"], json!("invalid_argument"));
    assert_eq!(envelope["error"]["part"], json!("doc1"));
    assert!(!dir.state().exists());
}

#[test]
fn blocklist_read_answers_the_fragment_in_its_persisted_form() {
    let dir = TempDir::new("op-read");
    let meta = json!({"op": "blocklist_read", "state_path": dir.state(), "assume_locked": false});
    assert_eq!(data(meta.clone(), None), json!({"status": "missing"}));

    dir.write_state(&format!(
        r#"{{"blocklist":{}}}"#,
        fragment_text(
            &[category_text("ads", "null", true)],
            r#","future":1,"last_updated":2.50"#
        )
    ));
    let answer = data(meta.clone(), None);
    assert_eq!(answer["status"], json!("valid"));
    assert!(json_codec::same_value(
        &decoded_b64(&answer["blocklist_settings_b64"]),
        &value(&fragment_text(
            &[category_text("ads", "null", true)],
            r#","last_updated":2.5"#
        ))
    ));

    dir.write_state(r#"{"blocklist":7}"#);
    assert_eq!(data(meta.clone(), None), json!({"status": "malformed"}));
    dir.write_state(r#"{"schemaVersion":3}"#);
    assert_eq!(
        data(meta.clone(), None),
        json!({"status": "incompatible_schema", "version": 3})
    );
    dir.write_state(&format!(
        r#"{{"blocklist":{}}}"#,
        fragment_text(&many_categories(MAX_BLOCKLIST_CATEGORIES + 1), "")
    ));
    assert_eq!(data(meta, None)["status"], json!("blocklist_too_large"));
}

#[test]
fn blocklist_read_with_assume_locked_runs_inside_the_callers_hold() {
    let dir = TempDir::new("op-read-locked");
    dir.write_state(r#"{"blocklist":{"enabled":true,"categories":[]}}"#);
    let guard = file_lock::acquire(&dir.state()).expect("lock");
    let state = dir.state();
    // Another thread with `assume_locked` must not wait for this hold.
    let answer = std::thread::spawn(move || {
        data(
            json!({"op": "blocklist_read", "state_path": state, "assume_locked": true}),
            None,
        )
    })
    .join()
    .expect("reader");
    assert_eq!(answer["status"], json!("valid"));
    // The same thread takes the lock again without waiting.
    let answer = data(
        json!({"op": "blocklist_read", "state_path": dir.state(), "assume_locked": false}),
        None,
    );
    assert_eq!(answer["status"], json!("valid"));
    drop(guard);
}

// ---- blocklist_bootstrap -------------------------------------------------------

fn default_profile_text() -> String {
    json_codec::to_json_text(&BlocklistFragment::default_profile().to_value(), usize::MAX).unwrap()
}

#[test]
fn an_absent_fragment_gets_the_defaults_and_never_adopts_a_legacy_file() {
    for state in [None, Some(r#"{"configRevision":4,"isEnabled":false}"#)] {
        let dir = TempDir::new("bootstrap-absent");
        if let Some(state) = state {
            dir.write_state(state);
        }
        std::fs::write(
            dir.legacy(),
            legacy_text(&[category_text("malware", "null", true)], ""),
        )
        .unwrap();
        let answer = bootstrap(&dir);
        let revision = if state.is_some() { 5 } else { 1 };
        assert_eq!(
            answer,
            json!({
                "status": "written",
                "source": "defaults",
                "legacy_removed": true,
                "extracted_revision": revision,
            })
        );
        assert!(same(&dir.fragment().unwrap(), &default_profile_text()));
        assert!(!dir.legacy().exists());
        if state.is_some() {
            assert_eq!(
                dir.document().get("isEnabled"),
                Some(&RawJsonValue::Bool(false))
            );
        }

        let again = bootstrap(&dir);
        assert_eq!(again["status"], json!("unchanged"));
        assert_eq!(again["source"], json!("fragment"));
        assert_eq!(again["extracted_revision"], json!(revision));
        assert_eq!(again["legacy_removed"], json!(false));
    }
}

#[test]
fn a_malformed_fragment_adopts_a_valid_legacy_file() {
    let dir = TempDir::new("bootstrap-adopt");
    dir.write_state(r#"{"configRevision":2,"blocklist":{"enabled":"yes"}}"#);
    std::fs::write(
        dir.legacy(),
        legacy_text(
            &[
                category_text("ads", "NXDOMAIN", false),
                category_text("misc", "localhost", true),
            ],
            r#","last_updated":786000000.25"#,
        ),
    )
    .unwrap();
    let answer = bootstrap(&dir);
    assert_eq!(
        answer,
        json!({
            "status": "written",
            "source": "legacy_projection",
            "legacy_removed": true,
            "extracted_revision": 3,
        })
    );
    let fragment = dir.fragment().unwrap();
    assert!(same(
        &fragment,
        &format!(
            r#"{{"enabled":false,"categories":[{},{}],"last_updated":786000000.25}}"#,
            category_text("ads", "null", false),
            category_text("misc", "localhost", true)
        )
    ));
    assert!(
        fragment.as_object().unwrap().get("db_base_path").is_none(),
        "db_base_path is never user configuration"
    );
}

#[test]
fn a_malformed_fragment_without_a_usable_legacy_file_gets_the_defaults() {
    let category = category_text("ads", "null", true);
    let legacies: [(&str, Option<String>); 5] = [
        ("no legacy file", None),
        (
            "no db_base_path",
            Some(format!(r#"{{"enabled":true,"categories":[{category}]}}"#)),
        ),
        (
            "a category without action",
            Some(legacy_text(
                &[r#"{"name":"n","identifier":"i","level":"l","enabled":true}"#.to_owned()],
                "",
            )),
        ),
        (
            "129 categories",
            Some(legacy_text(
                &many_categories(MAX_BLOCKLIST_CATEGORIES + 1),
                "",
            )),
        ),
        ("above 1 MiB", {
            let mut text = legacy_text(&[], "");
            text.insert_str(1, &" ".repeat(MAX_BLOCKLIST_BYTES));
            Some(text)
        }),
    ];
    for (label, legacy) in legacies {
        let dir = TempDir::new("bootstrap-defaults");
        dir.write_state(r#"{"blocklist":[]}"#);
        if let Some(legacy) = &legacy {
            std::fs::write(dir.legacy(), legacy).unwrap();
        }
        let answer = bootstrap(&dir);
        assert_eq!(answer["status"], json!("written"), "{label}: {answer}");
        assert_eq!(answer["source"], json!("defaults"), "{label}");
        assert_eq!(answer["legacy_removed"], json!(legacy.is_some()), "{label}");
        assert!(
            same(&dir.fragment().unwrap(), &default_profile_text()),
            "{label}"
        );
        assert!(!dir.legacy().exists(), "{label}");
    }
}

#[test]
fn a_usable_fragment_is_migrated_in_place_and_otherwise_left_as_written() {
    let dir = TempDir::new("bootstrap-migrate");
    dir.write_state(&format!(
        r#"{{"configRevision":7,"blocklist":{}}}"#,
        fragment_text(
            &[
                category_text("ads", "nxdomain", false),
                category_text("misc", "192.0.2.1", true),
            ],
            r#","futurePolicy":17,"last_updated":1e2"#
        )
    ));
    let answer = bootstrap(&dir);
    assert_eq!(answer["status"], json!("written"));
    assert_eq!(answer["source"], json!("fragment"));
    assert_eq!(answer["extracted_revision"], json!(8));
    assert!(same(
        &dir.fragment().unwrap(),
        &fragment_text(
            &[
                category_text("ads", "null", false),
                category_text("misc", "192.0.2.1", true),
            ],
            r#","futurePolicy":17,"last_updated":100"#
        )
    ));
    let text = String::from_utf8(dir.state_bytes()).unwrap();
    assert!(text.contains("1e2"), "an untouched number keeps its lexeme");

    let bytes = dir.state_bytes();
    let again = bootstrap(&dir);
    assert_eq!(again["status"], json!("unchanged"));
    assert_eq!(dir.state_bytes(), bytes);
}

#[test]
fn a_fragment_that_needs_no_change_is_never_rewritten_and_the_legacy_file_goes() {
    for text in [
        r#"{"configRevision":7,"isEnabled":true,"blocklist":{"enabled":true,"futurePolicy":17,"categories":[{"name":"Malware & Security Pro","identifier":"malware_security","level":"tif.medium","action":"null","enabled":true}]}}"#,
        r#"{"configRevision":3,"isEnabled":true,"blocklist":{"enabled":true,"categories":[{"name":"Malware & Security Pro","identifier":"malware_security","level":"tif.medium","action":"null","enabled":true}],"last_updated":1e310}}"#,
    ] {
        let dir = TempDir::new("bootstrap-unchanged");
        dir.write_state(text);
        std::fs::write(dir.legacy(), legacy_text(&[], "")).unwrap();
        let answer = bootstrap(&dir);
        assert_eq!(answer["status"], json!("unchanged"), "{text}");
        assert_eq!(answer["legacy_removed"], json!(true));
        assert_eq!(dir.state_bytes(), text.as_bytes());
        assert!(!dir.legacy().exists());
    }
}

/// Every refusal leaves `state.json` and the legacy file with their bytes and
/// modification time.
#[test]
fn a_bootstrap_that_cannot_use_the_file_touches_neither_file() {
    use std::os::unix::fs::PermissionsExt;
    let legacy = legacy_text(&[category_text("ads", "null", true)], "");
    let over_limit = format!(
        r#"{{"blocklist":{}}}"#,
        fragment_text(&many_categories(MAX_BLOCKLIST_CATEGORIES + 1), "")
    );
    let cases: [(&str, &str, Option<String>); 5] = [
        (
            "newer schema",
            "refused_incompatible",
            Some(r#"{"schemaVersion":2,"blocklist":7}"#.to_owned()),
        ),
        (
            "over-limit fragment",
            "blocklist_too_large",
            Some(over_limit),
        ),
        ("unparseable", "invalid_state", Some("{".to_owned())),
        ("16 MiB + 1", "file_too_large", None),
        (
            "unreadable",
            "io_failure",
            Some(r#"{"blocklist":7}"#.to_owned()),
        ),
    ];
    for (label, status, state) in cases {
        let dir = TempDir::new("bootstrap-refused");
        match &state {
            Some(state) => dir.write_state(state),
            None => std::fs::File::create(dir.state())
                .unwrap()
                .set_len(state_file::MAX_STATE_FILE_BYTES + 1)
                .unwrap(),
        }
        std::fs::write(dir.legacy(), &legacy).unwrap();
        if label == "unreadable" {
            std::fs::set_permissions(dir.state(), std::fs::Permissions::from_mode(0o000)).unwrap();
        }
        let before = |path: &Path| {
            let metadata = std::fs::metadata(path).unwrap();
            (metadata.len(), metadata.modified().unwrap())
        };
        let (state_before, legacy_before) = (before(&dir.state()), before(&dir.legacy()));
        let answer = bootstrap(&dir);
        assert_eq!(answer["status"], json!(status), "{label}: {answer}");
        assert_eq!(answer["legacy_removed"], json!(false), "{label}");
        assert!(answer.get("extracted_revision").is_none(), "{label}");
        assert_eq!(before(&dir.state()), state_before, "{label}");
        assert_eq!(before(&dir.legacy()), legacy_before, "{label}");
        assert_eq!(
            std::fs::read(dir.legacy()).unwrap(),
            legacy.as_bytes(),
            "{label}"
        );
        if label == "unreadable" {
            std::fs::set_permissions(dir.state(), std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        if let Some(state) = &state {
            assert_eq!(dir.state_bytes(), state.as_bytes(), "{label}");
        }
    }
}

#[test]
fn a_legacy_path_that_is_not_a_regular_file_is_never_followed() {
    let dir = TempDir::new("bootstrap-symlink");
    let target = dir.0.join("elsewhere.json");
    let legacy = legacy_text(&[category_text("ads", "null", true)], "");
    std::fs::write(&target, &legacy).unwrap();
    std::os::unix::fs::symlink(&target, dir.legacy()).unwrap();
    dir.write_state(r#"{"blocklist":7}"#);
    let answer = bootstrap(&dir);
    assert_eq!(
        answer["source"],
        json!("defaults"),
        "a symlink is not adopted"
    );
    assert_eq!(
        answer["legacy_removed"],
        json!(true),
        "the symlink itself goes"
    );
    assert_eq!(std::fs::read(&target).unwrap(), legacy.as_bytes());

    let dir = TempDir::new("bootstrap-directory");
    std::fs::create_dir(dir.legacy()).unwrap();
    std::fs::write(dir.legacy().join("keep"), b"x").unwrap();
    dir.write_state(r#"{"blocklist":7}"#);
    let answer = bootstrap(&dir);
    assert_eq!(answer["source"], json!("defaults"));
    assert_eq!(
        answer["legacy_removed"],
        json!(false),
        "a directory is never removed"
    );
    assert!(dir.legacy().join("keep").exists());

    let dir = TempDir::new("bootstrap-fifo");
    let path = std::ffi::CString::new(dir.legacy().as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: valid NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    dir.write_state(r#"{"blocklist":7}"#);
    let answer = bootstrap(&dir);
    assert_eq!(
        answer["source"],
        json!("defaults"),
        "a FIFO is neither read nor waited on"
    );
    assert_eq!(answer["legacy_removed"], json!(false));
    assert!(dir.legacy().exists());
}

#[test]
fn blocklist_bootstrap_refuses_a_malformed_request() {
    let dir = TempDir::new("bootstrap-invalid");
    for meta in [
        json!({"op": "blocklist_bootstrap", "state_path": dir.state(), "legacy_projection_path": "relative.json", "timestamp": 1}),
        json!({"op": "blocklist_bootstrap", "state_path": dir.state(), "timestamp": 1}),
        json!({"op": "blocklist_bootstrap", "state_path": dir.state(), "legacy_projection_path": dir.legacy(), "timestamp": "now"}),
        json!({"op": "blocklist_bootstrap", "state_path": dir.state(), "legacy_projection_path": dir.legacy(), "timestamp": 1, "db_base_path": "/b"}),
    ] {
        let envelope = store(meta.clone(), None);
        assert_eq!(
            envelope["error"]["code"],
            json!("invalid_argument"),
            "{meta}"
        );
    }
    assert!(!dir.state().exists());
}

#[test]
fn selecting_a_level_writes_an_enabled_entry_with_null_action() {
    for category in crate::blocklist_catalog::Category::ALL {
        for entry in category.levels() {
            let selected = BlocklistCategory::selecting(category, entry.level)
                .expect("every catalog level writes an entry");
            assert_eq!(selected.action, "null", "{category:?} {:?}", entry.level);
            assert!(selected.enabled, "{category:?} {:?}", entry.level);
        }
    }
}
