// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! FFI tests for `dns_config_store_json`: pointer handling, sentinels and the
//! lock seen from outside the process' lock table. The protocol is tested in
//! `macdns_config::abi`, the lock rules in `macdns_config::file_lock`.

use super::{dns_config_free_json, dns_config_store_json, CONFIG_ABI_PANIC_NEXT};
use macdns_config::abi::MAX_META_BYTES;
use serde_json::{json, Value};
use std::ffi::{CStr, CString};
use std::path::{Path, PathBuf};

const DANGLING: *const u8 = std::ptr::NonNull::<u8>::dangling().as_ptr();
const NONE: (*const u8, usize) = (std::ptr::null(), 0);

fn call_store(
    meta: (*const u8, usize),
    doc1: (*const u8, usize),
    doc2: (*const u8, usize),
) -> Option<Value> {
    // SAFETY: every test passes NULL, a live slice, or a length the export
    // rejects without reading.
    let raw = unsafe { dns_config_store_json(meta.0, meta.1, doc1.0, doc1.1, doc2.0, doc2.1) };
    if raw.is_null() {
        return None;
    }
    // SAFETY: a non-NULL answer is a NUL-terminated string the export owns.
    let text = unsafe { CStr::from_ptr(raw) }
        .to_str()
        .expect("answer is UTF-8")
        .to_owned();
    // SAFETY: `raw` came from `dns_config_store_json` and is freed once.
    unsafe { dns_config_free_json(raw) };
    Some(serde_json::from_str(&text).expect("answer is JSON"))
}

fn bytes(slice: &[u8]) -> (*const u8, usize) {
    (slice.as_ptr(), slice.len())
}

#[track_caller]
fn assert_error(answer: Option<Value>, code: &str, part: &str) {
    let answer = answer.expect("a protocol error is an envelope, not NULL");
    assert_eq!(answer["ok"], json!(false), "{answer}");
    assert_eq!(answer["error"]["code"], json!(code), "{answer}");
    assert_eq!(answer["error"]["part"], json!(part), "{answer}");
}

#[test]
fn store_answers_unknown_op_before_dns_init() {
    assert_error(
        call_store(bytes(br#"{"op":"no_such_op"}"#), NONE, NONE),
        "unknown_op",
        "meta",
    );
}

#[test]
fn store_maps_pointers_like_validate() {
    assert_error(call_store(NONE, NONE, NONE), "null_input", "meta");
    assert_error(
        call_store((std::ptr::null(), 3), NONE, NONE),
        "null_input",
        "meta",
    );
    assert_error(
        call_store((DANGLING, 0), NONE, NONE),
        "invalid_json",
        "meta",
    );
    assert_error(
        call_store((DANGLING, MAX_META_BYTES + 1), NONE, NONE),
        "payload_too_large",
        "meta",
    );
    assert_error(
        call_store((DANGLING, usize::MAX), NONE, NONE),
        "payload_too_large",
        "meta",
    );
    // Read by length: the NUL after the object is outside the slice.
    let meta = b"{\"op\":\"x\"}\0garbage";
    assert_error(
        call_store((meta.as_ptr(), 10), NONE, NONE),
        "unknown_op",
        "meta",
    );
    assert_error(
        call_store(bytes(meta), NONE, NONE),
        "invalid_argument",
        "meta",
    );
}

#[test]
fn store_panic_returns_null_and_the_next_call_still_answers() {
    CONFIG_ABI_PANIC_NEXT.with(|flag| flag.set(true));
    assert_eq!(
        call_store(bytes(br#"{"op":"no_such_op"}"#), NONE, NONE),
        None
    );
    assert_error(
        call_store(bytes(br#"{"op":"no_such_op"}"#), NONE, NONE),
        "unknown_op",
        "meta",
    );
}

/// The launch sequence of the Agent through the export, before `dns_init_in_process`:
/// the defaults are written once, read back raw, and an unusable file is
/// moved aside verbatim.
#[test]
fn store_bootstraps_and_reads_state_before_dns_init() {
    let dir = TempDir::new("bootstrap");
    let state_path = dir.0.join("state.json");
    let path = state_path.to_str().expect("UTF-8 temp path");
    let bootstrap = json!({
        "op": "bootstrap_state",
        "state_path": path,
        "timestamp": 800000000.25,
    })
    .to_string();
    let load = json!({
        "op": "load_and_validate_state_file",
        "state_path": path,
        "assume_locked": false,
    })
    .to_string();

    let answer = call_store(bytes(bootstrap.as_bytes()), NONE, NONE).expect("answer");
    assert_eq!(
        answer["data"]["decision"],
        json!("create_defaults"),
        "{answer}"
    );
    let answer = call_store(bytes(load.as_bytes()), NONE, NONE).expect("answer");
    assert_eq!(answer["data"]["status"], json!("valid"), "{answer}");
    assert_eq!(answer["data"]["extracted_revision"], json!(0), "{answer}");

    let broken = b"{\"configRevision\":4,";
    std::fs::write(&state_path, broken).expect("write");
    let answer = call_store(bytes(bootstrap.as_bytes()), NONE, NONE).expect("answer");
    assert_eq!(
        answer["data"]["quarantine_name"],
        json!("state.json.quarantine-0"),
        "{answer}"
    );
    assert_eq!(
        std::fs::read(dir.0.join("state.json.quarantine-0")).expect("quarantine"),
        broken
    );
    let answer = call_store(bytes(load.as_bytes()), NONE, NONE).expect("answer");
    assert_eq!(answer["data"]["status"], json!("valid"), "{answer}");
}

/// The App fallback, read through the export, and the Agent's `readFullConfig`
/// reply, built in-process (`build_full_config_read_wire_json`), leave
/// `blocklist` out, keep a number beyond `f64` only in the canonical document,
/// and change nothing on disk.
#[test]
fn both_reads_drop_blocklist_and_keep_exact_values() {
    let dir = TempDir::new("reads");
    let state_path = dir.0.join("state.json");
    let path = state_path.to_str().expect("UTF-8 temp path");
    let text =
        br#"{"configRevision":5,"timestamp":1e310,"blocklist":{"enabled":true,"categories":[]}}"#;
    std::fs::write(&state_path, text).expect("write");
    let decoded = |data: &Value, field: &str| {
        let bytes =
            macdns_config::base64::decode(data[field].as_str().expect(field)).expect("base64");
        String::from_utf8(bytes).expect("UTF-8")
    };
    let meta =
        json!({"op": "load_and_validate_state_file", "state_path": path, "assume_locked": false})
            .to_string();
    let fallback = call_store(bytes(meta.as_bytes()), NONE, NONE).expect("answer")["data"].clone();
    assert_eq!(fallback["status"], json!("valid"), "{fallback}");
    let (not_served, wire) = macdns_config::build_full_config_read_wire_json(&state_path);
    assert_eq!(not_served, None);
    let wire: Value = serde_json::from_str(&wire).expect("wire JSON");
    assert_eq!(wire["status"], json!("loaded"), "{wire}");
    let agent = json!({
        "extracted_revision": wire["extractedRevision"],
        "ui_document_b64": wire["configJSON"],
        "canonical_document_b64": wire["canonicalDocumentBase64"],
    });
    for data in [&fallback, &agent] {
        assert_eq!(data["extracted_revision"], json!(5), "{data}");
        let ui = decoded(data, "ui_document_b64");
        let canonical = decoded(data, "canonical_document_b64");
        assert!(
            !ui.contains("blocklist") && !ui.contains("timestamp"),
            "{ui}"
        );
        assert!(!canonical.contains("blocklist"), "{canonical}");
        assert!(canonical.contains(r#""timestamp":1e310"#), "{canonical}");
    }
    assert_eq!(std::fs::read(&state_path).expect("read"), text);
}

/// A fresh directory under the system temp dir, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "macdns-config-store-ffi-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn state(&self) -> CString {
        CString::new(
            self.0
                .join("state.json")
                .into_os_string()
                .into_encoded_bytes(),
        )
        .expect("path has no NUL")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn lockable_elsewhere(lock_path: &Path) -> bool {
    let file = std::fs::File::options()
        .read(true)
        .write(true)
        .open(lock_path)
        .expect("open lock file");
    // `File::try_lock` is `flock(LOCK_EX | LOCK_NB)` on this platform.
    let taken = file.try_lock().is_ok();
    if taken {
        file.unlock().expect("unlock");
    }
    taken
}

/// A save transaction run while its thread already holds `state.json.lock`:
/// the store ops take the lock reentrantly, rollback included, and no other
/// process can take it until the outer hold ends.
#[test]
fn a_save_transaction_runs_inside_a_lock_hold_of_the_same_thread() {
    let dir = TempDir::new("transaction");
    let path = dir.0.join("state.json");
    let lock_path = dir.0.join("state.json.lock");
    let original = br#"{"schemaVersion":1,"configRevision":2,"future":1e400}"#;
    std::fs::write(&path, original).expect("seed");
    let state_path = path.to_str().expect("UTF-8 path");
    let store = |meta: Value, doc1: Option<&str>| {
        let meta = meta.to_string();
        let answer = call_store(
            bytes(meta.as_bytes()),
            doc1.map_or(NONE, |doc| bytes(doc.as_bytes())),
            NONE,
        )
        .expect("answer");
        assert_eq!(answer["ok"], json!(true), "{answer}");
        answer["data"].clone()
    };

    let hold = macdns_config::file_lock::acquire(&path).expect("lock");
    let prepared = store(
        json!({"op": "prepare_full_config_save", "state_path": state_path}),
        Some(r#"{"configRevision":2,"isEnabled":true}"#),
    );
    assert_eq!(prepared["status"], json!("accepted"), "{prepared}");
    let tx_id = prepared["tx_id"].clone();
    let committed = store(
        json!({"op": "commit_full_config_write", "tx_id": tx_id, "timestamp": 800000000.25}),
        None,
    );
    assert_eq!(committed["status"], json!("written"));
    assert!(!lockable_elsewhere(&lock_path));
    let written = std::fs::read_to_string(&path).expect("written");
    // A number the writer does not change keeps the file's text.
    assert!(written.contains("\"future\" : 1e400"), "{written}");

    // A failed bounce rolls back: the previous document comes back, and a
    // number it holds keeps the file's text.
    let rolled_back = store(
        json!({"op": "rollback_full_config_write", "tx_id": tx_id, "timestamp": 800000000.5}),
        None,
    );
    assert_eq!(rolled_back["status"], json!("written"));
    assert!(!lockable_elsewhere(&lock_path));
    let restored = std::fs::read_to_string(&path).expect("rolled back");
    assert!(restored.contains("\"future\" : 1e400"), "{restored}");
    assert!(restored.contains("\"configRevision\" : 3"), "{restored}");
    store(
        json!({"op": "discard_full_config_tx", "tx_id": tx_id}),
        None,
    );
    drop(hold);
    assert!(lockable_elsewhere(&lock_path));
}

fn store_data(meta: &Value, doc1: Option<&str>) -> Value {
    let meta = meta.to_string();
    let doc1 = doc1.map_or(NONE, |text| bytes(text.as_bytes()));
    let answer = call_store(bytes(meta.as_bytes()), doc1, NONE).expect("an envelope");
    assert_eq!(answer["ok"], json!(true), "{answer}");
    answer["data"].clone()
}

const FRAGMENT: &str = r#"{"enabled":true,"categories":[{"name":"Ads","identifier":"ads_tracking","level":"multi","action":"null","enabled":true}]}"#;

fn mutate_meta(state: &Path, expected_session: Option<Value>) -> Value {
    let mut meta = json!({
        "op": "blocklist_mutate",
        "state_path": state,
        "timestamp": 800000000.25,
        "last_updated_policy": "preserve_persisted",
    });
    if let Some(session) = expected_session {
        meta["expected_session"] = session;
    }
    meta
}

/// Q3: `blocklist_mutate` with `expected_session` runs only for the session
/// the resolver admits (`0` while `Stopped`, `G` while `Serving(G)`). A
/// retired one answers `session_retired` and writes nothing. Without the
/// field the op runs as `macdns_config` defines it.
#[test]
fn blocklist_mutate_with_expected_session_runs_only_for_the_admitted_session() {
    let _state_guard = crate::state::test_lock();
    crate::dns_shutdown(1);
    let dir = TempDir::new("mutate-session");
    let state = dir.0.join("state.json");
    std::fs::write(&state, r#"{"configRevision":3}"#).expect("seed");

    assert_eq!(
        store_data(&mutate_meta(&state, Some(json!(7))), Some(FRAGMENT)),
        json!({"status": "session_retired"}),
        "a session that is not serving"
    );
    assert_eq!(
        std::fs::read_to_string(&state).expect("read"),
        r#"{"configRevision":3}"#
    );

    let stopped = store_data(&mutate_meta(&state, Some(json!(0))), Some(FRAGMENT));
    assert_eq!(stopped["status"], json!("written"), "{stopped}");
    assert_eq!(stopped["extracted_revision"], json!(4));

    assert_eq!(crate::dns_init_guarded(0), 1);
    let generation = crate::current_session_generation_in_process();
    let text = std::fs::read(&state).expect("read");
    assert_eq!(
        store_data(&mutate_meta(&state, Some(json!(0))), Some(FRAGMENT)),
        json!({"status": "session_retired"}),
        "session 0 while serving"
    );
    assert_eq!(
        store_data(
            &mutate_meta(&state, Some(json!(generation - 1))),
            Some(FRAGMENT)
        ),
        json!({"status": "session_retired"}),
        "an earlier session"
    );
    assert_eq!(std::fs::read(&state).expect("read"), text);

    let changed = FRAGMENT.replace(
        r#""enabled":true,"categories""#,
        r#""enabled":false,"categories""#,
    );
    let serving = store_data(
        &mutate_meta(&state, Some(json!(generation))),
        Some(&changed),
    );
    assert_eq!(serving["status"], json!("written"), "{serving}");
    assert_eq!(serving["extracted_revision"], json!(5));

    let without = store_data(&mutate_meta(&state, None), Some(FRAGMENT));
    assert_eq!(without["status"], json!("written"), "{without}");
    assert_eq!(crate::dns_shutdown(1), 1);
}

/// An `expected_session` the resolver cannot read reaches the op, which
/// refuses the unknown field before it writes.
#[test]
fn blocklist_mutate_with_an_unreadable_expected_session_writes_nothing() {
    let _state_guard = crate::state::test_lock();
    crate::dns_shutdown(1);
    let dir = TempDir::new("mutate-bad-session");
    let state = dir.0.join("state.json");
    for session in [json!(-1), json!("1"), json!(1.5), json!(null)] {
        let meta = mutate_meta(&state, Some(session.clone())).to_string();
        let answer = call_store(bytes(meta.as_bytes()), bytes(FRAGMENT.as_bytes()), NONE);
        assert_error(answer, "invalid_argument", "meta");
        assert!(!state.exists(), "{session}");
    }
}

/// The allowlist sync keeps its sentinels: a NULL path is refused with `0`,
/// and so is a `state.json` it cannot read.
#[test]
fn allowlist_exports_refuse_what_they_cannot_apply() {
    let _guard = crate::blocklist::test_lock();
    // SAFETY: NULL is accepted.
    assert_eq!(
        unsafe { super::dns_config_sync_allowlist_from_state(std::ptr::null()) },
        0
    );
    let dir = TempDir::new("allowlist-invalid");
    std::fs::write(dir.0.join("state.json"), b"{not json").expect("seed");
    // SAFETY: valid NUL-terminated path.
    assert_eq!(
        unsafe { super::dns_config_sync_allowlist_from_state(dir.state().as_ptr()) },
        0
    );
}
