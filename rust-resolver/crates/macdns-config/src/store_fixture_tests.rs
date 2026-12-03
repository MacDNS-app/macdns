// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Gate 2B for the store ops: every vector of
//! `Tests/Fixtures/config-abi/store-<op>.json`, and every run of
//! `Tests/Fixtures/state-golden/*.json`, whose ops are all registered in
//! `STORE_OPS` or `FIXTURE_STORE_OPS` must produce its `approved` column, or
//! `baseline` when it has none, through `abi::store_json`. Formats: `Tests/Fixtures/config-abi/README.md`.
//!
//! A fixture feature this harness does not handle yet (a placeholder, a
//! document field, a file spec) fails the test instead of being skipped, so
//! registering an op is enough to bring all of its vectors under test.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::abi::{self, AbiPart};
use crate::ops::{FIXTURE_STORE_OPS, STORE_OPS};
use crate::{base64, json_codec, state_file, store_revision};
use serde_json::{json, Value};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../Tests/Fixtures");

fn registered(op: &str) -> bool {
    STORE_OPS
        .iter()
        .chain(FIXTURE_STORE_OPS)
        .any(|spec| spec.name == op)
}

fn load(path: &Path) -> Value {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// A fresh empty directory, removed on drop.
struct Sandbox(PathBuf);

impl Sandbox {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "macdns-store-fixture-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // The lock resolves symlinks, so `@DIR@` is the canonical path.
        Self(dir.canonicalize().unwrap())
    }

    fn dir(&self) -> &str {
        self.0.to_str().expect("UTF-8 temp path")
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The values a vector's placeholders stand for (README, "Fixture format").
#[derive(Default)]
struct Placeholders {
    /// `@REVISION@`: the revision of the initial `state.json`, 0 without one.
    revision: i64,
    /// `@TX_ID@`: the id an earlier step returned.
    tx_id: String,
}

impl Placeholders {
    fn apply(&self, text: &str) -> String {
        text.replace("@REVISION@", &self.revision.to_string())
            .replace("@TX_ID@", &self.tx_id)
    }

    /// Records the ids an answer hands out.
    fn record(&mut self, data: &Value) {
        if let Some(id) = data.get("tx_id").and_then(Value::as_str) {
            self.tx_id = id.to_owned();
        }
    }
}

/// The revision the approved column extracts from `state.json` before the
/// first step.
fn initial_revision(sandbox: &Sandbox) -> i64 {
    match state_file::read(&sandbox.0.join("state.json")) {
        state_file::StateRead::Valid(document) => store_revision::revision(&document),
        _ => 0,
    }
}

/// The bytes of a document part, with `@REVISION@` in a `text` replaced.
fn doc_bytes(spec: &Value, placeholders: &Placeholders) -> Vec<u8> {
    match spec.get("text").and_then(Value::as_str) {
        Some(text) => placeholders.apply(text).into_bytes(),
        None => part_bytes(spec),
    }
}

/// The bytes of a part spec.
fn part_bytes(spec: &Value) -> Vec<u8> {
    if let Some(text) = spec.get("text").and_then(Value::as_str) {
        assert!(
            !text.contains('@'),
            "placeholder in a part text is not handled yet: {text}"
        );
        return text.as_bytes().to_vec();
    }
    if let Some(hex) = spec.get("hex").and_then(Value::as_str) {
        return (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
            .collect();
    }
    if let Some(generate) = spec.get("generate") {
        let prefix = generate["prefix"].as_str().expect("prefix").as_bytes();
        let suffix = generate["suffix"].as_str().expect("suffix").as_bytes();
        let fill = generate["fill"].as_str().expect("fill").as_bytes()[0];
        let total = generate["total_bytes"].as_u64().expect("total_bytes") as usize;
        let mut bytes = prefix.to_vec();
        bytes.resize(total - suffix.len(), fill);
        bytes.extend_from_slice(suffix);
        return bytes;
    }
    if let Some(repeat) = spec.get("repeat") {
        let item = repeat["item"].as_str().expect("item");
        let count = repeat["count"].as_u64().expect("count") as usize;
        let text = format!(
            "{}{}{}",
            repeat["prefix"].as_str().expect("prefix"),
            vec![item; count].join(","),
            repeat["suffix"].as_str().expect("suffix")
        );
        return text.into_bytes();
    }
    panic!("part spec not handled yet: {spec}");
}

fn populate(sandbox: &Sandbox, files: &Value) {
    let Some(files) = files.as_object() else {
        return;
    };
    for (name, spec) in files {
        let path = sandbox.0.join(name);
        if spec.get("directory") == Some(&Value::Bool(true)) {
            std::fs::create_dir_all(&path).unwrap();
        } else if let Some(target) = spec.get("symlink").and_then(Value::as_str) {
            std::os::unix::fs::symlink(target.replace("@DIR@", sandbox.dir()), &path).unwrap();
        } else {
            std::fs::write(&path, part_bytes(spec)).unwrap();
        }
    }
}

fn substitute(meta: &Value, sandbox: &Sandbox, placeholders: &Placeholders) -> Value {
    match meta {
        Value::String(text) if text == "@REVISION@" => json!(placeholders.revision),
        Value::String(text) => {
            let text = placeholders.apply(&text.replace("@DIR@", sandbox.dir()));
            assert!(
                !text.contains('@'),
                "meta placeholder not handled yet: {text}"
            );
            Value::String(text)
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|v| substitute(v, sandbox, placeholders))
                .collect(),
        ),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), substitute(v, sandbox, placeholders)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// The `data` members a fixture writes as `<name>` with the decoded JSON text
/// and the op returns as `<name>_b64`.
const DOCUMENT_FIELDS: [&str; 7] = [
    "document",
    "canonical_document",
    "ui_document",
    "blocklist_settings",
    "accepted_document",
    "rollback_document",
    "previous",
];

/// `expected` against `actual` under the README comparison rules this
/// harness supports: `"*"` is any non-empty string, a key missing from
/// `expected` must be missing from `actual`, and a document field compares
/// as a JSON value (key order ignored, first duplicate wins, numbers as exact
/// decimals).
fn matches(actual: &Value, expected: &Value) -> bool {
    match (actual, expected) {
        (Value::String(actual), Value::String(expected)) if expected == "*" => !actual.is_empty(),
        (Value::Object(actual), Value::Object(expected)) => {
            actual.len() == expected.len()
                && expected.iter().all(|(k, v)| {
                    if DOCUMENT_FIELDS.contains(&k.as_str()) {
                        actual
                            .get(&format!("{k}_b64"))
                            .is_some_and(|a| same_document(a, v))
                    } else {
                        actual.get(k).is_some_and(|a| matches(a, v))
                    }
                })
        }
        (Value::Array(actual), Value::Array(expected)) => {
            actual.len() == expected.len()
                && actual.iter().zip(expected).all(|(a, e)| matches(a, e))
        }
        (actual, expected) => actual == expected,
    }
}

fn same_document(actual_b64: &Value, expected: &Value) -> bool {
    let canonical = |text: &str| {
        // One more than an ABI part: documents read from disk may hold the
        // 513 containers Foundation reads (README, "Depth").
        let value = json_codec::parse(text, json_codec::MAX_JSON_DEPTH + 1)
            .unwrap_or_else(|e| panic!("document is not JSON ({e:?}): {text}"));
        json_codec::to_canonical_json_text(&value, usize::MAX).expect("unbounded")
    };
    match (actual_b64, expected) {
        (Value::Null, Value::Null) => true,
        (Value::String(b64), Value::String(text)) => {
            let bytes = base64::decode(b64).expect("document_b64 is canonical base64");
            let actual = String::from_utf8(bytes).expect("document is UTF-8");
            canonical(&actual) == canonical(text)
        }
        (Value::String(b64), Value::Object(_)) => {
            let bytes = base64::decode(b64).expect("document_b64 is canonical base64");
            let actual = String::from_utf8(bytes).expect("document is UTF-8");
            &digest(canonical(&actual).as_bytes()) == expected
        }
        _ => false,
    }
}

/// The directory after a call in the `files_after` form of the README:
/// every entry but lock files and `blocklist_settings.json`, one level into
/// subdirectories whose name has no dot.
fn files_after(sandbox: &Sandbox, files: &Value) -> serde_json::Map<String, Value> {
    let empty = serde_json::Map::new();
    let specs = files.as_object().unwrap_or(&empty);
    let before = |name: &str| {
        specs
            .get(name)
            .filter(|spec| spec.get("directory").is_none() && spec.get("symlink").is_none())
            .map(part_bytes)
    };
    let mut names: std::collections::BTreeSet<String> = specs.keys().cloned().collect();
    let listing = |dir: &Path| -> Vec<String> {
        std::fs::read_dir(dir)
            .map(|entries| {
                entries
                    .map(|entry| entry.unwrap().file_name().to_str().unwrap().to_owned())
                    .collect()
            })
            .unwrap_or_default()
    };
    names.extend(listing(&sandbox.0));
    for name in names.clone() {
        if !name.contains('.') && sandbox.0.join(&name).is_dir() {
            names.extend(
                listing(&sandbox.0.join(&name))
                    .into_iter()
                    .map(|child| format!("{name}/{child}")),
            );
        }
    }
    let mut result = serde_json::Map::new();
    for name in names {
        if name.ends_with(".lock") || name.ends_with("blocklist_settings.json") {
            continue;
        }
        let path = sandbox.0.join(&name);
        let value = if let Ok(target) = std::fs::read_link(&path) {
            json!({"symlink": target.to_str().unwrap()})
        } else if !path.exists() {
            Value::Null
        } else if path.is_dir() {
            json!({"directory": true})
        } else {
            let bytes = std::fs::read(&path).unwrap();
            if before(&name).as_ref() == Some(&bytes) {
                json!("unchanged")
            } else if before("state.json").as_ref() == Some(&bytes) {
                json!("input")
            } else {
                content(&bytes)
            }
        };
        result.insert(name, value);
    }
    result
}

/// Text up to 64 KiB inline, else size and SHA-256, with a top-level
/// `timestamp` line read as `@TIMESTAMP@`.
fn content(bytes: &[u8]) -> Value {
    const INLINE_LIMIT: usize = 64 * 1024;
    let Ok(text) = std::str::from_utf8(bytes) else {
        return if bytes.len() <= INLINE_LIMIT {
            json!({"hex": bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()})
        } else {
            digest(bytes)
        };
    };
    const PREFIX: &str = "  \"timestamp\" : ";
    let stamped: Vec<String> = text
        .split('\n')
        .map(|line| match line.strip_prefix(PREFIX) {
            Some(rest) => {
                let end = rest
                    .find(|c: char| !matches!(c, '-' | '+' | '0'..='9' | '.' | 'e' | 'E'))
                    .unwrap_or(rest.len());
                if end == 0 {
                    line.to_owned()
                } else {
                    format!("{PREFIX}@TIMESTAMP@{}", &rest[end..])
                }
            }
            None => line.to_owned(),
        })
        .collect();
    let stamped = stamped.join("\n");
    if stamped.len() <= INLINE_LIMIT {
        json!({"text": stamped})
    } else {
        digest(stamped.as_bytes())
    }
}

fn check_files_after(
    sandbox: &Sandbox,
    files: &Value,
    expected: &Value,
    label: &str,
) -> Vec<String> {
    let expected = expected.as_object().expect("files_after object");
    let actual = files_after(sandbox, files);
    let mut failures = Vec::new();
    let names: std::collections::BTreeSet<&String> = actual.keys().chain(expected.keys()).collect();
    for name in names {
        let found = actual.get(name).unwrap_or(&Value::Null);
        let wanted = expected.get(name).unwrap_or(&Value::Null);
        let same = match wanted.get("json").and_then(Value::as_str) {
            // The value of the file, whatever its layout.
            Some(text) => std::fs::read(sandbox.0.join(name)).is_ok_and(|bytes| {
                let canonical = |bytes: &[u8]| {
                    json_codec::parse_disk(bytes, json_codec::MAX_JSON_DEPTH + 1)
                        .ok()
                        .and_then(|value| json_codec::to_canonical_json_text(&value, usize::MAX))
                };
                canonical(&bytes).is_some() && canonical(&bytes) == canonical(text.as_bytes())
            }),
            None => found == wanted,
        };
        if !same {
            failures.push(format!(
                "{label}: file {name} is {found}, expected {wanted}"
            ));
        }
    }
    failures
}

/// `{"bytes": n, "sha256": h}` of `bytes`.
fn digest(bytes: &[u8]) -> Value {
    let hash: String = sha256(bytes).iter().map(|b| format!("{b:02x}")).collect();
    json!({"bytes": bytes.len(), "sha256": hash})
}

/// FIPS 180-4 SHA-256, for the fixtures' digests of documents above 64 KiB.
fn sha256(message: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut padded = message.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&((message.len() as u64) * 8).to_be_bytes());
    for block in padded.chunks(64) {
        let mut w = [0u32; 64];
        for (i, word) in block.chunks(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            (h, g, f, e, d, c, b, a) = (g, f, e, d.wrapping_add(t1), c, b, a, t1.wrapping_add(t2));
        }
        for (slot, value) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *slot = slot.wrapping_add(value);
        }
    }
    let mut out = [0u8; 32];
    for (chunk, word) in out.chunks_mut(4).zip(state) {
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn as_part(doc: &Option<Vec<u8>>) -> AbiPart<'_> {
    match doc {
        Some(bytes) => AbiPart::Bytes(bytes.as_slice()),
        None => AbiPart::Absent,
    }
}

/// Runs one vector (or the steps of one) and returns its failures.
fn run_vector(label: &str, files: &Value, vector: &Value) -> Vec<String> {
    let sandbox = Sandbox::new();
    populate(&sandbox, files);
    let mut placeholders = Placeholders {
        revision: initial_revision(&sandbox),
        ..Placeholders::default()
    };
    let steps = match vector.get("steps") {
        Some(steps) => steps.as_array().expect("steps").clone(),
        None => vec![vector.clone()],
    };
    let mut failures = Vec::new();
    for (index, step) in steps.iter().enumerate() {
        let label = if steps.len() > 1 {
            format!("{label} step {index}")
        } else {
            label.to_owned()
        };
        let meta = substitute(&step["meta"], &sandbox, &placeholders).to_string();
        let doc1 = step.get("doc1").map(|spec| doc_bytes(spec, &placeholders));
        let doc2 = step.get("doc2").map(|spec| doc_bytes(spec, &placeholders));
        let answer = abi::store_json(
            AbiPart::Bytes(meta.as_bytes()),
            as_part(&doc1),
            as_part(&doc2),
        )
        .unwrap_or_else(|fault| panic!("{label}: internal fault {fault}"));
        let envelope: Value = serde_json::from_str(&answer).expect("envelope is JSON");
        placeholders.record(&envelope["data"]);
        let expected = step.get("approved").unwrap_or(&step["baseline"]);
        if envelope["ok"] != json!(true) {
            failures.push(format!("{label}: protocol error {envelope}"));
            continue;
        }
        if !matches(&envelope["data"], expected) {
            failures.push(format!(
                "{label}: got {}, expected {expected}",
                envelope["data"]
            ));
        }
        let files_after = step
            .get("approved_files_after")
            .or_else(|| step.get("baseline_files_after"));
        if let Some(files_after) = files_after {
            failures.extend(check_files_after(&sandbox, files, files_after, &label));
        }
    }
    failures
}

/// A vector whose op is not registered would silently stop running, so a
/// deleted op must take its vectors with it.
fn assert_registered(label: &str, vector: &Value) {
    for op in step_ops(vector) {
        assert!(registered(&op), "{label}: op {op} is not registered");
    }
}

fn step_ops(vector: &Value) -> Vec<String> {
    match vector.get("steps") {
        Some(steps) => steps
            .as_array()
            .expect("steps")
            .iter()
            .map(|step| step["meta"]["op"].as_str().expect("op").to_owned())
            .collect(),
        None => vec![vector["meta"]["op"].as_str().expect("op").to_owned()],
    }
}

fn report(checked: usize, failures: Vec<String>) {
    assert!(checked > 0, "no vector ran");
    assert!(
        failures.is_empty(),
        "{} of {checked} vectors differ:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn store_fixtures_of_registered_ops() {
    let mut checked = 0;
    let mut failures = Vec::new();
    let mut entries: Vec<_> = std::fs::read_dir(format!("{FIXTURES}/config-abi"))
        .expect("fixture directory")
        .map(|entry| entry.unwrap().path())
        .collect();
    entries.sort();
    for path in entries {
        let name = path.file_name().unwrap().to_str().unwrap();
        let Some(op) = name
            .strip_prefix("store-")
            .and_then(|rest| rest.strip_suffix(".json"))
        else {
            continue;
        };
        let fixture = load(&path);
        assert_eq!(fixture["op"], op, "{name}");
        for vector in fixture["vectors"].as_array().expect("vectors") {
            let label = format!("{op}/{}", vector["name"].as_str().unwrap_or("?"));
            assert_registered(&label, vector);
            let files = vector.get("files").cloned().unwrap_or(json!({}));
            failures.extend(run_vector(&label, &files, vector));
            checked += 1;
        }
    }
    report(checked, failures);
}

#[test]
fn golden_runs_of_registered_ops() {
    let mut checked = 0;
    let mut failures = Vec::new();
    let mut entries: Vec<_> = std::fs::read_dir(format!("{FIXTURES}/state-golden"))
        .expect("golden directory")
        .map(|entry| entry.unwrap().path())
        .collect();
    entries.sort();
    for path in entries {
        let golden = load(&path);
        let name = golden["name"].as_str().expect("name").to_owned();
        let files = json!({"state.json": golden["input"]});
        for run in golden["runs"].as_array().expect("runs") {
            let label = format!("{name}/{}", run["name"].as_str().unwrap_or("?"));
            assert_registered(&label, run);
            failures.extend(run_vector(&label, &files, run));
            checked += 1;
        }
    }
    report(checked, failures);
}

/// The `decision6` section of `v1-decimal-revisions`: each number keeps its
/// exact decimal in the canonical form documents are compared in, and
/// `configRevision` written as `1e16` extracts as the approved revision.
#[test]
fn decision_six_vectors_keep_their_exact_decimal() {
    let golden = load(Path::new(&format!(
        "{FIXTURES}/state-golden/v1-decimal-revisions.json"
    )));
    let decision6 = &golden["decision6"];
    let call = |op: &str, doc: &str| -> Value {
        let meta = json!({"op": op}).to_string();
        let answer = abi::store_json(
            AbiPart::Bytes(meta.as_bytes()),
            AbiPart::Bytes(doc.as_bytes()),
            AbiPart::Absent,
        )
        .expect("no internal fault");
        let envelope: Value = serde_json::from_str(&answer).unwrap();
        envelope["data"].clone()
    };
    let vectors = decision6["vectors"].as_array().expect("vectors");
    assert_eq!(vectors.len(), 12);
    for vector in vectors {
        let input = vector["input"].as_str().unwrap();
        let approved = vector["approved_decimal"].as_str().unwrap();
        let value = json_codec::parse(&format!(r#"{{"n":[{input}]}}"#), json_codec::MAX_JSON_DEPTH)
            .unwrap_or_else(|e| panic!("{input}: {e:?}"));
        assert_eq!(
            json_codec::to_canonical_json_text(&value, usize::MAX).as_deref(),
            Some(format!(r#"{{"n":[{approved}]}}"#).as_str()),
            "{input}"
        );
    }
    let revision = &decision6["config_revision"];
    let input = revision["input"].as_str().unwrap();
    assert_eq!(
        call(
            "revision_extract",
            &format!(r#"{{"configRevision":{input}}}"#)
        )["revision"],
        revision["approved_extracted_revision"]
    );
}

/// Every `approved` column of a registered op's vectors names its class
/// (README, "Vectors with two columns") and differs from `baseline`.
#[test]
fn approved_columns_of_registered_ops_name_their_class() {
    const CLASSES: [&str; 6] = [
        "Decision 6",
        "CTO 1B decision (b)",
        "Non-f64 number",
        "1C size limit",
        "Decision 5(c)",
        "Refusal cause",
    ];
    let mut seen = 0;
    let check = |label: &str, step: &Value, note: &str| {
        if let Some(approved) = step.get("approved") {
            assert!(
                CLASSES.iter().any(|class| note.starts_with(class)) || note.starts_with("Approved"),
                "{label}: note {note:?} names no class"
            );
            assert_ne!(
                approved, &step["baseline"],
                "{label}: approved equals baseline"
            );
            1
        } else {
            0
        }
    };
    for entry in std::fs::read_dir(format!("{FIXTURES}/config-abi")).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        if !name.starts_with("store-") {
            continue;
        }
        for vector in load(&path)["vectors"].as_array().unwrap() {
            assert_registered(&format!("{name}/{}", vector["name"]), vector);
            let note = vector["note"].as_str().unwrap_or("");
            seen += check(&format!("{name}/{}", vector["name"]), vector, note);
        }
    }
    for entry in std::fs::read_dir(format!("{FIXTURES}/state-golden")).unwrap() {
        let golden = load(&entry.unwrap().path());
        for run in golden["runs"].as_array().unwrap() {
            for step in run
                .get("steps")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                assert_registered(&format!("{}/{}", golden["name"], run["name"]), step);
                let note = step["note"].as_str().unwrap_or("");
                seen += check(&format!("{}/{}", golden["name"], run["name"]), step, note);
            }
        }
    }
    assert!(seen > 0, "no approved column found");
}
