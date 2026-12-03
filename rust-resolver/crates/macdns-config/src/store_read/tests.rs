// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

use super::*;
use crate::abi::{self, AbiPart};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

/// A fresh directory under the system temp dir, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "macdns-store-read-{}-{}",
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
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Runs `op` on a `state.json` holding `bytes` and returns `data`. `XPC` is
/// the Agent's reply ([`build_full_config_read_wire_json`]), returned in the
/// `data` shape of the App's own read: the reason it was not served, or
/// `extracted_revision` and both documents.
fn read(op: &str, bytes: &[u8]) -> (Value, TempDir) {
    let dir = TempDir::new();
    std::fs::write(dir.state(), bytes).expect("write state.json");
    if op == XPC {
        let (not_served, wire) = build_full_config_read_wire_json(&dir.state());
        let wire: Value = serde_json::from_str(&wire).expect("wire JSON");
        let data = match not_served {
            Some((status, reason)) => {
                let wire_status = match status {
                    "invalid" => "invalid",
                    "incompatible_schema" => "incompatibleSchema",
                    _ => "ioFailure",
                };
                assert_eq!(wire, json!({ "status": wire_status }), "{status}: {reason}");
                json!({ "status": status, "reason": reason })
            }
            None => {
                assert_eq!(wire["status"], json!("loaded"), "{wire}");
                json!({
                    "status": "loaded",
                    "extracted_revision": wire["extractedRevision"],
                    "ui_document_b64": wire["configJSON"],
                    "canonical_document_b64": wire["canonicalDocumentBase64"],
                })
            }
        };
        return (data, dir);
    }
    let mut meta = json!({ "op": op, "state_path": dir.state().to_str().unwrap() });
    if op == "load_and_validate_state_file" {
        meta["assume_locked"] = json!(false);
    }
    let meta = meta.to_string();
    let answer = abi::store_json(
        AbiPart::Bytes(meta.as_bytes()),
        AbiPart::Absent,
        AbiPart::Absent,
    )
    .expect("no internal fault");
    let envelope: Value = serde_json::from_str(&answer).expect("envelope");
    assert_eq!(envelope["ok"], json!(true), "{envelope}");
    (envelope["data"].clone(), dir)
}

fn decoded(data: &Value, field: &str) -> String {
    let bytes = crate::base64::decode(data[field].as_str().expect(field)).expect("base64");
    String::from_utf8(bytes).expect("UTF-8")
}

const XPC: &str = "readFullConfig";
const FALLBACK: &str = "load_and_validate_state_file";

/// `{"configRevision":1,"deep":[...]}` with `arrays` nested arrays, the
/// innermost holding `inner`.
fn nested(arrays: usize, inner: &str) -> String {
    format!(
        r#"{{"configRevision":1,"deep":{}{inner}{}}}"#,
        "[".repeat(arrays),
        "]".repeat(arrays)
    )
}

#[test]
fn xpc_serves_512_containers_and_refuses_513() {
    // The root and 511 arrays: what `isValidJSONObject` accepts.
    let (data, _dir) = read(XPC, nested(511, "1").as_bytes());
    assert_eq!(data["status"], json!("loaded"), "{data}");
    // 512 arrays, the innermost empty: `jsonObject(with:)` reads it, XPC
    // cannot carry it.
    let (data, _dir) = read(XPC, nested(512, "").as_bytes());
    assert_eq!(data["status"], json!("invalid"), "{data}");
    let (data, _dir) = read(FALLBACK, nested(512, "").as_bytes());
    assert_eq!(data["status"], json!("valid"), "{data}");
}

#[test]
fn depth_inside_blocklist_is_stripped_before_the_check() {
    let text = format!(
        r#"{{"configRevision":1,"blocklist":{{"enabled":true,"categories":[],"deep":{}{}}}}}"#,
        "[".repeat(511),
        "]".repeat(511)
    );
    let (data, _dir) = read(XPC, text.as_bytes());
    assert_eq!(data["status"], json!("loaded"), "{data}");
    assert!(!decoded(&data, "ui_document_b64").contains("blocklist"));
    assert!(!decoded(&data, "canonical_document_b64").contains("blocklist"));
}

#[test]
fn numbers_keep_their_spelling_so_documents_never_grow() {
    let elements = vec!["100000000000000000e127"; 1000].join(",");
    let text = format!(r#"{{"configRevision":1,"k":[{elements}]}}"#);
    for op in [XPC, FALLBACK] {
        let (data, _dir) = read(op, text.as_bytes());
        let ui = decoded(&data, "ui_document_b64");
        assert!(ui.contains(&format!("[{elements}]")), "{op}");
        assert!(ui.len() < text.len() + 1024, "{op}: {} bytes", ui.len());
        let canonical = decoded(&data, "canonical_document_b64");
        assert!(canonical.len() < text.len() + 1024, "{op}");
    }
}

#[test]
fn a_leading_byte_order_mark_survives_both_documents() {
    let text = "{\"configRevision\":1,\"raw\":\"\u{FEFF}x\",\"escaped\":\"\\ufeffy\"}";
    for op in [XPC, FALLBACK] {
        let (data, _dir) = read(op, text.as_bytes());
        for field in ["ui_document_b64", "canonical_document_b64"] {
            let document = decoded(&data, field);
            assert!(
                document.contains("\"\u{FEFF}x\""),
                "{op} {field}: {document}"
            );
            assert!(
                document.contains("\"\u{FEFF}y\""),
                "{op} {field}: {document}"
            );
        }
    }
}

#[test]
fn unknown_keys_beyond_f64_leave_only_the_ui_document() {
    let text = r#"{"configRevision":2,"timestamp":1e310,"future":[1,1e310],"kept":7}"#;
    for op in [XPC, FALLBACK] {
        let (data, _dir) = read(op, text.as_bytes());
        let ui = decoded(&data, "ui_document_b64");
        assert!(
            !ui.contains("timestamp") && !ui.contains("future"),
            "{op}: {ui}"
        );
        assert!(ui.contains(r#""kept":7"#), "{op}: {ui}");
        let canonical = decoded(&data, "canonical_document_b64");
        assert!(
            canonical.contains(r#""future":[1,1e310]"#),
            "{op}: {canonical}"
        );
        assert!(
            canonical.contains(r#""timestamp":1e310"#),
            "{op}: {canonical}"
        );
    }
    let (data, _dir) = read(FALLBACK, text.as_bytes());
    assert_eq!(
        data["reason"],
        json!("left out of the UI document, holding a number beyond f64: timestamp, future")
    );
}

/// Foundation drops a leading U+FEFF from every key it decodes, so
/// `"\u{FEFF}isEnabled"` would reach the App as `isEnabled` and, read first,
/// win over the real one.
#[test]
fn keys_starting_with_a_byte_order_mark_leave_only_the_ui_document() {
    let text = concat!(
        "{\"configRevision\":1,\"\u{FEFF}isEnabled\":true,\"isEnabled\":false,",
        "\"future\":{\"\u{FEFF}k\":1,\"k\":[{\"\u{FEFF}n\":2,\"n\":\"\u{FEFF}v\"}]},",
        "\"dnsOverrides\":[{\"id\":\"abcdefab-cdef-abcd-efab-000000000002\",",
        "\"domain\":\"host.example\",\"\u{FEFF}value\":\"other\",\"value\":\"txt\",",
        "\"qtype\":\"TXT\",\"enabled\":true}]}"
    );
    for op in [XPC, FALLBACK] {
        let (data, dir) = read(op, text.as_bytes());
        let ui = decoded(&data, "ui_document_b64");
        assert!(ui.contains(r#""isEnabled":false"#), "{op}: {ui}");
        assert!(ui.contains(r#""value":"txt""#), "{op}: {ui}");
        assert!(
            ui.contains("\"future\":{\"k\":[{\"n\":\"\u{FEFF}v\"}]}"),
            "{op}: {ui}"
        );
        let canonical = decoded(&data, "canonical_document_b64");
        for key in ["isEnabled", "k", "n", "value"] {
            let marked = format!("\"\u{FEFF}{key}\"");
            assert!(!ui.contains(&marked), "{op} {key}: {ui}");
            assert!(canonical.contains(&marked), "{op} {key}: {canonical}");
        }
        assert_eq!(std::fs::read(dir.state()).unwrap(), text.as_bytes());
    }
    let (data, _dir) = read(FALLBACK, text.as_bytes());
    assert_eq!(
        data["reason"],
        json!("left out of the UI document: keys starting with U+FEFF")
    );
}

/// What `JSONSerialization` read on macOS 27 for each lexeme
/// (`foundation_reads`). The table pins every limit of the measured model.
#[test]
fn foundation_reads_matches_what_foundation_measured() {
    let zeros = |count: usize| "0".repeat(count);
    let cases: Vec<(String, bool)> = vec![
        // Up to 17 digits: strtod, any finite value, underflow included.
        ("12345678901234567".to_owned(), true),
        ("0.12345678901234567".to_owned(), true),
        ("1e-999".to_owned(), true),
        ("-1.25e+99".to_owned(), true),
        ("1e0000".to_owned(), true),
        // The exponent, sign included, holds at most 4 characters.
        ("1e00000".to_owned(), false),
        ("1e-0001".to_owned(), false),
        ("1.5e-0000400".to_owned(), false),
        // 18 to 38 digits: an exact decimal, exponent in -128..=127.
        ("100000000000000000e127".to_owned(), true),
        ("100000000000000000e128".to_owned(), false),
        ("100000000000000000e-128".to_owned(), true),
        ("100000000000000000e-129".to_owned(), false),
        (format!("0.{}1e145", zeros(17)), true),
        (format!("0.{}1e146", zeros(17)), false),
        ("1.00000000000000000".to_owned(), true),
        // 39 digits fill the 128-bit mantissa while it holds them. Later
        // integer digits raise the exponent, later fraction digits drop.
        (format!("1{}e127", zeros(38)), true),
        (format!("1{}e127", zeros(39)), false),
        (format!("1{}e126", zeros(39)), true),
        (
            "340282366920938463463374607431768211456e126".to_owned(),
            true,
        ),
        (
            "340282366920938463463374607431768211456e127".to_owned(),
            false,
        ),
        (format!("1.{}e165", zeros(38)), true),
        (format!("1.{}e166", zeros(38)), false),
        (format!("1{}e-189", zeros(99)), true),
        // More than 100 digits were not measured.
        (format!("1{}", zeros(100)), false),
        (format!("0.{}1", zeros(100)), false),
    ];
    for (lexeme, reads) in cases {
        assert_eq!(foundation_reads(&lexeme), reads, "{lexeme}");
    }
}

#[test]
fn numbers_foundation_refuses_leave_only_the_ui_document_respelled() {
    let future = format!(
        r#""future":[100000000000000000e128,100000000000000000e127,1.5e-0000400,-1{}e-500,7]"#,
        "0".repeat(30)
    );
    let nested = format!(r#""nested":{{"n":[1{}]}}"#, "0".repeat(100));
    let text = format!(r#"{{"configRevision":1,{future},{nested}}}"#);
    for op in [XPC, FALLBACK] {
        let (data, _dir) = read(op, text.as_bytes());
        let ui = decoded(&data, "ui_document_b64");
        assert!(
            ui.contains(
                r#""future":[1e145,100000000000000000e127,0e0,-0e0,7],"nested":{"n":[1e100]}"#
            ),
            "{op}: {ui}"
        );
        let canonical = decoded(&data, "canonical_document_b64");
        assert!(canonical.contains(&future), "{op}: {canonical}");
        assert!(canonical.contains(&nested), "{op}: {canonical}");
        assert!(data.get("reason").is_none(), "{op}: {data}");
    }
}

/// A number beyond `f64` has no spelling Foundation reads: only `blocklist`
/// keeps one, so Foundation refuses the document.
#[test]
fn a_number_beyond_f64_keeps_its_text_in_the_view() {
    let document = match json_codec::parse(
        r#"{"blocklist":{"enabled":true,"categories":[],"last_updated":1e310}}"#,
        MAX_JSON_DEPTH,
    )
    .unwrap()
    {
        RawJsonValue::Object(object) => object,
        _ => unreachable!("an object"),
    };
    let (view, _) = foundation_view(&document);
    assert_eq!(
        json_codec::to_lexeme_json_text(&RawJsonValue::Object(view), usize::MAX, true).unwrap(),
        r#"{"blocklist":{"categories":[],"enabled":true,"last_updated":1e310}}"#
    );
}

#[test]
fn a_known_key_beyond_f64_is_invalid_on_both_boundaries() {
    let text = br#"{"isEnabled":1e310}"#;
    assert_eq!(read(XPC, text).0["status"], json!("invalid"));
    assert_eq!(
        read(FALLBACK, text).0["status"],
        json!("invalid_configuration")
    );
}

#[test]
fn a_file_above_16_mib_is_never_read() {
    let mut text = br#"{"configRevision":1,"pad":""#.to_vec();
    text.resize(state_file::MAX_STATE_FILE_BYTES as usize - 1, b'a');
    text.extend_from_slice(b"\"}");
    assert_eq!(text.len() as u64, state_file::MAX_STATE_FILE_BYTES + 1);
    for (op, _) in [(XPC, ()), (FALLBACK, ())] {
        let (data, dir) = read(op, &text);
        assert_eq!(data["status"], json!("file_too_large"), "{op}");
        assert_eq!(std::fs::read(dir.state()).unwrap(), text, "{op}");
    }
}

#[test]
fn the_fallback_fragment_keeps_only_the_settings_grammar() {
    let text = br#"{"configRevision":1,"blocklist":{"enabled":false,"extra":1,
        "categories":[{"name":"n","identifier":"i","level":"l","action":"null","enabled":true,"x":2}],
        "last_updated":786000000.25}}"#;
    let (data, _dir) = read(FALLBACK, text);
    assert_eq!(data["blocklist_settings_status"], json!("valid"));
    assert_eq!(
        decoded(&data, "blocklist_settings_b64"),
        r#"{"categories":[{"action":"null","enabled":true,"identifier":"i","level":"l","name":"n"}],"enabled":false,"last_updated":786000000.25}"#
    );
    for malformed in [
        r#"{"blocklist":[]}"#,
        r#"{"blocklist":{"enabled":1,"categories":[]}}"#,
        r#"{"blocklist":{"enabled":true,"categories":[{"name":"n"}]}}"#,
        r#"{"blocklist":{"enabled":true,"categories":[],"last_updated":null}}"#,
    ] {
        let (data, _dir) = read(FALLBACK, malformed.as_bytes());
        assert_eq!(data["status"], json!("valid"), "{malformed}");
        assert_eq!(
            data["blocklist_settings_status"],
            json!("malformed"),
            "{malformed}"
        );
        assert!(data.get("blocklist_settings_b64").is_none(), "{malformed}");
    }
}

#[test]
fn container_depth_counts_the_root() {
    let parse = |text: &str| match json_codec::parse(text, MAX_JSON_DEPTH).unwrap() {
        RawJsonValue::Object(object) => object,
        _ => unreachable!("an object"),
    };
    assert_eq!(container_depth(&parse("{}")), 1);
    assert_eq!(container_depth(&parse(r#"{"a":1}"#)), 1);
    assert_eq!(container_depth(&parse(r#"{"a":[1],"b":{}}"#)), 2);
    assert_eq!(container_depth(&parse(r#"{"a":[[],[[{}]]]}"#)), 5);
}
