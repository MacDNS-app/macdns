// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! `policy_validate_structural` through `abi::validate_json`: the fixture
//! vectors (Gate 2B, `approved` else `baseline`), the 1:1 port of
//! `DNSPolicyStructuralPolicyTests`, and the size and number limits.

use super::*;
use crate::abi::{validate_json, AbiPart, MAX_DOC_DEPTH};
use crate::json_codec::RawJsonValue;
use serde_json::{json, Value};

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../Tests/Fixtures/config-abi/validate-policy_validate_structural.json"
);

const META: &[u8] = br#"{"op":"policy_validate_structural"}"#;

fn envelope(doc1: &[u8]) -> Value {
    let text = validate_json(AbiPart::Bytes(META), AbiPart::Bytes(doc1), AbiPart::Absent)
        .expect("no internal fault");
    serde_json::from_str(&text).expect("envelope is JSON")
}

/// The decoded `document_b64` text, or the rejection reason.
fn run(doc1: &[u8]) -> Result<String, String> {
    let envelope = envelope(doc1);
    assert_eq!(envelope["ok"], json!(true), "{envelope}");
    let data = envelope["data"].as_object().expect("data object");
    assert_eq!(data.len(), 2, "{envelope}");
    match (&data["error"], &data["document_b64"]) {
        (Value::Null, Value::String(encoded)) => {
            let bytes = crate::base64::decode(encoded).expect("document_b64 is canonical base64");
            Ok(String::from_utf8(bytes).expect("document is UTF-8"))
        }
        (Value::String(reason), Value::Null) if !reason.is_empty() => Err(reason.clone()),
        _ => panic!("exactly one of error and document_b64 must be set: {envelope}"),
    }
}

fn run_value(doc1: &Value) -> Result<Value, String> {
    run(doc1.to_string().as_bytes())
        .map(|text| serde_json::from_str(&text).expect("normalized document is JSON"))
}

/// The number lexeme at `path` in a JSON text, read without converting it.
fn number_text(text: &str, path: &[Value]) -> String {
    let mut node = json_codec::parse(text, MAX_DOC_DEPTH).expect("document parses");
    for step in path {
        node = match (node, step) {
            (RawJsonValue::Object(object), Value::String(key)) => {
                object.get(key).cloned().expect("path key")
            }
            (RawJsonValue::Array(items), Value::Number(index)) => {
                items[index.as_u64().expect("index") as usize].clone()
            }
            (other, step) => panic!("cannot walk {step} into {other:?}"),
        };
    }
    match node {
        RawJsonValue::Number(number) => number.as_str().to_owned(),
        other => panic!("no number at {path:?}: {other:?}"),
    }
}

#[test]
fn fixture_vectors_answer_approved_else_baseline() {
    let text = std::fs::read_to_string(FIXTURE).unwrap_or_else(|e| panic!("{FIXTURE}: {e}"));
    let fixture: Value = serde_json::from_str(&text).expect("fixture JSON");
    assert_eq!(fixture["op"], json!("policy_validate_structural"));
    let vectors = fixture["vectors"].as_array().expect("vectors");
    assert!(!vectors.is_empty());
    let mut failures = Vec::new();
    for vector in vectors {
        let name = vector["name"].as_str().expect("name");
        assert_eq!(
            vector["meta"],
            json!({"op": "policy_validate_structural"}),
            "{name}"
        );
        let doc1 = match vector.get("doc1_text") {
            Some(Value::String(text)) => text.clone(),
            _ => vector["doc1"].to_string(),
        };
        let expected = vector.get("approved").unwrap_or(&vector["baseline"]);
        let outcome = run(doc1.as_bytes());
        match (&outcome, &expected["document"]) {
            (Ok(document), Value::Object(_)) => {
                let actual: Value = serde_json::from_str(document).expect("document is JSON");
                if actual != expected["document"] {
                    failures.push(format!("{name}: got {actual}"));
                }
                for check in vector["number_checks"].as_array().into_iter().flatten() {
                    let path = check["path"].as_array().expect("path");
                    assert_eq!(path[0], json!("document"), "{name}");
                    let actual = number_text(document, &path[1..]);
                    if actual
                        != check["approved_decimal"]
                            .as_str()
                            .expect("approved_decimal")
                    {
                        failures.push(format!("{name}: number at {path:?} is {actual}"));
                    }
                }
            }
            (Err(_), Value::Null) => assert_eq!(expected["error"], json!("*"), "{name}"),
            _ => failures.push(format!("{name}: got {outcome:?}")),
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

// MARK: - Port of DNSPolicyStructuralPolicyTests

fn valid_zone(id: &str) -> Value {
    json!({"id": id, "domain": "corp.example", "forwardIP": "10.0.0.53", "enabled": true})
}

fn valid_override(id: &str) -> Value {
    json!({"id": id, "domain": "host.example", "value": "192.0.2.1", "qtype": "A", "enabled": true})
}

const ZONE_ID: &str = "00000000-0000-0000-0000-000000000001";
const OVERRIDE_ID: &str = "00000000-0000-0000-0000-000000000002";

fn policy(document: &Value) -> Result<ValidatedPolicy, StructuralRejection> {
    let text = document.to_string();
    let parsed = json_codec::parse(&text, MAX_DOC_DEPTH).expect("test document parses");
    validate(parsed.as_object().expect("test document is an object"))
}

#[test]
fn missing_collections_normalize_to_empty_arrays() {
    let validated = policy(&json!({"isEnabled": true})).expect("valid");
    assert!(validated.custom_zones.is_empty());
    assert!(validated.dns_overrides.is_empty());
    let document = run_value(&json!({"isEnabled": true})).expect("valid");
    assert_eq!(
        document,
        json!({"isEnabled": true, "customZones": [], "dnsOverrides": []})
    );
}

#[test]
fn valid_candidate_parses_every_entry_and_canonicalizes_uuids() {
    let candidate = json!({
        "customZones": [valid_zone("abcdefab-cdef-abcd-efab-000000000001")],
        "dnsOverrides": [valid_override("abcdefab-cdef-abcd-efab-000000000002")],
    });
    let validated = policy(&candidate).expect("valid");
    assert_eq!(
        validated.custom_zones,
        [ZoneEntry {
            id: Uuid::parse("ABCDEFAB-CDEF-ABCD-EFAB-000000000001").expect("uuid"),
            domain: "corp.example".into(),
            forward_ip: "10.0.0.53".into(),
            enabled: true,
        }]
    );
    assert_eq!(
        validated.dns_overrides,
        [OverrideEntry {
            id: Uuid::parse("abcdefab-cdef-abcd-efab-000000000002").expect("uuid"),
            domain: "host.example".into(),
            value: "192.0.2.1".into(),
            qtype: "A".into(),
            enabled: true,
        }]
    );
    let document = run_value(&candidate).expect("valid");
    assert_eq!(
        document["customZones"][0]["id"],
        json!("ABCDEFAB-CDEF-ABCD-EFAB-000000000001")
    );
    assert_eq!(
        document["dnsOverrides"][0]["id"],
        json!("ABCDEFAB-CDEF-ABCD-EFAB-000000000002")
    );
}

#[test]
fn rejects_invalid_top_level_and_entry_shapes_atomically() {
    let mut missing_forward_ip = valid_zone(OVERRIDE_ID);
    missing_forward_ip
        .as_object_mut()
        .expect("object")
        .remove("forwardIP");
    let mut missing_qtype = valid_override(OVERRIDE_ID);
    missing_qtype
        .as_object_mut()
        .expect("object")
        .remove("qtype");
    for candidate in [
        json!({"customZones": "not-an-array"}),
        json!({"customZones": [valid_zone(ZONE_ID), "not-a-dictionary"]}),
        json!({"customZones": [valid_zone(ZONE_ID), missing_forward_ip]}),
        json!({"dnsOverrides": [missing_qtype]}),
    ] {
        assert!(run_value(&candidate).is_err(), "{candidate}");
    }
}

#[test]
fn preserves_unknown_entry_fields_written_by_newer_builds() {
    let mut zone = valid_zone(ZONE_ID);
    zone["ttlSeconds"] = json!(30);
    let mut entry = valid_override(OVERRIDE_ID);
    entry["comment"] = json!("from a newer build");
    let document =
        run_value(&json!({"customZones": [zone], "dnsOverrides": [entry]})).expect("valid");
    assert_eq!(document["customZones"][0]["ttlSeconds"], json!(30));
    assert_eq!(
        document["dnsOverrides"][0]["comment"],
        json!("from a newer build")
    );
    assert_eq!(document["customZones"][0]["domain"], json!("corp.example"));
    assert_eq!(document["dnsOverrides"][0]["qtype"], json!("A"));
}

#[test]
fn rejects_invalid_or_duplicate_uuids_across_complete_candidate() {
    assert!(run_value(&json!({"customZones": [valid_zone("not-a-uuid")]})).is_err());
    let duplicate = "00000000-0000-0000-0000-000000000010";
    assert!(run_value(&json!({
        "customZones": [valid_zone(duplicate)],
        "dnsOverrides": [valid_override(duplicate)],
    }))
    .is_err());
}

#[test]
fn rejects_non_boolean_enabled_values() {
    let mut zone = valid_zone(ZONE_ID);
    zone["enabled"] = json!(1);
    assert!(run_value(&json!({"customZones": [zone]})).is_err());
    let mut entry = valid_override(OVERRIDE_ID);
    entry["enabled"] = json!("true");
    assert!(run_value(&json!({"dnsOverrides": [entry]})).is_err());
    for lexeme in ["1e0", "0", "1.0", "null"] {
        let text = format!(
            r#"{{"customZones":[{{"id":"{ZONE_ID}","domain":"a.test","forwardIP":"10.0.0.1","enabled":{lexeme}}}]}}"#
        );
        assert!(run(text.as_bytes()).is_err(), "{lexeme}");
    }
}

#[test]
fn rejects_empty_or_untrimmed_required_strings() {
    for invalid in ["", " ", " corp.example", "corp.example\n"] {
        let mut zone = valid_zone(ZONE_ID);
        zone["domain"] = json!(invalid);
        assert!(
            run_value(&json!({"customZones": [zone]})).is_err(),
            "{invalid:?}"
        );
    }
    for key in ["domain", "qtype"] {
        let mut entry = valid_override(OVERRIDE_ID);
        entry[key] = json!(" value ");
        assert!(
            run_value(&json!({"dnsOverrides": [entry]})).is_err(),
            "{key}"
        );
    }
    let mut zone = valid_zone(ZONE_ID);
    zone["forwardIP"] = json!("\t");
    assert!(run_value(&json!({"customZones": [zone]})).is_err());
}

#[test]
fn override_value_with_surrounding_whitespace_is_preserved_byte_for_byte() {
    let mut entry = valid_override(OVERRIDE_ID);
    entry["value"] = json!("  v=spf1 -all ");
    let candidate = json!({"dnsOverrides": [entry]});
    assert_eq!(
        policy(&candidate).expect("valid").dns_overrides[0].value,
        "  v=spf1 -all "
    );
    let document = run_value(&candidate).expect("valid");
    assert_eq!(
        document["dnsOverrides"][0]["value"],
        json!("  v=spf1 -all ")
    );
}

#[test]
fn whitespace_only_override_value_is_accepted() {
    let mut entry = valid_override(OVERRIDE_ID);
    entry["value"] = json!("   ");
    assert!(run_value(&json!({"dnsOverrides": [entry]})).is_ok());
}

#[test]
fn non_string_override_value_is_still_rejected() {
    let mut entry = valid_override(OVERRIDE_ID);
    entry["value"] = json!(42);
    assert!(run_value(&json!({"dnsOverrides": [entry]})).is_err());
}

// MARK: - Grammar edges

#[test]
fn uuid_grammar_is_foundations() {
    let canonical = "ABCDEFAB-CDEF-ABCD-EFAB-000000000001";
    for accepted in [
        "abcdefab-cdef-abcd-efab-000000000001",
        canonical,
        "aBcDeFaB-cDeF-AbCd-EfAb-000000000001",
    ] {
        for parsed in [Uuid::parse(accepted), Uuid::parse_persisted(accepted)] {
            assert_eq!(
                parsed.map(|id| id.to_string()).as_deref(),
                Some(canonical),
                "{accepted}"
            );
        }
    }
    assert_eq!(
        Uuid::parse("00000000-0000-0000-0000-000000000000")
            .expect("nil uuid")
            .to_string(),
        "00000000-0000-0000-0000-000000000000"
    );
    for rejected in [
        "{abcdefab-cdef-abcd-efab-000000000001}",
        "abcdefabcdefabcdefab000000000001",
        "abcdefab-cdef-abcd-efab-00000000000",
        "abcdefab-cdef-abcd-efab-0000000000001",
        "abcdefab+cdef-abcd-efab-000000000001",
        "abcdefab-cdef-abcd-efab-00000000000１",
        "gbcdefab-cdef-abcd-efab-000000000001",
        "+bcdefab-cdef-abcd-efab-000000000001",
        "abcdefab-cdef-abcd-efab-+00000000001",
        "abcdéfab-cdef-abcd-efab-000000000001",
        " abcdefab-cdef-abcd-efab-000000000001",
        "abcdefab-cdef-abcd-efab-000000000001x",
        "abcdefab-cdef-abcd-efab-00000000000\u{0}1",
        "\u{0}abcdefab-cdef-abcd-efab-000000000001",
        "",
    ] {
        assert_eq!(Uuid::parse(rejected), None, "{rejected:?}");
        assert_eq!(Uuid::parse_persisted(rejected), None, "{rejected:?}");
    }
}

#[test]
fn persisted_uuid_stops_at_nul_as_foundation_does() {
    // `UUID(uuidString:)` reads its argument as a C string, so 1.x accepted an
    // id with a NUL after the 36 characters and saved it back canonical.
    // Refusing it now would quarantine that user's configuration.
    let canonical = "ABCDEFAB-CDEF-ABCD-EFAB-000000000001";
    for persisted in [
        "abcdefab-cdef-abcd-efab-000000000001\u{0}",
        "abcdefab-cdef-abcd-efab-000000000001\u{0}junk",
        "abcdefab-cdef-abcd-efab-000000000001\u{0} junk",
        "abcdefab-cdef-abcd-efab-000000000001\u{0}\u{0}",
        "abcdefab-cdef-abcd-efab-000000000001\u{0}é😀",
    ] {
        assert_eq!(
            Uuid::parse_persisted(persisted)
                .map(|id| id.to_string())
                .as_deref(),
            Some(canonical),
            "{persisted:?}"
        );
        // A call argument is not persisted data and stays exact.
        assert_eq!(Uuid::parse(persisted), None, "{persisted:?}");
        let document =
            run_value(&json!({"customZones": [valid_zone(persisted)]})).expect("accepted");
        assert_eq!(document["customZones"][0]["id"], json!(canonical));
    }
    // 1.x checked surrounding whitespace on the whole string, junk included.
    for rejected in [
        "abcdefab-cdef-abcd-efab-000000000001\u{0}junk ",
        "abcdefab-cdef-abcd-efab-000000000001\u{0}\u{200B}",
        "abcdefab-cdef-abcd-efab-000000000001\u{0}\n",
    ] {
        assert!(
            run_value(&json!({"customZones": [valid_zone(rejected)]})).is_err(),
            "{rejected:?}"
        );
    }
}

#[test]
fn persisted_uuid_uniqueness_compares_the_canonical_value() {
    for (first, second) in [
        (
            "abcdefab-cdef-abcd-efab-000000000001\u{0}a",
            "ABCDEFAB-CDEF-ABCD-EFAB-000000000001",
        ),
        (
            "abcdefab-cdef-abcd-efab-000000000001\u{0}a",
            "abcdefab-cdef-abcd-efab-000000000001\u{0}b",
        ),
    ] {
        assert!(
            run_value(&json!({
                "customZones": [valid_zone(first)],
                "dnsOverrides": [valid_override(second)],
            }))
            .is_err(),
            "{first:?} {second:?}"
        );
    }
}

#[test]
fn surrounding_whitespace_is_the_darwin_foundation_set() {
    // Darwin's CharacterSet.whitespacesAndNewlines: Zs, U+0009..U+000D,
    // U+0085, U+2028, U+2029 and U+200B ZERO WIDTH SPACE.
    let whitespace = [
        '\u{9}', '\u{a}', '\u{b}', '\u{c}', '\u{d}', ' ', '\u{85}', '\u{a0}', '\u{1680}',
        '\u{2000}', '\u{200a}', '\u{200b}', '\u{2028}', '\u{2029}', '\u{202f}', '\u{205f}',
        '\u{3000}',
    ];
    for ch in whitespace {
        for text in [format!("{ch}a.test"), format!("a.test{ch}")] {
            let mut zone = valid_zone(ZONE_ID);
            zone["domain"] = json!(text);
            assert!(
                run_value(&json!({"customZones": [zone]})).is_err(),
                "domain {ch:?}"
            );
            let mut entry = valid_override(OVERRIDE_ID);
            entry["qtype"] = json!(text);
            assert!(
                run_value(&json!({"dnsOverrides": [entry]})).is_err(),
                "qtype {ch:?}"
            );
        }
    }
    // Whitespace for neither Foundation nor Unicode: BOM, Mongolian vowel
    // separator, NUL.
    for ch in ['\u{feff}', '\u{180e}', '\u{0}'] {
        let mut zone = valid_zone(ZONE_ID);
        zone["domain"] = json!(format!("{ch}a.test{ch}"));
        assert!(run_value(&json!({"customZones": [zone]})).is_ok(), "{ch:?}");
    }
}

#[test]
fn disabled_zone_with_zero_width_space_after_forward_ip_is_rejected_by_both_ops() {
    // 1.x recovery quarantines this file, so no op may accept and save it.
    let mut zone = valid_zone(ZONE_ID);
    zone["enabled"] = json!(false);
    zone["forwardIP"] = json!("192.0.2.1\u{200B}");
    let document = json!({"customZones": [zone]});
    assert!(run_value(&document).is_err());
    let text = validate_json(
        AbiPart::Bytes(br#"{"op":"policy_validate_semantic"}"#),
        AbiPart::Bytes(document.to_string().as_bytes()),
        AbiPart::Absent,
    )
    .expect("no internal fault");
    let envelope: Value = serde_json::from_str(&text).expect("envelope");
    assert_eq!(envelope["data"]["stage"], json!("structural"), "{envelope}");
}

#[test]
fn first_of_repeated_keys_decides_and_is_the_one_kept() {
    let text = format!(
        r#"{{"customZones":[{{"id":"{ZONE_ID}","domain":"a.test","forwardIP":"10.0.0.1","enabled":true,"enabled":1}}],"customZones":"ignored"}}"#
    );
    let document: Value =
        serde_json::from_str(&run(text.as_bytes()).expect("valid")).expect("JSON");
    assert_eq!(document["customZones"][0]["enabled"], json!(true));
    let text = format!(
        r#"{{"customZones":[{{"id":"{ZONE_ID}","domain":"a.test","forwardIP":"10.0.0.1","enabled":1,"enabled":true}}]}}"#
    );
    assert!(run(text.as_bytes()).is_err());
}

#[test]
fn unknown_numbers_are_exact_decimals_and_unknown_keys_keep_their_order() {
    let digits50 = "12345678901234567890123456789012345678901234567890";
    let text = format!(
        r#"{{"z":{digits50},"customZones":[{{"weight":1.200,"id":"{ZONE_ID}","domain":"a.test","forwardIP":"10.0.0.1","enabled":false,"deep":[[{{"n":-0.0}}]]}}],"a":2.0000000000000001,"big":1e16}}"#
    );
    let document = run(text.as_bytes()).expect("valid");
    assert_eq!(
        document,
        format!(
            r#"{{"z":{digits50},"customZones":[{{"weight":1.2,"id":"{ZONE_ID}","domain":"a.test","forwardIP":"10.0.0.1","enabled":false,"deep":[[{{"n":0}}]]}}],"a":2.0000000000000001,"big":10000000000000000,"dnsOverrides":[]}}"#
        )
    );
}

#[test]
fn strings_keep_every_character_through_the_document() {
    let value = "\"\\/\u{8}\u{c}\n\r\t\u{1}\u{0}é😀\u{2028}";
    let mut entry = valid_override(OVERRIDE_ID);
    entry["value"] = json!(value);
    entry["note"] = json!(value);
    let document = run_value(&json!({"dnsOverrides": [entry], value: value})).expect("valid");
    assert_eq!(document["dnsOverrides"][0]["value"], json!(value));
    assert_eq!(document["dnsOverrides"][0]["note"], json!(value));
    assert_eq!(document[value], json!(value));
}

// MARK: - Request shape and limits

#[test]
fn request_shape_errors_are_invalid_argument() {
    let call = |meta: &[u8], doc1: AbiPart<'_>| -> Value {
        let text = validate_json(AbiPart::Bytes(meta), doc1, AbiPart::Absent).expect("no fault");
        serde_json::from_str(&text).expect("envelope")
    };
    for (meta, doc1, part) in [
        (META, AbiPart::Bytes(b"[]"), "doc1"),
        (META, AbiPart::Bytes(b"null"), "doc1"),
        (META, AbiPart::Absent, "doc1"),
        (
            &br#"{"op":"policy_validate_structural","strict":true}"#[..],
            AbiPart::Bytes(b"{}"),
            "meta",
        ),
    ] {
        let envelope = call(meta, doc1);
        assert_eq!(envelope["ok"], json!(false), "{envelope}");
        assert_eq!(
            envelope["error"]["code"],
            json!("invalid_argument"),
            "{envelope}"
        );
        assert_eq!(envelope["error"]["part"], json!(part), "{envelope}");
    }
}

#[test]
fn document_depth_512_is_accepted_and_kept() {
    // `{"x":` + 510 arrays + `}` is depth 511 in an unknown key, so the
    // normalized document is depth 511 as well, and 512 one level deeper.
    for depth in [MAX_DOC_DEPTH - 1, MAX_DOC_DEPTH] {
        let nested = format!("{}{}", "[".repeat(depth - 1), "]".repeat(depth - 1));
        let text = format!(r#"{{"x":{nested}}}"#);
        let document = run(text.as_bytes()).expect("valid");
        assert_eq!(
            document,
            format!(r#"{{"x":{nested},"customZones":[],"dnsOverrides":[]}}"#)
        );
    }
}

#[test]
fn an_answer_that_would_outgrow_its_limit_is_refused_without_building_it() {
    let envelope = envelope(br#"{"x":1e999999999999}"#);
    assert_eq!(envelope["ok"], json!(false), "{envelope}");
    assert_eq!(envelope["error"]["code"], json!("invalid_argument"));
    assert_eq!(envelope["error"]["part"], json!("doc1"));
    // The same document with a bad entry is a verdict, decided first.
    let rejected = run(br#"{"x":1e999999999999,"customZones":[1]}"#);
    assert!(rejected.is_err());
}

/// Gate 5 (1B): the 700 000-number document, 16 100 007 bytes as written and
/// 102 200 007 bytes once every number is an exact decimal, sent whole. The
/// Swift facade never sends unknown keys, but the op honors the full contract.
#[test]
fn gate5_seven_hundred_thousand_numbers_at_the_top_and_inside_an_entry() {
    const COUNT: usize = 700_000;
    const LEXEME: &str = "100000000000000000e127";
    let numbers = vec![LEXEME; COUNT].join(",");
    let expanded_number = format!("1{}", "0".repeat(144));

    let top = format!(r#"{{"k":[{numbers}]}}"#);
    assert_eq!(top.len(), 16_100_007);
    let document = run(top.as_bytes()).expect("valid");
    let expected_array = vec![expanded_number.as_str(); COUNT].join(",");
    assert_eq!(format!(r#"{{"k":[{expected_array}]}}"#).len(), 102_200_007);
    assert_eq!(
        document,
        format!(r#"{{"k":[{expected_array}],"customZones":[],"dnsOverrides":[]}}"#)
    );

    let entry = format!(
        r#"{{"customZones":[{{"id":"abcdefab-cdef-abcd-efab-000000000001","domain":"a.test","forwardIP":"10.0.0.1","enabled":true,"k":[{numbers}]}}]}}"#
    );
    let document = run(entry.as_bytes()).expect("valid");
    assert_eq!(
        document,
        format!(
            r#"{{"customZones":[{{"id":"ABCDEFAB-CDEF-ABCD-EFAB-000000000001","domain":"a.test","forwardIP":"10.0.0.1","enabled":true,"k":[{expected_array}]}}],"dnsOverrides":[]}}"#
        )
    );
}

/// What Foundation inflates, sent whole: `/` stays one byte (Foundation
/// writes `\/`, 11 MB of slashes become 21 MiB) and `1e-7` becomes
/// `0.0000001`, not `9.9999999999999995e-08` (2.2 million of them become
/// 48.3 MiB in Foundation).
#[test]
fn slashes_and_small_exponents_do_not_inflate_like_foundation() {
    let slashes = "/".repeat(11_000_000);
    let tiny = vec!["1e-7"; 2_200_000].join(",");
    let text = format!(r#"{{"s":"{slashes}","n":[{tiny}]}}"#);
    let document = run(text.as_bytes()).expect("valid");
    let expanded = vec!["0.0000001"; 2_200_000].join(",");
    assert_eq!(
        document,
        format!(r#"{{"s":"{slashes}","n":[{expanded}],"customZones":[],"dnsOverrides":[]}}"#)
    );
}
