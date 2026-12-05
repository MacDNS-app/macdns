// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

use super::*;
use crate::json_codec::{parse, to_canonical_json_text, MAX_JSON_DEPTH};

fn object(text: &str) -> JsonObject {
    match parse(text, MAX_JSON_DEPTH).expect("test JSON") {
        RawJsonValue::Object(object) => object,
        other => panic!("not an object: {other:?}"),
    }
}

fn canonical(value: &RawJsonValue) -> String {
    to_canonical_json_text(value, usize::MAX).unwrap()
}

fn member(object: &JsonObject, key: &str) -> String {
    canonical(object.get(key).unwrap())
}

fn normalized(candidate: &str, persisted: Option<&str>) -> JsonObject {
    let persisted = persisted.map(object);
    normalize_full_config(&object(candidate), persisted.as_ref()).expect("normalizes")
}

#[test]
fn defaults_hold_the_twenty_one_shipped_values() {
    assert_eq!(defaults().len(), 21);
    assert_eq!(
        canonical(&RawJsonValue::Object(defaults())),
        concat!(
            r#"{"allowlist":[],"blockDohDotEnabled":false,"configRevision":0,"customZones":[],"#,
            r#""dnsAnswerRefinementEnabled":true,"dnsOverrides":[],"dnssecEnabled":true,"#,
            r#""dohDispatchMode":"staggeredParallel","dohProviders":["cloudflare","google","quad9"],"#,
            r#""isEnabled":false,"logQueriesEnabled":false,"logRepliesEnabled":false,"#,
            r#""popularPrefetchCount":0,"popularPrefetchDays":7,"prefetchEnabled":true,"#,
            r#""queryHistoryEnabled":true,"queryHistoryRetentionDays":30,"#,
            r#""rebindingAllowedDomains":[],"#,
            r#""rebindingBlockedRanges":["rfc1918_10","rfc1918_172","rfc1918_192","cgnat","loopback","link_local","ipv6_ula","special_use"],"#,
            r#""rebindingProtectionEnabled":true,"serveExpiredEnabled":true}"#
        )
    );
}

#[test]
fn rebinding_ranges_normalize_canonical_order_allow_empty_and_fail_closed_on_unknown() {
    let merged = normalized(
        r#"{"rebindingBlockedRanges":["loopback","rfc1918_10","loopback"]}"#,
        None,
    );
    assert_eq!(
        member(&merged, "rebindingBlockedRanges"),
        r#"["rfc1918_10","loopback"]"#
    );

    let cleared = normalized(r#"{"rebindingBlockedRanges":[]}"#, None);
    assert_eq!(member(&cleared, "rebindingBlockedRanges"), "[]");

    // Any unknown range ID must fail closed to all 8 ranges, never [].
    let unknown = normalized(r#"{"rebindingBlockedRanges":["bogus"]}"#, None);
    assert_eq!(
        member(&unknown, "rebindingBlockedRanges"),
        r#"["rfc1918_10","rfc1918_172","rfc1918_192","cgnat","loopback","link_local","ipv6_ula","special_use"]"#
    );

    let wrong_type = normalized(r#"{"rebindingBlockedRanges":"rfc1918_10"}"#, None);
    assert_eq!(
        member(&wrong_type, "rebindingBlockedRanges"),
        r#"["rfc1918_10","rfc1918_172","rfc1918_192","cgnat","loopback","link_local","ipv6_ula","special_use"]"#
    );

    // Numeric 0 fails closed to true.
    let numeric_disabled = normalized(r#"{"rebindingProtectionEnabled":0}"#, None);
    assert_eq!(
        member(&numeric_disabled, "rebindingProtectionEnabled"),
        "true"
    );

    // Malformed rebindingAllowedDomains entry fails closed to [].
    let malformed_allowed = normalized(
        r#"{"rebindingAllowedDomains":[{"id":"abcdefab-cdef-abcd-efab-000000000010","domain":"evil.example"}]}"#,
        None,
    );
    assert_eq!(member(&malformed_allowed, "rebindingAllowedDomains"), "[]");
}

#[test]
fn rebinding_allowed_domains_uses_allowlist_entry_grammar() {
    assert_eq!(rebinding_allowed_domains(&object("{}")), Allowlist::Missing);
    assert_eq!(
        rebinding_allowed_domains(&object(r#"{"rebindingAllowedDomains":"bad"}"#)),
        Allowlist::Invalid
    );
    let doc = object(
        r#"{"rebindingAllowedDomains":[{"id":"abcdefab-cdef-abcd-efab-000000000010","domain":"*.corp.example","enabled":true}]}"#,
    );
    match rebinding_allowed_domains(&doc) {
        Allowlist::Valid(entries) => {
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].domain, "*.corp.example");
            assert!(entries[0].enabled);
        }
        other => panic!("expected valid rebinding allowed domains, got {other:?}"),
    }
}

#[test]
fn every_default_but_the_revision_is_a_known_key() {
    for (key, _) in defaults().iter() {
        let mut document = JsonObject::default();
        document.set(key, parse("1e310", 1).unwrap());
        let expected = (key != "configRevision").then_some(key);
        assert_eq!(known_key_beyond_f64(&document), expected);
    }
}

#[test]
fn a_revision_out_of_range_normalizes_to_zero() {
    // Plan 1.1: `configRevision` follows `revision_extract`, never the
    // f64 rule of the 17 settings.
    let merged = normalized(r#"{"configRevision":1e310,"isEnabled":true}"#, None);
    assert_eq!(member(&merged, "configRevision"), "0");
    assert_eq!(member(&merged, "isEnabled"), "true");
}

#[test]
fn candidate_wins_over_persisted_and_persisted_over_defaults() {
    let merged = normalized(
        r#"{"isEnabled":true,"fromClient":1}"#,
        Some(r#"{"isEnabled":false,"blockDohDotEnabled":true,"fromNewerBuild":"keep-me"}"#),
    );
    assert_eq!(member(&merged, "isEnabled"), "true");
    assert_eq!(member(&merged, "blockDohDotEnabled"), "true");
    assert_eq!(member(&merged, "dnssecEnabled"), "true");
    assert_eq!(member(&merged, "fromClient"), "1");
    assert_eq!(member(&merged, "fromNewerBuild"), r#""keep-me""#);
}

/// The candidate always carries both policy collections once validated, so a
/// save replaces the persisted entries instead of merging into them.
#[test]
fn candidate_policy_replaces_the_persisted_collections() {
    let merged = normalized(
        "{}",
        Some(
            r#"{"customZones":[{"id":"abcdefab-cdef-abcd-efab-000000000001","domain":"a.example","forwardIP":"10.0.0.53","enabled":true}]}"#,
        ),
    );
    assert_eq!(member(&merged, "customZones"), "[]");
}

#[test]
fn revision_comes_from_the_candidate_only() {
    assert_eq!(
        member(
            &normalized("{}", Some(r#"{"configRevision":9}"#)),
            "configRevision"
        ),
        "0"
    );
    assert_eq!(
        member(
            &normalized(r#"{"configRevision":4e0}"#, Some(r#"{"configRevision":9}"#)),
            "configRevision"
        ),
        "4"
    );
}

#[test]
fn providers_that_are_not_all_strings_take_the_defaults() {
    for candidate in [
        r#"{"dohProviders":["quad9",1]}"#,
        r#"{"dohProviders":["quad9",7,null]}"#,
        r#"{"dohProviders":"quad9"}"#,
    ] {
        assert_eq!(
            member(&normalized(candidate, None), "dohProviders"),
            r#"["cloudflare","google","quad9"]"#,
            "{candidate}"
        );
    }
}

#[test]
fn doh_provider_canonicalization_handles_long_unknown_ids_and_oversized_arrays() {
    // Past MAX_META_BYTES (1 MiB) once sent as meta, but valid inside a state.json document.
    let long_unknown_id = "x".repeat(1_100_000);

    // 1. Long unknown ID next to a known ID keeps the known ID.
    assert_eq!(
        policy::canonicalize_doh_providers(&["quad9", long_unknown_id.as_str()]),
        ["quad9"]
    );
    let doc_with_long_id = format!(r#"{{"dohProviders":["quad9","{long_unknown_id}"]}}"#);
    assert_eq!(
        member(&normalized(&doc_with_long_id, None), "dohProviders"),
        r#"["quad9"]"#
    );

    // 2. Oversized array (200k elements) keeps the known IDs in canonical order.
    let mut raw: Vec<&str> = vec!["quad9"; 200_000];
    raw.push("unknown");
    raw.push("cloudflare");
    assert_eq!(
        policy::canonicalize_doh_providers(&raw),
        ["cloudflare", "quad9"]
    );
    let mut oversized_doc = String::with_capacity(200_000 * 8 + 64);
    oversized_doc.push_str(r#"{"dohProviders":["#);
    for _ in 0..200_000 {
        oversized_doc.push_str(r#""quad9","#);
    }
    oversized_doc.push_str(r#""unknown","cloudflare"]}"#);
    assert_eq!(
        member(&normalized(&oversized_doc, None), "dohProviders"),
        r#"["cloudflare","quad9"]"#
    );

    // 3. Only unknown IDs (including >1 MiB ID and wrong-case "Google") fall back to defaults.
    assert_eq!(
        policy::canonicalize_doh_providers(&[long_unknown_id.as_str(), "Google"]),
        policy::DOH_DEFAULT_PROVIDER_IDS
    );
    let only_unknown_doc = format!(r#"{{"dohProviders":["{long_unknown_id}","Google"]}}"#);
    assert_eq!(
        member(&normalized(&only_unknown_doc, None), "dohProviders"),
        r#"["cloudflare","google","quad9"]"#
    );
}

#[test]
fn a_persisted_dispatch_mode_survives_and_a_bad_one_is_replaced() {
    assert_eq!(
        member(
            &normalized("{}", Some(r#"{"dohDispatchMode":"parallel"}"#)),
            "dohDispatchMode"
        ),
        r#""parallel""#
    );
    assert_eq!(
        member(
            &normalized(r#"{"dohDispatchMode":1}"#, None),
            "dohDispatchMode"
        ),
        r#""staggeredParallel""#
    );
}

#[test]
fn schema_other_than_one_is_rejected_and_one_is_removed() {
    for schema in ["0", "2", "1.5", "\"1\"", "null"] {
        let candidate = object(&format!(r#"{{"schemaVersion":{schema}}}"#));
        assert!(
            normalize_full_config(&candidate, None).is_err(),
            "schemaVersion {schema}"
        );
    }
    let merged = normalized(r#"{"schemaVersion":1.0}"#, Some(r#"{"schemaVersion":1}"#));
    assert!(merged.get("schemaVersion").is_none());
}

#[test]
fn a_known_key_beyond_f64_is_rejected_and_an_unknown_one_is_kept() {
    for candidate in [r#"{"isEnabled":1e310}"#, r#"{"allowlist":[{"n":-1e400}]}"#] {
        assert!(
            normalize_full_config(&object(candidate), None).is_err(),
            "{candidate}"
        );
    }
    let merged = normalized(r#"{"timestamp":1e310,"future":[1e310]}"#, None);
    assert_eq!(
        member(&merged, "timestamp"),
        format!("1{}", "0".repeat(310))
    );
    assert!(merged.get("future").is_some());
}

#[test]
fn strip_removes_only_the_fragment() {
    let stripped = strip_blocklist(&object(r#"{"blocklist":[1],"a":1.50}"#));
    assert_eq!(canonical(&RawJsonValue::Object(stripped)), r#"{"a":1.5}"#);
}

#[test]
fn history_integers_reject_values_outside_i64_and_keep_negatives() {
    assert_eq!(
        history_settings(&object(r#"{"popularPrefetchCount":-100}"#)),
        Err(HistoryError::PopularCount(-100))
    );
    for read in [history_settings, admitted_history_settings] {
        assert_eq!(
            read(&object(r#"{"popularPrefetchCount":9223372036854775808}"#)),
            Err(HistoryError::WrongType {
                key: HISTORY_POPULAR_COUNT_KEY
            })
        );
    }
}

#[test]
fn history_types_are_checked_before_choices() {
    assert_eq!(
        history_settings(&object(
            r#"{"queryHistoryRetentionDays":8,"popularPrefetchDays":"7"}"#
        )),
        Err(HistoryError::WrongType {
            key: HISTORY_POPULAR_DAYS_KEY
        })
    );
}

#[test]
fn allowlist_ids_follow_foundation_and_are_canonical() {
    let list = allowlist(&object(
        r#"{"allowlist":[{"id":"abcdefab-cdef-abcd-efab-000000000003\u0000x","domain":"a.example","enabled":false,"extra":1}]}"#,
    ));
    let Allowlist::Valid(domains) = list else {
        panic!("{list:?}");
    };
    assert_eq!(
        domains[0].id.to_string(),
        "ABCDEFAB-CDEF-ABCD-EFAB-000000000003"
    );
    assert!(!domains[0].enabled);
    for bad in [
        r#"{"allowlist":[{"id":" abcdefab-cdef-abcd-efab-000000000003","domain":"a.example","enabled":true}]}"#,
        "{\"allowlist\":[{\"id\":\"abcdefab-cdef-abcd-efab-000000000003\",\"domain\":\"a.example\u{200b}\",\"enabled\":true}]}",
        r#"{"allowlist":[{"id":"abcdefab-cdef-abcd-efab-000000000003","domain":"a.example","enabled":"true"}]}"#,
        r#"{"allowlist":[{"id":"abcdefab-cdef-abcd-efab-000000000003","domain":1,"enabled":true}]}"#,
    ] {
        assert_eq!(allowlist(&object(bad)), Allowlist::Invalid, "{bad}");
    }
}

/// A fresh directory under the system temp dir, removed on drop.
struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "macdns-normalization-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn state(&self) -> std::path::PathBuf {
        self.0.join("state.json")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn store(meta: serde_json::Value, doc1: Option<&str>) -> serde_json::Value {
    use crate::abi::{self, AbiPart};
    let meta = meta.to_string();
    let answer = abi::store_json(
        AbiPart::Bytes(meta.as_bytes()),
        doc1.map_or(AbiPart::Absent, |doc| AbiPart::Bytes(doc.as_bytes())),
        AbiPart::Absent,
    )
    .expect("no internal fault");
    let envelope: serde_json::Value = serde_json::from_str(&answer).expect("envelope is JSON");
    assert_eq!(envelope["ok"], serde_json::json!(true), "{envelope}");
    envelope["data"].clone()
}

#[test]
fn persisted_history_numbers_are_judged_by_their_exact_value() {
    for text in [
        r#"{"queryHistoryRetentionDays":30.0}"#,
        r#"{"queryHistoryRetentionDays":3e1}"#,
        r#"{"queryHistoryRetentionDays":300E-1}"#,
    ] {
        assert_eq!(
            history_settings(&object(text)).map(|settings| settings.retention_days),
            Ok(30),
            "{text}"
        );
    }
    assert_eq!(
        history_settings(&object(r#"{"queryHistoryRetentionDays":30.5}"#)),
        Err(HistoryError::WrongType {
            key: HISTORY_RETENTION_DAYS_KEY
        })
    );
}

#[test]
fn admitted_history_numbers_reject_a_fraction_or_an_exponent() {
    for text in [
        r#"{"queryHistoryRetentionDays":30.0}"#,
        r#"{"queryHistoryRetentionDays":3e1}"#,
        r#"{"queryHistoryRetentionDays":30E0}"#,
    ] {
        assert_eq!(
            admitted_history_settings(&object(text)),
            Err(HistoryError::WrongType {
                key: HISTORY_RETENTION_DAYS_KEY
            }),
            "{text}"
        );
        let answer = store(
            serde_json::json!({"op": "validate_history_settings"}),
            Some(text),
        );
        assert_eq!(
            answer["error"],
            serde_json::json!("queryHistoryRetentionDays has the wrong type"),
            "{text}"
        );
    }
}

/// `30.0` on disk is the supported value 30 (the Agent reads it at launch as
/// 30), so a save that changes only another key must not be refused for it.
#[test]
fn a_persisted_history_number_written_as_a_fraction_does_not_block_other_saves() {
    let dir = TempDir::new("history-fraction");
    let persisted = r#"{"schemaVersion":1,"configRevision":0,"isEnabled":true,"queryHistoryRetentionDays":30.0}"#;
    let path = dir.state();
    let path = path.to_str().unwrap();

    std::fs::write(dir.state(), persisted).unwrap();
    let agent = store(
        serde_json::json!({
            "op": "prepare_full_config_save",
            "state_path": path,
        }),
        Some(r#"{"configRevision":0,"isEnabled":false}"#),
    );
    assert_eq!(agent["status"], serde_json::json!("accepted"), "{agent}");
    let discarded = store(
        serde_json::json!({
            "op": "discard_full_config_tx",
            "tx_id": agent["tx_id"].as_str().unwrap(),
        }),
        None,
    );
    assert_eq!(discarded["status"], serde_json::json!("discarded"));

    let fallback = store(
        serde_json::json!({
            "op": "cas_save_app_fallback",
            "state_path": path,
            "expected_revision": 0,
            "timestamp": 800000000.25,
            "preserve_persisted_blocklist_last_updated": true,
        }),
        Some(r#"{"isEnabled":false}"#),
    );
    assert_eq!(
        fallback,
        serde_json::json!({"status": "written", "revision": 1})
    );
    // The value the save did not touch keeps its lexeme.
    let written = object(&std::fs::read_to_string(dir.state()).unwrap());
    assert!(matches!(
        written.get(HISTORY_RETENTION_DAYS_KEY),
        Some(RawJsonValue::Number(number)) if number.as_str() == "30.0"
    ));
    assert_eq!(member(&written, "isEnabled"), "false");
}

#[test]
fn parse_history_settings_falls_back_on_missing_or_mistyped_and_keeps_stored_ints() {
    assert_eq!(
        parse_history_settings(&object("{}")),
        HistorySettings {
            enabled: policy::HISTORY_DEFAULT_ENABLED,
            retention_days: i64::from(policy::HISTORY_DEFAULT_RETENTION_DAYS),
            popular_count: i64::from(policy::HISTORY_DEFAULT_POPULAR_COUNT),
            popular_days: i64::from(policy::HISTORY_DEFAULT_POPULAR_DAYS),
        }
    );

    // Booleans are not ints and ints are not booleans; fractional floats fall back.
    assert_eq!(
        parse_history_settings(&object(
            r#"{"queryHistoryEnabled":0,"queryHistoryRetentionDays":true,"popularPrefetchCount":"100","popularPrefetchDays":7.5}"#
        )),
        HistorySettings {
            enabled: true,
            retention_days: 30,
            popular_count: 0,
            popular_days: 7,
        }
    );

    // Valid stored integers (including non-choice integers and exact .0) are returned as-is.
    assert_eq!(
        parse_history_settings(&object(
            r#"{"queryHistoryEnabled":false,"queryHistoryRetentionDays":45,"popularPrefetchCount":250.0,"popularPrefetchDays":-1}"#
        )),
        HistorySettings {
            enabled: false,
            retention_days: 45,
            popular_count: 250,
            popular_days: -1,
        }
    );
}

#[test]
fn set_history_retention_clamps_popular_days_when_needed() {
    let base = HistorySettings {
        enabled: true,
        retention_days: 30,
        popular_count: 500,
        popular_days: 30,
    };
    assert_eq!(
        set_history_retention(base, 14),
        HistoryRetentionUpdate {
            settings: HistorySettings {
                enabled: true,
                retention_days: 14,
                popular_count: 500,
                popular_days: 14,
            },
            popular_day_choices: vec![1, 7, 14],
        }
    );

    // Lower popular_days stays untouched.
    let smaller = HistorySettings {
        enabled: false,
        retention_days: 30,
        popular_count: 100,
        popular_days: 7,
    };
    assert_eq!(
        set_history_retention(smaller, 14),
        HistoryRetentionUpdate {
            settings: HistorySettings {
                enabled: false,
                retention_days: 14,
                popular_count: 100,
                popular_days: 7,
            },
            popular_day_choices: vec![1, 7, 14],
        }
    );

    // No choice <= 0 keeps popular_days unchanged.
    assert_eq!(
        set_history_retention(smaller, 0),
        HistoryRetentionUpdate {
            settings: HistorySettings {
                enabled: false,
                retention_days: 0,
                popular_count: 100,
                popular_days: 7,
            },
            popular_day_choices: vec![],
        }
    );
}

#[test]
fn allowlist_domain_status_matches_lmdb_canonicalization_and_parent_rules() {
    let entries = vec![
        ("bad_entry".to_owned(), true),
        ("straße.example".to_owned(), false),
        ("EXAMPLE.COM.".to_owned(), true),
        ("*.wild.example".to_owned(), true),
        ("MÜNCHEN.DE".to_owned(), true),
        ("test".to_owned(), true),
        ("disabled.example".to_owned(), false),
        ("disabled.example".to_owned(), true),
    ];

    // Invalid query domains always return invalid/uncovered/None.
    for invalid in [
        "",
        "com",
        " example.com ",
        "bad_domain.com",
        "example.com..",
    ] {
        assert_eq!(
            allowlist_domain_status(invalid, &entries),
            AllowlistDomainStatus {
                valid: false,
                is_covered: false,
                matching_entry_index: None,
            },
            "{invalid:?}"
        );
    }

    // Exact match (case-insensitive, trailing dot) and parent coverage.
    assert_eq!(
        allowlist_domain_status("example.com", &entries),
        AllowlistDomainStatus {
            valid: true,
            is_covered: true,
            matching_entry_index: Some(2),
        }
    );
    assert_eq!(
        allowlist_domain_status("sub.example.com", &entries),
        AllowlistDomainStatus {
            valid: true,
            is_covered: true,
            matching_entry_index: None,
        }
    );
    assert_eq!(
        allowlist_domain_status("notexample.com", &entries),
        AllowlistDomainStatus {
            valid: true,
            is_covered: false,
            matching_entry_index: None,
        }
    );

    // Wildcard entry canonicalizes to its base domain (same as LMDB DomainName::normalize).
    assert_eq!(
        allowlist_domain_status("wild.example", &entries),
        AllowlistDomainStatus {
            valid: true,
            is_covered: true,
            matching_entry_index: Some(3),
        }
    );
    assert_eq!(
        allowlist_domain_status("a.wild.example", &entries),
        AllowlistDomainStatus {
            valid: true,
            is_covered: true,
            matching_entry_index: None,
        }
    );

    // UTS-46 strict keeps sharp-s distinct from ss and matches punycode/IDN.
    assert_eq!(
        allowlist_domain_status("strasse.example", &entries),
        AllowlistDomainStatus {
            valid: true,
            is_covered: false,
            matching_entry_index: None,
        }
    );
    assert_eq!(
        allowlist_domain_status("straße.example", &entries),
        AllowlistDomainStatus {
            valid: true,
            is_covered: false,
            matching_entry_index: Some(1),
        }
    );
    assert_eq!(
        allowlist_domain_status("www.xn--mnchen-3ya.de", &entries),
        AllowlistDomainStatus {
            valid: true,
            is_covered: true,
            matching_entry_index: None,
        }
    );

    // Bare single-label entry covers exact match only, never subdomains.
    assert_eq!(
        allowlist_domain_status("test", &entries),
        AllowlistDomainStatus {
            valid: true,
            is_covered: true,
            matching_entry_index: Some(5),
        }
    );
    assert_eq!(
        allowlist_domain_status("foo.test", &entries),
        AllowlistDomainStatus {
            valid: true,
            is_covered: false,
            matching_entry_index: None,
        }
    );

    // First matching entry index is returned even when disabled, while enabled duplicate still covers.
    assert_eq!(
        allowlist_domain_status("disabled.example", &entries),
        AllowlistDomainStatus {
            valid: true,
            is_covered: true,
            matching_entry_index: Some(6),
        }
    );
}
