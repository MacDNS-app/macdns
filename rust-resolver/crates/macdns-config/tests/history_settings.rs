// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! The lookup-history keys a save sends, judged by the
//! `validate_history_settings` store op: every allowed combination is
//! accepted as sent, and a value outside its set or of the wrong type is
//! rejected with its frozen text, never adjusted. The defaults and one vector
//! per rejection kind are in
//! `Tests/Fixtures/config-abi/store-validate_history_settings.json`.

use macdns_config::abi::{self, AbiPart};
use serde_json::{json, Value};

const RETENTION_DAYS: [i64; 4] = [7, 14, 30, 90];
const POPULAR_COUNTS: [i64; 6] = [0, 100, 250, 500, 1000, 2000];
const POPULAR_DAYS: [i64; 4] = [1, 7, 14, 30];

/// The `data` of a `validate_history_settings` answer for `document`.
fn validate(document: &Value) -> Value {
    let meta = json!({"op": "validate_history_settings"}).to_string();
    let doc = document.to_string();
    let answer = abi::store_json(
        AbiPart::Bytes(meta.as_bytes()),
        AbiPart::Bytes(doc.as_bytes()),
        AbiPart::Absent,
    )
    .expect("no internal fault");
    let envelope: Value = serde_json::from_str(&answer).expect("envelope is JSON");
    assert_eq!(envelope["ok"], json!(true), "{document}: {envelope}");
    envelope["data"].clone()
}

fn rejection(document: &Value) -> Value {
    let data = validate(document);
    assert_eq!(data["settings"], Value::Null, "{document}: {data}");
    data["error"].clone()
}

#[test]
fn every_allowed_combination_is_accepted_as_sent() {
    for retention in RETENTION_DAYS {
        for count in POPULAR_COUNTS {
            for days in POPULAR_DAYS.into_iter().filter(|days| *days <= retention) {
                let document = json!({
                    "queryHistoryEnabled": false,
                    "queryHistoryRetentionDays": retention,
                    "popularPrefetchCount": count,
                    "popularPrefetchDays": days,
                });
                assert_eq!(
                    validate(&document),
                    json!({
                        "error": null,
                        "settings": {
                            "enabled": false,
                            "retention_days": retention,
                            "popular_count": count,
                            "popular_days": days,
                        },
                    }),
                    "{document}"
                );
            }
        }
    }
}

#[test]
fn a_value_outside_its_set_is_rejected() {
    for (document, text) in [
        (
            json!({"queryHistoryRetentionDays": 31}),
            "queryHistoryRetentionDays 31 is not one of 7, 14, 30, 90",
        ),
        (
            json!({"queryHistoryRetentionDays": 0}),
            "queryHistoryRetentionDays 0 is not one of 7, 14, 30, 90",
        ),
        (
            json!({"popularPrefetchCount": 300}),
            "popularPrefetchCount 300 is not one of 0, 100, 250, 500, 1000, 2000",
        ),
        (
            json!({"popularPrefetchCount": -100}),
            "popularPrefetchCount -100 is not one of 0, 100, 250, 500, 1000, 2000",
        ),
        (
            json!({"popularPrefetchDays": 3}),
            "popularPrefetchDays 3 is not one of 1, 7, 14, 30",
        ),
    ] {
        assert_eq!(rejection(&document), json!(text), "{document}");
    }
}

#[test]
fn a_value_of_the_wrong_type_is_rejected() {
    for (key, value) in [
        ("queryHistoryEnabled", json!(1)),
        ("queryHistoryEnabled", json!("true")),
        ("queryHistoryRetentionDays", json!(true)),
        ("queryHistoryRetentionDays", json!("30")),
        ("queryHistoryRetentionDays", json!(30.5)),
        ("popularPrefetchCount", Value::Null),
        ("popularPrefetchDays", json!([7])),
    ] {
        let document = json!({ key: value });
        assert_eq!(
            rejection(&document),
            json!(format!("{key} has the wrong type")),
            "{document}"
        );
    }
}

#[test]
fn the_first_wrong_key_in_key_order_is_reported() {
    let document = json!({
        "queryHistoryRetentionDays": "30",
        "queryHistoryEnabled": "yes",
    });
    assert_eq!(
        rejection(&document),
        json!("queryHistoryEnabled has the wrong type")
    );
}
