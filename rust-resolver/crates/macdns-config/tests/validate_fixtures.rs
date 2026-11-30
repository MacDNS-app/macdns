// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Gate 2B for the name and address ops: every vector of
//! `Tests/Fixtures/config-abi/validate-<op>.json` must produce its `approved`
//! column, or its `baseline` column when it has none. The fields compared are
//! the `data` object the op returns. The ABI envelope around it is pinned by
//! the protocol fixtures.

use macdns_config::address::{
    ipv4_addresses_from_dhcp_option6, is_ip_address, is_usable_forward_target, server_addresses,
    unusable_forward_target_kind,
};
use macdns_config::domain_name::{canonicalize, claims_subnames, validate_rdata_target, NameRole};
use serde_json::{json, Value};

const FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../Tests/Fixtures/config-abi"
);

fn vectors(op: &str) -> Vec<Value> {
    let path = format!("{FIXTURES}/validate-{op}.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let fixture: Value = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{path}: {e}"));
    assert_eq!(fixture["op"], op, "{path}");
    let vectors = fixture["vectors"].as_array().expect("vectors").clone();
    assert!(!vectors.is_empty(), "{path} has no vectors");
    vectors
}

fn expected(vector: &Value) -> &Value {
    vector.get("approved").unwrap_or(&vector["baseline"])
}

fn check(op: &str, run: impl Fn(&Value) -> Value) {
    let mut failures = Vec::new();
    let vectors = vectors(op);
    for vector in &vectors {
        let meta = &vector["meta"];
        assert_eq!(meta["op"], op, "{}", vector["name"]);
        let actual = run(meta);
        if &actual != expected(vector) {
            failures.push(format!(
                "{op}/{}: got {actual}, expected {}",
                vector["name"].as_str().unwrap_or("?"),
                expected(vector)
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} vectors differ:\n{}",
        failures.len(),
        vectors.len(),
        failures.join("\n")
    );
}

fn string<'a>(meta: &'a Value, key: &str) -> &'a str {
    meta[key]
        .as_str()
        .unwrap_or_else(|| panic!("meta.{key} must be a string in {meta}"))
}

/// Standard base64 with padding, the encoding the fixtures use for DHCP
/// option 6 payloads.
fn base64(text: &str) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    assert!(
        text.len().is_multiple_of(4),
        "base64 {text:?} is not padded"
    );
    let mut bits = 0u32;
    let mut count = 0;
    let mut out = Vec::new();
    for byte in text.trim_end_matches('=').bytes() {
        let value = ALPHABET
            .iter()
            .position(|&c| c == byte)
            .unwrap_or_else(|| panic!("base64 {text:?}"));
        bits = (bits << 6) | value as u32;
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
        }
    }
    out
}

#[test]
fn domain_canonicalize() {
    check("domain_canonicalize", |meta| {
        let name = string(meta, "name");
        let role = NameRole::from_wire(string(meta, "role")).expect("role");
        if role == NameRole::RdataTarget {
            let error = validate_rdata_target(name).err().map(|e| e.app_reason());
            return json!({"canonical": null, "error": error});
        }
        match canonicalize(name, role) {
            Ok(canonical) => json!({"canonical": canonical, "error": null}),
            Err(error) => json!({"canonical": null, "error": error.app_reason()}),
        }
    });
}

#[test]
fn domain_claims_subnames() {
    check(
        "domain_claims_subnames",
        |meta| json!({"claims_subnames": claims_subnames(string(meta, "apex"))}),
    );
}

#[test]
fn address_inspect() {
    check("address_inspect", |meta| {
        let value = string(meta, "value");
        json!({
            "is_ip_address": is_ip_address(value),
            "unusable_kind": unusable_forward_target_kind(value).map(|kind| kind.as_str()),
            "usable_forward_target": is_usable_forward_target(value),
        })
    });
}

#[test]
fn address_parse_dhcp_option6() {
    check("address_parse_dhcp_option6", |meta| {
        let option6 = base64(string(meta, "option6_b64"));
        json!({"servers": ipv4_addresses_from_dhcp_option6(&option6)})
    });
}

#[test]
fn address_merge_servers() {
    check("address_merge_servers", |meta| {
        let global: Option<Vec<String>> = match &meta["global_servers"] {
            Value::Null => None,
            servers => {
                Some(serde_json::from_value(servers.clone()).expect("global_servers is [string]"))
            }
        };
        let option6 = match &meta["option6_b64"] {
            Value::Null => None,
            text => Some(base64(text.as_str().expect("option6_b64 is a string"))),
        };
        json!({"servers": server_addresses(global.as_deref(), option6.as_deref())})
    });
}

/// The `approved` rule of `Tests/Fixtures/config-abi/README.md`: a vector
/// carries `approved` only where the unified result differs from `baseline`,
/// and its note names the decision class that approved the change.
#[test]
fn approved_columns_differ_and_name_their_decision() {
    const CLASSES: [&str; 5] = [
        "Decision 5(a):",
        "Strict addresses:",
        "Owners follow the resolver:",
        "RDATA targets follow the resolver:",
        "Decision 6:",
    ];
    let mut approved = 0;
    for entry in std::fs::read_dir(FIXTURES).expect("fixture directory") {
        let file = entry.unwrap().file_name().into_string().unwrap();
        let Some(op) = file
            .strip_prefix("validate-")
            .and_then(|rest| rest.strip_suffix(".json"))
        else {
            continue;
        };
        if op.starts_with("protocol-") {
            continue;
        }
        for vector in vectors(op) {
            let Some(column) = vector.get("approved") else {
                continue;
            };
            approved += 1;
            let name = vector["name"].as_str().unwrap_or("?");
            let note = vector["note"].as_str().unwrap_or("");
            assert!(
                CLASSES.iter().any(|class| note.starts_with(class)),
                "{op}/{name}: the note must start with a decision class"
            );
            let numbers_differ = vector.get("number_checks").is_some();
            assert!(
                column != &vector["baseline"] || numbers_differ,
                "{op}/{name}: approved equals baseline"
            );
        }
    }
    assert!(approved > 0, "no approved vectors found");
}
