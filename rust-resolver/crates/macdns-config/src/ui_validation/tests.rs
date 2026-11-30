// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

use super::*;
use crate::domain_name::{canonicalize, NameRole, RESERVED_TLDS};

#[test]
fn public_tlds_are_sorted_unique_lowercase_ascii() {
    assert!(PUBLIC_TLDS.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(PUBLIC_TLDS.iter().all(|tld| tld
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')));
}

/// A reserved TLD claims every name under it and may be a single-label
/// wildcard or forward zone, so it must never be a delegated public TLD.
#[test]
fn reserved_tlds_are_not_delegated_public_tlds() {
    for tld in RESERVED_TLDS {
        assert!(PUBLIC_TLDS.binary_search(&tld).is_err(), "{tld}");
        assert_eq!(public_tld_warning(tld), None, "{tld}");
    }
}

/// The App must never accept a name the resolver refuses, or the whole policy
/// snapshot fails to load on the next start.
#[test]
fn accepted_names_canonicalize_like_the_resolver() {
    let names = [
        ("server", true),
        ("corp.example", false),
        ("CORP.Example.", false),
        ("münchen.de", false),
        ("Ａ.example", false),
        ("K.example", true),
        ("é.xn--4db", true),
        ("☃.test", false),
        ("*.test", false),
        ("*.München.de", true),
        ("ＴＥＳＴ", false),
    ];
    for (name, single_label) in names {
        assert_eq!(validate_domain(name, single_label), Ok(()), "{name}");
        let role = if name.starts_with("*.") || single_label {
            NameRole::OverrideOwner
        } else {
            NameRole::ForwardZone
        };
        assert_eq!(
            canonical_host(name),
            canonicalize(name, role).ok(),
            "{name}"
        );
    }
}

#[test]
fn whitespace_the_resolver_would_trim_is_refused() {
    for name in [
        "\u{3000}corp.example",
        "corp.example\u{3000}",
        " corp.example",
        "host.example\u{200B}",
        "\u{200B}host.example",
        "*.host.example\u{200B}",
        "host.example.\u{200B}",
        "server\u{200B}",
    ] {
        assert_eq!(
            validate_domain(name, true),
            Err(INVALID_CHARACTERS.to_string()),
            "{name:?}"
        );
    }
}

#[test]
fn a_full_stop_mapped_onto_a_dot_is_refused() {
    for name in ["a\u{FF0E}b.test", "a\u{FF61}b.test", "example\u{3002}com"] {
        assert!(validate_domain(name, true).is_err(), "{name}");
    }
}

#[test]
fn long_idn_label_is_refused_on_encoded_octets() {
    let label: String = (0..30u32)
        .filter_map(|i| char::from_u32(0x4E00 + i * 0x40))
        .collect();
    assert_eq!(
        validate_domain(&format!("{label}.de"), false),
        Err(LABEL_TOO_LONG.to_string())
    );
    let short: String = (0..20u32)
        .filter_map(|i| char::from_u32(0x4E00 + i * 0x40))
        .collect();
    assert_eq!(validate_domain(&format!("{short}.de"), false), Ok(()));
}

#[test]
fn first_fault_in_label_order_is_reported() {
    assert_eq!(
        validate_domain("-a..b.com", false),
        Err(EDGE_HYPHEN.to_string())
    );
    assert_eq!(
        validate_domain("a_b.-c.com", false),
        Err(INVALID_CHARACTERS.to_string())
    );
    assert_eq!(
        validate_domain("123", false),
        Err(format!(
            "Single-label domains only allowed for: {}",
            RESERVED_TLDS.join(", ")
        ))
    );
    assert_eq!(validate_domain("123", true), Err(NUMERIC_TLD.to_string()));
}

#[test]
fn comparable_domain_collides_idn_and_punycode() {
    assert_eq!(comparable_domain("münchen.de"), "xn--mnchen-3ya.de");
    assert_eq!(
        comparable_domain("MÜNCHEN.DE"),
        comparable_domain("xn--mnchen-3ya.de")
    );
    assert_eq!(
        comparable_domain("Ａ.example"),
        comparable_domain("a.example")
    );
    assert_eq!(comparable_domain("\u{301}a.test"), "\u{301}a.test");
}

#[test]
fn forward_target_messages() {
    assert_eq!(validate_forward_target("127.0.0.1"), Ok(()));
    assert_eq!(validate_forward_target("::1"), Ok(()));
    assert_eq!(
        validate_forward_target("0.0.0.0"),
        Err("Forward target cannot be a unspecified address".to_string())
    );
    assert_eq!(
        validate_forward_target("fe80::1%en0"),
        Err("Invalid IP address".to_string())
    );
    assert_eq!(
        validate_forward_target("120.0.2"),
        Err("IPv4 must have 4 octets (e.g., 192.168.1.1)".to_string())
    );
}

/// UTS-46 deletes U+200B, so inside a name it follows the resolver. Only at
/// the ends of the whole name does the save gate refuse it.
#[test]
fn zero_width_space_inside_a_name_is_accepted() {
    for name in [
        "corp\u{200B}.example",
        "host.example\u{200B}.",
        "*.\u{200B}host.example",
    ] {
        assert_eq!(validate_domain(name, true), Ok(()), "{name:?}");
    }
    assert_eq!(
        canonical_host("corp\u{200B}.example").as_deref(),
        Some("corp.example")
    );
}

#[test]
fn surrounding_zero_width_space_keeps_the_first_fault_in_label_order() {
    assert_eq!(
        validate_domain("-a.b.example\u{200B}", true),
        Err(EDGE_HYPHEN.to_string())
    );
    assert_eq!(
        validate_domain("\u{200B}a.-b.example", true),
        Err(INVALID_CHARACTERS.to_string())
    );
    assert_eq!(
        validate_domain("\u{200B}server", false),
        Err(format!(
            "Single-label domains only allowed for: {}",
            RESERVED_TLDS.join(", ")
        ))
    );
}

/// Settings must never accept a value the save gate then refuses: for every
/// Darwin whitespace member before or after a domain, an address and each
/// override value, an accepted UI verdict implies an accepted save. Where the
/// UI checks the same rule it must agree both ways. MX and TXT stay stricter
/// in the UI: it refuses padding around an MX value and TXT line breaks that
/// the save gate would keep.
mod save_gate_agreement {
    use crate::abi::{validate_json, AbiPart};
    use crate::whitespace::FOUNDATION_WHITESPACE;
    use serde_json::{json, Value};

    fn call(meta: &Value, doc1: Option<&Value>) -> Value {
        let meta = meta.to_string();
        let doc1 = doc1.map(Value::to_string);
        let doc1 = doc1
            .as_deref()
            .map_or(AbiPart::Absent, |text| AbiPart::Bytes(text.as_bytes()));
        let text = validate_json(AbiPart::Bytes(meta.as_bytes()), doc1, AbiPart::Absent)
            .expect("no internal fault");
        let envelope: Value = serde_json::from_str(&text).expect("envelope is JSON");
        assert_eq!(envelope["ok"], json!(true), "{envelope}");
        envelope["data"].clone()
    }

    fn ui_accepts(meta: &Value) -> bool {
        call(meta, None)["error"].is_null()
    }

    /// `policy_validate_semantic` runs `policy_structural` and then the
    /// semantic rules, the order every writer applies.
    fn save_accepts(overrides: &[Value], zones: &[Value]) -> bool {
        let document = json!({ "dnsOverrides": overrides, "customZones": zones });
        call(
            &json!({ "op": "policy_validate_semantic" }),
            Some(&document),
        )["stage"]
            .is_null()
    }

    fn override_entry(domain: &str, qtype: &str, value: &str) -> Value {
        json!({
            "id": "00000000-0000-0000-0000-00000000000A",
            "domain": domain,
            "qtype": qtype,
            "value": value,
            "enabled": true,
        })
    }

    fn zone_entry(domain: &str, forward_ip: &str) -> Value {
        json!({
            "id": "00000000-0000-0000-0000-00000000000B",
            "domain": domain,
            "forwardIP": forward_ip,
            "enabled": true,
        })
    }

    fn surrounded(base: &str) -> impl Iterator<Item = String> + '_ {
        FOUNDATION_WHITESPACE
            .iter()
            .flat_map(move |ws| [format!("{ws}{base}"), format!("{base}{ws}")])
    }

    #[derive(Default)]
    struct Sweep {
        ui_only: Vec<String>,
        save_only: Vec<String>,
    }

    impl Sweep {
        fn check(&mut self, case: String, ui: bool, save: bool, must_agree: bool) {
            if ui && !save {
                self.ui_only.push(case);
            } else if must_agree && save && !ui {
                self.save_only.push(case);
            }
        }
    }

    #[test]
    fn ui_never_accepts_surrounding_whitespace_the_save_gate_refuses() {
        let mut sweep = Sweep::default();
        for base in ["host.example", "*.host.example", "server", "test"] {
            for owner in surrounded(base) {
                let ui = ui_accepts(&json!({
                    "op": "ui_validate_domain",
                    "domain": owner,
                    "allows_single_label_host": true,
                }));
                let save = save_accepts(&[override_entry(&owner, "A", "192.0.2.1")], &[]);
                sweep.check(format!("override owner {owner:?}"), ui, save, true);

                let ui = ui_accepts(&json!({
                    "op": "ui_validate_domain",
                    "domain": owner,
                    "allows_single_label_host": false,
                }));
                let save = save_accepts(&[], &[zone_entry(&owner, "192.0.2.1")]);
                sweep.check(format!("forward zone {owner:?}"), ui, save, true);
            }
        }
        for base in ["192.0.2.1", "2001:db8::1"] {
            for target in surrounded(base) {
                let ui = ui_accepts(&json!({
                    "op": "ui_validate_ip",
                    "value": target,
                    "family": "forward_target",
                }));
                let save = save_accepts(&[], &[zone_entry("host.example", &target)]);
                sweep.check(format!("forward target {target:?}"), ui, save, true);
            }
        }
        for (qtype, base, must_agree) in [
            ("A", "192.0.2.1", true),
            ("AAAA", "2001:db8::1", true),
            ("CNAME", "target.example", true),
            ("NS", "ns.example", true),
            ("PTR", "host.example", true),
            ("MX", "10 mail.example", false),
            ("MX", "mail.example", false),
            ("TXT", "hello", false),
        ] {
            for value in surrounded(base) {
                let ui = ui_accepts(&json!({
                    "op": "ui_validate_override_value",
                    "value": value,
                    "qtype": qtype,
                }));
                let save = save_accepts(&[override_entry("host.example", qtype, &value)], &[]);
                sweep.check(format!("{qtype} value {value:?}"), ui, save, must_agree);
            }
        }
        assert!(
            sweep.ui_only.is_empty(),
            "the UI accepts what the save gate refuses:\n{}",
            sweep.ui_only.join("\n")
        );
        assert!(
            sweep.save_only.is_empty(),
            "the UI refuses what the save gate accepts:\n{}",
            sweep.save_only.join("\n")
        );
    }
}
