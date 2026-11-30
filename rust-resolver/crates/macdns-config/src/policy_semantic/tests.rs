// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

use super::*;

fn rejection(overrides: &[(&str, &str, &str)], zones: &[(&str, &str)]) -> Option<String> {
    let snapshot = RuntimeSnapshot {
        overrides: overrides
            .iter()
            .map(|(domain, qtype, value)| RuntimeOverride {
                domain: (*domain).into(),
                qtype: (*qtype).into(),
                value: (*value).into(),
            })
            .collect(),
        forward_zones: zones
            .iter()
            .map(|(domain, forward_ip)| RuntimeZone {
                domain: (*domain).into(),
                forward_ip: (*forward_ip).into(),
            })
            .collect(),
    };
    snapshot
        .first_rejection()
        .map(|rejection| rejection.to_string())
}

fn one(qtype: &str, value: &str) -> Option<String> {
    rejection(&[("host.example", qtype, value)], &[])
}

#[test]
fn every_nameable_type_without_a_rule_is_accepted_by_name_only() {
    assert_eq!(NAMEABLE_RECORD_TYPES.len(), 36);
    let with_rules = ["A", "AAAA", "CNAME", "PTR", "NS", "MX", "TXT", "SRV"];
    for qtype in NAMEABLE_RECORD_TYPES {
        if with_rules.contains(&qtype) {
            continue;
        }
        assert_eq!(one(qtype, "not parsed offline"), None, "{qtype}");
    }
    assert_eq!(one("CAA", "garbage"), None, "CAA is parsed only at apply");
    assert_eq!(
        one("BOGUS", "x").as_deref(),
        Some("override host.example BOGUS: unsupported qtype BOGUS")
    );
    assert_eq!(
        one("caa", "0 issue ca.example").as_deref(),
        Some("override host.example caa: unsupported qtype caa"),
        "type names are case-sensitive"
    );
}

#[test]
fn srv_is_rejected_although_hickory_can_name_it() {
    assert!(NAMEABLE_RECORD_TYPES.contains(&"SRV"));
    assert_eq!(
        one("SRV", "10 5 5060 sip.example").as_deref(),
        Some("override host.example SRV: SRV overrides are not supported")
    );
}

#[test]
fn addresses_are_strict() {
    assert_eq!(one("A", "192.0.2.1"), None);
    assert_eq!(one("AAAA", "2001:db8::1"), None);
    for value in [
        "01.2.3.4",
        "120.0.2",
        "2001:db8::1",
        " 192.0.2.1",
        "192.0.2.1\0",
    ] {
        assert_eq!(
            one("A", value),
            Some(format!(
                "override host.example A: invalid A value {value}: not an IPv4 address"
            ))
        );
    }
    for value in ["fe80::1%en0", "::ffff:01.2.3.4", "192.0.2.1"] {
        assert_eq!(
            one("AAAA", value),
            Some(format!(
                "override host.example AAAA: invalid AAAA value {value}: not an IPv6 address"
            ))
        );
    }
}

#[test]
fn targets_go_through_the_rdata_gate_with_escapes() {
    for qtype in ["CNAME", "PTR", "NS"] {
        assert_eq!(one(qtype, "target.example."), None, "{qtype}");
        assert_eq!(one(qtype, "a\\.b.example"), None, "{qtype} escaped dot");
        assert_eq!(one(qtype, "\\065.example"), None, "{qtype} escaped decimal");
        assert_eq!(
            one(qtype, ""),
            Some(format!(
                "override host.example {qtype}: {qtype} target is empty"
            ))
        );
        assert_eq!(
            one(qtype, "-x.example"),
            Some(format!(
                "override host.example {qtype}: {qtype} target label -x has characters the resolver cannot parse"
            ))
        );
    }
}

#[test]
fn mx_takes_one_or_two_whitespace_separated_tokens() {
    assert_eq!(DEFAULT_MX_PREFERENCE, 10);
    for value in [
        "mail.example",
        "10 mail.example",
        "10\tmail.example",
        "10   mail.example",
    ] {
        assert_eq!(one("MX", value), None, "{value:?}");
    }
    assert_eq!(
        one("MX", "70000 mail.example").as_deref(),
        Some("override host.example MX: invalid MX preference 70000")
    );
    for value in ["", "a b c"] {
        assert_eq!(
            one("MX", value).as_deref(),
            Some("override host.example MX: MX: [priority] hostname")
        );
    }
    assert_eq!(
        one("MX", "10 -bad.example").as_deref(),
        Some("override host.example MX: MX target label -bad has characters the resolver cannot parse")
    );
}

/// Preferences Swift's `UInt16(_:)` and `Int(_:)` in `0...65535` both read,
/// with the number they read. Earlier builds saved MX overrides through those
/// checks, so every one of these is in some `state.json` already.
pub(crate) const SWIFT_MX_PREFERENCES: [(&str, u16); 9] = [
    ("0", 0),
    ("+0", 0),
    ("-0", 0),
    ("-00", 0),
    ("00010", 10),
    ("+65535", 65535),
    ("065535", 65535),
    ("000000000000000000000000000065535", 65535),
    ("65535", 65535),
];

/// Tokens both Swift checks refuse.
pub(crate) const SWIFT_MX_NON_PREFERENCES: [&str; 15] = [
    "65536",
    "-1",
    "-65535",
    "+-0",
    "-+0",
    "--0",
    "+",
    "-",
    "1_0",
    "0x10",
    "\u{0661}\u{0660}",
    "\u{FF11}\u{FF10}",
    "10.0",
    "1e1",
    "99999999999999999999",
];

#[test]
fn mx_preference_reads_what_swift_integer_parsing_read() {
    for (preference, number) in SWIFT_MX_PREFERENCES {
        assert_eq!(
            parse_mx_preference(preference),
            Some(number),
            "{preference:?}"
        );
        assert_eq!(
            one("MX", &format!("{preference} mail.example")),
            None,
            "{preference:?}"
        );
    }
    for preference in SWIFT_MX_NON_PREFERENCES {
        assert_eq!(parse_mx_preference(preference), None, "{preference:?}");
        assert_eq!(
            one("MX", &format!("{preference} mail.example")),
            Some(format!(
                "override host.example MX: invalid MX preference {preference}"
            )),
            "{preference:?}"
        );
    }
}

/// Swift split the value on `Character.isWhitespace`, the same set as
/// `char::is_whitespace`: U+3000 separates, U+200B does not.
#[test]
fn mx_preference_follows_the_whitespace_split() {
    for value in [
        "-0\tmail.example",
        "  -0 mail.example",
        "-0   mail.example",
        "-0\u{00A0}mail.example",
        "-0\u{3000}mail.example",
    ] {
        assert_eq!(one("MX", value), None, "{value:?}");
    }
    assert_eq!(
        one("MX", "-0\u{200B}mail.example").as_deref(),
        Some("override host.example MX: MX target label -0\u{200B}mail has characters the resolver cannot parse")
    );
    assert_eq!(
        one("MX", "-0 mail.example x").as_deref(),
        Some("override host.example MX: MX: [priority] hostname")
    );
}

#[test]
fn txt_counts_utf8_bytes() {
    assert_eq!(one("TXT", &"x".repeat(255)), None);
    assert_eq!(one("TXT", ""), None);
    for value in ["x".repeat(256), "é".repeat(128)] {
        assert_eq!(
            one("TXT", &value).as_deref(),
            Some("override host.example TXT: TXT value exceeds 255 UTF-8 bytes")
        );
    }
}

#[test]
fn cname_conflicts_name_the_later_record_in_both_orders() {
    assert_eq!(
        rejection(
            &[("host.example", "A", "192.0.2.1"), ("HOST.example.", "CNAME", "t.example")],
            &[]
        )
        .as_deref(),
        Some("override HOST.example. CNAME: CNAME cannot coexist with other records at HOST.example.")
    );
    assert_eq!(
        rejection(
            &[
                ("host.example", "CNAME", "t.example"),
                ("host.example", "A", "192.0.2.1")
            ],
            &[]
        )
        .as_deref(),
        Some("override host.example A: CNAME cannot coexist with other records at host.example")
    );
    assert_eq!(
        rejection(
            &[
                ("host.example", "CNAME", "t.example"),
                ("host.example", "CNAME", "u.example")
            ],
            &[]
        )
        .as_deref(),
        Some("override host.example CNAME: duplicate entry")
    );
}

/// A rejected record is not recorded, so it cannot turn a later valid record
/// into a duplicate. Only the first rejection is reported anyway, which is
/// why this is checked on the admission directly.
#[test]
fn a_rejected_record_is_not_recorded() {
    let mut admission = PolicyAdmission::default();
    assert!(admission
        .accept_override("host.example", "A", "bad")
        .is_err());
    assert_eq!(
        admission.accept_override("host.example", "A", "192.0.2.1"),
        Ok("host.example".to_string())
    );
    assert!(admission.accept_zone("corp.example", "0.0.0.0").is_err());
    assert_eq!(
        admission.accept_zone("Corp.Example.", "10.0.0.53"),
        Ok("corp.example".to_string())
    );
}

#[test]
fn overrides_are_checked_before_zones_and_the_first_error_wins() {
    assert_eq!(
        rejection(
            &[
                ("ok.example", "A", "192.0.2.1"),
                ("first.example", "A", "bad"),
                ("second.example", "A", "bad")
            ],
            &[("dev", "10.0.0.53")]
        )
        .as_deref(),
        Some("override first.example A: invalid A value bad: not an IPv4 address")
    );
}

#[test]
fn zones_check_apex_duplicate_then_target() {
    assert_eq!(rejection(&[], &[("corp.example", "10.0.0.53")]), None);
    assert_eq!(
        rejection(
            &[],
            &[("corp.example", "10.0.0.53"), ("corp.example", "0.0.0.0")]
        )
        .as_deref(),
        Some("forward zone corp.example: duplicate entry")
    );
    for (target, kind) in [
        ("0.0.0.0", "unspecified"),
        ("255.255.255.255", "broadcast"),
        ("224.0.0.251", "multicast"),
        ("::", "unspecified"),
        ("ff02::fb", "multicast"),
    ] {
        assert_eq!(
            rejection(&[], &[("corp.example", target)]),
            Some(format!(
                "forward zone corp.example: forward target {target} is a {kind} address"
            ))
        );
    }
    for target in ["nope", "fe80::1%en0", "01.2.3.4"] {
        assert_eq!(
            rejection(&[], &[("corp.example", target)]),
            Some(format!(
                "forward zone corp.example: invalid forward target {target}"
            ))
        );
    }
    assert_eq!(
        rejection(&[], &[("dev", "10.0.0.53")]).as_deref(),
        Some("forward zone dev: single-label domain dev is only allowed for a reserved TLD")
    );
    assert_eq!(
        rejection(&[], &[("*.corp.example", "10.0.0.53")]).as_deref(),
        Some("forward zone *.corp.example: wildcard is not allowed")
    );
}

#[test]
fn an_override_and_a_zone_may_share_a_name() {
    assert_eq!(
        rejection(
            &[("corp.example", "A", "192.0.2.1")],
            &[("corp.example", "10.0.0.53")]
        ),
        None
    );
}

#[test]
fn conversion_keeps_enabled_entries_in_order_with_names_as_written() {
    let snapshot = RuntimeSnapshot::from_entries(
        &[
            OverrideInput {
                domain: "München.de",
                qtype: "TXT",
                value: "  spaced  ",
                enabled: true,
            },
            OverrideInput {
                domain: "off.example",
                qtype: "A",
                value: "bad",
                enabled: false,
            },
            OverrideInput {
                domain: "host.example",
                qtype: "MX",
                value: "10 mail.example",
                enabled: true,
            },
        ],
        &[
            ZoneInput {
                domain: "Corp.Example.",
                forward_ip: "10.0.0.53",
                enabled: true,
            },
            ZoneInput {
                domain: "off.example",
                forward_ip: "nope",
                enabled: false,
            },
        ],
    );
    assert_eq!(
        serde_json::to_value(&snapshot).unwrap(),
        serde_json::json!({
            "overrides": [
                {"domain": "München.de", "qtype": "TXT", "value": "  spaced  "},
                {"domain": "host.example", "qtype": "MX", "value": "10 mail.example"},
            ],
            "forwardZones": [{"domain": "Corp.Example.", "forwardIP": "10.0.0.53"}],
        })
    );
    assert_eq!(
        snapshot.first_rejection(),
        None,
        "the disabled bad entries are dropped"
    );
}
