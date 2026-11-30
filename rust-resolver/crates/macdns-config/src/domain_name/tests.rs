// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

use super::*;

fn owner(input: &str) -> Result<String, DomainNameError> {
    canonicalize(input, NameRole::OverrideOwner)
}

fn zone(input: &str) -> Result<String, DomainNameError> {
    canonicalize(input, NameRole::ForwardZone)
}

fn target(input: &str) -> Result<String, DomainNameError> {
    canonicalize(input, NameRole::RdataTarget)
}

/// `count` copies of `ch` joined into labels of `width`, separated by dots.
fn labels(widths: &[usize]) -> String {
    widths
        .iter()
        .enumerate()
        .map(|(i, width)| {
            let ch = (b'a' + i as u8) as char;
            std::iter::repeat_n(ch, *width).collect::<String>()
        })
        .collect::<Vec<_>>()
        .join(".")
}

#[test]
fn roles_round_trip_their_wire_spelling() {
    for role in [
        NameRole::OverrideOwner,
        NameRole::ForwardZone,
        NameRole::RdataTarget,
    ] {
        assert_eq!(NameRole::from_wire(role.as_str()), Some(role));
    }
    assert_eq!(NameRole::OverrideOwner.as_str(), "override_owner");
    assert_eq!(NameRole::ForwardZone.as_str(), "forward_zone");
    assert_eq!(NameRole::RdataTarget.as_str(), "rdata_target");
    assert_eq!(NameRole::from_wire("override"), None);
    assert_eq!(NameRole::from_wire("Override_Owner"), None);
    assert_eq!(NameRole::from_wire(""), None);
}

#[test]
fn reserved_tlds_are_the_eighteen_shared_with_the_app() {
    assert_eq!(
        RESERVED_TLDS,
        [
            "cluster",
            "corp",
            "docker",
            "example",
            "home",
            "internal",
            "intranet",
            "invalid",
            "k8s",
            "lan",
            "local",
            "localdomain",
            "localhost",
            "onion",
            "pod",
            "private",
            "svc",
            "test",
        ]
    );
    for tld in RESERVED_TLDS {
        assert!(is_reserved_tld(tld));
        assert_eq!(zone(tld).unwrap(), tld);
    }
    assert!(!is_reserved_tld("com"));
    assert!(
        !is_reserved_tld("TEST"),
        "the table holds canonical labels only"
    );
}

#[test]
fn claims_subnames_takes_only_the_apex() {
    assert!(claims_subnames("example.com"));
    assert!(claims_subnames("test"));
    assert!(claims_subnames("localhost"));
    assert!(!claims_subnames("server"));
    assert!(!claims_subnames("dev"));
    assert!(!claims_subnames("box"));
}

#[test]
fn empty_and_blank_names_are_rejected() {
    assert_eq!(owner(""), Err(DomainNameError::Empty));
    assert_eq!(owner("  \t\n"), Err(DomainNameError::Empty));
    assert_eq!(zone(""), Err(DomainNameError::Empty));
    assert_eq!(
        owner("  corp.example  ").unwrap(),
        "corp.example",
        "surrounding whitespace is presentation, not part of the name"
    );
}

#[test]
fn owners_trim_the_darwin_foundation_whitespace_set() {
    // `canonicalName` at 028bb11f trimmed `.whitespacesAndNewlines`, which on
    // Darwin holds U+200B. Without the trim a root dot or `*.` is no longer at
    // the edge of the name.
    for (input, canonical) in [
        ("corp.example.\u{200B}", "corp.example"),
        ("\u{200B}corp.example.\u{200B}", "corp.example"),
        ("café.example.\u{200B}", "xn--caf-dma.example"),
        ("\u{200B}*.corp.example", "*.corp.example"),
        ("\u{3000}corp.example.\u{85}", "corp.example"),
    ] {
        assert_eq!(owner(input).as_deref(), Ok(canonical), "{input:?}");
    }
    assert_eq!(zone("corp.example.\u{200B}").as_deref(), Ok("corp.example"));
    assert_eq!(owner("\u{200B}\u{200B}"), Err(DomainNameError::Empty));
    assert_eq!(
        zone("\u{200B}*.corp.example"),
        Err(DomainNameError::WildcardNotAllowed)
    );
}

#[test]
fn empty_labels_are_rejected() {
    assert_eq!(zone("a..b.com"), Err(DomainNameError::InvalidDomain));
    assert_eq!(
        zone(".a.com"),
        Err(DomainNameError::InvalidAsciiLabel(String::new()))
    );
    assert_eq!(zone("a.com.."), Err(DomainNameError::ConsecutiveDots));
    assert_eq!(owner("."), Err(DomainNameError::InvalidDomain));
}

#[test]
fn one_trailing_root_dot_is_dropped() {
    assert_eq!(owner("CORP.Example.").unwrap(), "corp.example");
    assert_eq!(zone("corp.local.").unwrap(), "corp.local");
}

#[test]
fn wildcards_are_owner_only_and_never_empty() {
    assert_eq!(owner("*.example.com").unwrap(), "*.example.com");
    assert_eq!(owner("*.test").unwrap(), "*.test");
    assert_eq!(
        zone("*.example.com"),
        Err(DomainNameError::WildcardNotAllowed)
    );
    assert_eq!(owner("*."), Err(DomainNameError::InvalidDomain));
    assert_eq!(owner("*"), Err(DomainNameError::InvalidDomain));
    assert_eq!(owner("*.*.example"), Err(DomainNameError::InvalidDomain));
    assert_eq!(owner("a.*.example"), Err(DomainNameError::InvalidDomain));
    assert_eq!(
        owner("*.com"),
        Err(DomainNameError::SingleLabelNotReserved("com".into()))
    );
    assert_eq!(
        owner("*.server"),
        Err(DomainNameError::SingleLabelNotReserved("server".into()))
    );
}

#[test]
fn ascii_labels_follow_ldh_with_63_octets() {
    assert_eq!(zone(&labels(&[63, 7])).unwrap(), labels(&[63, 7]));
    assert_eq!(
        zone(&labels(&[64, 7])),
        Err(DomainNameError::AsciiLabelTooLong)
    );
    assert_eq!(
        zone(&format!("{}.b$d", "a".repeat(64))),
        Err(DomainNameError::InvalidAsciiLabel("b$d".into())),
        "a bad character is reported before an over-long label, as in the App"
    );
    for bad in [
        "-lead.example",
        "trail-.example",
        "under_score.example",
        "_dmarc.example",
        "sp ace.example",
        "dollar$.example",
    ] {
        let label = bad.split('.').next().unwrap().to_string();
        let expected = Err(DomainNameError::InvalidAsciiLabel(label));
        assert_eq!(owner(bad), expected, "{bad}");
        assert_eq!(zone(bad), expected, "{bad}");
    }
}

#[test]
fn underscore_owner_labels_are_rejected_in_idn_names_too() {
    assert!(matches!(
        owner("_sip.münchen.de"),
        Err(DomainNameError::InvalidIdnDomain(_))
    ));
    assert!(matches!(
        owner("a_b.münchen.de"),
        Err(DomainNameError::InvalidIdnDomain(_))
    ));
}

#[test]
fn ascii_fast_path_skips_idna_hyphen_rules() {
    assert_eq!(owner("cs--poligon.example").unwrap(), "cs--poligon.example");
    assert_eq!(zone("tx--gateway.example").unwrap(), "tx--gateway.example");
    assert_eq!(owner("xn--4db.1example").unwrap(), "xn--4db.1example");
    assert_eq!(
        owner("XN--MNCHEN-3YA.DE").unwrap(),
        "xn--mnchen-3ya.de",
        "the fast path only lowercases"
    );
}

#[test]
fn idn_and_punycode_share_one_canonical_form() {
    assert_eq!(zone("münchen.de").unwrap(), "xn--mnchen-3ya.de");
    assert_eq!(zone("xn--mnchen-3ya.de").unwrap(), "xn--mnchen-3ya.de");
    assert_eq!(zone("MÜNCHEN.de").unwrap(), "xn--mnchen-3ya.de");
}

#[test]
fn idn_label_over_63_ascii_octets_is_rejected() {
    // 30 spread-out CJK code points stay under the 63-character limit a
    // per-character check would apply, but their punycode form is longer
    // than 63 octets.
    let long: String = (0..30u32)
        .filter_map(|i| char::from_u32(0x4e00 + i * 0x40))
        .collect();
    assert!(matches!(
        zone(&format!("{long}.de")),
        Err(DomainNameError::InvalidIdnDomain(_))
    ));
    let short: String = (0..20u32)
        .filter_map(|i| char::from_u32(0x4e00 + i * 0x40))
        .collect();
    assert!(zone(&format!("{short}.de")).is_ok());
}

#[test]
fn wire_length_is_255_octets_and_the_wildcard_spends_two() {
    // 253 text octets is 255 on the wire.
    let fits = labels(&[63, 63, 63, 61]);
    assert_eq!(fits.len(), 253);
    assert_eq!(zone(&fits).unwrap(), fits);
    let over = labels(&[63, 63, 63, 62]);
    assert_eq!(zone(&over), Err(DomainNameError::TooLong));

    let wildcard_fits = format!("*.{}", labels(&[63, 63, 63, 59]));
    assert_eq!(owner(&wildcard_fits).unwrap(), wildcard_fits);
    let wildcard_over = format!("*.{}", labels(&[63, 63, 63, 60]));
    assert_eq!(owner(&wildcard_over), Err(DomainNameError::TooLong));
    assert_eq!(
        owner(&labels(&[63, 63, 63, 60])).unwrap(),
        labels(&[63, 63, 63, 60]),
        "the same base without the wildcard still fits"
    );
}

#[test]
fn non_ascii_label_separators_are_rejected() {
    for separator in ['\u{3002}', '\u{FF0E}', '\u{FF61}'] {
        let input = format!("example{separator}com");
        assert_eq!(
            zone(&input),
            Err(DomainNameError::NonAsciiLabelSeparator(input.clone())),
            "U+{:04X}",
            separator as u32
        );
        assert_eq!(
            owner(&format!("a.{input}")),
            Err(DomainNameError::NonAsciiLabelSeparator(input.clone()))
        );
        assert_eq!(
            target(&format!("a{separator}b.example")),
            Err(DomainNameError::TargetLabelSeparator(format!(
                "a{separator}b"
            )))
        );
    }
}

#[test]
fn purely_numeric_tld_is_rejected() {
    assert_eq!(zone("example.123"), Err(DomainNameError::NumericTld));
    assert_eq!(owner("123"), Err(DomainNameError::NumericTld));
    assert_eq!(
        owner("example.\u{FF11}"),
        Err(DomainNameError::MappedNumericTld),
        "a fullwidth digit maps onto 1"
    );
    assert_eq!(
        owner("example.\u{FF11}").unwrap_err().app_reason(),
        "invalid IDN domain",
        "the App refused the fullwidth label it could not encode"
    );
    assert_eq!(
        owner("m\u{fc}nchen.123"),
        Err(DomainNameError::NumericTld),
        "an ASCII TLD keeps its reason inside an IDN name"
    );
    assert_eq!(zone("123.example.com").unwrap(), "123.example.com");
    assert_eq!(zone("example.1a").unwrap(), "example.1a");
}

#[test]
fn single_label_rules_depend_on_the_role() {
    assert_eq!(zone("intranet").unwrap(), "intranet");
    assert_eq!(
        zone("com"),
        Err(DomainNameError::SingleLabelNotReserved("com".into()))
    );
    assert_eq!(
        zone("box"),
        Err(DomainNameError::SingleLabelNotReserved("box".into()))
    );
    assert_eq!(owner("Server").unwrap(), "server");
    assert_eq!(owner("test").unwrap(), "test");
}

#[test]
fn bidi_and_combining_mark_rules_apply_across_the_name() {
    for bad in [
        "a\u{05d0}.example",
        "a\u{05d0}",
        "\u{0301}a.example",
        "\u{05b0}\u{05d0}.example",
        "\u{05d0}.1example",
        "123.\u{05d0}",
        "\u{0628}\u{0661}1.example",
    ] {
        assert!(
            matches!(owner(bad), Err(DomainNameError::InvalidIdnDomain(_))),
            "{bad:?}"
        );
    }
    assert_eq!(owner("\u{05d0}1.example").unwrap(), "xn--1-zhc.example");
    assert_eq!(
        owner("\u{05d0}\u{0661}.example").unwrap(),
        "xn--4db40a.example"
    );
}

/// Closed exception #3: the five vectors where the App refused a name the
/// resolver folds through UTS-46. Both sides now take the resolver's form.
#[test]
fn approved_uts46_vectors_follow_the_resolver() {
    assert_eq!(owner("\u{FF21}.example").unwrap(), "a.example");
    assert_eq!(target("\u{FF21}.example").unwrap(), "a.example");
    assert_eq!(owner("\u{212A}.example").unwrap(), "k.example");
    assert_eq!(target("\u{212A}.example").unwrap(), "k.example");
    assert_eq!(owner("\u{e9}.xn--4db").unwrap(), "xn--9ca.xn--4db");
}

/// Owners take exactly what the resolver takes, including the names the App
/// used to refuse (mappings, symbols, deleted code points) and the ones it
/// used to accept that `idna::domain_to_ascii_strict` refuses.
#[test]
fn owners_follow_the_resolver_beyond_the_conformance_vectors() {
    for (input, canonical) in [
        ("\u{FB01}.example", "fi.example"),
        ("\u{2460}.example", "1.example"),
        ("\u{2177}.example", "viii.example"),
        ("\u{24D0}.example", "a.example"),
        ("\u{01C5}.example", "xn--d-toa.example"),
        ("\u{2603}.test", "xn--n3h.test"),
        ("corp\u{200b}.example", "corp.example"),
        ("\u{e9}.xn--mnchen-3ya", "xn--9ca.xn--mnchen-3ya"),
    ] {
        assert_eq!(owner(input).as_deref(), Ok(canonical), "{input:?}");
    }
    for input in ["ab--\u{e9}.example", "x\u{0663}\u{06F3}.example"] {
        assert!(
            matches!(owner(input), Err(DomainNameError::InvalidIdnDomain(_))),
            "{input:?}"
        );
    }
}

/// `Display` is the resolver's text, `app_reason` the App's. RDATA target
/// reasons are the App's in both, since only the App gated targets before.
#[test]
fn error_kinds_and_messages_are_stable() {
    let cases: Vec<(DomainNameError, &str, &str, &str)> = vec![
        (
            DomainNameError::Empty,
            "empty",
            "domain is empty",
            "domain is empty",
        ),
        (
            DomainNameError::ConsecutiveDots,
            "consecutive_dots",
            "domain has consecutive dots",
            "domain has consecutive dots",
        ),
        (
            DomainNameError::WildcardNotAllowed,
            "wildcard_not_allowed",
            "wildcard is not allowed",
            "wildcard is not allowed",
        ),
        (
            DomainNameError::InvalidDomain,
            "invalid_domain",
            "invalid domain",
            "invalid domain",
        ),
        (
            DomainNameError::InvalidAsciiLabel("a_b".into()),
            "invalid_ascii_label",
            "invalid ASCII domain",
            "invalid domain label a_b",
        ),
        (
            DomainNameError::AsciiLabelTooLong,
            "ascii_label_too_long",
            "invalid ASCII domain",
            "invalid IDN domain",
        ),
        (
            DomainNameError::InvalidIdnDomain("detail".into()),
            "invalid_idn_domain",
            "invalid IDN domain: detail",
            "invalid IDN domain",
        ),
        (
            DomainNameError::NonAsciiLabelSeparator("a\u{3002}b".into()),
            "non_ascii_label_separator",
            "domain contains a non-ASCII label separator",
            "invalid domain label a\u{3002}b",
        ),
        (
            DomainNameError::TooLong,
            "too_long",
            "domain exceeds 255 octets on the wire",
            "domain exceeds 255 octets on the wire",
        ),
        (
            DomainNameError::NumericTld,
            "numeric_tld",
            "top-level domain cannot be purely numeric",
            "top-level domain cannot be purely numeric",
        ),
        (
            DomainNameError::MappedNumericTld,
            "numeric_tld",
            "top-level domain cannot be purely numeric",
            "invalid IDN domain",
        ),
        (
            DomainNameError::SingleLabelNotReserved("com".into()),
            "single_label_not_reserved",
            "single-label domain \"com\" is only allowed for a reserved TLD",
            "single-label domain com is only allowed for a reserved TLD",
        ),
        (
            DomainNameError::TargetEmpty,
            "target_empty",
            "target is empty",
            "target is empty",
        ),
        (
            DomainNameError::TargetEmptyLabel,
            "target_empty_label",
            "target has an empty label",
            "target has an empty label",
        ),
        (
            DomainNameError::TargetLabelNotEncodable("x".into()),
            "target_label_not_encodable",
            "target label x cannot be encoded as IDNA ASCII",
            "target label x cannot be encoded as IDNA ASCII",
        ),
        (
            DomainNameError::TargetLabelSeparator("x".into()),
            "target_label_separator",
            "target label x contains a non-ASCII label separator",
            "target label x contains a non-ASCII label separator",
        ),
        (
            DomainNameError::TargetLabelTooLong,
            "target_label_too_long",
            "target has a label over 63 octets",
            "target has a label over 63 octets",
        ),
        (
            DomainNameError::TargetLabelUnsafe("x".into()),
            "target_label_unsafe",
            "target label x has characters the resolver cannot parse",
            "target label x has characters the resolver cannot parse",
        ),
        (
            DomainNameError::TargetTooLong,
            "target_too_long",
            "target exceeds 255 octets on the wire",
            "target exceeds 255 octets on the wire",
        ),
        (
            DomainNameError::TargetUnparsable,
            "target_unparsable",
            "target has escapes the resolver cannot parse",
            "target has escapes the resolver cannot parse",
        ),
    ];
    for (error, kind, display, app_reason) in cases {
        assert_eq!(error.kind(), kind);
        assert_eq!(error.to_string(), display);
        assert_eq!(error.app_reason(), app_reason);
    }
}

#[test]
fn idn_error_carries_the_idna_text() {
    let Err(DomainNameError::InvalidIdnDomain(detail)) = owner("a\u{05d0}.example") else {
        panic!("a Bidi violation must be an IDN error");
    };
    let expected = idna::domain_to_ascii_strict("a\u{05d0}.example")
        .unwrap_err()
        .to_string();
    assert_eq!(detail, expected);
}

#[test]
fn rdata_targets_follow_the_hickory_grammar() {
    assert_eq!(target("target.example").unwrap(), "target.example");
    assert_eq!(target("Target.Example.").unwrap(), "target.example");
    assert_eq!(target("_dmarc.example.com").unwrap(), "_dmarc.example.com");
    assert_eq!(target("in_side.example").unwrap(), "in_side.example");
    assert_eq!(target("*.example").unwrap(), "*.example");
    assert_eq!(target("trail-.example").unwrap(), "trail-.example");
    assert_eq!(target("server").unwrap(), "server", "no single-label rule");
    assert_eq!(target("123").unwrap(), "123", "no numeric TLD rule");
    assert_eq!(target("münchen.de").unwrap(), "xn--mnchen-3ya.de");
    assert_eq!(
        target("\u{212A}.example").unwrap(),
        "k.example",
        "targets fold every UTS-46 mapping the resolver folds"
    );
    assert_eq!(
        target("1.\u{05d0}").unwrap(),
        "1.xn--4db",
        "IDNA runs per label, as in hickory, so the Bidi rule stays inside one label"
    );
}

#[test]
fn rdata_target_rejections() {
    assert_eq!(target(""), Err(DomainNameError::TargetEmpty));
    assert_eq!(target("."), Err(DomainNameError::TargetEmpty));
    assert_eq!(
        target("target..example"),
        Err(DomainNameError::TargetEmptyLabel)
    );
    assert_eq!(
        target(".target.example"),
        Err(DomainNameError::TargetEmptyLabel)
    );
    assert_eq!(
        target("target.example.."),
        Err(DomainNameError::TargetEmptyLabel)
    );
    assert_eq!(
        target("-lead.example"),
        Err(DomainNameError::TargetLabelUnsafe("-lead".into()))
    );
    assert_eq!(
        target("target$.example"),
        Err(DomainNameError::TargetLabelUnsafe("target$".into()))
    );
    assert_eq!(
        target("a*.example"),
        Err(DomainNameError::TargetLabelUnsafe("a*".into()))
    );
    assert_eq!(
        target(" target.example"),
        Err(DomainNameError::TargetLabelUnsafe(" target".into())),
        "targets are not trimmed"
    );
    assert_eq!(
        target(&format!("{}.example", "a".repeat(64))),
        Err(DomainNameError::TargetLabelTooLong)
    );
    assert_eq!(
        target("\u{0301}a.example"),
        Err(DomainNameError::TargetLabelNotEncodable("\u{0301}a".into()))
    );
    assert_eq!(
        target("_\u{e9}.example"),
        Err(DomainNameError::TargetLabelNotEncodable("_\u{e9}".into()))
    );
}

#[test]
fn rdata_target_wire_length_counts_the_encoded_form() {
    let fits = labels(&[63, 63, 63, 61]);
    assert_eq!(target(&fits).unwrap(), fits);
    assert_eq!(
        target(&labels(&[63, 63, 63, 62])),
        Err(DomainNameError::TargetTooLong)
    );
    // 161 raw octets, 271 once every label is punycoded.
    let idn = vec!["münchen"; 18].join(".");
    assert_eq!(target(&idn), Err(DomainNameError::TargetTooLong));
}

#[test]
fn rdata_target_escapes_skip_only_the_character_check() {
    assert_eq!(target("a\\.b.example").unwrap(), "a\\.b.example");
    assert_eq!(target("\\065.example").unwrap(), "\\065.example");
    assert_eq!(
        target(&format!("{}\\.example", "a".repeat(63))),
        Err(DomainNameError::TargetLabelTooLong),
        "escape bytes still count toward the label length"
    );
    assert_eq!(
        target("-a.a\\.b"),
        Err(DomainNameError::TargetUnparsable),
        "escapes elsewhere do not excuse a label hickory refuses"
    );
    assert_eq!(
        target("a\\ b.example"),
        Err(DomainNameError::TargetUnparsable),
        "an escaped space is still a character hickory's labels refuse"
    );
    assert_eq!(
        target("a b\\.x.example"),
        Err(DomainNameError::TargetUnparsable),
        "unescaped whitespace stays refused"
    );
    assert_eq!(
        target("\\9.example"),
        Err(DomainNameError::TargetUnparsable),
        "hickory reads a numeric escape as octal"
    );
}

/// Targets both the Swift baseline (`targetNameRejection` at `028bb11f`) and
/// hickory's `Name::from_str` accepted. A saved target the gate refuses keeps
/// an upgraded Agent from publishing its policy, so each must stay accepted.
#[test]
fn rdata_target_escapes_keep_what_both_baselines_accepted() {
    for name in [
        // An escaped dot inside an ASCII label next to a Unicode label: the
        // raw label `host\` is not an IDNA label.
        "host\\.east.café.example",
        "café.host\\.east",
        "host\\065.café",
        // An escaped final dot is part of the label, not the root.
        "ns\\.",
        "a.ns\\.",
        "\\.",
        "\\.\\.",
        "host\\.east.example",
        "\\065.example.",
        "_srv\\.x.example",
        // hickory drops an escape cut short by the end of the text.
        "a\\",
        "a\\0",
        "a\\06",
        "a.b\\",
        "café.a\\",
    ] {
        assert!(target(name).is_ok(), "{name:?} must stay accepted");
    }
}

#[test]
fn rdata_target_escape_rejections_that_stay() {
    assert_eq!(
        target("é\\.example"),
        Err(DomainNameError::TargetLabelNotEncodable("é\\".into())),
        "a non-ASCII label holding \\ is refused"
    );
    assert_eq!(
        target("café\\065.example"),
        Err(DomainNameError::TargetLabelNotEncodable("café\\065".into()))
    );
    // An escaped dot does not end a DNS label, so the label is the whole text
    // between unescaped dots, wherever the Unicode and the `\` sit in it.
    for (name, label) in [
        ("host\\.café.example", "host\\.café"),
        ("a.host\\.café", "host\\.café"),
        ("x\\.y\\.é.example", "x\\.y\\.é"),
        ("host\\.café.", "host\\.café"),
        ("host\\065\\.é.example", "host\\065\\.é"),
        ("host\\.Ａ.example", "host\\.Ａ"),
    ] {
        assert_eq!(
            target(name),
            Err(DomainNameError::TargetLabelNotEncodable(label.into())),
            "{name:?}"
        );
    }
    assert_eq!(
        target("a\\9.example"),
        Err(DomainNameError::TargetUnparsable),
        "a numeric escape is octal"
    );
    assert_eq!(
        target("a\\0x.example"),
        Err(DomainNameError::TargetUnparsable),
        "a numeric escape needs three digits before more text"
    );
    assert_eq!(
        target("a\\000.example"),
        Err(DomainNameError::TargetUnparsable),
        "a decoded NUL is not a label character"
    );
    assert_eq!(
        target("a\\..b"),
        Err(DomainNameError::TargetEmptyLabel),
        "the Swift baseline splits on every dot"
    );
    assert_eq!(
        target("ns\\.."),
        Err(DomainNameError::TargetEmptyLabel),
        "the Swift baseline strips one root dot and splits on every other one"
    );
    for name in ["a\\\\.example", "a\\046b.example", "\\097.example"] {
        assert_eq!(
            target(name),
            Err(DomainNameError::TargetUnparsable),
            "{name:?} decodes to a character hickory's labels refuse"
        );
    }
    assert_eq!(
        target("\\-a.café"),
        Err(DomainNameError::TargetUnparsable),
        "a decoded leading hyphen next to Unicode fails hickory's UTS-46 path"
    );
}

/// Rust half of the cross-language vectors in
/// `Tests/Fixtures/domain-name-conformance.json`. Every vector must produce the
/// `rust` column. Outside the five vectors of closed exception #3, the `swift`
/// column must say the same, so a later edit cannot quietly widen the set.
mod conformance {
    use super::*;

    const FIXTURES: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../Tests/Fixtures/domain-name-conformance.json"
    );

    const APPROVED: [(&str, &str); 5] = [
        ("owners", "\u{FF21}.example"),
        ("owners", "\u{212A}.example"),
        ("owners", "\u{e9}.xn--4db"),
        ("targets", "\u{FF21}.example"),
        ("targets", "\u{212A}.example"),
    ];

    fn vectors() -> serde_json::Value {
        let text = std::fs::read_to_string(FIXTURES)
            .unwrap_or_else(|e| panic!("cross-language fixtures at {FIXTURES}: {e}"));
        serde_json::from_str(&text).expect("cross-language fixtures must be valid JSON")
    }

    fn is_approved(group: &str, input: &str) -> bool {
        APPROVED.contains(&(group, input))
    }

    #[test]
    fn approved_vectors_are_all_present() {
        let vectors = vectors();
        for (group, input) in APPROVED {
            assert!(
                vectors[group]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|case| case["input"] == input),
                "{group} vector {input} is missing from the fixture"
            );
        }
    }

    #[test]
    fn owner_vectors_match_canonicalize() {
        let vectors = vectors();
        let owners = vectors["owners"].as_array().unwrap();
        assert!(!owners.is_empty());
        for case in owners {
            let input = case["input"].as_str().unwrap();
            let role = match case["role"].as_str().unwrap() {
                "override" => NameRole::OverrideOwner,
                "forwardZone" => NameRole::ForwardZone,
                other => panic!("unknown role {other:?} for {input}"),
            };
            let expected = &case["rust"];
            match canonicalize(input, role) {
                Ok(canonical) => {
                    assert!(
                        expected["accept"].as_bool().unwrap(),
                        "{input} must be rejected"
                    );
                    assert_eq!(
                        canonical,
                        expected["canonical"].as_str().unwrap(),
                        "{input}"
                    );
                }
                Err(e) => assert!(
                    !expected["accept"].as_bool().unwrap(),
                    "{input} must be accepted: {e}"
                ),
            }
            if !is_approved("owners", input) {
                assert_eq!(case["swift"], case["rust"], "columns diverge for {input}");
            }
        }
    }

    #[test]
    fn target_vectors_match_validate_rdata_target() {
        let vectors = vectors();
        let targets = vectors["targets"].as_array().unwrap();
        assert!(!targets.is_empty());
        for case in targets {
            let input = case["input"].as_str().unwrap();
            let result = validate_rdata_target(input);
            assert_eq!(
                result.is_ok(),
                case["rust"]["accept"].as_bool().unwrap(),
                "RDATA target {input}: {result:?}"
            );
            if !is_approved("targets", input) {
                assert_eq!(case["swift"], case["rust"], "columns diverge for {input}");
            }
        }
    }

    #[test]
    fn forward_target_vectors_match_the_address_parser() {
        use crate::address::{is_usable_forward_target, parse_ip_address, unusable_kind};
        let vectors = vectors();
        let forward_targets = vectors["forwardTargets"].as_array().unwrap();
        assert!(!forward_targets.is_empty());
        for case in forward_targets {
            let input = case["input"].as_str().unwrap();
            assert_eq!(
                parse_ip_address(input).is_some(),
                case["isAddress"].as_bool().unwrap(),
                "{input}"
            );
            assert_eq!(
                parse_ip_address(input)
                    .and_then(unusable_kind)
                    .map(|kind| kind.as_str()),
                case["kind"].as_str(),
                "{input}"
            );
            assert_eq!(
                is_usable_forward_target(input),
                case["usable"].as_bool().unwrap(),
                "{input}"
            );
        }
    }
}
