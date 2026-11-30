// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Adapter over `macdns_config::domain_name`, the one implementation of the
//! owner and forward-zone name rules shared with the configuration writers.
//! The resolver reports errors as text, so this layer only renders them.

pub(crate) use macdns_config::domain_name::{claims_subnames, NameRole};

pub(crate) fn canonicalize(input: &str, role: NameRole) -> Result<String, String> {
    macdns_config::domain_name::canonicalize(input, role).map_err(|error| error.to_string())
}

pub(crate) fn canonicalize_lookup(input: &str) -> String {
    input.trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_labels_are_rejected() {
        assert!(canonicalize("a..b.com", NameRole::ForwardZone).is_err());
        assert!(canonicalize(".a.com", NameRole::ForwardZone).is_err());
        assert!(canonicalize("a.com..", NameRole::ForwardZone).is_err());
    }

    #[test]
    fn idn_label_over_63_ascii_octets_is_rejected() {
        // 30 spread-out CJK code points stay under the 63-character limit a
        // per-character check would apply, but their punycode form is longer
        // than 63 octets.
        let label: String = (0..30u32)
            .filter_map(|i| char::from_u32(0x4e00 + i * 0x40))
            .collect();
        assert_eq!(label.chars().count(), 30);
        assert!(canonicalize(&format!("{label}.de"), NameRole::ForwardZone).is_err());

        // A shorter label of the same shape stays valid.
        let short: String = (0..20u32)
            .filter_map(|i| char::from_u32(0x4e00 + i * 0x40))
            .collect();
        assert!(canonicalize(&format!("{short}.de"), NameRole::ForwardZone).is_ok());
    }

    #[test]
    fn idn_and_punycode_share_one_canonical_form() {
        assert_eq!(
            canonicalize("münchen.de", NameRole::ForwardZone).unwrap(),
            canonicalize("xn--mnchen-3ya.de", NameRole::ForwardZone).unwrap()
        );
    }

    #[test]
    fn single_label_zone_is_limited_to_reserved_tlds() {
        assert_eq!(
            canonicalize("intranet", NameRole::ForwardZone).unwrap(),
            "intranet"
        );
        assert!(canonicalize("com", NameRole::ForwardZone).is_err());
        assert!(
            canonicalize("box", NameRole::ForwardZone).is_err(),
            "box is a delegated public TLD"
        );
    }

    #[test]
    fn single_label_override_owner_accepts_any_host() {
        assert_eq!(
            canonicalize("Server", NameRole::OverrideOwner).unwrap(),
            "server"
        );
        assert_eq!(
            canonicalize("test", NameRole::OverrideOwner).unwrap(),
            "test"
        );
        assert!(canonicalize("123", NameRole::OverrideOwner).is_err());
    }

    #[test]
    fn only_multi_label_or_reserved_apexes_claim_subnames() {
        assert!(claims_subnames("example.com"));
        assert!(claims_subnames("test"));
        assert!(!claims_subnames("server"));
        assert!(!claims_subnames("dev"));
        assert!(!claims_subnames("box"));
    }

    #[test]
    fn single_label_wildcard_is_limited_to_reserved_tlds() {
        assert_eq!(
            canonicalize("*.test", NameRole::OverrideOwner).unwrap(),
            "*.test"
        );
        assert!(canonicalize("*.com", NameRole::OverrideOwner).is_err());
        assert_eq!(
            canonicalize("*.example.com", NameRole::OverrideOwner).unwrap(),
            "*.example.com",
            "multi-label wildcards stay valid"
        );
    }

    #[test]
    fn purely_numeric_tld_is_rejected() {
        assert!(canonicalize("example.123", NameRole::ForwardZone).is_err());
        assert_eq!(
            canonicalize("123.example.com", NameRole::ForwardZone).unwrap(),
            "123.example.com"
        );
    }

    #[test]
    fn non_ascii_label_separator_is_rejected() {
        assert!(canonicalize("example。com", NameRole::ForwardZone).is_err());
    }
}

/// Rust half of the cross-language conformance vectors in
/// `Tests/Fixtures/domain-name-conformance.json`. The Swift half is
/// `Tests/MacDNSTests/DomainNameConformanceTests.swift` and reads the same
/// file, so a name that passes in one language and fails in the other breaks a
/// named test.
#[cfg(test)]
mod conformance {
    use super::*;
    use std::str::FromStr;

    const FIXTURES: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../Tests/Fixtures/domain-name-conformance.json"
    );

    fn vectors() -> serde_json::Value {
        let text = std::fs::read_to_string(FIXTURES)
            .unwrap_or_else(|e| panic!("cross-language fixtures at {FIXTURES}: {e}"));
        serde_json::from_str(&text).expect("cross-language fixtures must be valid JSON")
    }

    #[test]
    fn owner_vectors_match_canonicalize() {
        for case in vectors()["owners"].as_array().unwrap() {
            let input = case["input"].as_str().unwrap();
            let role = match case["role"].as_str().unwrap() {
                "override" => NameRole::OverrideOwner,
                "forwardZone" => NameRole::ForwardZone,
                other => panic!("unknown role {other:?} for {input}"),
            };
            let accepted = case["rust"]["accept"].as_bool().unwrap();

            match canonicalize(input, role) {
                Ok(canonical) => {
                    assert!(accepted, "{input} must be rejected");
                    assert_eq!(
                        canonical,
                        case["rust"]["canonical"].as_str().unwrap(),
                        "canonical form for {input}"
                    );
                }
                Err(e) => assert!(!accepted, "{input} must be accepted: {e}"),
            }
        }
    }

    /// RDATA targets never reach `canonicalize`. `parse_override` hands them
    /// straight to hickory, so hickory is the reference the App must match.
    #[test]
    fn target_vectors_match_hickory_name_parsing() {
        for case in vectors()["targets"].as_array().unwrap() {
            let input = case["input"].as_str().unwrap();
            assert_eq!(
                hickory_proto::rr::Name::from_str(input).is_ok(),
                case["rust"]["accept"].as_bool().unwrap(),
                "RDATA target {input}"
            );
        }
    }

    #[test]
    fn forward_target_vectors_match_zone_validation() {
        for case in vectors()["forwardTargets"].as_array().unwrap() {
            let input = case["input"].as_str().unwrap();
            let is_address = case["isAddress"].as_bool().unwrap();

            let Ok(ip) = std::net::IpAddr::from_str(input) else {
                assert!(!is_address, "{input} must parse as an address");
                continue;
            };
            assert!(is_address, "{input} must not parse as an address");
            assert_eq!(
                crate::zones::validate_forward_target(ip).is_ok(),
                case["usable"].as_bool().unwrap(),
                "forward target {input}"
            );
        }
    }

    /// Swift is allowed to be stricter than the resolver: a name the App
    /// refuses never reaches `state.json`. The reverse is the outage this
    /// fixture exists for. A name the App accepts and the resolver rejects
    /// fails the entire policy snapshot and can keep DNS from starting.
    #[test]
    fn swift_column_is_never_more_permissive_than_rust() {
        let vectors = vectors();
        for group in ["owners", "targets"] {
            for case in vectors[group].as_array().unwrap() {
                if !case["swift"]["accept"].as_bool().unwrap() {
                    continue;
                }
                let input = case["input"].as_str().unwrap();
                assert!(
                    case["rust"]["accept"].as_bool().unwrap(),
                    "{input} is accepted by Swift only"
                );
                assert_eq!(
                    case["swift"]["canonical"], case["rust"]["canonical"],
                    "canonical columns disagree for {input}"
                );
            }
        }
    }
}

/// `macdns_config::domain_name::validate_rdata_target` is the offline gate for
/// names the resolver later hands to hickory's `Name::from_str`. A target the
/// gate accepts and hickory refuses rejects the whole policy snapshot, so this
/// sweeps label combinations through both and fails on any such target.
#[cfg(test)]
mod rdata_target_admission {
    use macdns_config::domain_name::validate_rdata_target;
    use std::str::FromStr;

    const ATOMS: &[&str] = &[
        "a",
        "Ab",
        "-a",
        "a-",
        "ab--cd",
        "a_b",
        "_a",
        "1",
        "123",
        "xn--4db",
        "XN--ABC",
        "xn--",
        "*",
        "a*",
        "a b",
        "\u{e9}",
        "\u{c9}",
        "\u{e9}-",
        "-\u{e9}",
        "ab--\u{e9}",
        "\u{e9}_",
        "_\u{e9}",
        "\u{FF21}",
        "\u{212A}",
        "\u{df}",
        "\u{1E9E}",
        "\u{130}",
        "\u{FB01}",
        "\u{2460}",
        "a\u{3002}b",
        "a\u{FF0E}b",
        "\u{0301}a",
        "\u{05d0}",
        "\u{05d0}1",
        "1\u{05d0}",
        "a\u{200d}",
        "a\u{200c}",
        "\u{ad}",
        "a\u{ad}b",
        "\u{1F980}",
        "a\\.b",
        "\\065",
        "\u{e9}\\",
        "\u{0660}",
        "ab\u{200b}",
        "\u{2603}",
        "a\\ b",
        "\\9",
        "\\",
        "a\\",
        "\\\u{e9}",
        "\\200",
        "-\\.a",
        "a\\-",
        "ns\\.",
        "host\\.east",
        "\\.",
        "\\\\",
        "\\046",
        "a\\06",
        "\\-a",
        "\u{e9}\\065",
    ];

    #[test]
    fn admitted_targets_always_parse_in_hickory() {
        let mut names = Vec::new();
        for x in ATOMS {
            names.push(x.to_string());
            names.push(format!("{x}."));
            names.push(format!("{x}.example"));
            names.push(format!("*.{x}.example"));
            for y in ATOMS {
                names.push(format!("{x}.{y}"));
            }
        }
        let mut admitted = 0;
        for name in &names {
            if validate_rdata_target(name).is_ok() {
                admitted += 1;
                assert!(
                    hickory_proto::rr::Name::from_str(name).is_ok(),
                    "{name:?} is admitted but hickory refuses it"
                );
            }
        }
        assert!(
            admitted > names.len() / 4,
            "the sweep must admit real names"
        );
    }

    /// Targets the Swift baseline and hickory both accepted, which an upgraded
    /// Agent replays from `state.json` on every start.
    #[test]
    fn escaped_targets_both_baselines_accepted_stay_admitted() {
        for name in [
            "host\\.east.caf\u{e9}.example",
            "ns\\.",
            "a.ns\\.",
            "host\\065.caf\u{e9}",
            "a\\",
        ] {
            assert!(
                hickory_proto::rr::Name::from_str(name).is_ok(),
                "{name:?} is a target hickory parses"
            );
            assert!(
                validate_rdata_target(name).is_ok(),
                "{name:?} must stay admitted"
            );
        }
    }

    #[test]
    fn admitted_unescaped_targets_match_hickory_wire_form() {
        for name in [
            "T.Example.",
            "m\u{fc}nchen.de",
            "\u{FF21}.example",
            "_dmarc.Example",
        ] {
            let admitted = validate_rdata_target(name).unwrap();
            let parsed = hickory_proto::rr::Name::from_str(name).unwrap();
            assert_eq!(
                admitted,
                parsed.to_lowercase().to_ascii().trim_end_matches('.'),
                "{name:?}"
            );
        }
    }
}
