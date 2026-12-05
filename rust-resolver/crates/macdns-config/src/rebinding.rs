// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! DNS rebinding protection policy rules shared by `macdns-config`,
//! `macdns-agent`, `macdns-resolver`, and the Swift UI (`ConfigOp`).
//!
//! All parsing is fail-closed:
//! - `rebindingProtectionEnabled` must be a JSON boolean (`0` and `1` are
//!   rejected on save and ignored on read, defaulting to `true`).
//! - `rebindingBlockedRanges` must be an array of known range IDs. An explicit
//!   empty array `[]` is preserved, while any unknown ID or wrong type is
//!   rejected on save and falls back to all ranges on read.
//! - `rebindingAllowedDomains` must match the strict allowlist entry grammar
//!   with every domain passing `ui_validation::validate_domain(..., false)`.
//!   A malformed list is rejected on save and reads as empty on disk.

use crate::domain_name::{self, NameRole};
use crate::json_codec::{JsonObject, RawJsonValue};
use crate::normalization::{
    self, AllowedDomain, Allowlist, REBINDING_ALLOWED_DOMAINS_KEY, REBINDING_BLOCKED_RANGES_KEY,
    REBINDING_PROTECTION_ENABLED_KEY,
};
use crate::policy_metadata as policy;
use crate::ui_validation;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RebindingDomainRule {
    /// Exact name and all of its subdomains (e.g. `corp.example`).
    DomainAndSubdomains(String),
    /// Strict subdomains only (e.g. `*.plex.direct`, stored as `plex.direct`).
    WildcardSubdomains(String),
}

impl RebindingDomainRule {
    pub fn parse(raw: &str) -> Option<Self> {
        if ui_validation::validate_domain(raw, false).is_err() {
            return None;
        }
        if raw.starts_with("*.") {
            let canonical = domain_name::canonicalize(raw, NameRole::OverrideOwner).ok()?;
            let base = canonical.strip_prefix("*.")?.trim_end_matches('.');
            if base.is_empty() {
                return None;
            }
            Some(Self::WildcardSubdomains(base.to_owned()))
        } else {
            let canonical = domain_name::canonicalize(raw, NameRole::ForwardZone).ok()?;
            let exact = canonical.trim_end_matches('.');
            if exact.is_empty() {
                return None;
            }
            Some(Self::DomainAndSubdomains(exact.to_owned()))
        }
    }

    /// Canonical rule identity using UTS-46 strict ASCII, preserving `*.` for
    /// wildcard rules (`straße.example` and `strasse.example` stay distinct).
    pub fn rule_key(&self) -> String {
        match self {
            Self::DomainAndSubdomains(base) => base.clone(),
            Self::WildcardSubdomains(base) => format!("*.{base}"),
        }
    }

    /// Whether this rule exempts `domain` (ASCII wire name or UTF-8 display
    /// name, with or without a trailing dot).
    pub fn matches(&self, domain: &str) -> bool {
        let Some(normalized) = normalize_lookup_domain(domain) else {
            return false;
        };
        self.matches_normalized(&normalized)
    }

    pub fn matches_normalized(&self, normalized_ascii_lower: &str) -> bool {
        match self {
            Self::DomainAndSubdomains(base) => {
                normalized_ascii_lower == base || has_label_suffix(normalized_ascii_lower, base)
            }
            Self::WildcardSubdomains(base) => has_label_suffix(normalized_ascii_lower, base),
        }
    }
}

/// Normalizes a queried domain name to lowercase ASCII without a trailing dot.
/// Uses a zero-IDNA fast path for ASCII wire names and UTS-46 strict for
/// non-ASCII names so foreground, background, and UI checks agree.
pub fn normalize_lookup_domain(domain: &str) -> Option<String> {
    let trimmed = domain.trim_end_matches('.');
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.is_ascii() {
        return Some(trimmed.to_ascii_lowercase());
    }
    idna::domain_to_ascii_strict(trimmed)
        .ok()
        .map(|ascii| ascii.trim_end_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
}

fn has_label_suffix(domain: &str, base: &str) -> bool {
    domain.len() > base.len()
        && domain.ends_with(base)
        && domain.as_bytes()[domain.len() - base.len() - 1] == b'.'
}

/// Fail-closed parsed rebinding settings read from `state.json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedRebindingSettings {
    pub enabled: bool,
    pub blocked_ranges: Vec<&'static str>,
    pub allowed_domains: Vec<AllowedDomain>,
}

/// Reads the three rebinding keys from `document`, falling back fail-closed on
/// any missing or malformed field.
pub fn parse_settings(document: &JsonObject) -> ParsedRebindingSettings {
    let enabled = match document.get(REBINDING_PROTECTION_ENABLED_KEY) {
        Some(RawJsonValue::Bool(value)) => *value,
        _ => policy::REBINDING_DEFAULT_ENABLED,
    };

    let blocked_ranges = match document.get(REBINDING_BLOCKED_RANGES_KEY) {
        Some(RawJsonValue::Array(items)) => items
            .iter()
            .map(RawJsonValue::as_str)
            .collect::<Option<Vec<&str>>>()
            .and_then(|ids| policy::parse_rebinding_ranges(&ids)),
        _ => None,
    }
    .unwrap_or_else(|| policy::REBINDING_DEFAULT_BLOCKED_RANGE_IDS.to_vec());

    let allowed_domains = match normalization::rebinding_allowed_domains(document) {
        Allowlist::Valid(entries)
            if entries
                .iter()
                .all(|entry| RebindingDomainRule::parse(&entry.domain).is_some()) =>
        {
            entries
        }
        _ => Vec::new(),
    };

    ParsedRebindingSettings {
        enabled,
        blocked_ranges,
        allowed_domains,
    }
}

/// Strict admission check for any save payload (`prepare_full_config_save`,
/// `cas_save_app_fallback`, and `full_config_admission_failure`). Absent keys
/// are accepted so legacy payloads keep persisted values or defaults.
pub fn validate_settings(document: &JsonObject) -> Result<(), String> {
    if let Some(value) = document.get(REBINDING_PROTECTION_ENABLED_KEY) {
        if !matches!(value, RawJsonValue::Bool(_)) {
            return Err(format!(
                "{REBINDING_PROTECTION_ENABLED_KEY} must be a boolean"
            ));
        }
    }
    if let Some(value) = document.get(REBINDING_BLOCKED_RANGES_KEY) {
        let RawJsonValue::Array(items) = value else {
            return Err(format!("{REBINDING_BLOCKED_RANGES_KEY} must be an array"));
        };
        let Some(ids) = items
            .iter()
            .map(RawJsonValue::as_str)
            .collect::<Option<Vec<&str>>>()
        else {
            return Err(format!(
                "{REBINDING_BLOCKED_RANGES_KEY} entries must be strings"
            ));
        };
        if policy::parse_rebinding_ranges(&ids).is_none() {
            return Err(format!(
                "{REBINDING_BLOCKED_RANGES_KEY} contains an unknown range identifier"
            ));
        }
    }
    match normalization::rebinding_allowed_domains(document) {
        Allowlist::Missing => Ok(()),
        Allowlist::Invalid => Err(format!("malformed {REBINDING_ALLOWED_DOMAINS_KEY}")),
        Allowlist::Valid(entries) => {
            for entry in entries {
                if let Err(reason) = ui_validation::validate_domain(&entry.domain, false) {
                    return Err(format!(
                        "invalid {REBINDING_ALLOWED_DOMAINS_KEY} entry: {reason}"
                    ));
                }
                if RebindingDomainRule::parse(&entry.domain).is_none() {
                    return Err(format!(
                        "invalid {REBINDING_ALLOWED_DOMAINS_KEY} entry: invalid domain"
                    ));
                }
            }
            Ok(())
        }
    }
}

/// Extracts all secondary target/intermediate domains from a rebinding
/// `block_rule` formatted as `"<rule> via <d1>, <d2>, ..."` when the blocked
/// lookup involved owners other than the queried name.
pub fn extract_target_domains_from_block_rule(block_rule: &str) -> Vec<String> {
    let Some((_, raw_targets)) = block_rule.rsplit_once(" via ") else {
        return Vec::new();
    };
    let mut domains = Vec::new();
    for part in raw_targets.split(',') {
        let trimmed = part.trim();
        let Some(RebindingDomainRule::DomainAndSubdomains(base)) =
            RebindingDomainRule::parse(trimmed)
        else {
            continue;
        };
        if !domains.iter().any(|existing| existing == &base) {
            domains.push(base);
        }
    }
    domains
}

/// Evaluates `domain` (and any secondary target/intermediate owners named in
/// `block_rule`) against a caller's `rebindingAllowedDomains` entries using the
/// exact rule identity and matching semantics of the resolver.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomainStatus {
    pub valid: bool,
    pub is_covered: bool,
    pub matching_entry_index: Option<usize>,
    pub target_domain: Option<String>,
    pub next_domain_to_allow: Option<String>,
}

pub fn domain_status(domain: &str, entries: &[(String, bool)]) -> DomainStatus {
    domain_status_with_rule(domain, "", entries)
}

pub fn domain_status_with_rule(
    domain: &str,
    block_rule: &str,
    entries: &[(String, bool)],
) -> DomainStatus {
    let parsed_query = RebindingDomainRule::parse(domain);
    let query_rule_key = parsed_query.as_ref().map(RebindingDomainRule::rule_key);
    let normalized_query = normalize_lookup_domain(domain);

    let target_domains: Vec<String> = extract_target_domains_from_block_rule(block_rule)
        .into_iter()
        .filter(|target| normalized_query.as_deref() != Some(target.as_str()))
        .collect();

    let mut domain_covered = false;
    let mut target_covered = vec![false; target_domains.len()];
    let mut matching_entry_index = None;

    for (index, (entry_domain, enabled)) in entries.iter().enumerate() {
        let Some(rule) = RebindingDomainRule::parse(entry_domain) else {
            continue;
        };
        if matching_entry_index.is_none()
            && query_rule_key.as_deref() == Some(rule.rule_key().as_str())
        {
            matching_entry_index = Some(index);
        }
        if *enabled {
            if normalized_query
                .as_deref()
                .is_some_and(|q| rule.matches_normalized(q))
            {
                domain_covered = true;
            }
            for (idx, target) in target_domains.iter().enumerate() {
                if !target_covered[idx] && rule.matches_normalized(target) {
                    target_covered[idx] = true;
                }
            }
        }
    }

    let first_uncovered_target = target_domains
        .iter()
        .zip(target_covered.iter())
        .find_map(|(target, &covered)| (!covered).then(|| target.clone()));
    let is_covered = domain_covered && first_uncovered_target.is_none();
    let target_domain = first_uncovered_target
        .clone()
        .or_else(|| target_domains.first().cloned());
    let next_domain_to_allow = if !domain_covered {
        if parsed_query.is_some() {
            Some(domain.to_owned())
        } else {
            None
        }
    } else {
        first_uncovered_target
    };

    DomainStatus {
        valid: parsed_query.is_some(),
        is_covered,
        matching_entry_index,
        target_domain,
        next_domain_to_allow,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json_codec::{parse, MAX_JSON_DEPTH};

    fn obj(text: &str) -> JsonObject {
        match parse(text, MAX_JSON_DEPTH).expect("valid JSON") {
            RawJsonValue::Object(o) => o,
            other => panic!("expected object: {other:?}"),
        }
    }

    #[test]
    fn parse_settings_fails_closed_on_malformed_values_and_keeps_explicit_empty() {
        // Unknown range ID must fall back to all 8 ranges, never [].
        let unknown = parse_settings(&obj(r#"{"rebindingBlockedRanges":["bogus"]}"#));
        assert_eq!(
            unknown.blocked_ranges,
            policy::REBINDING_DEFAULT_BLOCKED_RANGE_IDS
        );

        let mixed = parse_settings(&obj(r#"{"rebindingBlockedRanges":["rfc1918_10","bogus"]}"#));
        assert_eq!(
            mixed.blocked_ranges,
            policy::REBINDING_DEFAULT_BLOCKED_RANGE_IDS
        );

        // Explicit empty array stays empty.
        let empty = parse_settings(&obj(r#"{"rebindingBlockedRanges":[]}"#));
        assert!(empty.blocked_ranges.is_empty());

        // Numeric 0 is NOT accepted as false for rebindingProtectionEnabled.
        let numeric_zero = parse_settings(&obj(r#"{"rebindingProtectionEnabled":0}"#));
        assert!(numeric_zero.enabled);

        // Entry missing `enabled` makes the entire list fail-closed to empty.
        let missing_enabled = parse_settings(&obj(
            r#"{"rebindingAllowedDomains":[{"id":"ABCDEFAB-CDEF-ABCD-EFAB-000000000001","domain":"evil.example"}]}"#,
        ));
        assert!(missing_enabled.allowed_domains.is_empty());
    }

    #[test]
    fn validate_settings_rejects_malformed_rebinding_payloads() {
        assert!(validate_settings(&obj("{}")).is_ok());
        assert!(validate_settings(&obj(r#"{"rebindingBlockedRanges":[]}"#)).is_ok());
        assert!(validate_settings(&obj(r#"{"rebindingProtectionEnabled":0}"#)).is_err());
        assert!(validate_settings(&obj(r#"{"rebindingBlockedRanges":["bogus"]}"#)).is_err());
        assert!(validate_settings(&obj(
            r#"{"rebindingAllowedDomains":[{"id":"ABCDEFAB-CDEF-ABCD-EFAB-000000000001","domain":"evil.example"}]}"#
        ))
        .is_err());
        assert!(validate_settings(&obj(
            r#"{"rebindingAllowedDomains":[{"id":"ABCDEFAB-CDEF-ABCD-EFAB-000000000001","domain":"com","enabled":true}]}"#
        ))
        .is_err());
    }

    #[test]
    fn domain_status_keeps_sharp_s_distinct_and_applies_resolver_matching() {
        let entries = vec![
            ("straße.example".to_owned(), false),
            ("*.plex.direct".to_owned(), true),
            ("corp.example".to_owned(), true),
        ];

        // strasse.example must NOT match disabled straße.example.
        let strasse = domain_status("strasse.example", &entries);
        assert!(strasse.valid);
        assert!(!strasse.is_covered);
        assert_eq!(strasse.matching_entry_index, None);

        // straße.example matches its own disabled entry by canonical identity.
        let sharp_s = domain_status("straße.example", &entries);
        assert!(sharp_s.valid);
        assert!(!sharp_s.is_covered);
        assert_eq!(sharp_s.matching_entry_index, Some(0));

        // Subdomains of enabled rules are covered by resolver semantics.
        assert!(domain_status("nas.plex.direct", &entries).is_covered);
        assert!(!domain_status("plex.direct", &entries).is_covered);
        assert!(domain_status("api.corp.example", &entries).is_covered);
        assert!(domain_status("corp.example", &entries).is_covered);
    }

    #[test]
    fn rule_matches_both_ascii_punycode_and_utf8_idn() {
        let rule = RebindingDomainRule::parse("münchen.example").unwrap();
        assert!(rule.matches("xn--mnchen-3ya.example"));
        assert!(rule.matches("api.xn--mnchen-3ya.example."));
        assert!(rule.matches("münchen.example"));
        assert!(rule.matches("api.münchen.example"));
    }

    #[test]
    fn domain_status_requires_both_queried_name_and_cname_target_owner() {
        let rule = "10.0.0.6 (10.0.0.0/8) via elb.cloud.invalid";

        // Neither allowed -> asks for the queried domain first.
        let none = domain_status_with_rule("app.corp.example", rule, &[]);
        assert!(!none.is_covered);
        assert_eq!(none.target_domain.as_deref(), Some("elb.cloud.invalid"));
        assert_eq!(
            none.next_domain_to_allow.as_deref(),
            Some("app.corp.example")
        );

        // Only queried domain allowed -> STILL not covered; asks for the target owner.
        let only_qname = domain_status_with_rule(
            "app.corp.example",
            rule,
            &[("corp.example".to_owned(), true)],
        );
        assert!(!only_qname.is_covered);
        assert_eq!(
            only_qname.next_domain_to_allow.as_deref(),
            Some("elb.cloud.invalid")
        );

        // Both queried domain and target owner allowed -> covered.
        let both = domain_status_with_rule(
            "app.corp.example",
            rule,
            &[
                ("corp.example".to_owned(), true),
                ("elb.cloud.invalid".to_owned(), true),
            ],
        );
        assert!(both.is_covered);
        assert_eq!(both.next_domain_to_allow, None);

        // Multi-hop rule: even with queried name and terminal target allowed, an
        // unlisted intermediate hop must remain uncovered and be surfaced next.
        let multi = "10.0.0.1 (10.0.0.0/8) via hop.other.example, nas.corp.example";
        let missing_hop = domain_status_with_rule(
            "evil.example",
            multi,
            &[
                ("corp.example".to_owned(), true),
                ("evil.example".to_owned(), true),
            ],
        );
        assert!(!missing_hop.is_covered);
        assert_eq!(
            missing_hop.next_domain_to_allow.as_deref(),
            Some("hop.other.example")
        );

        let all_three = domain_status_with_rule(
            "evil.example",
            multi,
            &[
                ("corp.example".to_owned(), true),
                ("evil.example".to_owned(), true),
                ("hop.other.example".to_owned(), true),
            ],
        );
        assert!(all_three.is_covered);
        assert_eq!(all_three.next_domain_to_allow, None);
    }
}
