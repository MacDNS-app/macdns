// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Allowed values and defaults of the user settings the App edits and the
//! resolver enforces: lookup-history choices, DoH providers, DoH dispatch
//! modes and Local Record types. The App reads them, and the blocklist catalog
//! (`blocklist_catalog`), through the `policy_metadata` op, so there is one
//! list. Display names stay in the App, because they are presentation.

/// Days of lookup history kept.
pub const HISTORY_RETENTION_DAY_CHOICES: [u32; 4] = [7, 14, 30, 90];
/// Popular hosts kept fresh. 0 turns popular-host prefetch off.
pub const HISTORY_POPULAR_COUNT_CHOICES: [u32; 6] = [0, 100, 250, 500, 1000, 2000];
/// Days of history that rank popular hosts, never more than the retention.
pub const HISTORY_POPULAR_DAY_CHOICES: [u32; 4] = [1, 7, 14, 30];

pub const HISTORY_DEFAULT_ENABLED: bool = true;
pub const HISTORY_DEFAULT_RETENTION_DAYS: u32 = 30;
pub const HISTORY_DEFAULT_POPULAR_COUNT: u32 = 0;
pub const HISTORY_DEFAULT_POPULAR_DAYS: u32 = 7;
/// Days the history store keeps single lookups, and so five-minute buckets,
/// whatever the retention. Shorter than every retention choice.
pub const HISTORY_SINGLE_LOOKUP_DAYS: u32 = 7;

/// Every DoH provider id, in the canonical order the resolver queries them.
pub const DOH_PROVIDER_IDS: [&str; 3] = ["cloudflare", "google", "quad9"];
pub const DOH_DEFAULT_PROVIDER_IDS: [&str; 3] = DOH_PROVIDER_IDS;

/// DoH dispatch modes, indexed by the value `dns_configure` takes.
pub const DOH_DISPATCH_MODE_IDS: [&str; 3] = ["parallel", "staggeredParallel", "sequentialTimeout"];
pub const DOH_DEFAULT_DISPATCH_MODE: &str = "staggeredParallel";

/// The record types the Local Records editors offer, in picker order. The
/// save gate accepts more (`policy_semantic`), but these are the ones a user
/// adds.
pub const LOCAL_RECORD_TYPES: [&str; 7] = ["A", "AAAA", "CNAME", "MX", "TXT", "PTR", "NS"];

/// DNS rebinding protection defaults and IP range identifiers in canonical
/// order. All ranges are blocked by default (fail-closed).
pub const REBINDING_DEFAULT_ENABLED: bool = true;
pub const REBINDING_RANGE_IDS: [&str; 8] = [
    "rfc1918_10",
    "rfc1918_172",
    "rfc1918_192",
    "cgnat",
    "loopback",
    "link_local",
    "ipv6_ula",
    "special_use",
];
pub const REBINDING_DEFAULT_BLOCKED_RANGE_IDS: [&str; 8] = REBINDING_RANGE_IDS;

/// Validates and orders rebinding range ids in `ranges`, deduplicated in
/// canonical order. Returns `None` if any element is unknown so callers can
/// reject malformed writes and fail closed on reads. An explicit empty slice
/// returns `Some([])`.
pub fn parse_rebinding_ranges<S: AsRef<str>>(ranges: &[S]) -> Option<Vec<&'static str>> {
    if ranges
        .iter()
        .any(|raw| !REBINDING_RANGE_IDS.contains(&raw.as_ref()))
    {
        return None;
    }
    Some(
        REBINDING_RANGE_IDS
            .into_iter()
            .filter(|id| ranges.iter().any(|raw| raw.as_ref() == *id))
            .collect(),
    )
}

/// The known provider ids in `providers`, once each and in canonical order.
/// Ids are case-sensitive. When none is known the result is the default set,
/// so the resolver always has a provider to query.
pub fn canonicalize_doh_providers<S: AsRef<str>>(providers: &[S]) -> Vec<&'static str> {
    let selected: Vec<&'static str> = DOH_PROVIDER_IDS
        .into_iter()
        .filter(|id| providers.iter().any(|raw| raw.as_ref() == *id))
        .collect();
    if selected.is_empty() {
        DOH_DEFAULT_PROVIDER_IDS.to_vec()
    } else {
        selected
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_allowed_choices() {
        assert!(HISTORY_RETENTION_DAY_CHOICES.contains(&HISTORY_DEFAULT_RETENTION_DAYS));
        assert!(HISTORY_POPULAR_COUNT_CHOICES.contains(&HISTORY_DEFAULT_POPULAR_COUNT));
        assert!(HISTORY_POPULAR_DAY_CHOICES.contains(&HISTORY_DEFAULT_POPULAR_DAYS));
        const { assert!(HISTORY_DEFAULT_POPULAR_DAYS <= HISTORY_DEFAULT_RETENTION_DAYS) };
        assert!(DOH_DISPATCH_MODE_IDS.contains(&DOH_DEFAULT_DISPATCH_MODE));
        assert!(DOH_DEFAULT_PROVIDER_IDS
            .iter()
            .all(|id| DOH_PROVIDER_IDS.contains(id)));
        assert!(REBINDING_DEFAULT_BLOCKED_RANGE_IDS
            .iter()
            .all(|id| REBINDING_RANGE_IDS.contains(id)));
    }

    #[test]
    fn parse_rebinding_ranges_keeps_known_ids_in_order_allows_empty_and_rejects_unknown() {
        assert_eq!(
            parse_rebinding_ranges(&["loopback", "rfc1918_10", "loopback"]),
            Some(vec!["rfc1918_10", "loopback"])
        );
        assert_eq!(parse_rebinding_ranges::<&str>(&[]), Some(vec![]));
        assert_eq!(parse_rebinding_ranges(&["bogus"]), None);
        assert_eq!(parse_rebinding_ranges(&["rfc1918_10", "bogus"]), None);
    }

    #[test]
    fn single_lookups_never_outlive_any_retention() {
        assert!(HISTORY_RETENTION_DAY_CHOICES
            .iter()
            .all(|days| HISTORY_SINGLE_LOOKUP_DAYS <= *days));
    }

    #[test]
    fn every_popular_day_choice_fits_some_retention() {
        let longest = HISTORY_RETENTION_DAY_CHOICES.iter().max().copied();
        assert!(HISTORY_POPULAR_DAY_CHOICES
            .iter()
            .all(|days| Some(*days) <= longest));
    }

    #[test]
    fn canonicalize_keeps_known_ids_in_canonical_order() {
        assert_eq!(
            canonicalize_doh_providers(&["quad9", "cloudflare", "quad9"]),
            ["cloudflare", "quad9"]
        );
        assert_eq!(
            canonicalize_doh_providers(&["Google"]),
            DOH_DEFAULT_PROVIDER_IDS
        );
        assert_eq!(
            canonicalize_doh_providers::<&str>(&[]),
            DOH_DEFAULT_PROVIDER_IDS
        );
    }
}
