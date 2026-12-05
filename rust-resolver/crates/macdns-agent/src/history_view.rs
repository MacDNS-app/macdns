// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Period and paging rules of the App's Queries page.
//!
//! The App still builds the lookup-history request it sends over XPC. These
//! rules decide what it asks for: which chart bar a click zooms into, the
//! buckets a period has, how far Show More goes, and when an automatic refresh
//! or an older page keeps what is already loaded.

use macdns_config::blocklist_catalog::Category;
use macdns_config::policy_metadata::HISTORY_SINGLE_LOOKUP_DAYS;
use std::collections::{BTreeMap, BTreeSet};

/// The most lookups or hosts one history request may ask for. The resolver's
/// history query (`macdns-resolver/src/history/query.rs`) rejects a larger one.
pub const MAX_REQUEST_LIMIT: i64 = 1000;

/// Hosts added by each Show More.
pub const HOST_STEP: i64 = 50;

const DAY_SECS: i64 = 86_400;

/// The ranges of the period picker (`Shared.QueryHistoryRange`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryRange {
    Hour,
    Day,
    Week,
    Month,
}

impl HistoryRange {
    pub fn from_wire(raw: &str) -> Option<Self> {
        Some(match raw {
            "1h" => Self::Hour,
            "24h" => Self::Day,
            "7d" => Self::Week,
            "30d" => Self::Month,
            _ => return None,
        })
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hour => "1h",
            Self::Day => "24h",
            Self::Week => "7d",
            Self::Month => "30d",
        }
    }
}

/// How long a zoomed bar lasts (`Shared.QueryHistoryZoom.Span`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZoomSpan {
    Hour,
    Day,
}

impl ZoomSpan {
    pub fn from_wire(raw: &str) -> Option<Self> {
        Some(match raw {
            "1h" => Self::Hour,
            "24h" => Self::Day,
            _ => return None,
        })
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hour => "1h",
            Self::Day => "24h",
        }
    }
}

/// One chart bar zoomed in, starting at `start` (Unix seconds).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Zoom {
    pub span: ZoomSpan,
    pub start: i64,
}

/// The range whose buckets the period has: a zoomed day has hourly ones like
/// 24H, a zoomed hour five-minute ones like 1H.
pub fn bucket_range(range: HistoryRange, zoom: Option<Zoom>) -> HistoryRange {
    match zoom.map(|zoom| zoom.span) {
        None => range,
        Some(ZoomSpan::Day) => HistoryRange::Day,
        Some(ZoomSpan::Hour) => HistoryRange::Hour,
    }
}

/// What a click on the bar starting at `bucket_start` zooms into: a day of 7D
/// or 30D, or an hour of 24H or of a zoomed day. `None` for a five-minute
/// bar, a bar that has not started, and an hour whose single lookups are gone.
pub fn zoom_into(
    range: HistoryRange,
    zoom: Option<Zoom>,
    bucket_start: i64,
    now: i64,
) -> Option<Zoom> {
    if bucket_start > now {
        return None;
    }
    match bucket_range(range, zoom) {
        HistoryRange::Week | HistoryRange::Month => Some(Zoom {
            span: ZoomSpan::Day,
            start: bucket_start,
        }),
        HistoryRange::Day => (bucket_start >= single_lookups_since(now)).then_some(Zoom {
            span: ZoomSpan::Hour,
            start: bucket_start,
        }),
        HistoryRange::Hour => None,
    }
}

/// Whether the zoomed period starts before the resolver's oldest kept single
/// lookup, so an empty log there means they were purged, not that none
/// matched. The unzoomed log covers only the kept days.
pub fn single_lookups_expired(zoom: Option<Zoom>, now: i64) -> bool {
    zoom.is_some_and(|zoom| zoom.start < single_lookups_since(now))
}

/// The start of the oldest single lookup the resolver keeps.
fn single_lookups_since(now: i64) -> i64 {
    now - i64::from(HISTORY_SINGLE_LOOKUP_DAYS) * DAY_SECS
}

/// The Top Hosts limit after Show More, or `None` when every host is shown or
/// the limit is already the most the resolver accepts.
pub fn next_host_limit(shown: i64, total_hosts: i64) -> Option<i64> {
    if shown >= total_hosts || shown >= MAX_REQUEST_LIMIT {
        return None;
    }
    Some((shown + HOST_STEP).min(MAX_REQUEST_LIMIT))
}

/// How many entries of the newest page (newest first) go on top of the loaded
/// log, whose newest entry is `loaded_newest_id`. `None` when the page does
/// not reach the loaded rows, so lookups between them would be missing: the
/// App then keeps what it has.
pub fn newest_log_prepend_count(
    newest_ids: &[i64],
    loaded_newest_id: Option<i64>,
) -> Option<usize> {
    let Some(loaded_newest_id) = loaded_newest_id else {
        return Some(newest_ids.len());
    };
    let newer = newest_ids
        .iter()
        .take_while(|id| **id > loaded_newest_id)
        .count();
    (newer < newest_ids.len()).then_some(newer)
}

/// The lookup filter (`Shared.QueryHistoryResultFilter`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultFilter {
    All,
    Answered,
    Blocked,
    NotFound,
    Failed,
}

impl ResultFilter {
    pub fn from_wire(raw: &str) -> Option<Self> {
        Some(match raw {
            "all" => Self::All,
            "answered" => Self::Answered,
            "blocked" => Self::Blocked,
            "notFound" => Self::NotFound,
            "failed" => Self::Failed,
            _ => return None,
        })
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Answered => "answered",
            Self::Blocked => "blocked",
            Self::NotFound => "notFound",
            Self::Failed => "failed",
        }
    }
}

/// The filters a list of lookups is loaded with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogFilter {
    pub result: ResultFilter,
    pub query: String,
    pub zoom: Option<Zoom>,
}

/// Whether an automatic refresh adds newer lookups on top of the loaded log
/// instead of reloading its first page. Only older pages the user loaded are
/// worth keeping, and only while they match the filters on screen.
pub fn adds_newer_log(
    is_automatic: bool,
    loaded_count: i64,
    page_size: i64,
    loaded_with: Option<&LogFilter>,
    current: &LogFilter,
) -> bool {
    is_automatic && loaded_count > page_size && loaded_with == Some(current)
}

/// The filters the next page of older lookups is asked with: those the list
/// came from. `None` while the filters on screen differ, because a reload for
/// them is coming and older rows from either filter would not belong to it.
pub fn older_log_filter<'a>(
    loaded_with: Option<&'a LogFilter>,
    current: &LogFilter,
) -> Option<&'a LogFilter> {
    loaded_with.filter(|loaded| *loaded == current)
}

/// Classifies one lookup row's outcome, matching `OUTCOME_SQL` in
/// `macdns-resolver/src/history/query.rs`.
pub fn classify_outcome(route: &str, rcode: i64) -> &'static str {
    if matches!(route, "blocked" | "rebinding") {
        "blocked"
    } else if matches!(route, "failed" | "invalid") || matches!(rcode, 2 | 5) {
        "failed"
    } else if rcode == 3 {
        "notFound"
    } else if rcode == 0 {
        "answered"
    } else {
        "other"
    }
}

/// Returns the outcome most of a host's lookups had. Ties go to the earlier
/// case in `["answered", "blocked", "notFound", "failed"]`.
pub fn dominant_outcome(count: i64, blocked: i64, not_found: i64, failed: i64) -> &'static str {
    let answered = count
        .saturating_sub(blocked)
        .saturating_sub(not_found)
        .saturating_sub(failed)
        .max(0);
    let counts = [
        ("answered", answered),
        ("blocked", blocked),
        ("notFound", not_found),
        ("failed", failed),
    ];
    let mut best = counts[0];
    for candidate in &counts[1..] {
        if candidate.1 > best.1 {
            best = *candidate;
        }
    }
    best.0
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderCountInput {
    pub name: String,
    pub count: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnswerSourceKind {
    Provider,
    Route,
}

impl AnswerSourceKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Provider => "provider",
            Self::Route => "route",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnswerSource {
    pub kind: AnswerSourceKind,
    pub name: String,
    pub count: i64,
    pub percent: i64,
    pub under_one_percent: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnswerSourcesSummary {
    pub total: i64,
    pub sources: Vec<AnswerSource>,
}

/// Top three answer sources for a host, expanding the `"provider"` route into
/// individual providers when `providers` is non-empty.
pub fn answer_sources(
    routes: &[(String, i64)],
    providers: &[ProviderCountInput],
) -> AnswerSourcesSummary {
    let total = routes
        .iter()
        .filter(|(_, count)| *count > 0)
        .fold(0i64, |acc, (_, count)| acc.saturating_add(*count));

    let mut parts: Vec<(AnswerSourceKind, &str, i64)> = Vec::new();
    for (route, count) in routes {
        if *count <= 0 {
            continue;
        }
        if route == "provider" && !providers.is_empty() {
            for provider in providers {
                parts.push((
                    AnswerSourceKind::Provider,
                    provider.name.as_str(),
                    provider.count,
                ));
            }
        } else {
            parts.push((AnswerSourceKind::Route, route.as_str(), *count));
        }
    }

    parts.sort_by(|a, b| {
        b.2.cmp(&a.2)
            .then_with(|| a.1.cmp(b.1))
            .then_with(|| a.0.as_str().cmp(b.0.as_str()))
    });

    let sources = parts
        .into_iter()
        .take(3)
        .map(|(kind, name, count)| {
            let percent = if count > 0 && total > 0 {
                ((count as f64) / (total as f64) * 100.0).round() as i64
            } else {
                0
            };
            let under_one_percent =
                count > 0 && total > 0 && i128::from(count) * 100 < i128::from(total);
            AnswerSource {
                kind,
                name: name.to_owned(),
                count,
                percent,
                under_one_percent,
            }
        })
        .collect();

    AnswerSourcesSummary { total, sources }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivityEntryInput {
    pub domain: String,
    pub category: String,
    pub block_count: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivitySummary {
    pub filtered_indices: Vec<i64>,
    pub domain_count: i64,
    pub total_blocks: i64,
    pub top_category: Option<String>,
}

fn activity_category_rank(category: &str) -> (usize, &str) {
    if let Some(pos) = Category::ALL
        .iter()
        .position(|item| item.identifier() == category)
    {
        (pos, category)
    } else if category == "rebinding" {
        (Category::ALL.len(), category)
    } else {
        (Category::ALL.len() + 1, category)
    }
}

/// Filters, sorts, and summarizes blocked-domain activity rows.
pub fn activity_summary(
    category_filter: Option<&str>,
    entries: &[ActivityEntryInput],
) -> ActivitySummary {
    let mut matching: Vec<(usize, &ActivityEntryInput)> = entries
        .iter()
        .enumerate()
        .filter(|(_, entry)| category_filter.is_none_or(|filter| entry.category == filter))
        .collect();

    matching.sort_by(|(idx_a, a), (idx_b, b)| {
        b.block_count
            .cmp(&a.block_count)
            .then_with(|| a.domain.cmp(&b.domain))
            .then_with(|| idx_a.cmp(idx_b))
    });

    let mut distinct_domains = BTreeSet::new();
    let mut total_blocks: i64 = 0;
    let mut per_category: BTreeMap<&str, i64> = BTreeMap::new();
    for (_, entry) in &matching {
        distinct_domains.insert(entry.domain.as_str());
        total_blocks = total_blocks.saturating_add(entry.block_count);
        let sum = per_category.entry(entry.category.as_str()).or_insert(0);
        *sum = sum.saturating_add(entry.block_count);
    }

    let top_category = per_category
        .into_iter()
        .min_by(|(cat_a, sum_a), (cat_b, sum_b)| {
            sum_b
                .cmp(sum_a)
                .then_with(|| activity_category_rank(cat_a).cmp(&activity_category_rank(cat_b)))
        })
        .map(|(cat, _)| cat.to_owned());

    ActivitySummary {
        filtered_indices: matching.into_iter().map(|(idx, _)| idx as i64).collect(),
        domain_count: distinct_domains.len() as i64,
        total_blocks,
        top_category,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn show_more_steps_by_fifty_up_to_the_request_cap() {
        let mut limits = Vec::new();
        let mut shown = 10;
        while let Some(next) = next_host_limit(shown, 5000) {
            assert!(next <= MAX_REQUEST_LIMIT);
            limits.push(next);
            shown = next;
        }
        assert_eq!(limits.first(), Some(&60));
        assert_eq!(&limits[limits.len() - 2..], [960, 1000]);
        assert_eq!(shown, MAX_REQUEST_LIMIT);
    }

    /// Short-interval refreshes stack newer lookups on top and keep older
    /// pages: two pages loaded, then three ticks bringing two new lookups,
    /// none, one.
    #[test]
    fn short_interval_refreshes_stack_newer_lookups_and_keep_older_pages() {
        let mut loaded: Vec<i64> = (1..=400).rev().collect();
        for newest_id in [402, 402, 403] {
            let newest: Vec<i64> = (newest_id - MAX_REQUEST_LIMIT + 1..=newest_id)
                .rev()
                .collect();
            let count = newest_log_prepend_count(&newest, loaded.first().copied())
                .expect("the newest page reaches the loaded log");
            loaded = newest[..count].iter().copied().chain(loaded).collect();
        }
        assert_eq!(&loaded[..4], [403, 402, 401, 400]);
        assert_eq!(loaded.len(), 403);
        assert_eq!(loaded.last(), Some(&1));
    }

    /// An hour of 24H is offered for zooming exactly while the empty log of
    /// that zoom would not blame expired single lookups.
    #[test]
    fn zooming_and_the_expired_note_agree_on_the_kept_days() {
        let now = 1_762_517_825;
        let since = now - i64::from(HISTORY_SINGLE_LOOKUP_DAYS) * DAY_SECS;
        for start in [since - 3600, since - 1, since, since + 1, now - 3600] {
            let zoom = Zoom {
                span: ZoomSpan::Hour,
                start,
            };
            assert_eq!(
                zoom_into(HistoryRange::Day, None, start, now).is_some(),
                !single_lookups_expired(Some(zoom), now),
                "start {start}"
            );
        }
        assert!(!single_lookups_expired(None, now));
    }

    #[test]
    fn classify_outcome_matches_sql_precedence() {
        assert_eq!(classify_outcome("blocked", 0), "blocked");
        assert_eq!(classify_outcome("blocked", 3), "blocked");
        assert_eq!(classify_outcome("rebinding", 2), "blocked");
        assert_eq!(classify_outcome("failed", 0), "failed");
        assert_eq!(classify_outcome("invalid", 3), "failed");
        assert_eq!(classify_outcome("provider", 2), "failed");
        assert_eq!(classify_outcome("forward", 5), "failed");
        assert_eq!(classify_outcome("provider", 3), "notFound");
        assert_eq!(classify_outcome("cache", 0), "answered");
        assert_eq!(classify_outcome("provider", 1), "other");
        assert_eq!(classify_outcome("provider", 4), "other");
    }

    #[test]
    fn dominant_outcome_clamps_answered_and_breaks_ties_in_order() {
        assert_eq!(dominant_outcome(0, 0, 0, 0), "answered");
        assert_eq!(dominant_outcome(10, 5, 0, 0), "answered");
        assert_eq!(dominant_outcome(10, 6, 0, 0), "blocked");
        assert_eq!(dominant_outcome(10, 4, 4, 2), "blocked");
        assert_eq!(dominant_outcome(10, 1, 5, 4), "notFound");
        assert_eq!(dominant_outcome(10, 0, 0, 10), "failed");
        assert_eq!(dominant_outcome(3, 5, 0, 0), "blocked");
    }

    #[test]
    fn answer_sources_expands_providers_slices_top_three_and_flags_under_one_percent() {
        let routes = vec![
            ("cache".to_owned(), 100),
            ("provider".to_owned(), 99),
            ("stale".to_owned(), 1),
            ("blocked".to_owned(), 0),
        ];
        let providers = vec![
            ProviderCountInput {
                name: "Cloudflare".to_owned(),
                count: 60,
            },
            ProviderCountInput {
                name: "Quad9".to_owned(),
                count: 39,
            },
        ];
        let summary = answer_sources(&routes, &providers);
        assert_eq!(summary.total, 200);
        assert_eq!(summary.sources.len(), 3);
        assert_eq!(summary.sources[0].kind, AnswerSourceKind::Route);
        assert_eq!(summary.sources[0].name, "cache");
        assert_eq!(summary.sources[0].percent, 50);
        assert!(!summary.sources[0].under_one_percent);
        assert_eq!(summary.sources[1].kind, AnswerSourceKind::Provider);
        assert_eq!(summary.sources[1].name, "Cloudflare");
        assert_eq!(summary.sources[1].percent, 30);
        assert_eq!(summary.sources[2].kind, AnswerSourceKind::Provider);
        assert_eq!(summary.sources[2].name, "Quad9");
        assert_eq!(summary.sources[2].percent, 20);

        let tiny = answer_sources(&[("cache".to_owned(), 200), ("stale".to_owned(), 1)], &[]);
        assert_eq!(tiny.total, 201);
        assert_eq!(tiny.sources[1].percent, 0);
        assert!(tiny.sources[1].under_one_percent);
    }

    #[test]
    fn activity_summary_filters_sorts_and_breaks_category_ties_canonically() {
        let entries = vec![
            ActivityEntryInput {
                domain: "b.example".to_owned(),
                category: "rebinding".to_owned(),
                block_count: 5,
            },
            ActivityEntryInput {
                domain: "a.example".to_owned(),
                category: "ads_tracking".to_owned(),
                block_count: 5,
            },
            ActivityEntryInput {
                domain: "a.example".to_owned(),
                category: "misc".to_owned(),
                block_count: 2,
            },
        ];
        let all = activity_summary(None, &entries);
        assert_eq!(all.filtered_indices, vec![1, 0, 2]);
        assert_eq!(all.domain_count, 2);
        assert_eq!(all.total_blocks, 12);
        assert_eq!(all.top_category.as_deref(), Some("ads_tracking"));

        let rebinding = activity_summary(Some("rebinding"), &entries);
        assert_eq!(rebinding.filtered_indices, vec![0]);
        assert_eq!(rebinding.domain_count, 1);
        assert_eq!(rebinding.total_blocks, 5);
        assert_eq!(rebinding.top_category.as_deref(), Some("rebinding"));

        let empty = activity_summary(Some("gambling"), &entries);
        assert!(empty.filtered_indices.is_empty());
        assert_eq!(empty.domain_count, 0);
        assert_eq!(empty.total_blocks, 0);
        assert_eq!(empty.top_category, None);
    }
}
