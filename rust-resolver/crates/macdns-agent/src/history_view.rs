// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Period and paging rules of the App's Queries page.
//!
//! The App still builds the lookup-history request it sends over XPC. These
//! rules decide what it asks for: which chart bar a click zooms into, the
//! buckets a period has, how far Show More goes, and when an automatic refresh
//! or an older page keeps what is already loaded.

use macdns_config::policy_metadata::HISTORY_SINGLE_LOOKUP_DAYS;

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
}
