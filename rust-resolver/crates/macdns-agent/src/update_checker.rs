// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Sparkle appcast update checker with Foundation `.numeric` version comparison,
//! bounded retry scheduling, and [`NetworkReadyGate`] deferral.

use crate::network_ready::NetworkReadyGate;
use crate::traits::{BoxFuture, UpdateHttpError, UpdateHttpResponse, UpdateHttpTransport};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;

/// Must stay identical to `SPARKLE_FEED_URL` in `helper.mk`.
pub const APPCAST_FEED_URL: &str =
    "https://raw.githubusercontent.com/MacDNS-app/macdns/main/appcast.xml";

/// Bounded backoff delays (seconds) for each scheduled check before the next 2 h cycle.
pub const INITIAL_RETRY_DELAYS: [f64; 3] = [15.0, 60.0, 300.0];

/// Interval (seconds) between scheduled update checks (2 hours).
pub const CHECK_INTERVAL_SECS: f64 = 7200.0;

/// HTTP timeout (seconds) for fetching the appcast feed.
pub const REQUEST_TIMEOUT_SECS: f64 = 30.0;

/// Lightweight cooperative cancellation token (no external crate required).
#[derive(Clone, Default)]
pub struct CancelToken {
    cancelled: Arc<AtomicBool>,
    notify: Arc<Notify>,
}

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        if !self.cancelled.swap(true, AtomicOrdering::SeqCst) {
            self.notify.notify_waiters();
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(AtomicOrdering::SeqCst)
    }

    pub async fn cancelled(&self) {
        let notified = self.notify.notified();
        tokio::pin!(notified);
        if self.is_cancelled() {
            return;
        }
        notified.as_mut().enable();
        if self.is_cancelled() {
            return;
        }
        notified.await;
    }
}

/// Compares two version strings with Foundation `String.compare(_:options: .numeric)` semantics:
/// contiguous ASCII digit runs are compared by numeric value (arbitrary length, leading zeros
/// ignored), non-digit characters by Unicode scalar value, and shorter prefixes sort before
/// longer extensions (`"2.8" < "2.8.0"`, `"2.8.0" < "2.8.0-beta.1"`).
pub fn compare_versions_numeric(lhs: &str, rhs: &str) -> Ordering {
    let mut a = lhs;
    let mut b = rhs;

    loop {
        match (a.chars().next(), b.chars().next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(ca), Some(cb)) if ca.is_ascii_digit() && cb.is_ascii_digit() => {
                let a_end = a.find(|c: char| !c.is_ascii_digit()).unwrap_or(a.len());
                let b_end = b.find(|c: char| !c.is_ascii_digit()).unwrap_or(b.len());

                let a_digits = a[..a_end].trim_start_matches('0');
                let b_digits = b[..b_end].trim_start_matches('0');

                let ord = a_digits
                    .len()
                    .cmp(&b_digits.len())
                    .then_with(|| a_digits.cmp(b_digits));
                if ord != Ordering::Equal {
                    return ord;
                }
                a = &a[a_end..];
                b = &b[b_end..];
            }
            (Some(ca), Some(cb)) => {
                let ord = ca.cmp(&cb);
                if ord != Ordering::Equal {
                    return ord;
                }
                a = &a[ca.len_utf8()..];
                b = &b[cb.len_utf8()..];
            }
        }
    }
}

/// Parses the latest version from Sparkle appcast XML bytes.
///
/// Decodes as UTF-8 (returning `None` on invalid UTF-8). Searches the entire
/// document for `<sparkle:shortVersionString>([^<]+)</sparkle:shortVersionString>`
/// first and returns capture group 1 verbatim (no trimming). Falls back to
/// `<sparkle:version>([^<]+)</sparkle:version>` only when no non-empty
/// `shortVersionString` matched.
pub fn parse_appcast_version(data: &[u8]) -> Option<String> {
    let xml = std::str::from_utf8(data).ok()?;
    extract_tag_text(
        xml,
        "<sparkle:shortVersionString>",
        "</sparkle:shortVersionString>",
    )
    .or_else(|| extract_tag_text(xml, "<sparkle:version>", "</sparkle:version>"))
}

fn extract_tag_text(xml: &str, open: &str, close: &str) -> Option<String> {
    let mut cursor = 0;
    while let Some(rel_start) = xml[cursor..].find(open) {
        let content_start = cursor + rel_start + open.len();
        let rest = &xml[content_start..];
        let lt_pos = rest.find('<')?;
        if lt_pos > 0 && rest[lt_pos..].starts_with(close) {
            return Some(rest[..lt_pos].to_owned());
        }
        cursor = content_start;
    }
    None
}

/// Version comparison result matching Swift `UpdateInfo`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateInfo {
    pub current_version: String,
    pub latest_version: String,
    pub is_update_available: bool,
}

impl UpdateInfo {
    pub fn new(current_version: impl Into<String>, latest_version: impl Into<String>) -> Self {
        let current_version = current_version.into();
        let latest_version = latest_version.into();
        let is_update_available =
            compare_versions_numeric(&latest_version, &current_version) == Ordering::Greater;
        Self {
            current_version,
            latest_version,
            is_update_available,
        }
    }
}

/// Production [`UpdateHttpTransport`] backed by `reqwest`.
pub struct ReqwestUpdateHttpTransport {
    client: reqwest::Client,
}

impl ReqwestUpdateHttpTransport {
    pub fn new() -> Result<Self, UpdateHttpError> {
        let client = reqwest::Client::builder()
            .build()
            .map_err(|err| UpdateHttpError::Transport(err.to_string()))?;
        Ok(Self { client })
    }
}

impl UpdateHttpTransport for ReqwestUpdateHttpTransport {
    fn get<'a>(
        &'a self,
        url: &'a str,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<UpdateHttpResponse, UpdateHttpError>> {
        Box::pin(async move {
            let parsed = reqwest::Url::parse(url)
                .map_err(|err| UpdateHttpError::InvalidUrl(err.to_string()))?;
            let mut response = self
                .client
                .get(parsed)
                .timeout(timeout)
                .header(reqwest::header::CACHE_CONTROL, "no-cache")
                .header(reqwest::header::PRAGMA, "no-cache")
                .send()
                .await
                .map_err(|err| {
                    if err.is_timeout() {
                        UpdateHttpError::Timeout
                    } else {
                        UpdateHttpError::Transport(err.to_string())
                    }
                })?;
            let status_code = response.status().as_u16();
            const MAX_APPCAST_BYTES: usize = 512 * 1024;
            let mut body = Vec::new();
            while let Some(chunk) = response
                .chunk()
                .await
                .map_err(|err| UpdateHttpError::Transport(err.to_string()))?
            {
                if body.len().saturating_add(chunk.len()) > MAX_APPCAST_BYTES {
                    return Err(UpdateHttpError::Transport(format!(
                        "Appcast response exceeded {MAX_APPCAST_BYTES} bytes"
                    )));
                }
                body.extend_from_slice(&chunk);
            }
            Ok(UpdateHttpResponse { status_code, body })
        })
    }
}

type VersionProvider = Arc<dyn Fn() -> String + Send + Sync>;
type UpdateAvailableHook = Arc<dyn Fn() + Send + Sync>;

/// Checks `appcast.xml` and notifies the App when an update is available.
pub struct UpdateChecker {
    feed_url: String,
    transport: Arc<dyn UpdateHttpTransport>,
    current_version_provider: VersionProvider,
    cached_update_info: Mutex<Option<UpdateInfo>>,
    on_update_available: Mutex<Option<UpdateAvailableHook>>,
}

impl UpdateChecker {
    pub fn new(
        feed_url: impl Into<String>,
        transport: Arc<dyn UpdateHttpTransport>,
        current_version_provider: VersionProvider,
    ) -> Self {
        Self {
            feed_url: feed_url.into(),
            transport,
            current_version_provider,
            cached_update_info: Mutex::new(None),
            on_update_available: Mutex::new(None),
        }
    }

    pub fn set_on_update_available(&self, hook: Option<UpdateAvailableHook>) {
        *self
            .on_update_available
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = hook;
    }

    pub fn get_cached_update_info(&self) -> Option<UpdateInfo> {
        self.cached_update_info
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Fetches the appcast feed, updates the cached [`UpdateInfo`], and fires
    /// `on_update_available` when a newer version is advertised.
    pub async fn check_for_updates(&self) -> Option<UpdateInfo> {
        if self.feed_url.is_empty()
            || (!self.feed_url.starts_with("https://") && !self.feed_url.starts_with("http://"))
        {
            log::error!("Invalid appcast URL");
            return None;
        }

        let response = match self
            .transport
            .get(
                &self.feed_url,
                Duration::from_secs_f64(REQUEST_TIMEOUT_SECS),
            )
            .await
        {
            Ok(response) => response,
            Err(err) => {
                log::error!("Failed to check for updates: {err}");
                return None;
            }
        };

        if response.status_code != 200 {
            log::error!(
                "Failed to fetch appcast: invalid response (HTTP {})",
                response.status_code
            );
            return None;
        }

        let Some(latest_version) = parse_appcast_version(&response.body) else {
            log::error!("Failed to parse appcast version");
            return None;
        };

        let current_version = (self.current_version_provider)();
        let info = UpdateInfo::new(current_version, latest_version);

        *self
            .cached_update_info
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(info.clone());

        if info.is_update_available {
            log::info!(
                "Update available: {} -> {}",
                info.current_version,
                info.latest_version
            );
            let hook = self
                .on_update_available
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if let Some(hook) = hook {
                hook();
            }
        }

        Some(info)
    }

    pub async fn check_for_updates_with_bounded_retry(
        &self,
        cancel: Option<&CancelToken>,
    ) -> Option<UpdateInfo> {
        Self::with_bounded_retry(&INITIAL_RETRY_DELAYS, cancel, || self.check_for_updates()).await
    }

    /// Runs `check` immediately and retries up to `retry_delays.len()` times on `None`.
    /// Stops immediately when `cancel` is triggered or the schedule is exhausted.
    pub async fn with_bounded_retry<F, Fut>(
        retry_delays: &[f64],
        cancel: Option<&CancelToken>,
        mut check: F,
    ) -> Option<UpdateInfo>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Option<UpdateInfo>>,
    {
        let mut attempt = 0usize;
        loop {
            if cancel.is_some_and(CancelToken::is_cancelled) {
                return None;
            }
            if let Some(info) = check().await {
                return Some(info);
            }
            attempt += 1;
            if attempt > retry_delays.len() {
                log::warn!("Update check gave up after {attempt} attempts");
                return None;
            }
            let delay = Duration::from_secs_f64(retry_delays[attempt - 1].max(0.0));
            if let Some(token) = cancel {
                tokio::select! {
                    biased;
                    () = token.cancelled() => return None,
                    () = tokio::time::sleep(delay) => {}
                }
            } else {
                tokio::time::sleep(delay).await;
            }
        }
    }

    /// Runs periodic update checks behind `gate`, waiting for each check to finish
    /// before sleeping `interval`. Independent of license and resolver state.
    pub async fn run_scheduled_checks<F, Fut>(
        interval: Duration,
        gate: NetworkReadyGate,
        cancel: Option<CancelToken>,
        mut check: F,
    ) where
        F: FnMut() -> Fut,
        Fut: Future<Output = ()>,
    {
        if let Some(ref token) = cancel {
            tokio::select! {
                biased;
                () = token.cancelled() => return,
                () = gate.wait() => {}
            }
            if token.is_cancelled() {
                return;
            }
        } else {
            gate.wait().await;
        }

        loop {
            if cancel.as_ref().is_some_and(CancelToken::is_cancelled) {
                return;
            }
            check().await;
            if cancel.as_ref().is_some_and(CancelToken::is_cancelled) {
                return;
            }
            if let Some(ref token) = cancel {
                tokio::select! {
                    biased;
                    () = token.cancelled() => return,
                    () = tokio::time::sleep(interval) => {}
                }
            } else {
                tokio::time::sleep(interval).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

    struct StaticTransport {
        response: Result<UpdateHttpResponse, UpdateHttpError>,
    }

    impl UpdateHttpTransport for StaticTransport {
        fn get<'a>(
            &'a self,
            _url: &'a str,
            _timeout: Duration,
        ) -> BoxFuture<'a, Result<UpdateHttpResponse, UpdateHttpError>> {
            let result = self.response.clone();
            Box::pin(async move { result })
        }
    }

    // --- 9 cases ported from UpdateCheckSchedulingPolicyTests.swift ---

    #[tokio::test]
    async fn transient_failure_retries_within_bounds() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let info = UpdateInfo::new("1.0.0", "1.1.0");
        let a = Arc::clone(&attempts);
        let result = UpdateChecker::with_bounded_retry(&[0.01, 0.01, 0.01], None, move || {
            let n = a.fetch_add(1, AtomicOrdering::SeqCst) + 1;
            let info = info.clone();
            async move { (n >= 3).then_some(info) }
        })
        .await;

        assert_eq!(
            result.as_ref().map(|i| i.latest_version.as_str()),
            Some("1.1.0")
        );
        assert_eq!(attempts.load(AtomicOrdering::SeqCst), 3);
    }

    #[tokio::test]
    async fn retries_stop_when_backoff_schedule_is_exhausted() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let a = Arc::clone(&attempts);
        let result = UpdateChecker::with_bounded_retry(&[0.01, 0.01], None, move || {
            a.fetch_add(1, AtomicOrdering::SeqCst);
            async { None }
        })
        .await;

        assert!(result.is_none());
        assert_eq!(
            attempts.load(AtomicOrdering::SeqCst),
            3,
            "one immediate attempt plus one per configured backoff delay"
        );
    }

    #[tokio::test]
    async fn success_stops_retries() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let info = UpdateInfo::new("1.0.0", "1.1.0");
        let a = Arc::clone(&attempts);
        let result = UpdateChecker::with_bounded_retry(&[60.0, 60.0], None, move || {
            a.fetch_add(1, AtomicOrdering::SeqCst);
            let info = info.clone();
            async move { Some(info) }
        })
        .await;

        assert!(result.is_some());
        assert_eq!(attempts.load(AtomicOrdering::SeqCst), 1);
    }

    #[tokio::test]
    async fn cancellation_stops_pending_retry() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let first_attempt = Arc::new(Notify::new());
        let cancel = CancelToken::new();

        let a = Arc::clone(&attempts);
        let fa = Arc::clone(&first_attempt);
        let tok = cancel.clone();
        let handle = tokio::spawn(async move {
            UpdateChecker::with_bounded_retry(&[60.0, 60.0], Some(&tok), move || {
                let a = Arc::clone(&a);
                let fa = Arc::clone(&fa);
                async move {
                    if a.fetch_add(1, AtomicOrdering::SeqCst) == 0 {
                        fa.notify_one();
                    }
                    None
                }
            })
            .await
        });

        first_attempt.notified().await;
        cancel.cancel();
        let result = handle.await.unwrap();
        assert!(result.is_none());
        assert_eq!(
            attempts.load(AtomicOrdering::SeqCst),
            1,
            "a cancelled agent shutdown must not run another attempt"
        );
    }

    #[test]
    fn initial_retry_schedule_is_bounded() {
        assert!(!INITIAL_RETRY_DELAYS.is_empty());
        let mut sorted = INITIAL_RETRY_DELAYS.to_vec();
        sorted.sort_by(|a, b| a.total_cmp(b));
        assert_eq!(
            INITIAL_RETRY_DELAYS.as_slice(),
            sorted.as_slice(),
            "backoff must not shrink between attempts"
        );
    }

    #[tokio::test]
    async fn scheduled_checks_repeat_without_license_or_resolver_activity() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let repeated = Arc::new(Notify::new());
        let cancel = CancelToken::new();

        let a = Arc::clone(&attempts);
        let r = Arc::clone(&repeated);
        let tok = cancel.clone();
        let handle = tokio::spawn(async move {
            UpdateChecker::run_scheduled_checks(
                Duration::from_millis(10),
                NetworkReadyGate::already_ready(),
                Some(tok),
                move || {
                    let a = Arc::clone(&a);
                    let r = Arc::clone(&r);
                    async move {
                        if a.fetch_add(1, AtomicOrdering::SeqCst) + 1 == 2 {
                            r.notify_one();
                        }
                    }
                },
            )
            .await;
        });

        repeated.notified().await;
        cancel.cancel();
        handle.await.unwrap();
        assert!(attempts.load(AtomicOrdering::SeqCst) >= 2);
    }

    #[tokio::test]
    async fn scheduled_check_cancellation_does_not_start_work_after_network_gate_opens() {
        let gate = NetworkReadyGate::new();
        let attempts = Arc::new(AtomicUsize::new(0));
        let cancel = CancelToken::new();

        let g = gate.clone();
        let a = Arc::clone(&attempts);
        let tok = cancel.clone();
        let handle = tokio::spawn(async move {
            UpdateChecker::run_scheduled_checks(
                Duration::from_secs(3600),
                g,
                Some(tok),
                move || {
                    let a = Arc::clone(&a);
                    async move {
                        a.fetch_add(1, AtomicOrdering::SeqCst);
                    }
                },
            )
            .await;
        });

        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(attempts.load(AtomicOrdering::SeqCst), 0);
        cancel.cancel();
        gate.mark_ready("after-cancel", None);
        handle.await.unwrap();
        assert_eq!(attempts.load(AtomicOrdering::SeqCst), 0);
    }

    #[tokio::test]
    async fn scheduled_checks_wait_for_previous_check_to_finish() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let cancel = CancelToken::new();

        let a = Arc::clone(&attempts);
        let ent = Arc::clone(&entered);
        let rel = Arc::clone(&release);
        let tok = cancel.clone();
        let handle = tokio::spawn(async move {
            UpdateChecker::run_scheduled_checks(
                Duration::ZERO,
                NetworkReadyGate::already_ready(),
                Some(tok),
                move || {
                    let a = Arc::clone(&a);
                    let ent = Arc::clone(&ent);
                    let rel = Arc::clone(&rel);
                    async move {
                        a.fetch_add(1, AtomicOrdering::SeqCst);
                        ent.notify_one();
                        rel.notified().await;
                    }
                },
            )
            .await;
        });

        entered.notified().await;
        assert_eq!(attempts.load(AtomicOrdering::SeqCst), 1);
        cancel.cancel();
        release.notify_one();
        handle.await.unwrap();
        assert_eq!(attempts.load(AtomicOrdering::SeqCst), 1);
    }

    #[test]
    fn agent_feed_matches_canonical_build_feed() {
        let helper_mk = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../helper.mk");
        let contents = std::fs::read_to_string(&helper_mk)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", helper_mk.display()));
        let build_feed = contents
            .lines()
            .find(|line| line.starts_with("SPARKLE_FEED_URL"))
            .and_then(|line| line.split_once('='))
            .map(|(_, rhs)| rhs.trim())
            .expect("SPARKLE_FEED_URL missing from helper.mk");

        assert_eq!(
            APPCAST_FEED_URL, build_feed,
            "the agent must poll the same appcast feed Sparkle is built against"
        );
    }

    #[tokio::test]
    async fn check_for_updates_caches_info_and_fires_hook_when_newer() {
        let xml = b"<rss><channel><item><sparkle:shortVersionString>2.9.0</sparkle:shortVersionString></item></channel></rss>";
        let transport = Arc::new(StaticTransport {
            response: Ok(UpdateHttpResponse {
                status_code: 200,
                body: xml.to_vec(),
            }),
        });
        let checker =
            UpdateChecker::new(APPCAST_FEED_URL, transport, Arc::new(|| "2.8.0".to_owned()));
        let hook_calls = Arc::new(AtomicUsize::new(0));
        let hc = Arc::clone(&hook_calls);
        checker.set_on_update_available(Some(Arc::new(move || {
            hc.fetch_add(1, AtomicOrdering::SeqCst);
        })));

        let info = checker.check_for_updates().await.expect("update info");
        assert!(info.is_update_available);
        assert_eq!(info.current_version, "2.8.0");
        assert_eq!(info.latest_version, "2.9.0");
        assert_eq!(checker.get_cached_update_info(), Some(info));
        assert_eq!(hook_calls.load(AtomicOrdering::SeqCst), 1);
    }

    #[tokio::test]
    async fn check_for_updates_rejects_non_200_and_transport_errors() {
        let non_200 = UpdateChecker::new(
            APPCAST_FEED_URL,
            Arc::new(StaticTransport {
                response: Ok(UpdateHttpResponse {
                    status_code: 503,
                    body: Vec::new(),
                }),
            }),
            Arc::new(|| "2.8.0".to_owned()),
        );
        assert!(non_200.check_for_updates().await.is_none());

        let err = UpdateChecker::new(
            APPCAST_FEED_URL,
            Arc::new(StaticTransport {
                response: Err(UpdateHttpError::Timeout),
            }),
            Arc::new(|| "2.8.0".to_owned()),
        );
        assert!(err.check_for_updates().await.is_none());
    }

    // --- Section 5 cases ported from Fatia30AgentAcceptanceTests.swift ---

    fn make_appcast_xml(short_version: &str, build_version: &str) -> Vec<u8> {
        format!(
            r#"<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0" xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle">
  <channel>
    <title>MacDNS Updates</title>
    <item>
      <title>Version {short_version}</title>
      <sparkle:version>{build_version}</sparkle:version>
      <sparkle:shortVersionString>{short_version}</sparkle:shortVersionString>
    </item>
  </channel>
</rss>"#
        )
        .into_bytes()
    }

    type ScriptedHttpHandler =
        Arc<dyn Fn(usize, &str) -> Result<UpdateHttpResponse, UpdateHttpError> + Send + Sync>;

    struct ScriptedTransport {
        urls: Mutex<Vec<String>>,
        handler: ScriptedHttpHandler,
    }

    impl ScriptedTransport {
        fn new(
            handler: impl Fn(usize, &str) -> Result<UpdateHttpResponse, UpdateHttpError>
                + Send
                + Sync
                + 'static,
        ) -> Self {
            Self {
                urls: Mutex::new(Vec::new()),
                handler: Arc::new(handler),
            }
        }

        fn recorded_urls(&self) -> Vec<String> {
            self.urls.lock().unwrap().clone()
        }
    }

    impl UpdateHttpTransport for ScriptedTransport {
        fn get<'a>(
            &'a self,
            url: &'a str,
            _timeout: Duration,
        ) -> BoxFuture<'a, Result<UpdateHttpResponse, UpdateHttpError>> {
            let attempt = {
                let mut urls = self.urls.lock().unwrap();
                urls.push(url.to_owned());
                urls.len()
            };
            let result = (self.handler)(attempt, url);
            Box::pin(async move { result })
        }
    }

    #[tokio::test]
    async fn scheduled_check_blocks_behind_gate_fetches_appcast_and_notifies_on_newer_version() {
        let xml = make_appcast_xml("2.5.0", "250");
        let transport = Arc::new(ScriptedTransport::new(move |_, _| {
            Ok(UpdateHttpResponse {
                status_code: 200,
                body: xml.clone(),
            })
        }));
        let feed_url = "https://updates.example.test/appcast.xml";
        let checker = Arc::new(UpdateChecker::new(
            feed_url,
            Arc::clone(&transport) as Arc<dyn UpdateHttpTransport>,
            Arc::new(|| "2.4.0".to_owned()),
        ));

        let notify_count = Arc::new(AtomicUsize::new(0));
        let notified = Arc::new(Notify::new());
        {
            let nc = Arc::clone(&notify_count);
            let n = Arc::clone(&notified);
            checker.set_on_update_available(Some(Arc::new(move || {
                if nc.fetch_add(1, AtomicOrdering::SeqCst) == 0 {
                    n.notify_one();
                }
            })));
        }

        let gate = NetworkReadyGate::new();
        let cancel = CancelToken::new();
        let checker_for_task = Arc::clone(&checker);
        let gate_for_task = gate.clone();
        let cancel_for_task = cancel.clone();
        let scheduled = tokio::spawn(async move {
            UpdateChecker::run_scheduled_checks(
                Duration::from_secs(3600),
                gate_for_task,
                Some(cancel_for_task),
                move || {
                    let c = Arc::clone(&checker_for_task);
                    async move {
                        let _ = c.check_for_updates().await;
                    }
                },
            )
            .await;
        });

        // While gate is closed, no request fires, cache stays empty, and hook does not fire.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(transport.recorded_urls().is_empty());
        assert!(checker.get_cached_update_info().is_none());
        assert_eq!(notify_count.load(AtomicOrdering::SeqCst), 0);

        // Open gate -> fetches appcast, caches UpdateInfo, fires on_update_available once.
        assert!(gate.mark_ready("test-ready", None));
        tokio::time::timeout(Duration::from_secs(5), notified.notified())
            .await
            .expect("on_update_available must fire once gate opens");

        cancel.cancel();
        scheduled.await.unwrap();

        assert_eq!(transport.recorded_urls(), vec![feed_url.to_owned()]);
        let cached = checker
            .get_cached_update_info()
            .expect("cached update info must be populated");
        assert_eq!(cached.current_version, "2.4.0");
        assert_eq!(cached.latest_version, "2.5.0");
        assert!(cached.is_update_available);
        assert_eq!(notify_count.load(AtomicOrdering::SeqCst), 1);
    }

    #[tokio::test]
    async fn retries_transient_http_500_within_bounded_delays_and_succeeds_on_200() {
        let xml = make_appcast_xml("3.1.0", "310");
        let transport = Arc::new(ScriptedTransport::new(move |attempt, _| {
            if attempt < 3 {
                Ok(UpdateHttpResponse {
                    status_code: 500,
                    body: b"temporary failure".to_vec(),
                })
            } else {
                Ok(UpdateHttpResponse {
                    status_code: 200,
                    body: xml.clone(),
                })
            }
        }));
        let checker = UpdateChecker::new(
            "https://updates.example.test/appcast.xml",
            Arc::clone(&transport) as Arc<dyn UpdateHttpTransport>,
            Arc::new(|| "3.0.0".to_owned()),
        );

        let info = UpdateChecker::with_bounded_retry(&[0.01, 0.01, 0.01], None, || {
            checker.check_for_updates()
        })
        .await
        .expect("bounded retry must succeed on third attempt");

        assert_eq!(info.current_version, "3.0.0");
        assert_eq!(info.latest_version, "3.1.0");
        assert!(info.is_update_available);
        assert_eq!(transport.recorded_urls().len(), 3);

        let cached = checker
            .get_cached_update_info()
            .expect("cached update info must reflect successful retry");
        assert_eq!(cached.latest_version, "3.1.0");
        assert!(cached.is_update_available);
    }

    #[tokio::test]
    async fn does_not_notify_when_latest_version_equals_current_version() {
        let xml = make_appcast_xml("2.4.0", "240");
        let transport = Arc::new(StaticTransport {
            response: Ok(UpdateHttpResponse {
                status_code: 200,
                body: xml,
            }),
        });
        let checker = UpdateChecker::new(
            "https://updates.example.test/appcast.xml",
            transport,
            Arc::new(|| "2.4.0".to_owned()),
        );

        let notify_count = Arc::new(AtomicUsize::new(0));
        let nc = Arc::clone(&notify_count);
        checker.set_on_update_available(Some(Arc::new(move || {
            nc.fetch_add(1, AtomicOrdering::SeqCst);
        })));

        let info = checker
            .check_for_updates()
            .await
            .expect("check_for_updates must return info");
        assert_eq!(info.current_version, "2.4.0");
        assert_eq!(info.latest_version, "2.4.0");
        assert!(!info.is_update_available);

        let cached = checker
            .get_cached_update_info()
            .expect("cached update info must be stored");
        assert!(!cached.is_update_available);
        assert_eq!(
            notify_count.load(AtomicOrdering::SeqCst),
            0,
            "on_update_available must not fire when already up to date"
        );
    }
}
