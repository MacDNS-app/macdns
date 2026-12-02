// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! One-shot boot-time gate that defers agent-originated external network work
//! until the first captive-portal `.normal` confirmation or the 30 s fallback.

use std::future::Future;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::task::JoinHandle;

#[derive(Default)]
struct GateState {
    ready: bool,
    waiters: usize,
    timeout_handle: Option<JoinHandle<()>>,
}

struct GateInner {
    state: Mutex<GateState>,
    notify: Notify,
}

/// RAII guard that keeps `GateState::waiters` accurate even if a waiting task
/// is cancelled before the gate opens.
struct WaiterCountGuard<'a> {
    inner: &'a GateInner,
}

impl Drop for WaiterCountGuard<'_> {
    fn drop(&mut self) {
        let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        state.waiters = state.waiters.saturating_sub(1);
    }
}

/// One-shot async gate. Clones share the same underlying state.
#[derive(Clone)]
pub struct NetworkReadyGate {
    inner: Arc<GateInner>,
}

impl Default for NetworkReadyGate {
    fn default() -> Self {
        Self::new()
    }
}

impl NetworkReadyGate {
    /// Creates a new closed gate.
    pub fn new() -> Self {
        Self {
            inner: Arc::new(GateInner {
                state: Mutex::new(GateState::default()),
                notify: Notify::new(),
            }),
        }
    }

    /// Creates a gate that is already released (useful in tests).
    pub fn already_ready() -> Self {
        Self {
            inner: Arc::new(GateInner {
                state: Mutex::new(GateState {
                    ready: true,
                    waiters: 0,
                    timeout_handle: None,
                }),
                notify: Notify::new(),
            }),
        }
    }

    /// Returns whether the gate has already been released.
    pub fn is_ready(&self) -> bool {
        self.inner
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .ready
    }

    /// Parks the caller until the gate is released. Once released, returns immediately.
    pub async fn wait(&self) {
        let notified = self.inner.notify.notified();
        tokio::pin!(notified);
        let _guard = {
            let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.ready {
                return;
            }
            // Pin-enable the waiter under the mutex so a concurrent `mark_ready`
            // cannot fire between the flag check and the await.
            notified.as_mut().enable();
            state.waiters += 1;
            WaiterCountGuard { inner: &self.inner }
        };
        notified.await;
    }

    /// Runs `work` only after the gate has released and returns its result.
    pub async fn run<F, Fut, T>(&self, work: F) -> T
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = T>,
    {
        self.wait().await;
        work().await
    }

    /// Idempotently releases the gate.
    ///
    /// When `if_still_current` is supplied, it is evaluated immediately before
    /// releasing so a stale healthy probe cannot unblock deferred tasks after a
    /// newer network transition invalidated it.
    pub fn mark_ready(&self, reason: &str, if_still_current: Option<&dyn Fn() -> bool>) -> bool {
        let (count, timeout_handle) = {
            let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.ready {
                return false;
            }
            if let Some(check) = if_still_current {
                if !check() {
                    return false;
                }
            }
            state.ready = true;
            (state.waiters, state.timeout_handle.take())
        };

        if let Some(handle) = timeout_handle {
            handle.abort();
        }
        log::info!(
            "network-ready released ({reason}) — unblocking {count} deferred task{}",
            if count == 1 { "" } else { "s" }
        );
        self.inner.notify.notify_waiters();
        true
    }

    /// Arms a one-shot timeout fallback that releases the gate after `duration`.
    /// Only the first arm takes effect. Must be called inside a Tokio runtime.
    pub fn arm_timeout_fallback(&self, duration: Duration) -> bool {
        let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.ready || state.timeout_handle.is_some() {
            return false;
        }
        let weak: Weak<GateInner> = Arc::downgrade(&self.inner);
        let secs = duration.as_secs();
        let handle = tokio::spawn(async move {
            tokio::time::sleep(duration).await;
            if let Some(inner) = weak.upgrade() {
                let gate = NetworkReadyGate { inner };
                gate.mark_ready(&format!("timeout {secs}s"), None);
            }
        });
        state.timeout_handle = Some(handle);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blocklist_ops::{
        BlocklistOrchestrator, BlocklistSettings, CategoryConfig, StateFileBlocklistSettingsStore,
    };
    use crate::traits::{
        BlocklistResolverBackend, ResolverLifecycleState, SessionBlocklistApplyResult,
        SessionBlocklistUpdateResult, SystemAgentClock,
    };
    use crate::update_checker::{CancelToken, UpdateChecker};
    use macdns_config::blocklist::LastUpdatedPolicy;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tempfile::TempDir;

    struct GatedRefreshResolver {
        refreshes: AtomicUsize,
    }

    impl GatedRefreshResolver {
        fn new() -> Self {
            Self {
                refreshes: AtomicUsize::new(0),
            }
        }
    }

    impl BlocklistResolverBackend for GatedRefreshResolver {
        fn is_running(&self) -> bool {
            true
        }

        fn lifecycle_state(&self) -> ResolverLifecycleState {
            ResolverLifecycleState::Serving
        }

        fn current_session_generation(&self) -> u64 {
            1
        }

        fn configure_blocklist(
            &self,
            _state_file: &str,
            _blocklists_dir: Option<&str>,
            _expected_session: u64,
        ) -> SessionBlocklistApplyResult {
            SessionBlocklistApplyResult::Applied
        }

        fn reload_blocklist(
            &self,
            _state_file: Option<&str>,
            _blocklists_dir: Option<&str>,
            _expected_session: u64,
        ) -> SessionBlocklistApplyResult {
            SessionBlocklistApplyResult::Applied
        }

        fn force_blocklist_update(&self, _expected_session: u64) -> SessionBlocklistUpdateResult {
            self.refreshes.fetch_add(1, Ordering::SeqCst);
            SessionBlocklistUpdateResult::Unchanged
        }

        fn core_admission_session(&self, _session: u64) -> Option<u64> {
            None
        }
    }

    fn enabled_settings(dir: &str, level: &str) -> BlocklistSettings {
        BlocklistSettings {
            enabled: true,
            categories: vec![CategoryConfig::new("Ads & Tracking", "ads_tracking", level)],
            db_base_path: dir.to_owned(),
            last_updated: None,
        }
    }

    fn make_orchestrator(
        dir: &TempDir,
        resolver: Arc<GatedRefreshResolver>,
        initial: BlocklistSettings,
        gate: NetworkReadyGate,
    ) -> BlocklistOrchestrator {
        let state_file = dir.path().join("state.json");
        let projection_file = dir.path().join("blocklist_settings.json");
        let blocklists_dir = dir.path().join("blocklists").to_string_lossy().into_owned();
        let store = Arc::new(StateFileBlocklistSettingsStore::new(
            state_file,
            projection_file,
            blocklists_dir.clone(),
            Arc::new(SystemAgentClock),
        ));
        use crate::blocklist_ops::BlocklistSettingsStore;
        let seeded = store.mutate(None, LastUpdatedPolicy::PreservePersisted, &|_| {
            Some(initial.clone())
        });
        assert!(matches!(
            seeded,
            crate::blocklist_ops::BlocklistSettingsMutation::Replaced(_)
        ));
        BlocklistOrchestrator::new(resolver, store, blocklists_dir, gate)
    }

    #[tokio::test]
    async fn gate_parks_work_until_released() {
        let gate = NetworkReadyGate::new();
        let count = Arc::new(AtomicUsize::new(0));
        let g = gate.clone();
        let c = Arc::clone(&count);
        let handle = tokio::spawn(async move {
            g.run(|| async move {
                c.fetch_add(1, Ordering::SeqCst);
            })
            .await;
        });

        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(
            count.load(Ordering::SeqCst),
            0,
            "gated work must not start before network-ready releases"
        );

        assert!(gate.mark_ready("test", None));
        handle.await.unwrap();
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn gate_runs_work_when_already_released() {
        let gate = NetworkReadyGate::new();
        assert!(gate.mark_ready("already", None));
        assert!(gate.is_ready());
        let ran = gate.run(|| async { true }).await;
        assert!(ran);
    }

    #[tokio::test]
    async fn blocklist_force_update_waits_for_network_ready() {
        let dir = TempDir::new().unwrap();
        let blocklists_dir = dir.path().join("blocklists").to_string_lossy().into_owned();
        let gate = NetworkReadyGate::new();
        let resolver = Arc::new(GatedRefreshResolver::new());
        let orchestrator = Arc::new(make_orchestrator(
            &dir,
            Arc::clone(&resolver),
            enabled_settings(&blocklists_dir, "multi"),
            gate.clone(),
        ));

        let orch = Arc::clone(&orchestrator);
        let handle = tokio::spawn(async move { orch.force_update().await });

        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(
            resolver.refreshes.load(Ordering::SeqCst),
            0,
            "blocklist refresh must not start before network-ready releases"
        );

        gate.mark_ready("normal", None);
        assert!(handle.await.unwrap());
        assert_eq!(resolver.refreshes.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn blocklist_first_enable_refresh_waits_for_network_ready() {
        let dir = TempDir::new().unwrap();
        let blocklists_dir = dir.path().join("blocklists").to_string_lossy().into_owned();
        let gate = NetworkReadyGate::new();
        let resolver = Arc::new(GatedRefreshResolver::new());
        let initial = BlocklistSettings {
            enabled: false,
            categories: Vec::new(),
            db_base_path: blocklists_dir.clone(),
            last_updated: None,
        };
        let orchestrator = Arc::new(make_orchestrator(
            &dir,
            Arc::clone(&resolver),
            initial,
            gate.clone(),
        ));

        let orch = Arc::clone(&orchestrator);
        let next = enabled_settings(&blocklists_dir, "multi");
        let handle = tokio::spawn(async move { orch.update_settings(next, false).await });

        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(
            resolver.refreshes.load(Ordering::SeqCst),
            0,
            "first-enable refresh must not start before network-ready releases"
        );

        gate.mark_ready("normal", None);
        assert!(handle.await.unwrap());
        assert_eq!(resolver.refreshes.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn blocklist_category_change_refresh_waits_for_network_ready() {
        let dir = TempDir::new().unwrap();
        let blocklists_dir = dir.path().join("blocklists").to_string_lossy().into_owned();
        let gate = NetworkReadyGate::new();
        let resolver = Arc::new(GatedRefreshResolver::new());
        let orchestrator = Arc::new(make_orchestrator(
            &dir,
            Arc::clone(&resolver),
            enabled_settings(&blocklists_dir, "multi"),
            gate.clone(),
        ));

        let orch = Arc::clone(&orchestrator);
        let next = enabled_settings(&blocklists_dir, "pro");
        let handle = tokio::spawn(async move { orch.update_settings(next, false).await });

        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(
            resolver.refreshes.load(Ordering::SeqCst),
            0,
            "category change refresh must not start before network-ready releases"
        );

        gate.mark_ready("normal", None);
        assert!(handle.await.unwrap());
        assert_eq!(resolver.refreshes.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn value_returning_gate_parks_work_until_released() {
        let gate = NetworkReadyGate::new();
        let count = Arc::new(AtomicUsize::new(0));
        let g = gate.clone();
        let c = Arc::clone(&count);

        let handle = tokio::spawn(async move {
            g.run(|| async move {
                c.fetch_add(1, Ordering::SeqCst);
                7
            })
            .await
        });

        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(count.load(Ordering::SeqCst), 0);

        gate.mark_ready("normal", None);
        assert_eq!(handle.await.unwrap(), 7);
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn scheduled_update_checks_wait_for_network_ready() {
        let gate = NetworkReadyGate::new();
        let count = Arc::new(AtomicUsize::new(0));
        let checked = Arc::new(Notify::new());
        let cancel = CancelToken::new();

        let g = gate.clone();
        let c = Arc::clone(&count);
        let ch = Arc::clone(&checked);
        let tok = cancel.clone();
        let handle = tokio::spawn(async move {
            UpdateChecker::run_scheduled_checks(
                Duration::from_secs(3600),
                g,
                Some(tok),
                move || {
                    let c = Arc::clone(&c);
                    let ch = Arc::clone(&ch);
                    async move {
                        c.fetch_add(1, Ordering::SeqCst);
                        ch.notify_one();
                    }
                },
            )
            .await;
        });

        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(count.load(Ordering::SeqCst), 0);

        gate.mark_ready("normal", None);
        checked.notified().await;
        cancel.cancel();
        handle.await.unwrap();
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn mark_ready_respects_if_still_current_and_is_idempotent() {
        let gate = NetworkReadyGate::new();
        assert!(!gate.mark_ready("stale", Some(&|| false)));
        assert!(!gate.is_ready());
        assert!(gate.mark_ready("current", Some(&|| true)));
        assert!(gate.is_ready());
        assert!(!gate.mark_ready("duplicate", None));
    }

    #[tokio::test]
    async fn arm_timeout_fallback_releases_once_and_first_arm_wins() {
        let gate = NetworkReadyGate::new();
        assert!(gate.arm_timeout_fallback(Duration::from_millis(25)));
        assert!(!gate.arm_timeout_fallback(Duration::from_secs(60)));
        gate.wait().await;
        assert!(gate.is_ready());
    }
}
