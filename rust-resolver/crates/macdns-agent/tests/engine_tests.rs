// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Comprehensive unit and concurrency tests for [`macdns_agent::engine::AgentEngine`]:
//! bootstrap, lifecycle ordering (`J16`), RAII guards (`J17`), network-ready gating (`J18`),
//! policy replay (`J19`), concurrent stop coalescing, shutdown deadline, restore-after-license,
//! transactional `save_full_config` (live, bounce, rollback, incomplete-rollback escalation,
//! busy/conflict/idempotent/invalid), `read_full_config`, `get_runtime_state`, and history/cache.

use macdns_agent::engine::{AgentEngine, AgentEngineConfig};
use macdns_agent::lifecycle::{
    CaptiveBypassApprovalRecord, CommitCaptiveBypassExitRequest, CommitCaptiveBypassExitResult,
    StateBootstrapDecision,
};
use macdns_agent::network_ready::NetworkReadyGate;
use macdns_agent::runtime_state::PROXY_CONTROL_STATE_TIMEOUT_MS;
use macdns_agent::traits::{
    AgentClock, AgentPlatformHost, AgentResolverBackend, AllowlistListError,
    AllowlistResolverBackend, BlocklistResolverBackend, CaptiveDetectorBackend,
    CaptivePortalStatus, CaptiveRecheckTrigger, DarwinNotificationKind, FullConfigReadResponse,
    FullConfigReadStatus, FullConfigSaveRejectionReason, FullConfigSaveResponse,
    ProxyControlStateReport, ResolverLifecycleState, ResolverOptions, ResolverStatsSnapshot,
    SessionBlocklistApplyResult, SessionBlocklistUpdateResult,
};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::time::Duration;
use tempfile::TempDir;

struct FixedClock(f64);

impl AgentClock for FixedClock {
    fn now_unix_secs(&self) -> f64 {
        self.0
    }
}

type StopHook = Box<dyn Fn(bool, Option<u64>) -> bool + Send + Sync>;
type StartHook = Box<dyn Fn(u16, &ResolverOptions) -> Result<(), String> + Send + Sync>;
type PolicyHook = Box<dyn Fn(&[u8]) -> Result<(), String> + Send + Sync>;

struct MockResolver {
    events: Arc<Mutex<Vec<String>>>,
    lifecycle_state: Mutex<ResolverLifecycleState>,
    session_gen: AtomicU64,
    start_options: Mutex<Vec<ResolverOptions>>,
    updated_options: Mutex<Vec<ResolverOptions>>,
    applied_snapshots: Mutex<Vec<Vec<u8>>>,
    allowed_domains: Mutex<Vec<String>>,
    scheduler_sessions: Mutex<Vec<u64>>,
    history_configs: Mutex<Vec<(bool, u32, u32, u32)>>,
    bypass_requests: Mutex<Vec<bool>>,
    maintenance_started: AtomicBool,
    maintenance_stopped: AtomicBool,

    start_hook: Mutex<Option<StartHook>>,
    stop_hook: Mutex<Option<StopHook>>,
    policy_hook: Mutex<Option<PolicyHook>>,
    stop_results: Mutex<VecDeque<bool>>,
    wait_until_stopped_result: AtomicBool,
    can_apply_options: AtomicBool,
    update_options_results: Mutex<VecDeque<bool>>,
    configure_blocklist_result: Mutex<SessionBlocklistApplyResult>,
    reload_blocklist_results: Mutex<VecDeque<SessionBlocklistApplyResult>>,
    disable_forwarding_ok: AtomicBool,
    set_bypass_ok: AtomicBool,
    replace_allowlist_results: Mutex<VecDeque<bool>>,
    configure_history_results: Mutex<VecDeque<bool>>,
    clear_history_ok: AtomicBool,
    flush_cache_ok: AtomicBool,
    stats: Mutex<Option<ResolverStatsSnapshot>>,
}

impl MockResolver {
    fn new(events: Arc<Mutex<Vec<String>>>) -> Self {
        Self {
            events,
            lifecycle_state: Mutex::new(ResolverLifecycleState::Stopped),
            session_gen: AtomicU64::new(0),
            start_options: Mutex::new(Vec::new()),
            updated_options: Mutex::new(Vec::new()),
            applied_snapshots: Mutex::new(Vec::new()),
            allowed_domains: Mutex::new(Vec::new()),
            scheduler_sessions: Mutex::new(Vec::new()),
            history_configs: Mutex::new(Vec::new()),
            bypass_requests: Mutex::new(Vec::new()),
            maintenance_started: AtomicBool::new(false),
            maintenance_stopped: AtomicBool::new(false),

            start_hook: Mutex::new(None),
            stop_hook: Mutex::new(None),
            policy_hook: Mutex::new(None),
            stop_results: Mutex::new(VecDeque::new()),
            wait_until_stopped_result: AtomicBool::new(true),
            can_apply_options: AtomicBool::new(true),
            update_options_results: Mutex::new(VecDeque::new()),
            configure_blocklist_result: Mutex::new(SessionBlocklistApplyResult::Applied),
            reload_blocklist_results: Mutex::new(VecDeque::new()),
            disable_forwarding_ok: AtomicBool::new(true),
            set_bypass_ok: AtomicBool::new(true),
            replace_allowlist_results: Mutex::new(VecDeque::new()),
            configure_history_results: Mutex::new(VecDeque::new()),
            clear_history_ok: AtomicBool::new(true),
            flush_cache_ok: AtomicBool::new(true),
            stats: Mutex::new(None),
        }
    }

    fn record(&self, event: impl Into<String>) {
        self.events.lock().unwrap().push(event.into());
    }

    fn set_lifecycle(&self, state: ResolverLifecycleState) {
        *self.lifecycle_state.lock().unwrap() = state;
    }
}

impl BlocklistResolverBackend for MockResolver {
    fn is_running(&self) -> bool {
        *self.lifecycle_state.lock().unwrap() == ResolverLifecycleState::Serving
    }

    fn lifecycle_state(&self) -> ResolverLifecycleState {
        *self.lifecycle_state.lock().unwrap()
    }

    fn current_session_generation(&self) -> u64 {
        self.session_gen.load(Ordering::SeqCst)
    }

    fn configure_blocklist(
        &self,
        _state_file: &str,
        _blocklists_dir: Option<&str>,
        expected_session: u64,
    ) -> SessionBlocklistApplyResult {
        self.record(format!("resolver.configure_blocklist({expected_session})"));
        *self.configure_blocklist_result.lock().unwrap()
    }

    fn reload_blocklist(
        &self,
        _state_file: Option<&str>,
        _blocklists_dir: Option<&str>,
        expected_session: u64,
    ) -> SessionBlocklistApplyResult {
        self.record(format!("resolver.reload_blocklist({expected_session})"));
        self.reload_blocklist_results
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(SessionBlocklistApplyResult::Applied)
    }

    fn force_blocklist_update(&self, _expected_session: u64) -> SessionBlocklistUpdateResult {
        SessionBlocklistUpdateResult::Unchanged
    }
}

impl AllowlistResolverBackend for MockResolver {
    fn list_allowed_domains(&self) -> Result<Vec<String>, AllowlistListError> {
        Ok(self.allowed_domains.lock().unwrap().clone())
    }

    fn replace_allowed_domains(&self, domains: &[String]) -> bool {
        self.record(format!(
            "resolver.replace_allowed_domains({})",
            domains.len()
        ));
        let ok = self
            .replace_allowlist_results
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(true);
        if ok {
            *self.allowed_domains.lock().unwrap() = domains.to_vec();
        }
        ok
    }

    fn sync_allowlist_from_state(&self, state_file: &str) -> bool {
        self.record(format!("resolver.sync_allowlist_from_state({state_file})"));
        true
    }
}

impl AgentResolverBackend for MockResolver {
    fn start(&self, port: u16, options: &ResolverOptions) -> Result<(), String> {
        self.record(format!("resolver.start({port})"));
        self.start_options.lock().unwrap().push(options.clone());
        let hook_result = {
            let guard = self.start_hook.lock().unwrap();
            guard.as_ref().map(|hook| hook(port, options))
        };
        if let Some(res) = hook_result {
            if res.is_ok() {
                self.session_gen.fetch_add(1, Ordering::SeqCst);
                self.set_lifecycle(ResolverLifecycleState::Serving);
            }
            return res;
        }
        self.session_gen.fetch_add(1, Ordering::SeqCst);
        self.set_lifecycle(ResolverLifecycleState::Serving);
        Ok(())
    }

    fn stop(&self, force: bool, deadline_ms: Option<u64>) -> bool {
        self.record(format!("resolver.stop(force={force})"));
        let hook_result = {
            let guard = self.stop_hook.lock().unwrap();
            guard.as_ref().map(|hook| hook(force, deadline_ms))
        };
        if let Some(stopped) = hook_result {
            if stopped {
                self.set_lifecycle(ResolverLifecycleState::Stopped);
                self.session_gen.store(0, Ordering::SeqCst);
            }
            return stopped;
        }
        let stopped = self
            .stop_results
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(true);
        if stopped {
            self.set_lifecycle(ResolverLifecycleState::Stopped);
            self.session_gen.store(0, Ordering::SeqCst);
        }
        stopped
    }

    fn wait_until_stopped(&self, timeout_ms: u64) -> bool {
        self.record(format!("resolver.wait_until_stopped({timeout_ms})"));
        let stopped = self.wait_until_stopped_result.load(Ordering::SeqCst);
        if stopped {
            self.set_lifecycle(ResolverLifecycleState::Stopped);
            self.session_gen.store(0, Ordering::SeqCst);
        }
        stopped
    }

    fn can_apply_resolver_options(&self, _options: &ResolverOptions) -> bool {
        self.can_apply_options.load(Ordering::SeqCst)
    }

    fn update_resolver_options(&self, options: &ResolverOptions) -> bool {
        self.record("resolver.update_resolver_options");
        self.updated_options.lock().unwrap().push(options.clone());
        self.update_options_results
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(true)
    }

    fn apply_policy_snapshot(&self, snapshot: &[u8]) -> Result<(), String> {
        self.record("resolver.apply_policy_snapshot");
        self.applied_snapshots
            .lock()
            .unwrap()
            .push(snapshot.to_vec());
        let hook_result = {
            let guard = self.policy_hook.lock().unwrap();
            guard.as_ref().map(|hook| hook(snapshot))
        };
        hook_result.unwrap_or(Ok(()))
    }

    fn disable_forwarding(&self) -> bool {
        self.record("resolver.disable_forwarding");
        self.disable_forwarding_ok.load(Ordering::SeqCst)
    }

    fn set_proxy_bypass_requested(&self, requested: bool) -> bool {
        self.record(format!("resolver.set_proxy_bypass_requested({requested})"));
        self.bypass_requests.lock().unwrap().push(requested);
        self.set_bypass_ok.load(Ordering::SeqCst)
    }

    fn start_blocklist_scheduler(&self, expected_session: u64) -> bool {
        self.record(format!(
            "resolver.start_blocklist_scheduler({expected_session})"
        ));
        self.scheduler_sessions
            .lock()
            .unwrap()
            .push(expected_session);
        true
    }

    fn configure_history(
        &self,
        enabled: bool,
        retention_days: u32,
        popular_count: u32,
        popular_days: u32,
    ) -> bool {
        self.record(format!(
            "resolver.configure_history({enabled},{retention_days},{popular_count},{popular_days})"
        ));
        self.history_configs.lock().unwrap().push((
            enabled,
            retention_days,
            popular_count,
            popular_days,
        ));
        self.configure_history_results
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(true)
    }

    fn query_history(&self, query_json: &str) -> Result<String, String> {
        self.record("resolver.query_history");
        Ok(format!(r#"{{"echo":{query_json}}}"#))
    }

    fn clear_history(&self) -> bool {
        self.record("resolver.clear_history");
        self.clear_history_ok.load(Ordering::SeqCst)
    }

    fn flush_cache(&self) -> bool {
        self.record("resolver.flush_cache");
        self.flush_cache_ok.load(Ordering::SeqCst)
    }

    fn stats_snapshot(&self) -> Option<ResolverStatsSnapshot> {
        *self.stats.lock().unwrap()
    }

    fn start_maintenance_timer(&self) {
        self.record("resolver.start_maintenance_timer");
        self.maintenance_started.store(true, Ordering::SeqCst);
    }

    fn stop_maintenance_timer(&self) {
        self.record("resolver.stop_maintenance_timer");
        self.maintenance_stopped.store(true, Ordering::SeqCst);
    }
}

struct MockHost {
    events: Arc<Mutex<Vec<String>>>,
    license_allowed: AtomicBool,
    license_services_running: Mutex<Vec<bool>>,
    network_connected: AtomicBool,
    start_network_monitor_ok: AtomicBool,
    proxy_report: Mutex<ProxyControlStateReport>,
    proxy_report_timeouts: Mutex<Vec<u64>>,
    notifications: Mutex<Vec<DarwinNotificationKind>>,
    directories_to_create: Mutex<Vec<PathBuf>>,
}

impl MockHost {
    fn new(events: Arc<Mutex<Vec<String>>>, dir: &TempDir) -> Self {
        Self {
            events,
            license_allowed: AtomicBool::new(true),
            license_services_running: Mutex::new(Vec::new()),
            network_connected: AtomicBool::new(true),
            start_network_monitor_ok: AtomicBool::new(true),
            proxy_report: Mutex::new(ProxyControlStateReport::default()),
            proxy_report_timeouts: Mutex::new(Vec::new()),
            notifications: Mutex::new(Vec::new()),
            directories_to_create: Mutex::new(vec![
                dir.path().to_path_buf(),
                dir.path().join("blocklists"),
            ]),
        }
    }

    fn record(&self, event: impl Into<String>) {
        self.events.lock().unwrap().push(event.into());
    }
}

impl AgentPlatformHost for MockHost {
    fn ensure_directories_exist(&self) -> Result<(), String> {
        self.record("host.ensure_directories_exist");
        for dir in self.directories_to_create.lock().unwrap().iter() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    fn start_network_monitor(&self, lifecycle_generation: u64) -> bool {
        self.record(format!(
            "host.start_network_monitor({lifecycle_generation})"
        ));
        self.start_network_monitor_ok.load(Ordering::SeqCst)
    }

    fn stop_network_monitor(&self) {
        self.record("host.stop_network_monitor");
    }

    fn start_wake_monitor(&self, lifecycle_generation: u64) {
        self.record(format!("host.start_wake_monitor({lifecycle_generation})"));
    }

    fn stop_wake_monitor(&self) {
        self.record("host.stop_wake_monitor");
    }

    fn is_network_connected(&self) -> bool {
        self.network_connected.load(Ordering::SeqCst)
    }

    fn proxy_control_ensure_session(&self) {
        self.record("host.proxy_control_ensure_session");
    }

    fn proxy_control_disconnect(&self) {
        self.record("host.proxy_control_disconnect");
    }

    fn proxy_control_state_report(&self, timeout_ms: u64) -> ProxyControlStateReport {
        self.proxy_report_timeouts.lock().unwrap().push(timeout_ms);
        self.proxy_report.lock().unwrap().clone()
    }

    fn post_darwin_notification(&self, kind: DarwinNotificationKind) {
        self.record(format!("host.post({kind:?})"));
        self.notifications.lock().unwrap().push(kind);
    }

    fn license_cached_service_allowed(&self) -> bool {
        self.license_allowed.load(Ordering::SeqCst)
    }

    fn license_set_services_running(&self, running: bool) {
        self.record(format!("host.license_set_services_running({running})"));
        self.license_services_running.lock().unwrap().push(running);
    }
}

struct MockDetector {
    events: Arc<Mutex<Vec<String>>>,
}

impl MockDetector {
    fn new(events: Arc<Mutex<Vec<String>>>) -> Self {
        Self { events }
    }

    fn record(&self, event: impl Into<String>) {
        self.events.lock().unwrap().push(event.into());
    }
}

impl CaptiveDetectorBackend for MockDetector {
    fn invalidate_for_network_transition(&self) {
        self.record("detector.invalidate");
    }

    fn supersede_pending_callbacks(&self) {
        self.record("detector.supersede");
    }

    fn get_current_status(&self) -> CaptivePortalStatus {
        CaptivePortalStatus::Unknown
    }

    fn force_recheck(&self, trigger: CaptiveRecheckTrigger, lifecycle_generation: u64) {
        self.record(format!(
            "detector.force_recheck({trigger:?}, {lifecycle_generation})"
        ));
    }

    fn schedule_retry_after_resolver_prep_failure(
        &self,
        _lifecycle_generation: u64,
        _failure_count: i32,
        _max_failures: i32,
    ) {
    }
}

struct TestHarness {
    dir: TempDir,
    events: Arc<Mutex<Vec<String>>>,
    resolver: Arc<MockResolver>,
    host: Arc<MockHost>,
    engine: Arc<AgentEngine>,
}

impl TestHarness {
    fn new(gate: NetworkReadyGate, maintenance_enabled: bool) -> Self {
        let dir = TempDir::new().unwrap();
        let events = Arc::new(Mutex::new(Vec::new()));
        let resolver = Arc::new(MockResolver::new(Arc::clone(&events)));
        let host = Arc::new(MockHost::new(Arc::clone(&events), &dir));
        let detector = Arc::new(MockDetector::new(Arc::clone(&events)));

        let mut config = AgentEngineConfig::new(
            dir.path().join("state.json"),
            dir.path().join("blocklist_settings.json"),
            dir.path().join("blocklists").to_string_lossy().into_owned(),
        );
        config.maintenance_enabled = maintenance_enabled;

        let engine = Arc::new(
            AgentEngine::new(
                config,
                Arc::clone(&resolver) as Arc<dyn AgentResolverBackend>,
                Arc::clone(&host) as Arc<dyn AgentPlatformHost>,
                Arc::new(FixedClock(1_700_000_000.0)),
                gate,
                None,
                None,
            )
            .with_captive_detector(detector),
        );
        engine.start_captive_worker();

        Self {
            dir,
            events,
            resolver,
            host,
            engine,
        }
    }

    fn write_state(&self, content: &str) {
        std::fs::write(self.dir.path().join("state.json"), content).unwrap();
    }

    fn read_state_json(&self) -> Value {
        let text = std::fs::read_to_string(self.dir.path().join("state.json")).unwrap();
        serde_json::from_str(&text).unwrap()
    }

    fn clear_events(&self) {
        self.events.lock().unwrap().clear();
    }

    fn snapshot_events(&self) -> Vec<String> {
        self.events.lock().unwrap().clone()
    }
}

// ---- A. Bootstrap tests -----------------------------------------------------

#[test]
fn bootstrap_missing_state_creates_defaults_and_bootstraps_blocklist() {
    let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
    assert!(!h.engine.state_file().exists());

    let decision = h.engine.bootstrap_required_files();
    assert_eq!(decision, Some(StateBootstrapDecision::CreateDefaults));
    assert!(h.engine.state_file().exists());

    let state = h.read_state_json();
    assert_eq!(state["schemaVersion"], json!(1));
    assert_eq!(state["isEnabled"], json!(false));
    // `bootstrap_state` creates revision 0; `blocklist_bootstrap` writes the
    // default blocklist fragment into state.json as revision 1.
    assert_eq!(state["configRevision"], json!(1));
    assert!(
        state["blocklist"].is_object(),
        "blocklist bootstrap must write default blocklist profile into state.json"
    );
    assert_eq!(state["blocklist"]["enabled"], json!(true));
}

#[test]
fn bootstrap_incompatible_schema_v2_leaves_file_untouched_and_skips_blocklist() {
    let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
    let original = r#"{"schemaVersion":2,"futureField":"preserve-me","configRevision":9}"#;
    h.write_state(original);

    let decision = h.engine.bootstrap_required_files();
    assert_eq!(
        decision,
        Some(StateBootstrapDecision::RefuseIncompatible { version: 2 })
    );

    let after = std::fs::read_to_string(h.engine.state_file()).unwrap();
    assert_eq!(
        after, original,
        "schema v2 file must remain byte-for-byte untouched and skip blocklist bootstrap"
    );
}

#[test]
fn bootstrap_corrupt_state_quarantines_and_recreates_defaults_with_blocklist() {
    let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
    h.write_state("{not valid json");

    let decision = h.engine.bootstrap_required_files();
    let quarantine_name = match decision {
        Some(StateBootstrapDecision::QuarantineThenCreateDefaults {
            quarantine_name, ..
        }) => quarantine_name,
        other => panic!("expected QuarantineThenCreateDefaults, got {other:?}"),
    };

    let quarantined = std::fs::read_to_string(h.dir.path().join(&quarantine_name)).unwrap();
    assert_eq!(quarantined, "{not valid json");

    let state = h.read_state_json();
    assert_eq!(state["schemaVersion"], json!(1));
    assert!(state["blocklist"].is_object());
}

// ---- B. Lifecycle tests -----------------------------------------------------

#[test]
fn start_and_stop_enforce_j16_ordering_and_clear_flags() {
    let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
    h.engine.bootstrap_required_files();
    h.clear_events();

    assert!(h.engine.start_services(false, None, None, false));
    h.engine.drain_captive_queue();
    let start_events = h.snapshot_events();

    let pos = |needle: &str| {
        start_events
            .iter()
            .position(|e| e.contains(needle))
            .unwrap_or_else(|| panic!("missing event {needle:?} in {start_events:?}"))
    };

    // J16 start order: resolver.start -> proxyEnable -> setBypassRequested(false) -> bypassDisable
    assert!(pos("resolver.start(") < pos("resolver.configure_blocklist("));
    assert!(pos("resolver.configure_blocklist(") < pos("resolver.apply_policy_snapshot"));
    assert!(pos("resolver.apply_policy_snapshot") < pos("host.post(ProxyEnable)"));
    assert!(pos("host.post(ProxyEnable)") < pos("resolver.set_proxy_bypass_requested(false)"));
    assert!(pos("resolver.set_proxy_bypass_requested(false)") < pos("host.post(BypassDisable)"));
    assert!(pos("host.post(BypassDisable)") < pos("host.proxy_control_ensure_session"));
    assert!(
        pos("host.proxy_control_ensure_session") < pos("host.license_set_services_running(true)")
    );
    assert!(
        pos("host.license_set_services_running(true)") < pos("detector.force_recheck(ServiceStart")
    );

    let ls = h.engine.snapshot_lifecycle_state();
    assert!(!ls.is_starting_services);
    assert!(!ls.is_stopping_services);
    assert!(ls.accepts_network_callbacks);
    assert_eq!(ls.lifecycle_generation, 1);

    h.clear_events();
    assert!(h.engine.stop_all_services(false, false, None, false));
    let stop_events = h.snapshot_events();
    let spos = |needle: &str| {
        stop_events
            .iter()
            .position(|e| e.contains(needle))
            .unwrap_or_else(|| panic!("missing event {needle:?} in {stop_events:?}"))
    };

    // J16 stop order: setBypassRequested(true) -> bypassEnable -> proxyDisable -> resolver.stop
    assert!(
        spos("host.license_set_services_running(false)")
            < spos("resolver.set_proxy_bypass_requested(true)")
    );
    assert!(spos("resolver.set_proxy_bypass_requested(true)") < spos("host.post(BypassEnable)"));
    assert!(spos("host.post(BypassEnable)") < spos("host.post(ProxyDisable)"));
    assert!(spos("host.post(ProxyDisable)") < spos("host.proxy_control_disconnect"));
    assert!(spos("host.proxy_control_disconnect") < spos("resolver.stop(force=false)"));
    assert!(spos("resolver.stop(force=false)") < spos("host.stop_network_monitor"));

    let ls = h.engine.snapshot_lifecycle_state();
    assert!(!ls.is_starting_services);
    assert!(!ls.is_stopping_services);
    assert!(!ls.accepts_network_callbacks);
    assert_eq!(ls.lifecycle_generation, 2);
    assert_eq!(ls.stop_generation, 1);
    assert_eq!(ls.explicit_stop_generation, 1);
}

#[test]
fn start_services_raii_guard_clears_flag_on_every_error_path_and_panic() {
    // 1. License denied
    {
        let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
        h.engine.bootstrap_required_files();
        h.host.license_allowed.store(false, Ordering::SeqCst);
        assert!(!h.engine.start_services(false, None, None, false));
        let ls = h.engine.snapshot_lifecycle_state();
        assert!(!ls.is_starting_services);
        assert!(!ls.is_stopping_services);
        assert!(!ls.accepts_network_callbacks);
        assert_eq!(ls.explicit_stop_generation, 0);
    }

    // 2. Incompatible state.json schema v2
    {
        let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
        h.write_state(r#"{"schemaVersion":2}"#);
        assert!(!h.engine.start_services(true, None, None, false));
        let ls = h.engine.snapshot_lifecycle_state();
        assert!(!ls.is_starting_services);
        assert!(!ls.is_stopping_services);
        assert_eq!(ls.explicit_stop_generation, 0);
    }

    // 3. resolver.start fails
    {
        let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
        h.engine.bootstrap_required_files();
        *h.resolver.start_hook.lock().unwrap() = Some(Box::new(|_, _| Err("bind failed".into())));
        assert!(!h.engine.start_services(true, None, None, false));
        let ls = h.engine.snapshot_lifecycle_state();
        assert!(!ls.is_starting_services);
        assert!(!ls.is_stopping_services);
        assert_eq!(ls.explicit_stop_generation, 0);
    }

    // 4. configure_blocklist fails
    {
        let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
        h.engine.bootstrap_required_files();
        *h.resolver.configure_blocklist_result.lock().unwrap() =
            SessionBlocklistApplyResult::Failed;
        assert!(!h.engine.start_services(true, None, None, false));
        assert!(h.resolver.is_stopped());
        let ls = h.engine.snapshot_lifecycle_state();
        assert!(!ls.is_starting_services);
        assert!(!ls.is_stopping_services);
    }

    // 5. apply_policy_snapshot fails
    {
        let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
        h.engine.bootstrap_required_files();
        *h.resolver.policy_hook.lock().unwrap() = Some(Box::new(|_| Err("bad policy".into())));
        assert!(!h.engine.start_services(true, None, None, false));
        assert!(h.resolver.is_stopped());
        let ls = h.engine.snapshot_lifecycle_state();
        assert!(!ls.is_starting_services);
    }

    // 6. start_network_monitor fails
    {
        let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
        h.engine.bootstrap_required_files();
        h.host
            .start_network_monitor_ok
            .store(false, Ordering::SeqCst);
        assert!(!h.engine.start_services(true, None, None, false));
        assert!(h.resolver.is_stopped());
        let ls = h.engine.snapshot_lifecycle_state();
        assert!(!ls.is_starting_services);
    }

    // 7. readiness publication fails
    {
        let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
        h.engine.bootstrap_required_files();
        h.resolver.set_bypass_ok.store(false, Ordering::SeqCst);
        assert!(!h.engine.start_services(true, None, None, false));
        assert!(h.resolver.is_stopped());
        let ls = h.engine.snapshot_lifecycle_state();
        assert!(!ls.is_starting_services);
    }

    // 8. Panic inside resolver.start still clears is_starting_services via RAII Drop (J17)
    {
        let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
        h.engine.bootstrap_required_files();
        *h.resolver.start_hook.lock().unwrap() = Some(Box::new(|_, _| panic!("simulated panic")));
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            h.engine.start_services(true, None, None, false)
        }));
        assert!(caught.is_err());
        let ls = h.engine.snapshot_lifecycle_state();
        assert!(
            !ls.is_starting_services,
            "RAII guard must clear is_starting_services even on panic"
        );
    }
}

#[test]
fn start_services_reconciles_running_resolver_after_failed_stop() {
    let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
    h.engine.bootstrap_required_files();
    assert!(h.engine.start_services(true, None, None, false));

    // Simulate a failed stop where the resolver continues serving.
    h.resolver.stop_results.lock().unwrap().push_back(false);
    assert!(!h.engine.stop_all_services(false, false, None, false));
    assert!(h.resolver.is_running());
    assert!(
        !h.engine
            .snapshot_lifecycle_state()
            .accepts_network_callbacks
    );
    // Periodic license validation must be re-enabled because the resolver is still serving.
    assert_eq!(
        h.host.license_services_running.lock().unwrap().last(),
        Some(&true)
    );

    h.clear_events();
    assert!(h.engine.start_services(true, None, None, false));
    let events = h.snapshot_events();
    assert!(
        events.iter().any(|e| e == "resolver.disable_forwarding"),
        "reconciliation must call disable_forwarding instead of start: {events:?}"
    );
    assert!(
        !events.iter().any(|e| e.starts_with("resolver.start(")),
        "reconciliation must not call resolver.start: {events:?}"
    );
    assert!(
        h.engine
            .snapshot_lifecycle_state()
            .accepts_network_callbacks
    );

    // A subsequent start while already healthy returns true immediately without restart.
    h.clear_events();
    assert!(h.engine.start_services(true, None, None, false));
    let healthy_events = h.snapshot_events();
    assert!(!healthy_events
        .iter()
        .any(|e| e.starts_with("resolver.start(") || e == "resolver.disable_forwarding"));
}

#[test]
fn concurrent_stop_coalesces_and_respects_deadline() {
    let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
    h.engine.bootstrap_required_files();
    assert!(h.engine.start_services(true, None, None, false));

    let entered_stop = Arc::new(Barrier::new(2));
    let release_stop = Arc::new(Barrier::new(2));
    let stop_calls = Arc::new(AtomicU64::new(0));

    let entered_cb = Arc::clone(&entered_stop);
    let release_cb = Arc::clone(&release_stop);
    let calls_cb = Arc::clone(&stop_calls);
    *h.resolver.stop_hook.lock().unwrap() = Some(Box::new(move |_force, _deadline| {
        calls_cb.fetch_add(1, Ordering::SeqCst);
        entered_cb.wait();
        release_cb.wait();
        true
    }));

    // Thread 1 claims the stop and parks inside resolver.stop().
    let engine1 = Arc::clone(&h.engine);
    let t1 = std::thread::spawn(move || engine1.stop_all_services(false, false, None, false));

    // Wait deterministically until Thread 1 is inside resolver.stop().
    entered_stop.wait();

    // Thread 2 joins with a short deadline and times out without hanging.
    let timed_out = h.engine.stop_all_services(
        false,
        false,
        Some(std::time::Instant::now() + Duration::from_millis(30)),
        false,
    );
    assert!(
        !timed_out,
        "caller whose deadline expired while stop is in flight must observe false"
    );

    // Thread 3 joins without a tight deadline and coalesces with Thread 1.
    let engine3 = Arc::clone(&h.engine);
    let t3 = std::thread::spawn(move || engine3.stop_all_services(false, false, None, false));

    // Give Thread 3 a moment to enter wait_timeout, then release Thread 1.
    std::thread::yield_now();
    release_stop.wait();

    assert!(t1.join().unwrap());
    assert!(t3.join().unwrap());
    assert_eq!(
        stop_calls.load(Ordering::SeqCst),
        1,
        "coalesced concurrent stops must invoke resolver.stop only once"
    );
}

#[test]
fn shutdown_services_enforces_monotonic_deadline_and_stops_maintenance() {
    let h = TestHarness::new(NetworkReadyGate::already_ready(), true);
    h.engine.bootstrap_required_files();
    assert!(h.engine.start_services(true, None, None, false));

    // First stop returns false (still draining); wait_until_stopped confirms stopped.
    h.resolver.stop_results.lock().unwrap().push_back(false);
    h.resolver
        .wait_until_stopped_result
        .store(true, Ordering::SeqCst);
    h.clear_events();

    assert!(h.engine.shutdown_services(Duration::from_secs(5)));
    assert!(h.engine.scheduled_update_cancel().is_cancelled());
    assert!(h.resolver.maintenance_stopped.load(Ordering::SeqCst));
    assert!(h.resolver.is_stopped());

    let events = h.snapshot_events();
    assert!(events
        .iter()
        .any(|e| e.starts_with("resolver.wait_until_stopped(")));
}

#[test]
fn shutdown_services_bounded_returns_false_when_teardown_exceeds_budget() {
    let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
    h.engine.bootstrap_required_files();
    assert!(h.engine.start_services(true, None, None, false));

    let release = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    let release_cb = Arc::clone(&release);
    *h.resolver.stop_hook.lock().unwrap() = Some(Box::new(move |_force, _deadline| {
        let (mu, cv) = &*release_cb;
        let mut done = mu.lock().unwrap();
        while !*done {
            done = cv.wait(done).unwrap();
        }
        true
    }));

    let result =
        AgentEngine::shutdown_services_bounded(Arc::clone(&h.engine), Duration::from_millis(40));
    assert!(!result, "wedged teardown must time out at budget");

    // Cleanly unblock the background thread before dropping harness.
    {
        let (mu, cv) = &*release;
        *mu.lock().unwrap() = true;
        cv.notify_all();
    }
}

#[tokio::test]
async fn restore_services_if_enabled_cancelled_by_concurrent_stop_during_license_check() {
    let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
    h.write_state(r#"{"schemaVersion":1,"configRevision":1,"isEnabled":true}"#);

    let entered_license = Arc::new(tokio::sync::Notify::new());
    let release_license = Arc::new(tokio::sync::Notify::new());

    let engine_restore = Arc::clone(&h.engine);
    let entered_cb = Arc::clone(&entered_license);
    let release_cb = Arc::clone(&release_license);

    let handle = tokio::spawn(async move {
        engine_restore
            .restore_services_if_enabled(|| async move {
                entered_cb.notify_one();
                release_cb.notified().await;
                true
            })
            .await
    });

    entered_license.notified().await;
    assert!(h.engine.snapshot_lifecycle_state().is_restoring_services);

    // Concurrent explicit stop during license check invalidates the restore.
    assert!(h.engine.stop_all_services(false, false, None, false));
    release_license.notify_one();

    let restored = handle.await.unwrap();
    assert!(!restored);
    assert!(!h.resolver.is_running());
    assert!(
        !h.engine.snapshot_lifecycle_state().is_restoring_services,
        "is_restoring_services must be cleared after cancelled restore"
    );
}

#[tokio::test]
async fn start_services_gates_blocklist_scheduler_behind_network_ready_gate() {
    let gate = NetworkReadyGate::new();
    let h = TestHarness::new(gate.clone(), false);
    h.engine.bootstrap_required_files();

    assert!(h.engine.start_services(true, None, None, false));
    tokio::task::yield_now().await;
    assert!(
        h.resolver.scheduler_sessions.lock().unwrap().is_empty(),
        "blocklist scheduler must wait behind NetworkReadyGate (J18)"
    );

    assert!(gate.mark_ready("normal", None));
    // Yield until the spawned task executes.
    for _ in 0..20 {
        if !h.resolver.scheduler_sessions.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(*h.resolver.scheduler_sessions.lock().unwrap(), vec![1]);
}

// ---- C. Config read / save transactions ------------------------------------

#[test]
fn read_full_config_statuses_and_wire_json_roundtrip() {
    let h = TestHarness::new(NetworkReadyGate::already_ready(), false);

    // Missing file serves defaults.
    let resp = h.engine.read_full_config();
    assert_eq!(resp.status, FullConfigReadStatus::Loaded);
    assert_eq!(resp.extracted_revision, Some(0));
    assert!(resp.config_json.is_some());
    assert!(resp.canonical_document_base64.is_some());

    let wire = resp.to_wire_json().unwrap();
    let parsed_wire: Value = serde_json::from_str(&wire).unwrap();
    assert_eq!(parsed_wire["status"], json!("loaded"));
    assert_eq!(parsed_wire["extractedRevision"], json!(0));
    assert!(
        parsed_wire["configJSON"].is_string(),
        "configJSON must encode as base64 string matching Swift JSONEncoder Data"
    );
    let decoded = FullConfigReadResponse::from_wire_json(&wire).unwrap();
    assert_eq!(decoded, resp);

    // Incompatible schema v2.
    h.write_state(r#"{"schemaVersion":2}"#);
    let resp = h.engine.read_full_config();
    assert_eq!(resp.status, FullConfigReadStatus::IncompatibleSchema);
    assert_eq!(
        resp.to_wire_json().unwrap(),
        r#"{"status":"incompatibleSchema"}"#
    );

    // Corrupt JSON -> invalid.
    h.write_state("{corrupt");
    let resp = h.engine.read_full_config();
    assert_eq!(resp.status, FullConfigReadStatus::Invalid);
    assert_eq!(resp.to_wire_json().unwrap(), r#"{"status":"invalid"}"#);
}

/// Serializes `save_full_config` tests so parallel test threads do not exceed
/// `macdns-config`'s process-wide `MAX_HELD = 4` prepared-transaction table.
static SAVE_TX_TEST_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn save_full_config_live_save_updates_options_allowlist_policy_blocklist_and_history_last() {
    let _tx_lock = SAVE_TX_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
    h.engine.bootstrap_required_files();
    assert!(h.engine.start_services(true, None, None, false));
    h.clear_events();

    let payload = json!({
        "configRevision": 1,
        "prefetchEnabled": false,
        "queryHistoryEnabled": true,
        "queryHistoryRetentionDays": 14,
        "popularPrefetchCount": 100,
        "popularPrefetchDays": 7,
        "allowlist": [
            {
                "id": "550E8400-E29B-41D4-A716-446655440000",
                "domain": "allowed.example",
                "enabled": true
            }
        ],
        "dnsOverrides": [
            {
                "id": "550E8400-E29B-41D4-A716-446655440001",
                "domain": "app.local",
                "qtype": "A",
                "value": "192.0.2.10",
                "enabled": true
            }
        ]
    });
    let resp = h.engine.save_full_config(payload.to_string().as_bytes());
    assert_eq!(resp, FullConfigSaveResponse::committed(2));
    assert_eq!(
        resp.to_wire_json().unwrap(),
        r#"{"authoritativeRevision":2,"status":"committed"}"#
    );

    let events = h.snapshot_events();
    let pos = |needle: &str| {
        events
            .iter()
            .position(|e| e.contains(needle))
            .unwrap_or_else(|| panic!("missing event {needle:?} in {events:?}"))
    };

    assert!(pos("resolver.update_resolver_options") < pos("resolver.replace_allowed_domains(1)"));
    assert!(pos("resolver.replace_allowed_domains(1)") < pos("resolver.apply_policy_snapshot"));
    assert!(pos("resolver.apply_policy_snapshot") < pos("resolver.reload_blocklist("));
    assert!(
        pos("resolver.reload_blocklist(") < pos("resolver.configure_history(true,14,100,7)"),
        "history must be applied LAST: {events:?}"
    );
    assert!(
        !events.iter().any(|e| e.starts_with("resolver.stop(")),
        "live save must not bounce resolver"
    );

    let persisted = h.read_state_json();
    assert_eq!(persisted["configRevision"], json!(2));
    assert_eq!(persisted["prefetchEnabled"], json!(false));
    assert_eq!(persisted["queryHistoryRetentionDays"], json!(14));
}

#[test]
fn save_full_config_dnssec_or_provider_change_triggers_backend_bounce() {
    let _tx_lock = SAVE_TX_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
    h.engine.bootstrap_required_files();
    assert!(h.engine.start_services(true, None, None, false));
    h.clear_events();

    let payload = json!({
        "configRevision": 1,
        "dnssecEnabled": false
    });
    let resp = h.engine.save_full_config(payload.to_string().as_bytes());
    assert_eq!(resp, FullConfigSaveResponse::committed(2));

    let events = h.snapshot_events();
    let stop_idx = events
        .iter()
        .position(|e| e == "resolver.stop(force=false)")
        .expect("bounce must stop resolver");
    let start_idx = events
        .iter()
        .position(|e| e.starts_with("resolver.start("))
        .expect("bounce must restart resolver");
    let reload_idx = events
        .iter()
        .position(|e| e.starts_with("resolver.reload_blocklist("))
        .expect("bounce must reload blocklist after restart");
    assert!(stop_idx < start_idx && start_idx < reload_idx);
    assert!(
        !h.resolver
            .start_options
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .dnssec
    );
}

#[test]
fn save_full_config_concurrent_stop_cancels_bounce_and_rolls_back() {
    let _tx_lock = SAVE_TX_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
    h.engine.bootstrap_required_files();
    assert!(h.engine.start_services(true, None, None, false));

    // When the bounce stops the resolver, bump stop_generation as if a concurrent
    // stop raced in right after the bounce stop completed.
    let engine_cb = Arc::clone(&h.engine);
    *h.resolver.stop_hook.lock().unwrap() = Some(Box::new(move |_force, _deadline| {
        engine_cb.update_captive_bridge_state(|s| {
            s.stop_generation = s.stop_generation.wrapping_add(1);
        });
        true
    }));

    let payload = json!({
        "configRevision": 1,
        "dnssecEnabled": false
    });
    let resp = h.engine.save_full_config(payload.to_string().as_bytes());
    assert_eq!(
        resp,
        FullConfigSaveResponse::rejected(
            FullConfigSaveRejectionReason::RuntimeApplyFailure,
            Some(2)
        )
    );
    assert!(h.resolver.is_stopped());

    // Rollback restored previous dnssecEnabled=true at consumed revision 2.
    let persisted = h.read_state_json();
    assert_eq!(persisted["configRevision"], json!(2));
    assert_eq!(persisted["dnssecEnabled"], json!(true));
}

#[test]
fn save_full_config_rolls_back_on_policy_allowlist_and_history_failure() {
    let _tx_lock = SAVE_TX_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // 1. Policy apply failure
    {
        let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
        h.engine.bootstrap_required_files();
        assert!(h.engine.start_services(true, None, None, false));

        // Fail first policy apply (candidate), succeed second (rollback previous snapshot).
        let calls = Arc::new(AtomicU64::new(0));
        let calls_cb = Arc::clone(&calls);
        *h.resolver.policy_hook.lock().unwrap() = Some(Box::new(move |_| {
            if calls_cb.fetch_add(1, Ordering::SeqCst) == 0 {
                Err("hickory rejected snapshot".into())
            } else {
                Ok(())
            }
        }));

        let payload = json!({
            "configRevision": 1,
            "prefetchEnabled": false
        });
        let resp = h.engine.save_full_config(payload.to_string().as_bytes());
        assert_eq!(
            resp,
            FullConfigSaveResponse::rejected(
                FullConfigSaveRejectionReason::RuntimeApplyFailure,
                Some(2)
            )
        );
        assert!(h.resolver.is_running());
        let persisted = h.read_state_json();
        assert_eq!(persisted["configRevision"], json!(2));
        assert_eq!(persisted["prefetchEnabled"], json!(true));
    }

    // 2. Allowlist sync failure
    {
        let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
        h.engine.bootstrap_required_files();
        assert!(h.engine.start_services(true, None, None, false));
        // Fail candidate sync, succeed rollback sync.
        h.resolver
            .replace_allowlist_results
            .lock()
            .unwrap()
            .extend([false, true]);

        let payload = json!({
            "configRevision": 1,
            "prefetchEnabled": false
        });
        let resp = h.engine.save_full_config(payload.to_string().as_bytes());
        assert_eq!(
            resp,
            FullConfigSaveResponse::rejected(
                FullConfigSaveRejectionReason::RuntimeApplyFailure,
                Some(2)
            )
        );
        assert_eq!(h.read_state_json()["prefetchEnabled"], json!(true));
    }

    // 3. History configure failure (runs LAST)
    {
        let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
        h.engine.bootstrap_required_files();
        assert!(h.engine.start_services(true, None, None, false));
        h.resolver
            .configure_history_results
            .lock()
            .unwrap()
            .push_back(false);

        let payload = json!({
            "configRevision": 1,
            "queryHistoryEnabled": false
        });
        let resp = h.engine.save_full_config(payload.to_string().as_bytes());
        assert_eq!(
            resp,
            FullConfigSaveResponse::rejected(
                FullConfigSaveRejectionReason::RuntimeApplyFailure,
                Some(2)
            )
        );
        assert_eq!(h.read_state_json()["queryHistoryEnabled"], json!(true));
    }
}

#[test]
fn save_full_config_incomplete_rollback_escalates_to_fail_closed_bypass_and_force_stop() {
    let _tx_lock = SAVE_TX_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
    h.engine.bootstrap_required_files();
    assert!(h.engine.start_services(true, None, None, false));
    h.clear_events();

    // Live options apply succeeds, policy apply fails, rollback update_resolver_options fails
    // (marking rollback incomplete), graceful stop fails, then fail-closed bypass + forced stop succeeds.
    h.resolver
        .update_options_results
        .lock()
        .unwrap()
        .extend([true, false]);
    *h.resolver.policy_hook.lock().unwrap() = Some(Box::new(|_| Err("reject".into())));
    h.resolver
        .stop_results
        .lock()
        .unwrap()
        .extend([false, true]);

    let payload = json!({
        "configRevision": 1,
        "prefetchEnabled": false
    });
    let resp = h.engine.save_full_config(payload.to_string().as_bytes());
    assert_eq!(
        resp,
        FullConfigSaveResponse::rejected(
            FullConfigSaveRejectionReason::RuntimeApplyFailure,
            Some(2)
        )
    );
    assert!(h.resolver.is_stopped());

    let events = h.snapshot_events();
    let graceful_stop = events
        .iter()
        .position(|e| e == "resolver.stop(force=false)")
        .expect("incomplete rollback must attempt graceful stop first");
    let forced_stop = events
        .iter()
        .position(|e| e == "resolver.stop(force=true)")
        .expect("failed graceful stop must escalate to forced stop");
    assert!(graceful_stop < forced_stop);

    // Fail-closed bypass must be requested between graceful stop and forced stop.
    let bypass_between = events[graceful_stop..forced_stop]
        .iter()
        .any(|e| e == "resolver.set_proxy_bypass_requested(true)");
    assert!(
        bypass_between,
        "fail-closed bypass must run between graceful stop and forced stop: {events:?}"
    );
}

#[test]
fn save_full_config_returns_lifecycle_busy_during_transition() {
    let _tx_lock = SAVE_TX_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
    h.engine.bootstrap_required_files();

    h.engine.update_captive_bridge_state(|s| {
        s.is_starting_services = true;
    });

    let payload = json!({
        "configRevision": 1,
        "prefetchEnabled": false
    });
    let resp = h.engine.save_full_config(payload.to_string().as_bytes());
    assert_eq!(resp, FullConfigSaveResponse::lifecycle_busy(Some(1)));
    assert_eq!(
        resp.to_wire_json().unwrap(),
        r#"{"authoritativeRevision":1,"status":"lifecycleBusy"}"#
    );
    assert_eq!(h.read_state_json()["prefetchEnabled"], json!(true));
}

#[test]
fn save_full_config_conflict_already_committed_and_invalid_configuration() {
    let _tx_lock = SAVE_TX_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
    h.engine.bootstrap_required_files();

    // Commit revision 1 -> 2.
    let save1 = json!({
        "configRevision": 1,
        "prefetchEnabled": false
    });
    assert_eq!(
        h.engine.save_full_config(save1.to_string().as_bytes()),
        FullConfigSaveResponse::committed(2)
    );

    // Exact retry at revision 1 -> alreadyCommitted at revision 2.
    let retry = h.engine.save_full_config(save1.to_string().as_bytes());
    assert_eq!(retry, FullConfigSaveResponse::already_committed(Some(2)));
    assert_eq!(
        retry.to_wire_json().unwrap(),
        r#"{"authoritativeRevision":2,"status":"alreadyCommitted"}"#
    );

    // Different payload at stale revision 1 -> conflict at revision 2.
    let stale = json!({
        "configRevision": 1,
        "prefetchEnabled": true
    });
    let conflict = h.engine.save_full_config(stale.to_string().as_bytes());
    assert_eq!(conflict, FullConfigSaveResponse::conflict(Some(2)));
    assert_eq!(
        conflict.to_wire_json().unwrap(),
        r#"{"authoritativeRevision":2,"status":"conflict"}"#
    );

    // Float written for integer history key -> invalidConfiguration.
    let float_history = br#"{"configRevision":2,"queryHistoryRetentionDays":30.0}"#;
    let resp = h.engine.save_full_config(float_history);
    assert_eq!(
        resp,
        FullConfigSaveResponse::rejected(FullConfigSaveRejectionReason::InvalidConfiguration, None)
    );
    assert_eq!(
        resp.to_wire_json().unwrap(),
        r#"{"rejectionReason":"invalidConfiguration","status":"rejected"}"#
    );

    // Semantically invalid DNS override (A record with non-IPv4 value) -> invalidConfiguration.
    let bad_override = json!({
        "configRevision": 2,
        "dnsOverrides": [{
            "id": "550E8400-E29B-41D4-A716-446655440099",
            "domain": "bad.local",
            "qtype": "A",
            "value": "not-an-ip",
            "enabled": true
        }]
    });
    assert_eq!(
        h.engine
            .save_full_config(bad_override.to_string().as_bytes()),
        FullConfigSaveResponse::rejected(FullConfigSaveRejectionReason::InvalidConfiguration, None)
    );

    // Resolver refuses options -> invalidConfiguration at persisted revision 2.
    h.resolver.can_apply_options.store(false, Ordering::SeqCst);
    let refused_opts = json!({
        "configRevision": 2,
        "prefetchEnabled": true
    });
    assert_eq!(
        h.engine
            .save_full_config(refused_opts.to_string().as_bytes()),
        FullConfigSaveResponse::rejected(
            FullConfigSaveRejectionReason::InvalidConfiguration,
            Some(2)
        )
    );
}

// ---- D. Runtime state & history/cache commands -----------------------------

#[test]
fn get_runtime_state_matches_wire_json_and_uses_500ms_timeout() {
    let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
    h.engine.bootstrap_required_files();
    assert!(h.engine.start_services(true, None, None, false));

    h.engine.update_captive_bridge_state(|s| {
        s.captive_portal_bypass_enabled = false;
        s.is_in_forwarding_mode = true;
    });
    *h.host.proxy_report.lock().unwrap() = ProxyControlStateReport {
        interception_state: Some("intercepting".to_owned()),
        interception_reason: None,
        provider_version: Some("2.9.0".to_owned()),
        unreachable: Some(false),
    };
    *h.resolver.stats.lock().unwrap() = Some(ResolverStatsSnapshot {
        queries_total: 42,
        cache_hits: 30,
        cache_misses: 12,
        blocked: 5,
        ..ResolverStatsSnapshot::default()
    });

    let snapshot = h.engine.get_runtime_state();
    assert_eq!(
        *h.host.proxy_report_timeouts.lock().unwrap(),
        vec![PROXY_CONTROL_STATE_TIMEOUT_MS]
    );
    assert!(snapshot.services_running);
    assert!(!snapshot.captive_portal_detected);
    assert!(snapshot.forwarding);
    assert_eq!(snapshot.lifecycle_generation, 1);
    assert!(!snapshot.transition_in_progress);
    assert_eq!(
        snapshot.proxy_interception_state.as_deref(),
        Some("intercepting")
    );
    assert_eq!(snapshot.proxy_interception_reason, None);
    assert_eq!(snapshot.proxy_provider_version.as_deref(), Some("2.9.0"));
    assert_eq!(snapshot.proxy_control_unreachable, Some(false));

    let wire = snapshot.to_wire_json().unwrap();
    let decoded = macdns_agent::traits::AgentRuntimeStateSnapshot::from_wire_json(&wire).unwrap();
    assert_eq!(decoded, snapshot);
    let parsed: Value = serde_json::from_str(&wire).unwrap();
    assert_eq!(parsed["servicesRunning"], json!(true));
    assert_eq!(parsed["forwarding"], json!(true));
    assert_eq!(parsed["proxyInterceptionState"], json!("intercepting"));
    assert!(parsed.get("proxyInterceptionReason").is_none());
    assert_eq!(parsed["resolverStats"]["queriesTotal"], json!(42));
}

#[test]
fn history_and_cache_commands_delegate_cleanly() {
    let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
    h.write_state(
        r#"{"schemaVersion":1,"queryHistoryEnabled":true,"queryHistoryRetentionDays":30,"popularPrefetchCount":250,"popularPrefetchDays":7}"#,
    );

    assert!(h.engine.configure_history_at_launch());
    assert_eq!(
        *h.resolver.history_configs.lock().unwrap(),
        vec![(true, 30, 250, 7)]
    );

    // Invalid persisted history setting fails cleanly without touching resolver.
    h.write_state(r#"{"schemaVersion":1,"queryHistoryRetentionDays":999}"#);
    assert!(!h.engine.configure_history_at_launch());
    assert_eq!(h.resolver.history_configs.lock().unwrap().len(), 1);

    // Query history, clear history, flush cache, allowlist boot sync.
    assert_eq!(
        h.engine.query_history(r#"{"limit":10}"#).unwrap(),
        r#"{"echo":{"limit":10}}"#
    );
    assert!(h.engine.clear_history());
    h.resolver.clear_history_ok.store(false, Ordering::SeqCst);
    assert!(!h.engine.clear_history());

    assert!(h.engine.flush_cache());
    h.resolver.flush_cache_ok.store(false, Ordering::SeqCst);
    assert!(!h.engine.flush_cache());

    assert!(h.engine.sync_allowlist_to_lmdb());
}

// ---- E. Slice 3B adversarial review regression tests -----------------------

#[test]
fn restore_accepts_numeric_zero_and_one_is_enabled() {
    let h = TestHarness::new(NetworkReadyGate::already_ready(), false);

    // `"isEnabled": 0` must be treated as disabled (`should_restore: false`).
    h.write_state(r#"{"schemaVersion":1,"isEnabled":0}"#);
    assert!(h.engine.begin_restore_if_enabled().is_none());
    assert!(!h.engine.snapshot_lifecycle_state().is_restoring_services);

    // `"isEnabled": 1` must be treated as enabled (`should_restore: true`) and
    // succeed through `finish_restore_after_license_check`.
    h.write_state(r#"{"schemaVersion":1,"isEnabled":1,"dnssecEnabled":0,"logQueriesEnabled":1}"#);
    let session = h
        .engine
        .begin_restore_if_enabled()
        .expect("numeric isEnabled=1 must trigger restore");
    assert!(h.engine.finish_restore_after_license_check(session, true));
    assert!(h.resolver.is_running());

    let started_opts = h.resolver.start_options.lock().unwrap();
    let opts = started_opts.last().expect("resolver start options");
    assert!(!opts.dnssec, "numeric dnssecEnabled=0 must map to false");
    assert!(
        opts.log_queries,
        "numeric logQueriesEnabled=1 must map to true"
    );
}

#[test]
fn commit_captive_bypass_exit_stale_generation_does_not_touch_resolver_readiness() {
    let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
    h.engine.bootstrap_required_files();
    assert!(h.engine.start_services(true, None, None, true));

    h.engine.update_captive_bridge_state(|s| {
        s.captive_portal_bypass_enabled = true;
        s.is_in_forwarding_mode = false;
        s.forwarding_transition_generation = 5;
    });
    h.resolver.bypass_requests.lock().unwrap().clear();

    // Stale forwarding generation returns Stale with ZERO calls to set_proxy_bypass_requested.
    let stale_fwd = h
        .engine
        .commit_captive_bypass_exit(&CommitCaptiveBypassExitRequest {
            expected_forwarding_gen: Some(4),
            require_resolver_running: true,
            require_bypass_enabled: true,
            new_forwarding_mode: Some(true),
            ..Default::default()
        });
    assert_eq!(stale_fwd, CommitCaptiveBypassExitResult::Stale);
    assert!(
        h.resolver.bypass_requests.lock().unwrap().is_empty(),
        "stale commit must never call set_proxy_bypass_requested"
    );
    assert!(
        h.engine
            .snapshot_lifecycle_state()
            .captive_portal_bypass_enabled
    );

    // Readiness rejection leaves LifecycleState unchanged.
    h.resolver.set_bypass_ok.store(false, Ordering::SeqCst);
    let rejected = h
        .engine
        .commit_captive_bypass_exit(&CommitCaptiveBypassExitRequest {
            expected_forwarding_gen: Some(5),
            require_resolver_running: true,
            require_bypass_enabled: true,
            new_forwarding_mode: Some(true),
            ..Default::default()
        });
    assert_eq!(rejected, CommitCaptiveBypassExitResult::ReadinessRejected);
    let after_reject = h.engine.snapshot_lifecycle_state();
    assert!(after_reject.captive_portal_bypass_enabled);
    assert!(!after_reject.is_in_forwarding_mode);

    // Current generation with accepting readiness commits atomically.
    h.resolver.set_bypass_ok.store(true, Ordering::SeqCst);
    h.resolver.bypass_requests.lock().unwrap().clear();
    let committed = h
        .engine
        .commit_captive_bypass_exit(&CommitCaptiveBypassExitRequest {
            expected_forwarding_gen: Some(5),
            require_resolver_running: true,
            require_bypass_enabled: true,
            new_forwarding_mode: Some(true),
            bump_forwarding_gen: true,
            ..Default::default()
        });
    assert_eq!(
        committed,
        CommitCaptiveBypassExitResult::Committed {
            was_bypassing: true,
            lifecycle_generation: 1,
            forwarding_transition_generation: 6,
        }
    );
    assert_eq!(*h.resolver.bypass_requests.lock().unwrap(), vec![false]);
    let after_commit = h.engine.snapshot_lifecycle_state();
    assert!(!after_commit.captive_portal_bypass_enabled);
    assert!(after_commit.is_in_forwarding_mode);
    assert_eq!(after_commit.forwarding_transition_generation, 6);
}

#[test]
fn clear_approval_if_matching_older_grant_does_not_erase_newer_grant() {
    let h = TestHarness::new(NetworkReadyGate::already_ready(), false);

    let older_grant = CaptiveBypassApprovalRecord {
        network_identity: "wifi:hotel-a".to_owned(),
        granted_at_ref_secs: 1000.0,
        expires_at_ref_secs: 1900.0,
    };
    let newer_grant = CaptiveBypassApprovalRecord {
        network_identity: "wifi:hotel-a".to_owned(),
        granted_at_ref_secs: 2000.0,
        expires_at_ref_secs: 2900.0,
    };

    h.engine.update_captive_bridge_state(|s| {
        s.captive_full_bypass_approval = Some(newer_grant.clone());
    });

    // Clearing with an older grant must fail and leave the newer grant intact.
    assert!(!h
        .engine
        .clear_captive_approval_if_matching(Some(&older_grant)));
    assert_eq!(
        h.engine
            .snapshot_lifecycle_state()
            .captive_full_bypass_approval
            .as_ref(),
        Some(&newer_grant)
    );

    // Clearing with None when a grant is present must also fail.
    assert!(!h.engine.clear_captive_approval_if_matching(None));
    assert!(h.engine.snapshot_lifecycle_state().has_approval());

    // Clearing with the exact current grant succeeds.
    assert!(h
        .engine
        .clear_captive_approval_if_matching(Some(&newer_grant)));
    assert_eq!(
        h.engine
            .snapshot_lifecycle_state()
            .captive_full_bypass_approval,
        None
    );
    assert!(!h.engine.snapshot_lifecycle_state().has_approval());
}

#[test]
fn fail_safe_forwarding_generation_bump_after_dhcp_bump_never_regresses() {
    let h = TestHarness::new(NetworkReadyGate::already_ready(), false);

    let base_gen = 10u64;
    h.engine.update_captive_bridge_state(|s| {
        s.forwarding_transition_generation = base_gen;
    });

    // DHCP change bumps generation from G -> G+1.
    let after_dhcp = h.engine.bump_forwarding_transition_generation();
    assert_eq!(after_dhcp, base_gen + 1);

    // Fail-safe bumps from current state under lifecycle_mu: G+1 -> G+2 (never regresses to G+1).
    let after_fail_safe = h.engine.bump_forwarding_transition_generation();
    assert_eq!(after_fail_safe, base_gen + 2);
    assert_eq!(
        h.engine
            .snapshot_lifecycle_state()
            .forwarding_transition_generation,
        base_gen + 2
    );
}

#[test]
fn blocklist_beyond_f64_is_preserved_on_bootstrap_and_refused_by_restore_legacy_read_and_save() {
    let _tx_lock = SAVE_TX_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let h = TestHarness::new(NetworkReadyGate::already_ready(), false);

    let fixture = r#"{"configRevision":3,"isEnabled":true,"blocklist":{"enabled":true,"categories":[],"last_updated":1e310}}"#;
    h.write_state(fixture);

    // Bootstrap preserves the file untouched rather than overwriting it with defaults.
    h.engine.bootstrap_required_files();
    assert_eq!(
        std::fs::read_to_string(h.engine.state_file()).unwrap(),
        fixture
    );

    // Legacy getFullConfig refuses the unreadable blocklist document.
    assert!(h.engine.get_full_config_json().is_none());

    // Restore refuses to treat an unreadable blocklist document as enabled.
    assert_eq!(h.engine.begin_restore_if_enabled(), None);

    // Prepared save refuses to commit while blocklist holds a number beyond f64.
    let save_payload = br#"{"configRevision":3,"isEnabled":false}"#;
    assert_eq!(
        h.engine.save_full_config(save_payload),
        FullConfigSaveResponse::rejected(FullConfigSaveRejectionReason::PersistenceFailure, None)
    );
    assert_eq!(
        std::fs::read_to_string(h.engine.state_file()).unwrap(),
        fixture
    );
}

#[test]
fn unknown_field_beyond_f64_stays_readable_across_restore_legacy_read_and_save() {
    let _tx_lock = SAVE_TX_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let h = TestHarness::new(NetworkReadyGate::already_ready(), false);

    let fixture = r#"{"configRevision":3,"isEnabled":true,"future":1e310}"#;
    h.write_state(fixture);

    h.engine.bootstrap_required_files();
    let legacy_json = h
        .engine
        .get_full_config_json()
        .expect("unknown key beyond f64 must stay readable via legacy getFullConfig");
    let legacy: Value = serde_json::from_str(&legacy_json).unwrap();
    assert_eq!(legacy["isEnabled"], json!(true));
    assert!(legacy.get("future").is_none());

    let restore = h
        .engine
        .begin_restore_if_enabled()
        .expect("unknown key beyond f64 must allow restore");
    h.engine.abort_restore();
    assert_eq!(restore.captured_lifecycle_generation, 0);

    let current_rev = legacy["configRevision"].as_i64().unwrap();
    let save_payload = json!({
        "configRevision": current_rev,
        "isEnabled": false,
    })
    .to_string();
    assert_eq!(
        h.engine.save_full_config(save_payload.as_bytes()),
        FullConfigSaveResponse::committed(current_rev + 1)
    );
    let saved_text = std::fs::read_to_string(h.engine.state_file()).unwrap();
    assert!(
        saved_text.contains(r#""future" : 1e310"#) || saved_text.contains(r#""future":1e310"#),
        "unknown key beyond f64 must be preserved on disk: {saved_text}"
    );
}
