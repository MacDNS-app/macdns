// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Comprehensive unit and concurrency tests for [`macdns_agent::engine::AgentEngine`]:
//! bootstrap, lifecycle ordering (`J16`), RAII guards (`J17`), network-ready gating (`J18`),
//! policy replay (`J19`), concurrent stop coalescing, shutdown deadline, restore-after-license,
//! transactional `save_full_config` (live, bounce, rollback, incomplete-rollback escalation,
//! busy/conflict/idempotent/invalid), `read_full_config`, `get_runtime_state`, and history/cache.

use macdns_agent::engine::{AgentEngine, AgentEngineConfig, DEFAULT_RESOLVER_PORT};
use macdns_agent::lifecycle::{
    CaptiveBypassApprovalRecord, CommitCaptiveBypassExitRequest, CommitCaptiveBypassExitResult,
    StateBootstrapDecision,
};
use macdns_agent::network_ready::NetworkReadyGate;
use macdns_agent::network_state::{NetworkValues, GLOBAL_IPV4_KEY};
use macdns_agent::runtime_state::PROXY_CONTROL_STATE_TIMEOUT_MS;
use macdns_agent::traits::{
    AgentClock, AgentPlatformHost, AgentResolverBackend, AllowlistListError,
    AllowlistResolverBackend, BlocklistResolverBackend, BoxFuture, CaptiveDetectorBackend,
    CaptivePortalStatus, CaptiveRecheckTrigger, DarwinNotificationKind,
    FullConfigSaveRejectionReason, FullConfigSaveResponse, LicenseAdmission,
    ProxyControlStateReport, ResolverLifecycleState, ResolverOptions, SessionBlocklistApplyResult,
    SessionBlocklistUpdateResult,
};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::time::Duration;
use tempfile::TempDir;

mod support;
use support::{NoUpdateTransport, TestLicense};

/// Wall clock that moves only when a test advances it.
struct TestClock(Mutex<f64>);

impl TestClock {
    fn advance(&self, secs: f64) {
        *self.0.lock().unwrap() += secs;
    }
}

impl AgentClock for TestClock {
    fn now_unix_secs(&self) -> f64 {
        *self.0.lock().unwrap()
    }
}

type StopHook = Box<dyn Fn(bool, Option<u64>) -> bool + Send + Sync>;
type StartHook = Box<dyn Fn(u16, &ResolverOptions) -> Result<(), String> + Send + Sync>;
type PolicyHook = Box<dyn Fn(&[u8]) -> Result<(), String> + Send + Sync>;
type ReloadBlocklistHook = Box<dyn Fn(u64) -> SessionBlocklistApplyResult + Send + Sync>;
type VoidHook = Arc<dyn Fn() + Send + Sync>;

struct MockResolver {
    events: Arc<Mutex<Vec<String>>>,
    lifecycle_state: Mutex<ResolverLifecycleState>,
    session_gen: AtomicU64,
    next_session_gen: AtomicU64,
    bound_port: Mutex<Option<u16>>,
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
    reload_blocklist_hook: Mutex<Option<ReloadBlocklistHook>>,
    lifecycle_state_hook: Mutex<Option<VoidHook>>,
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
}

impl MockResolver {
    fn new(events: Arc<Mutex<Vec<String>>>) -> Self {
        Self {
            events,
            lifecycle_state: Mutex::new(ResolverLifecycleState::Stopped),
            session_gen: AtomicU64::new(0),
            next_session_gen: AtomicU64::new(0),
            bound_port: Mutex::new(None),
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
            reload_blocklist_hook: Mutex::new(None),
            lifecycle_state_hook: Mutex::new(None),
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
        }
    }

    fn record(&self, event: impl Into<String>) {
        self.events.lock().unwrap().push(event.into());
    }

    fn set_lifecycle(&self, state: ResolverLifecycleState) {
        *self.lifecycle_state.lock().unwrap() = state;
    }

    fn bound_port(&self) -> Option<u16> {
        *self.bound_port.lock().unwrap()
    }

    fn finish_draining(&self) {
        self.set_lifecycle(ResolverLifecycleState::Stopped);
        *self.bound_port.lock().unwrap() = None;
        self.session_gen.store(0, Ordering::SeqCst);
    }

    fn mark_started(&self, port: u16) {
        let next = self.next_session_gen.fetch_add(1, Ordering::SeqCst) + 1;
        self.session_gen.store(next, Ordering::SeqCst);
        *self.bound_port.lock().unwrap() = Some(port);
        self.set_lifecycle(ResolverLifecycleState::Serving);
    }

    fn mark_stopped(&self) {
        self.set_lifecycle(ResolverLifecycleState::Stopped);
        *self.bound_port.lock().unwrap() = None;
        self.session_gen.store(0, Ordering::SeqCst);
    }
}

impl BlocklistResolverBackend for MockResolver {
    fn is_running(&self) -> bool {
        *self.lifecycle_state.lock().unwrap() == ResolverLifecycleState::Serving
    }

    fn lifecycle_state(&self) -> ResolverLifecycleState {
        let state = *self.lifecycle_state.lock().unwrap();
        let hook = self.lifecycle_state_hook.lock().unwrap().clone();
        if let Some(hook) = hook {
            hook();
        }
        state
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
        let hook_result = {
            let guard = self.reload_blocklist_hook.lock().unwrap();
            guard.as_ref().map(|hook| hook(expected_session))
        };
        if let Some(res) = hook_result {
            return res;
        }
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
                self.mark_started(port);
            }
            return res;
        }
        self.mark_started(port);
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
                self.mark_stopped();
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
            self.mark_stopped();
        }
        stopped
    }

    fn wait_until_stopped(&self, timeout_ms: u64) -> bool {
        self.record(format!("resolver.wait_until_stopped({timeout_ms})"));
        let stopped = self.wait_until_stopped_result.load(Ordering::SeqCst);
        if stopped {
            self.mark_stopped();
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
    network_connected: AtomicBool,
    start_network_monitor_ok: AtomicBool,
    network_start_count: AtomicU64,
    on_stop_network_monitor: Mutex<Option<VoidHook>>,
    proxy_session_count: AtomicU64,
    proxy_report: Mutex<ProxyControlStateReport>,
    proxy_report_timeouts: Mutex<Vec<u64>>,
    notifications: Mutex<Vec<DarwinNotificationKind>>,
    directories_to_create: Mutex<Vec<PathBuf>>,
    on_proxy_disconnect: Mutex<Option<VoidHook>>,
    network_values: Mutex<Vec<(String, Value)>>,
    copied_keys: Mutex<Vec<Vec<String>>>,
    notices: Mutex<Vec<String>>,
}

impl MockHost {
    fn new(events: Arc<Mutex<Vec<String>>>, dir: &TempDir) -> Self {
        Self {
            events,
            network_connected: AtomicBool::new(true),
            start_network_monitor_ok: AtomicBool::new(true),
            network_start_count: AtomicU64::new(0),
            on_stop_network_monitor: Mutex::new(None),
            proxy_session_count: AtomicU64::new(0),
            proxy_report: Mutex::new(ProxyControlStateReport::default()),
            proxy_report_timeouts: Mutex::new(Vec::new()),
            notifications: Mutex::new(Vec::new()),
            directories_to_create: Mutex::new(vec![
                dir.path().to_path_buf(),
                dir.path().join("blocklists"),
            ]),
            on_proxy_disconnect: Mutex::new(None),
            network_values: Mutex::new(Vec::new()),
            copied_keys: Mutex::new(Vec::new()),
            notices: Mutex::new(Vec::new()),
        }
    }

    /// Sets what the configd store holds, as `(key, dictionary)` pairs.
    fn set_network_values(&self, values: &[(&str, Value)]) {
        *self.network_values.lock().unwrap() = values
            .iter()
            .map(|(key, value)| ((*key).to_owned(), value.clone()))
            .collect();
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
        let ok = self.start_network_monitor_ok.load(Ordering::SeqCst);
        if ok {
            self.network_start_count.fetch_add(1, Ordering::SeqCst);
        }
        ok
    }

    fn stop_network_monitor(&self) {
        self.record("host.stop_network_monitor");
        let hook = self.on_stop_network_monitor.lock().unwrap().clone();
        if let Some(hook) = hook {
            hook();
        }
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
        self.proxy_session_count.fetch_add(1, Ordering::SeqCst);
        self.record("host.proxy_control_ensure_session");
    }

    fn proxy_control_disconnect(&self) {
        self.record("host.proxy_control_disconnect");
        let hook = self.on_proxy_disconnect.lock().unwrap().clone();
        if let Some(hook) = hook {
            hook();
        }
    }

    fn proxy_control_state_report(&self, timeout_ms: u64) -> ProxyControlStateReport {
        self.proxy_report_timeouts.lock().unwrap().push(timeout_ms);
        self.proxy_report.lock().unwrap().clone()
    }

    fn post_darwin_notification(&self, kind: DarwinNotificationKind) {
        self.record(format!("host.post({kind:?})"));
        self.notifications.lock().unwrap().push(kind);
    }

    fn copy_network_values(&self, keys: &[String]) -> NetworkValues {
        self.copied_keys.lock().unwrap().push(keys.to_vec());
        let mut out = NetworkValues::default();
        for (key, value) in self.network_values.lock().unwrap().iter() {
            if keys.contains(key) {
                out.insert(key.clone(), value.as_object().unwrap().clone());
            }
        }
        out
    }

    fn emit_notice(&self, message: &str) {
        self.notices.lock().unwrap().push(message.to_owned());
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
    license: Arc<TestLicense>,
    clock: Arc<TestClock>,
    engine: Arc<AgentEngine>,
}

impl TestHarness {
    fn new(gate: NetworkReadyGate, maintenance_enabled: bool) -> Self {
        Self::with_config(gate, |config| {
            config.maintenance_enabled = maintenance_enabled
        })
    }

    fn with_config(gate: NetworkReadyGate, adjust: impl FnOnce(&mut AgentEngineConfig)) -> Self {
        let dir = TempDir::new().unwrap();
        let events = Arc::new(Mutex::new(Vec::new()));
        let resolver = Arc::new(MockResolver::new(Arc::clone(&events)));
        let host = Arc::new(MockHost::new(Arc::clone(&events), &dir));
        let detector = Arc::new(MockDetector::new(Arc::clone(&events)));
        let clock = Arc::new(TestClock(Mutex::new(1_700_000_000.0)));

        let mut config = AgentEngineConfig::new(
            dir.path().join("state.json"),
            dir.path().join("blocklist_settings.json"),
            dir.path().join("blocklists").to_string_lossy().into_owned(),
        );
        adjust(&mut config);

        let engine = Arc::new(AgentEngine::new(
            config,
            Arc::clone(&resolver) as Arc<dyn AgentResolverBackend>,
            Arc::clone(&host) as Arc<dyn AgentPlatformHost>,
            Arc::clone(&clock) as Arc<dyn AgentClock>,
            gate,
            Arc::new(NoUpdateTransport),
            None,
        ));
        engine.set_captive_detector(detector);
        let license = Arc::new(TestLicense::recording(Arc::clone(&events)));
        engine.set_license_admission(Arc::clone(&license) as Arc<dyn LicenseAdmission>);
        engine.start_captive_worker();

        Self {
            dir,
            events,
            resolver,
            host,
            license,
            clock,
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

fn set_mode(path: &std::path::Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn bootstrap_that_cannot_write_writes_nothing_and_a_later_launch_bootstraps() {
    let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
    std::fs::create_dir_all(h.dir.path().join("blocklists")).unwrap();
    set_mode(h.dir.path(), 0o555);
    let decision = h.engine.bootstrap_required_files();
    set_mode(h.dir.path(), 0o755);

    assert!(
        !matches!(
            decision,
            Some(StateBootstrapDecision::CreateDefaults)
                | Some(StateBootstrapDecision::QuarantineThenCreateDefaults { .. })
        ),
        "{decision:?}"
    );
    assert!(!h.engine.state_file().exists());
    assert!(!h.dir.path().join("blocklist_settings.json").exists());

    assert_eq!(
        h.engine.bootstrap_required_files(),
        Some(StateBootstrapDecision::CreateDefaults)
    );
    assert_eq!(h.read_state_json()["isEnabled"], json!(false));
}

#[test]
fn unreadable_state_reads_as_an_io_failure_and_refuses_saves_as_a_persistence_failure() {
    let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
    h.write_state(r#"{"schemaVersion":1,"configRevision":4,"isEnabled":true}"#);
    let state_file = h.engine.state_file().to_path_buf();
    let bytes_before = std::fs::read(&state_file).unwrap();
    set_mode(&state_file, 0o000);

    let read = h.engine.read_full_config_wire_json();
    let saved = h
        .engine
        .save_full_config(br#"{"configRevision":4,"isEnabled":false}"#);
    set_mode(&state_file, 0o644);

    // The App retries an I/O failure. `invalid` would show a configuration
    // error for a file that may be valid.
    assert_eq!(read, r#"{"status":"ioFailure"}"#);
    assert_eq!(
        saved,
        FullConfigSaveResponse::rejected(FullConfigSaveRejectionReason::PersistenceFailure, None)
    );
    assert_eq!(std::fs::read(&state_file).unwrap(), bytes_before);
}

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
    assert!(pos("host.proxy_control_ensure_session") < pos("license.set_services_running(true)"));
    assert!(pos("license.set_services_running(true)") < pos("detector.force_recheck(ServiceStart"));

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
        spos("license.set_services_running(false)")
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
        h.license.allowed.store(false, Ordering::SeqCst);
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
        h.license.services_running.lock().unwrap().last(),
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

/// Gate 5: 700 000 numbers Foundation re-encodes past the 96 MiB `doc1`
/// limit, at the top level and in an unknown key of a zone. Start reads the
/// document, replays its policy and leaves every number on disk.
#[test]
fn start_keeps_a_policy_document_foundation_cannot_reencode() {
    let lexeme = "100000000000000000e127";
    let expected = serde_json::from_str::<Value>(lexeme).unwrap().as_f64();
    let numbers = vec![lexeme; 700_000].join(",");
    let zone = |extra: &str| {
        format!(
            r#"{{"id":"abcdefab-cdef-abcd-efab-000000000001","domain":"corp.example","forwardIP":"10.0.0.53","enabled":true{extra}}}"#
        )
    };
    for inside_entry in [false, true] {
        let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
        let document = if inside_entry {
            format!(
                r#"{{"customZones":[{}]}}"#,
                zone(&format!(r#","k":[{numbers}]"#))
            )
        } else {
            format!(r#"{{"k":[{numbers}]}}"#)
        };
        h.write_state(&document);

        assert!(
            h.engine.start_services(false, None, None, false),
            "start refused the document (inside_entry = {inside_entry})"
        );

        let snapshot = h.resolver.applied_snapshots.lock().unwrap().last().cloned();
        let snapshot: Value =
            serde_json::from_slice(&snapshot.expect("no policy snapshot")).unwrap();
        let zones = snapshot["forwardZones"].as_array().unwrap();
        if inside_entry {
            assert_eq!(zones.len(), 1);
            assert_eq!(zones[0]["domain"], json!("corp.example"));
        } else {
            assert!(zones.is_empty());
        }

        let state = h.read_state_json();
        let kept = if inside_entry {
            &state["customZones"][0]["k"]
        } else {
            &state["k"]
        };
        let kept = kept.as_array().expect("the numbers are gone");
        assert_eq!(kept.len(), 700_000);
        for index in [0, 350_000, 699_999] {
            assert_eq!(kept[index].as_f64(), expected);
        }
        assert!(h.engine.stop_all_services(false, false, None, false));
    }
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
fn shutdown_joining_an_in_flight_stop_returns_once_the_drain_completes() {
    let h = TestHarness::new(NetworkReadyGate::already_ready(), true);
    h.engine.bootstrap_required_files();
    assert!(h.engine.start_services(true, None, None, false));

    let entered = Arc::new(Barrier::new(2));
    let stop_calls = Arc::new(AtomicU64::new(0));
    let entered_cb = Arc::clone(&entered);
    let calls_cb = Arc::clone(&stop_calls);
    *h.resolver.stop_hook.lock().unwrap() = Some(Box::new(move |_force, _deadline| {
        calls_cb.fetch_add(1, Ordering::SeqCst);
        entered_cb.wait();
        std::thread::sleep(Duration::from_millis(150));
        true
    }));

    let engine1 = Arc::clone(&h.engine);
    let first = std::thread::spawn(move || engine1.stop_all_services(false, false, None, false));
    entered.wait();

    // SIGTERM lands while the first stop drains: it joins that stop.
    let budget = Duration::from_secs(5);
    let started = std::time::Instant::now();
    assert!(AgentEngine::shutdown_services_bounded(
        Arc::clone(&h.engine),
        budget
    ));
    assert!(started.elapsed() < budget);
    assert!(first.join().unwrap());
    assert_eq!(
        stop_calls.load(Ordering::SeqCst),
        1,
        "the shutdown joins the in-flight stop instead of stopping again"
    );
    assert!(h.resolver.maintenance_stopped.load(Ordering::SeqCst));
}

#[test]
fn shutdown_joining_a_stop_that_outlasts_the_budget_fails_at_its_single_deadline() {
    let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
    h.engine.bootstrap_required_files();
    assert!(h.engine.start_services(true, None, None, false));
    h.resolver
        .wait_until_stopped_result
        .store(false, Ordering::SeqCst);

    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let entered_cb = Arc::clone(&entered);
    let release_cb = Arc::clone(&release);
    *h.resolver.stop_hook.lock().unwrap() = Some(Box::new(move |_force, _deadline| {
        entered_cb.wait();
        release_cb.wait();
        true
    }));

    let engine1 = Arc::clone(&h.engine);
    let first = std::thread::spawn(move || engine1.stop_all_services(false, false, None, false));
    entered.wait();

    let budget = Duration::from_millis(300);
    let started = std::time::Instant::now();
    let stopped = AgentEngine::shutdown_services_bounded(Arc::clone(&h.engine), budget);
    let elapsed = started.elapsed();
    assert!(
        !stopped,
        "a drain that outlasts the budget must report failure"
    );
    assert!(
        elapsed >= budget - Duration::from_millis(20) && elapsed < budget * 2,
        "the shutdown must end at its one deadline, took {elapsed:?}"
    );

    release.wait();
    assert!(first.join().unwrap());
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

/// License whose verification parks until the test releases it.
struct SuspendingLicense {
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
    verdict: bool,
}

impl LicenseAdmission for SuspendingLicense {
    fn initialize(&self) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
    fn cached_service_allowed(&self) -> bool {
        self.verdict
    }
    fn ensure_valid(&self) -> BoxFuture<'_, bool> {
        Box::pin(async move {
            self.entered.notify_one();
            self.release.notified().await;
            self.verdict
        })
    }
    fn set_services_running(&self, _running: bool) {}
    fn reconcile_after_wake(&self) {}
    fn info_json(&self) -> BoxFuture<'_, String> {
        Box::pin(async { String::new() })
    }
    fn validate_json(&self) -> BoxFuture<'_, String> {
        Box::pin(async { String::new() })
    }
    fn activate_json<'a>(&'a self, _key: &'a str) -> BoxFuture<'a, String> {
        Box::pin(async { String::new() })
    }
    fn shutdown(&self) {}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restore_is_cancelled_by_a_stop_landing_during_the_license_check() {
    let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
    h.write_state(r#"{"schemaVersion":1,"configRevision":1,"isEnabled":true}"#);
    let license = Arc::new(SuspendingLicense {
        entered: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
        verdict: true,
    });
    h.engine
        .set_license_admission(Arc::clone(&license) as Arc<dyn LicenseAdmission>);

    let engine_restore = Arc::clone(&h.engine);
    let restore =
        tokio::spawn(async move { engine_restore.restore_services_if_enabled_async().await });

    license.entered.notified().await;
    assert!(h.engine.snapshot_lifecycle_state().is_restoring_services);

    // An explicit stop while the license check runs invalidates the restore.
    let engine_stop = Arc::clone(&h.engine);
    let stopped = tokio::task::spawn_blocking(move || {
        engine_stop.stop_all_services(false, false, None, false)
    })
    .await
    .unwrap();
    assert!(stopped);
    license.release.notify_one();

    assert!(!restore.await.unwrap());
    assert!(!h.resolver.is_running());
    assert!(
        !h.engine.snapshot_lifecycle_state().is_restoring_services,
        "is_restoring_services must be cleared after cancelled restore"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn launch_syncs_allowlist_then_loads_license_then_restores_enabled_services() {
    let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
    h.write_state(r#"{"schemaVersion":1,"configRevision":1,"isEnabled":true}"#);
    h.clear_events();

    assert!(h.engine.launch().await);
    assert!(h.resolver.is_running());

    let events = h.snapshot_events();
    let pos = |needle: &str| {
        events
            .iter()
            .position(|e| e.starts_with(needle))
            .unwrap_or_else(|| panic!("missing {needle} in {events:?}"))
    };
    assert!(pos("resolver.sync_allowlist_from_state") < pos("license.initialize"));
    assert!(pos("license.initialize") < pos("license.ensure_valid"));
    assert!(pos("license.ensure_valid") < pos("resolver.start("));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn launch_leaves_services_stopped_when_disabled_or_unlicensed() {
    let disabled = TestHarness::new(NetworkReadyGate::already_ready(), false);
    disabled.write_state(r#"{"schemaVersion":1,"configRevision":1,"isEnabled":false}"#);
    disabled.clear_events();
    assert!(!disabled.engine.launch().await);
    assert!(!disabled.resolver.is_running());
    let events = disabled.snapshot_events();
    assert!(events
        .iter()
        .any(|e| e.starts_with("resolver.sync_allowlist_from_state")));
    assert!(events.iter().any(|e| e == "license.initialize"));
    assert!(!events.iter().any(|e| e == "license.ensure_valid"));

    let unlicensed = TestHarness::new(NetworkReadyGate::already_ready(), false);
    unlicensed.write_state(r#"{"schemaVersion":1,"configRevision":1,"isEnabled":true}"#);
    unlicensed.license.allowed.store(false, Ordering::SeqCst);
    assert!(!unlicensed.engine.launch().await);
    assert!(!unlicensed.resolver.is_running());
    assert!(!unlicensed
        .snapshot_events()
        .iter()
        .any(|e| e.starts_with("resolver.start(")));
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
    let wire: Value = serde_json::from_str(&h.engine.read_full_config_wire_json()).unwrap();
    assert_eq!(wire["status"], json!("loaded"));
    assert_eq!(wire["extractedRevision"], json!(0));
    let config = macdns_config::base64::decode(
        wire["configJSON"]
            .as_str()
            .expect("configJSON is base64 text, as Swift's JSONEncoder writes Data"),
    )
    .expect("configJSON is canonical base64");
    let config: Value = serde_json::from_slice(&config).unwrap();
    assert_eq!(config["configRevision"], json!(0));
    assert!(wire["canonicalDocumentBase64"].is_string());

    // Incompatible schema v2.
    h.write_state(r#"{"schemaVersion":2}"#);
    assert_eq!(
        h.engine.read_full_config_wire_json(),
        r#"{"status":"incompatibleSchema"}"#
    );

    // Corrupt JSON -> invalid.
    h.write_state("{corrupt");
    assert_eq!(
        h.engine.read_full_config_wire_json(),
        r#"{"status":"invalid"}"#
    );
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
    assert_eq!(h.resolver.bound_port(), Some(DEFAULT_RESOLVER_PORT));

    let stop_entries = Arc::new(AtomicU64::new(0));
    let stop_entries_cb = Arc::clone(&stop_entries);
    *h.license.on_set_services_running.lock().unwrap() = Some(Arc::new(move |running| {
        if !running {
            stop_entries_cb.fetch_add(1, Ordering::SeqCst);
        }
    }));

    // Pause the bounce inside `resolver.stop` so an explicit Stop enters through
    // `AgentEngine::stop_all_services` on another thread while the bounce is in flight.
    let (paused_tx, paused_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let paused_tx = Arc::new(Mutex::new(Some(paused_tx)));
    let release_rx = Arc::new(Mutex::new(Some(release_rx)));
    let pause_once = Arc::new(AtomicBool::new(true));
    *h.resolver.stop_hook.lock().unwrap() = Some(Box::new(move |_force, _deadline| {
        if pause_once.swap(false, Ordering::SeqCst) {
            if let Some(tx) = paused_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = release_rx.lock().unwrap().take() {
                let _ = rx.recv_timeout(Duration::from_secs(10));
            }
        }
        true
    }));

    let payload = json!({
        "configRevision": 1,
        "dnssecEnabled": false
    });
    let payload_bytes = payload.to_string().into_bytes();
    let engine_for_save = Arc::clone(&h.engine);
    let save_thread = std::thread::spawn(move || engine_for_save.save_full_config(&payload_bytes));

    paused_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("bounce must enter resolver.stop");

    let entries_before_explicit_stop = stop_entries.load(Ordering::SeqCst);
    let engine_for_stop = Arc::clone(&h.engine);
    let stop_thread =
        std::thread::spawn(move || engine_for_stop.stop_all_services(false, false, None, false));

    let join_deadline = std::time::Instant::now() + Duration::from_secs(5);
    while stop_entries.load(Ordering::SeqCst) < entries_before_explicit_stop + 1 {
        assert!(
            std::time::Instant::now() < join_deadline,
            "explicit Stop must enter AgentEngine::stop_all_services while bounce is paused"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    // Synchronize past the explicit Stop's `lifecycle_mu` hold so it has joined
    // the in-flight bounce stop before releasing the bounce.
    let _ = h.engine.snapshot_lifecycle_state();

    release_tx.send(()).unwrap();

    let resp = save_thread.join().unwrap();
    assert!(
        stop_thread.join().unwrap(),
        "explicit Stop must confirm the resolver is stopped"
    );
    assert_eq!(
        resp,
        FullConfigSaveResponse::rejected(
            FullConfigSaveRejectionReason::RuntimeApplyFailure,
            Some(2)
        )
    );
    assert!(h.resolver.is_stopped());
    assert_eq!(
        h.resolver.bound_port(),
        None,
        "resolver must stay unbound after explicit Stop"
    );
    assert_eq!(h.resolver.current_session_generation(), 0);
    assert_eq!(
        h.resolver.start_options.lock().unwrap().len(),
        1,
        "bounce must not restart resolver after explicit Stop"
    );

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

    // 4. Genuine blocklist reload failure (no lifecycle change) still rolls back as RuntimeApplyFailure.
    {
        let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
        h.engine.bootstrap_required_files();
        assert!(h.engine.start_services(true, None, None, false));
        h.resolver.reload_blocklist_results.lock().unwrap().extend([
            SessionBlocklistApplyResult::Failed,
            SessionBlocklistApplyResult::Applied,
        ]);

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
}

#[test]
fn save_full_config_concurrent_stop_during_blocklist_reload_returns_lifecycle_busy() {
    let _tx_lock = SAVE_TX_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
    h.engine.bootstrap_required_files();
    // Persist isEnabled=true at revision 2, then start services.
    assert_eq!(
        h.engine
            .save_full_config(br#"{"configRevision":1,"isEnabled":true}"#),
        FullConfigSaveResponse::committed(2)
    );
    assert!(h.engine.start_services(true, None, None, false));

    let engine_for_stop = Arc::clone(&h.engine);
    let stop_once = Arc::new(AtomicBool::new(true));
    *h.resolver.reload_blocklist_hook.lock().unwrap() = Some(Box::new(move |_session| {
        if stop_once.swap(false, Ordering::SeqCst) {
            assert!(engine_for_stop.stop_all_services(false, false, None, false));
            return SessionBlocklistApplyResult::SessionRetired;
        }
        SessionBlocklistApplyResult::Applied
    }));

    let resp = h
        .engine
        .save_full_config(br#"{"configRevision":2,"isEnabled":false}"#);
    assert_eq!(
        resp,
        FullConfigSaveResponse::lifecycle_busy(Some(3)),
        "a retired session during stop must signal lifecycleBusy so the App retries instead of reverting"
    );
    assert!(h.resolver.is_stopped());

    // Rollback consumed revision 3 with the previous state; retrying on revision 3 commits cleanly.
    let after_busy = h.read_state_json();
    assert_eq!(after_busy["configRevision"], json!(3));
    assert_eq!(after_busy["isEnabled"], json!(true));

    let retry = h
        .engine
        .save_full_config(br#"{"configRevision":3,"isEnabled":false}"#);
    assert_eq!(retry, FullConfigSaveResponse::committed(4));
    let persisted = h.read_state_json();
    assert_eq!(persisted["configRevision"], json!(4));
    assert_eq!(persisted["isEnabled"], json!(false));
}

#[test]
fn save_full_config_concurrent_stop_during_policy_apply_returns_lifecycle_busy() {
    let _tx_lock = SAVE_TX_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
    h.engine.bootstrap_required_files();
    assert_eq!(
        h.engine
            .save_full_config(br#"{"configRevision":1,"isEnabled":true}"#),
        FullConfigSaveResponse::committed(2)
    );
    assert!(h.engine.start_services(true, None, None, false));

    let engine_for_stop = Arc::clone(&h.engine);
    let stop_once = Arc::new(AtomicBool::new(true));
    *h.resolver.policy_hook.lock().unwrap() = Some(Box::new(move |_| {
        if stop_once.swap(false, Ordering::SeqCst) {
            assert!(engine_for_stop.stop_all_services(false, false, None, false));
            return Err("resolver session retired".into());
        }
        Ok(())
    }));

    let resp = h
        .engine
        .save_full_config(br#"{"configRevision":2,"isEnabled":false}"#);
    assert_eq!(
        resp,
        FullConfigSaveResponse::lifecycle_busy(Some(3)),
        "a concurrent stop retiring the session during policy apply must return lifecycleBusy"
    );
    assert!(h.resolver.is_stopped());

    let retry = h
        .engine
        .save_full_config(br#"{"configRevision":3,"isEnabled":false}"#);
    assert_eq!(retry, FullConfigSaveResponse::committed(4));
    assert_eq!(h.read_state_json()["isEnabled"], json!(false));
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
    };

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
    let decoded =
        serde_json::from_str::<macdns_agent::traits::AgentRuntimeStateSnapshot>(&wire).unwrap();
    assert_eq!(decoded, snapshot);
    let parsed: Value = serde_json::from_str(&wire).unwrap();
    assert_eq!(parsed["servicesRunning"], json!(true));
    assert_eq!(parsed["forwarding"], json!(true));
    assert_eq!(parsed["proxyInterceptionState"], json!("intercepting"));
    assert!(parsed.get("proxyInterceptionReason").is_none());
    assert!(
        parsed.get("resolverStats").is_none(),
        "the App never shows resolver counters: {wire}"
    );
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
fn blocklist_beyond_f64_is_preserved_on_bootstrap_and_refused_by_restore_and_save() {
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
fn unknown_field_beyond_f64_stays_readable_across_restore_read_and_save() {
    let _tx_lock = SAVE_TX_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let h = TestHarness::new(NetworkReadyGate::already_ready(), false);

    let fixture = r#"{"configRevision":3,"isEnabled":true,"future":1e310}"#;
    h.write_state(fixture);

    h.engine.bootstrap_required_files();
    let wire: Value = serde_json::from_str(&h.engine.read_full_config_wire_json()).unwrap();
    assert_eq!(wire["status"], json!("loaded"));
    let config_bytes = macdns_config::base64::decode(
        wire["configJSON"]
            .as_str()
            .expect("configJSON must be present"),
    )
    .expect("configJSON must be valid base64");
    let config: Value = serde_json::from_slice(&config_bytes).unwrap();
    assert_eq!(config["isEnabled"], json!(true));
    assert!(config.get("future").is_none());

    let restore = h
        .engine
        .begin_restore_if_enabled()
        .expect("unknown key beyond f64 must allow restore");
    h.engine.abort_restore();
    assert_eq!(restore.captured_lifecycle_generation, 0);

    let current_rev = config["configRevision"].as_i64().unwrap();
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

// ---- F. PolicySnapshotSave, QueryHistorySave, Bounce, JoinedStop & Limits --

fn override_entry(index: usize, domain: &str, qtype: &str, value: &str) -> Value {
    json!({
        "id": format!("0F1C0000-0000-4000-8000-{index:012}"),
        "domain": domain,
        "qtype": qtype,
        "value": value,
        "enabled": true,
    })
}

fn allowlist_entry(index: usize, domain: &str, enabled: bool) -> Value {
    json!({
        "id": format!("0F1D0A00-0000-4000-8000-{index:012}"),
        "domain": domain,
        "enabled": enabled,
    })
}

fn last_snapshot_text(resolver: &MockResolver) -> String {
    let snaps = resolver.applied_snapshots.lock().unwrap();
    String::from_utf8(snaps.last().expect("at least one snapshot").clone()).unwrap()
}

fn start_with_policy(address: &str) -> TestHarness {
    let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
    let mut initial = json!({
        "schemaVersion": 1,
        "configRevision": 1,
        "isEnabled": true,
        "dnssecEnabled": true,
        "queryHistoryEnabled": true,
        "queryHistoryRetentionDays": 30,
        "popularPrefetchCount": 0,
        "popularPrefetchDays": 7,
    });
    initial["dnsOverrides"] = json!([override_entry(1, "host.example", "A", address)]);
    initial["customZones"] = json!([]);
    h.write_state(&serde_json::to_string_pretty(&initial).unwrap());
    assert!(h.engine.start_services(true, None, None, false));
    assert!(last_snapshot_text(&h.resolver).contains(address));
    h
}

#[test]
fn rejected_candidate_snapshot_restores_previous_document_and_keeps_services_running() {
    let _tx_lock = SAVE_TX_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let h = start_with_policy("10.1.0.1");
    let before = h.read_state_json();
    let rev_before = before["configRevision"].as_i64().unwrap();

    // The resolver rejects any snapshot holding `caa.example`.
    *h.resolver.policy_hook.lock().unwrap() = Some(Box::new(|snapshot| {
        if std::str::from_utf8(snapshot).is_ok_and(|s| s.contains("caa.example")) {
            Err("hickory cannot parse CAA value".to_owned())
        } else {
            Ok(())
        }
    }));

    let candidate = json!({
        "configRevision": rev_before,
        "dnsOverrides": [
            override_entry(1, "host.example", "A", "10.1.2.1"),
            override_entry(2, "caa.example", "CAA", "bogus"),
        ],
        "customZones": [],
    });
    let rejected = h.engine.save_full_config(candidate.to_string().as_bytes());
    assert_eq!(
        rejected,
        FullConfigSaveResponse::rejected(
            FullConfigSaveRejectionReason::RuntimeApplyFailure,
            Some(rev_before + 1)
        )
    );

    let restored_text = std::fs::read_to_string(h.engine.state_file()).unwrap();
    assert!(!restored_text.contains("caa.example"));
    let restored = h.read_state_json();
    assert_eq!(restored["configRevision"], json!(rev_before + 1));
    for key in ["dnsOverrides", "customZones", "dnssecEnabled", "isEnabled"] {
        assert_eq!(restored[key], before[key], "mismatch on {key}");
    }
    assert!(h.resolver.is_running());
    assert!(last_snapshot_text(&h.resolver).contains("10.1.0.1"));
}

fn make_history_harness(retention_lexeme: &str) -> TestHarness {
    let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
    let text = format!(
        concat!(
            "{{\n",
            "  \"configRevision\" : 1,\n",
            "  \"isEnabled\" : false,\n",
            "  \"popularPrefetchCount\" : 0,\n",
            "  \"popularPrefetchDays\" : 7,\n",
            "  \"queryHistoryEnabled\" : true,\n",
            "  \"queryHistoryRetentionDays\" : {retention_lexeme},\n",
            "  \"schemaVersion\" : 1\n",
            "}}"
        ),
        retention_lexeme = retention_lexeme
    );
    h.write_state(&text);
    assert!(h.engine.configure_history_at_launch());
    assert!(h.resolver.history_configs.lock().unwrap().last().unwrap().0);
    h
}

#[test]
fn persisted_history_integer_written_as_float_does_not_block_unrelated_save() {
    let _tx_lock = SAVE_TX_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let h = make_history_harness("30.0");
    let rev_before = h.read_state_json()["configRevision"].as_i64().unwrap();

    let payload = json!({
        "configRevision": rev_before,
        "logQueriesEnabled": true,
    });
    let committed = h.engine.save_full_config(payload.to_string().as_bytes());
    assert_eq!(committed, FullConfigSaveResponse::committed(rev_before + 1));

    let text = std::fs::read_to_string(h.engine.state_file()).unwrap();
    assert_eq!(h.read_state_json()["logQueriesEnabled"], json!(true));
    assert!(
        text.contains("30.0"),
        "persisted 30.0 lexeme must be preserved: {text}"
    );
}

#[test]
fn bounce_whose_stop_is_unconfirmed_rolls_back_once_and_starts_nothing() {
    let _tx_lock = SAVE_TX_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
    let initial = json!({
        "schemaVersion": 1,
        "configRevision": 1,
        "isEnabled": true,
        "dnssecEnabled": true,
        "dnsOverrides": [override_entry(1, "host.example", "A", "10.9.2.1")],
        "customZones": [],
        "allowlist": [allowlist_entry(1, "before.example.com", true)],
    });
    h.write_state(&serde_json::to_string_pretty(&initial).unwrap());
    assert!(h.engine.start_services(true, None, None, false));
    *h.resolver.allowed_domains.lock().unwrap() = vec!["before.example.com".to_owned()];

    let session_before = h.resolver.current_session_generation();
    let rev_before = h.read_state_json()["configRevision"].as_i64().unwrap();
    let network_starts_before = h.host.network_start_count.load(Ordering::SeqCst);
    let proxy_sessions_before = h.host.proxy_session_count.load(Ordering::SeqCst);
    let resolver_starts_before = h.resolver.start_options.lock().unwrap().len();

    // Bounce stop returns false while leaving the resolver Draining.
    let resolver_for_stop = Arc::clone(&h.resolver);
    *h.resolver.stop_hook.lock().unwrap() = Some(Box::new(move |_force, _deadline| {
        resolver_for_stop.set_lifecycle(ResolverLifecycleState::Draining);
        false
    }));

    let payload = json!({
        "configRevision": rev_before,
        "dnssecEnabled": false,
        "dnsOverrides": [override_entry(1, "host.example", "A", "10.9.2.2")],
        "customZones": [],
        "allowlist": [allowlist_entry(2, "after.example.com", true)],
    });
    let resp = h.engine.save_full_config(payload.to_string().as_bytes());

    assert_eq!(
        resp,
        FullConfigSaveResponse::rejected(
            FullConfigSaveRejectionReason::RuntimeApplyFailure,
            Some(rev_before + 1)
        )
    );
    assert_eq!(
        h.resolver.lifecycle_state(),
        ResolverLifecycleState::Draining
    );

    let after = h.read_state_json();
    assert_eq!(
        after["configRevision"],
        json!(rev_before + 1),
        "exactly one rollback write at the consumed revision"
    );
    assert_eq!(after["dnssecEnabled"], json!(true));
    assert_eq!(after["dnsOverrides"], initial["dnsOverrides"]);
    assert_eq!(after["allowlist"], initial["allowlist"]);
    assert_eq!(
        *h.resolver.allowed_domains.lock().unwrap(),
        vec!["before.example.com".to_owned()],
        "rollback must restore LMDB allowlist"
    );
    assert!(h.resolver.current_session_generation() <= session_before);
    assert_eq!(
        h.resolver.start_options.lock().unwrap().len(),
        resolver_starts_before,
        "no resolver start may run after an unconfirmed stop"
    );
    assert_eq!(
        h.host.network_start_count.load(Ordering::SeqCst),
        network_starts_before
    );
    assert_eq!(
        h.host.proxy_session_count.load(Ordering::SeqCst),
        proxy_sessions_before
    );
}

#[test]
fn bounce_whose_restart_fails_restores_state_and_allowlist_and_serves_restored_config() {
    let _tx_lock = SAVE_TX_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
    let initial = json!({
        "schemaVersion": 1,
        "configRevision": 1,
        "isEnabled": true,
        "dnssecEnabled": true,
        "dnsOverrides": [override_entry(1, "host.example", "A", "10.9.3.1")],
        "customZones": [],
        "allowlist": [allowlist_entry(1, "before.example.com", true)],
    });
    h.write_state(&serde_json::to_string_pretty(&initial).unwrap());
    assert!(h.engine.start_services(true, None, None, false));
    *h.resolver.allowed_domains.lock().unwrap() = vec!["before.example.com".to_owned()];

    let session_before = h.resolver.current_session_generation();
    let rev_before = h.read_state_json()["configRevision"].as_i64().unwrap();
    let network_starts_before = h.host.network_start_count.load(Ordering::SeqCst);

    // Fail the bounce's candidate restart once (port busy), then allow the rollback restart.
    let fail_once = Arc::new(AtomicBool::new(true));
    let fail_once_cb = Arc::clone(&fail_once);
    *h.resolver.start_hook.lock().unwrap() = Some(Box::new(move |_port, _options| {
        if fail_once_cb.swap(false, Ordering::SeqCst) {
            Err("address already in use".to_owned())
        } else {
            Ok(())
        }
    }));

    let payload = json!({
        "configRevision": rev_before,
        "dnssecEnabled": false,
        "dnsOverrides": [override_entry(1, "host.example", "A", "10.9.3.2")],
        "customZones": [],
        "allowlist": [allowlist_entry(2, "after.example.com", true)],
    });
    let resp = h.engine.save_full_config(payload.to_string().as_bytes());

    assert!(!fail_once.load(Ordering::SeqCst));
    assert_eq!(
        resp,
        FullConfigSaveResponse::rejected(
            FullConfigSaveRejectionReason::RuntimeApplyFailure,
            Some(rev_before + 1)
        )
    );
    let after = h.read_state_json();
    assert_eq!(after["configRevision"], json!(rev_before + 1));
    assert_eq!(after["dnssecEnabled"], json!(true));
    assert_eq!(after["dnsOverrides"], initial["dnsOverrides"]);
    assert_eq!(after["allowlist"], initial["allowlist"]);
    assert_eq!(
        *h.resolver.allowed_domains.lock().unwrap(),
        vec!["before.example.com".to_owned()],
        "rollback must restore LMDB allowlist"
    );
    assert_eq!(
        h.resolver.lifecycle_state(),
        ResolverLifecycleState::Serving,
        "rollback restart must bring resolver back to Serving"
    );
    assert!(
        h.resolver.current_session_generation() > session_before,
        "rollback restart must establish a strictly newer session generation"
    );
    assert_eq!(h.resolver.bound_port(), Some(DEFAULT_RESOLVER_PORT));
    assert_eq!(
        h.host.network_start_count.load(Ordering::SeqCst),
        network_starts_before + 1,
        "only the rollback restart completes"
    );
    assert!(
        h.resolver
            .start_options
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .dnssec,
        "rollback restart must load restored dnssecEnabled=true"
    );
    let served_snapshot = last_snapshot_text(&h.resolver);
    assert!(served_snapshot.contains("10.9.3.1"));
    assert!(!served_snapshot.contains("10.9.3.2"));
}

#[test]
fn joined_stop_reports_false_while_resolver_drains_after_lifecycle_generation_changed() {
    let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
    h.engine.bootstrap_required_files();
    assert!(h.engine.start_services(true, None, None, false));

    // Every stop attempt leaves the resolver Draining and returns false.
    let resolver_for_stop = Arc::clone(&h.resolver);
    *h.resolver.stop_hook.lock().unwrap() = Some(Box::new(move |_force, _deadline| {
        resolver_for_stop.set_lifecycle(ResolverLifecycleState::Draining);
        false
    }));

    // Hold Stop 1 inside `stop_network_monitor` (while `is_stopping_services == true`)
    // so two concurrent stops join it before it finishes.
    let (held_tx, held_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let held_tx = Arc::new(Mutex::new(Some(held_tx)));
    let release_rx = Arc::new(Mutex::new(Some(release_rx)));
    let hold_first_stop = Arc::new(AtomicBool::new(true));
    *h.host.on_stop_network_monitor.lock().unwrap() = Some(Arc::new(move || {
        if hold_first_stop.swap(false, Ordering::SeqCst) {
            if let Some(tx) = held_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = release_rx.lock().unwrap().take() {
                let _ = rx.recv_timeout(Duration::from_secs(10));
            }
        }
    }));

    let stop_entries = Arc::new(AtomicU64::new(0));
    let stop_entries_cb = Arc::clone(&stop_entries);
    *h.license.on_set_services_running.lock().unwrap() = Some(Arc::new(move |running| {
        if !running {
            stop_entries_cb.fetch_add(1, Ordering::SeqCst);
        }
    }));

    let engine1 = Arc::clone(&h.engine);
    let t1 = std::thread::spawn(move || engine1.stop_all_services(false, false, None, false));
    held_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("stop 1 must reach stop_network_monitor");
    assert_eq!(
        h.resolver.lifecycle_state(),
        ResolverLifecycleState::Draining
    );

    let entries_before_join = stop_entries.load(Ordering::SeqCst);
    let mut joined_handles = Vec::new();
    for _ in 0..2 {
        let engine_j = Arc::clone(&h.engine);
        joined_handles.push(std::thread::spawn(move || {
            engine_j.stop_all_services(false, false, None, false)
        }));
    }

    // Wait until both joined stops have entered `stop_all_services` under `lifecycle_mu`.
    let join_deadline = std::time::Instant::now() + Duration::from_secs(5);
    while stop_entries.load(Ordering::SeqCst) < entries_before_join + 2 {
        assert!(
            std::time::Instant::now() < join_deadline,
            "both stops must join the held stop 1"
        );
        std::thread::sleep(Duration::from_millis(5));
    }

    // Release stop 1: one joined stop retries (bumping lifecycle_generation) and
    // fails because the resolver is still Draining; the other observes the bumped
    // generation and must also report false (never true) while Draining.
    release_tx.send(()).unwrap();
    assert!(!t1.join().unwrap());
    let joined_results: Vec<bool> = joined_handles
        .into_iter()
        .map(|handle| handle.join().unwrap())
        .collect();
    assert_eq!(
        h.resolver.lifecycle_state(),
        ResolverLifecycleState::Draining
    );
    assert_eq!(
        joined_results,
        vec![false, false],
        "a joined stop must not report success while the resolver is still Draining"
    );
}

#[test]
fn overlapping_stop_joined_on_generation_does_not_tear_down_restarted_generation() {
    let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
    h.engine.bootstrap_required_files();
    assert!(h.engine.start_services(true, None, None, false));
    let initial_session = h.resolver.current_session_generation();
    assert!(initial_session > 0);
    assert_eq!(h.resolver.bound_port(), Some(DEFAULT_RESOLVER_PORT));

    // Stop 1 leaves the old session Draining and returns false; any subsequent
    // stop call would tear down whatever is currently serving.
    let stop_calls = Arc::new(AtomicU64::new(0));
    let stop_calls_cb = Arc::clone(&stop_calls);
    let resolver_for_stop = Arc::clone(&h.resolver);
    *h.resolver.stop_hook.lock().unwrap() = Some(Box::new(move |_force, _deadline| {
        if stop_calls_cb.fetch_add(1, Ordering::SeqCst) == 0 {
            resolver_for_stop.set_lifecycle(ResolverLifecycleState::Draining);
            false
        } else {
            true
        }
    }));

    // Hold Stop 1 inside `stop_network_monitor` so Stop 2 joins it on Stop 1's generation.
    let (stop1_held_tx, stop1_held_rx) = std::sync::mpsc::channel();
    let (stop1_release_tx, stop1_release_rx) = std::sync::mpsc::channel();
    let stop1_held_tx = Arc::new(Mutex::new(Some(stop1_held_tx)));
    let stop1_release_rx = Arc::new(Mutex::new(Some(stop1_release_rx)));
    let hold_first_stop = Arc::new(AtomicBool::new(true));
    *h.host.on_stop_network_monitor.lock().unwrap() = Some(Arc::new(move || {
        if hold_first_stop.swap(false, Ordering::SeqCst) {
            if let Some(tx) = stop1_held_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = stop1_release_rx.lock().unwrap().take() {
                let _ = rx.recv_timeout(Duration::from_secs(10));
            }
        }
    }));

    let stop_entries = Arc::new(AtomicU64::new(0));
    let stop_entries_cb = Arc::clone(&stop_entries);
    *h.license.on_set_services_running.lock().unwrap() = Some(Arc::new(move |running| {
        if !running {
            stop_entries_cb.fetch_add(1, Ordering::SeqCst);
        }
    }));

    let engine1 = Arc::clone(&h.engine);
    let t1 = std::thread::spawn(move || engine1.stop_all_services(false, false, None, false));
    stop1_held_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("stop 1 must reach stop_network_monitor");
    assert_eq!(
        h.resolver.lifecycle_state(),
        ResolverLifecycleState::Draining
    );
    let joined_lifecycle_gen = h.engine.snapshot_lifecycle_state().lifecycle_generation;

    let entries_before_join = stop_entries.load(Ordering::SeqCst);
    let engine2 = Arc::clone(&h.engine);
    let t2 = std::thread::spawn(move || engine2.stop_all_services(false, false, None, false));

    let join_deadline = std::time::Instant::now() + Duration::from_secs(5);
    while stop_entries.load(Ordering::SeqCst) < entries_before_join + 1 {
        assert!(
            std::time::Instant::now() < join_deadline,
            "stop 2 must join the held stop 1"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let _ = h.engine.snapshot_lifecycle_state();

    // Pause Stop 2 inside `await_in_flight_stop`'s `resolver.is_stopped()` read
    // after it observes Draining, then finish draining and start generation G+1
    // before Stop 2 re-acquires `lifecycle_mu`.
    let (stop2_paused_tx, stop2_paused_rx) = std::sync::mpsc::channel();
    let (stop2_release_tx, stop2_release_rx) = std::sync::mpsc::channel();
    let stop2_paused_tx = Arc::new(Mutex::new(Some(stop2_paused_tx)));
    let stop2_release_rx = Arc::new(Mutex::new(Some(stop2_release_rx)));
    let pause_joined_stop = Arc::new(AtomicBool::new(true));
    *h.resolver.lifecycle_state_hook.lock().unwrap() = Some(Arc::new(move || {
        if pause_joined_stop.swap(false, Ordering::SeqCst) {
            if let Some(tx) = stop2_paused_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = stop2_release_rx.lock().unwrap().take() {
                let _ = rx.recv_timeout(Duration::from_secs(10));
            }
        }
    }));

    stop1_release_tx.send(()).unwrap();
    stop2_paused_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("joined stop 2 must wake after stop 1 and read resolver state");
    assert!(
        !t1.join().unwrap(),
        "stop 1 must report false because its session was Draining"
    );

    // Transition the old draining session to Stopped and start generation G+1
    // before the joined Stop 2 returns.
    h.resolver.finish_draining();
    assert!(
        h.engine.start_services(true, None, None, false),
        "generation G+1 must start cleanly once the old session finished draining"
    );
    let next_session = h.resolver.current_session_generation();
    let next_lifecycle_gen = h.engine.snapshot_lifecycle_state().lifecycle_generation;
    assert!(next_session > initial_session);
    assert!(next_lifecycle_gen > joined_lifecycle_gen);
    assert_eq!(
        h.resolver.lifecycle_state(),
        ResolverLifecycleState::Serving
    );
    assert_eq!(h.resolver.bound_port(), Some(DEFAULT_RESOLVER_PORT));

    // Release Stop 2: it saw resolver_stopped == false from the old draining session,
    // so only the generation guard stops it from retrying and tearing down G+1.
    stop2_release_tx.send(()).unwrap();
    assert!(
        !t2.join().unwrap(),
        "joined stop 2 must return false without tearing down generation G+1"
    );
    assert_eq!(
        h.resolver.lifecycle_state(),
        ResolverLifecycleState::Serving,
        "generation G+1 must remain Serving after joined stop returns"
    );
    assert_eq!(h.resolver.current_session_generation(), next_session);
    assert_eq!(
        h.engine.snapshot_lifecycle_state().lifecycle_generation,
        next_lifecycle_gen
    );
    assert!(
        h.engine
            .snapshot_lifecycle_state()
            .accepts_network_callbacks
    );
    assert_eq!(
        h.resolver.bound_port(),
        Some(DEFAULT_RESOLVER_PORT),
        "generation G+1 must remain bound on the expected resolver port"
    );
    assert_eq!(
        stop_calls.load(Ordering::SeqCst),
        1,
        "joined stop must not issue a retry stop against generation G+1"
    );
}

#[test]
fn agent_save_keeps_a_fifty_digit_integer_it_does_not_replace() {
    let _tx_lock = SAVE_TX_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    const FIFTY_DIGITS: &str = "12345678901234567890123456789012345678901234567890";
    let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
    h.write_state(&format!(
        r#"{{"schemaVersion":1,"configRevision":3,"future":{FIFTY_DIGITS}}}"#
    ));

    let resp = h
        .engine
        .save_full_config(br#"{"configRevision":3,"isEnabled":true}"#);
    assert_eq!(resp, FullConfigSaveResponse::committed(4));

    let text = std::fs::read_to_string(h.engine.state_file()).unwrap();
    assert!(
        text.contains(&format!("\"future\" : {FIFTY_DIGITS}")),
        "50-digit integer must survive AgentEngine::save_full_config verbatim: {text}"
    );
    assert!(
        text.contains("\"isEnabled\" : true"),
        "saved key must be written: {text}"
    );
}

// ---- Network change monitoring (Swift NetworkMonitor) -----------------------

fn wifi_ipv4() -> Value {
    json!({"PrimaryInterface": "en0", "PrimaryService": "wifi"})
}

fn count_events(h: &TestHarness, needle: &str) -> usize {
    h.snapshot_events().iter().filter(|e| *e == needle).count()
}

fn started_harness_with_debounce(debounce: Duration) -> TestHarness {
    let h = TestHarness::with_config(NetworkReadyGate::already_ready(), |config| {
        config.network_change_debounce = debounce;
    });
    h.engine.bootstrap_required_files();
    assert!(h.engine.start_services(false, None, None, false));
    h.engine.drain_captive_queue();
    h.clear_events();
    h
}

fn running_generation(h: &TestHarness) -> u64 {
    h.engine.snapshot_lifecycle_state().lifecycle_generation
}

#[test]
fn starting_services_reads_the_reachability_the_monitor_starts_from() {
    let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
    h.host.set_network_values(&[(GLOBAL_IPV4_KEY, wifi_ipv4())]);
    h.engine.bootstrap_required_files();
    assert!(h.engine.start_services(false, None, None, false));

    let copied = h.host.copied_keys.lock().unwrap().clone();
    assert!(
        copied.contains(&vec![
            GLOBAL_IPV4_KEY.to_owned(),
            "State:/Network/Global/IPv6".to_owned()
        ]),
        "{copied:?}"
    );
    // The store already says connected, so the first change is no flip.
    let generation = running_generation(&h);
    h.engine
        .network_keys_changed(&[GLOBAL_IPV4_KEY.to_owned()], generation);
    assert!(!h
        .host
        .notices
        .lock()
        .unwrap()
        .iter()
        .any(|n| n.starts_with("Network status changed")));
}

#[test]
fn a_connectivity_flip_reaches_the_engine_at_once_and_the_config_change_after_the_debounce() {
    let h = started_harness_with_debounce(Duration::from_millis(100));
    let generation = running_generation(&h);
    h.host.set_network_values(&[(GLOBAL_IPV4_KEY, wifi_ipv4())]);

    h.engine
        .network_keys_changed(&[GLOBAL_IPV4_KEY.to_owned()], generation);

    assert_eq!(
        h.host.notices.lock().unwrap().as_slice(),
        ["Network status changed: connected=true"]
    );
    assert_eq!(count_events(&h, "detector.invalidate"), 1);
    std::thread::sleep(Duration::from_millis(400));
    h.engine.drain_captive_queue();
    assert_eq!(
        count_events(&h, "detector.invalidate"),
        2,
        "one debounced configuration change follows: {:?}",
        h.snapshot_events()
    );
}

#[test]
fn a_burst_of_changes_delivers_one_config_change() {
    let h = started_harness_with_debounce(Duration::from_millis(150));
    let generation = running_generation(&h);
    for _ in 0..3 {
        h.engine
            .network_keys_changed(&["State:/Network/Service/wifi/DNS".to_owned()], generation);
    }
    assert!(h.host.notices.lock().unwrap().is_empty(), "no flip");
    std::thread::sleep(Duration::from_millis(500));
    h.engine.drain_captive_queue();
    assert_eq!(count_events(&h, "detector.invalidate"), 1);
}

#[test]
fn irrelevant_or_stale_changes_read_nothing_and_deliver_nothing() {
    let h = started_harness_with_debounce(Duration::from_millis(50));
    let generation = running_generation(&h);
    h.host.copied_keys.lock().unwrap().clear();

    h.engine
        .network_keys_changed(&["State:/Network/Interface".to_owned()], generation);
    h.engine
        .network_keys_changed(&[GLOBAL_IPV4_KEY.to_owned()], generation.wrapping_add(1));

    std::thread::sleep(Duration::from_millis(200));
    h.engine.drain_captive_queue();
    assert!(h.host.copied_keys.lock().unwrap().is_empty());
    assert_eq!(count_events(&h, "detector.invalidate"), 0);
}

#[test]
fn stopping_services_cancels_a_pending_config_change() {
    let h = started_harness_with_debounce(Duration::from_millis(150));
    let generation = running_generation(&h);
    h.engine
        .network_keys_changed(&[GLOBAL_IPV4_KEY.to_owned()], generation);
    assert!(h.engine.stop_all_services(false, false, None, false));
    h.clear_events();
    std::thread::sleep(Duration::from_millis(400));
    h.engine.drain_captive_queue();
    assert_eq!(count_events(&h, "detector.invalidate"), 0);
}

#[test]
fn network_connected_is_false_while_the_monitor_is_stopped() {
    let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
    assert!(h.host.network_connected.load(Ordering::SeqCst));
    assert!(!h.engine.network_connected());
    h.engine.bootstrap_required_files();
    assert!(h.engine.start_services(false, None, None, false));
    assert!(h.engine.network_connected());
    assert!(h.engine.stop_all_services(false, false, None, false));
    assert!(!h.engine.network_connected());
}

// ---- Proxy-control link (Swift ProxyControlClient decisions) ----------------

use macdns_agent::proxy_control::{ProxyControlDropReply, RETRY_JITTER_MAX_SECS};

fn retry_of(reply: ProxyControlDropReply) -> (u64, u64) {
    match reply {
        ProxyControlDropReply::Retry {
            generation,
            delay_ms,
        } => (generation, delay_ms),
        other => panic!("expected a retry, got {other:?}"),
    }
}

fn running_harness() -> TestHarness {
    let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
    h.engine.bootstrap_required_files();
    assert!(h.engine.start_services(true, None, None, false));
    h.engine.drain_captive_queue();
    h.host.notifications.lock().unwrap().clear();
    h
}

#[test]
fn a_dropped_link_retries_with_jittered_backoff_while_the_resolver_runs() {
    let h = running_harness();
    let mut generation = h.engine.proxy_control_begin(None).unwrap();
    let max_jitter_ms = (RETRY_JITTER_MAX_SECS * 1000.0) as u64;
    for backoff_ms in [1000, 2000, 4000] {
        let (retry, delay_ms) = retry_of(h.engine.proxy_control_dropped(generation, true));
        assert!(
            (backoff_ms..=backoff_ms + max_jitter_ms).contains(&delay_ms),
            "{delay_ms} for backoff {backoff_ms}"
        );
        assert!(h.engine.proxy_control_is_current(retry));
        assert!(!h.engine.proxy_control_is_current(generation));
        generation = h.engine.proxy_control_begin(Some(retry)).unwrap();
    }
    assert_eq!(
        h.engine
            .proxy_control_dropped(generation.wrapping_sub(1), true),
        ProxyControlDropReply::Ignore
    );
}

#[test]
fn a_persistent_outage_posts_one_hint_and_reaches_the_runtime_state() {
    let h = running_harness();
    let mut generation = h.engine.proxy_control_begin(None).unwrap();
    for _ in 0..6 {
        let (retry, _) = retry_of(h.engine.proxy_control_dropped(generation, true));
        generation = h.engine.proxy_control_begin(Some(retry)).unwrap();
        h.clock.advance(10.0);
    }
    let hints = h
        .host
        .notifications
        .lock()
        .unwrap()
        .iter()
        .filter(|k| **k == DarwinNotificationKind::ProxyControlOutageChanged)
        .count();
    assert_eq!(hints, 1);
    assert!(h.engine.proxy_control_outage_active());
    assert_eq!(
        h.engine.get_runtime_state().proxy_control_unreachable,
        Some(true)
    );

    h.engine.proxy_control_session_installed();
    assert!(!h.engine.proxy_control_outage_active());
    assert_eq!(
        h.engine.get_runtime_state().proxy_control_unreachable,
        Some(false)
    );
    assert_eq!(
        h.host.notifications.lock().unwrap().last(),
        Some(&DarwinNotificationKind::BypassDisable)
    );
}

#[test]
fn a_drop_with_the_resolver_stopped_stops_retrying() {
    let h = TestHarness::new(NetworkReadyGate::already_ready(), false);
    let generation = h.engine.proxy_control_begin(None).unwrap();
    assert_eq!(
        h.engine.proxy_control_dropped(generation, true),
        ProxyControlDropReply::Stop
    );
    assert!(!h.engine.proxy_control_is_current(generation));
    assert!(!h.engine.proxy_control_outage_active());
}

#[test]
fn stopping_services_retires_a_scheduled_retry_before_the_shell_disconnects() {
    let h = running_harness();
    let generation = h.engine.proxy_control_begin(None).unwrap();
    let (retry, _) = retry_of(h.engine.proxy_control_dropped(generation, true));
    let engine = Arc::downgrade(&h.engine);
    let seen_at_disconnect = Arc::new(Mutex::new(None));
    let seen = Arc::clone(&seen_at_disconnect);
    *h.host.on_proxy_disconnect.lock().unwrap() = Some(Arc::new(move || {
        let engine = engine.upgrade().unwrap();
        *seen.lock().unwrap() = Some(engine.proxy_control_is_current(retry));
    }));

    assert!(h.engine.stop_all_services(false, false, None, false));
    assert_eq!(*seen_at_disconnect.lock().unwrap(), Some(false));
    assert_eq!(h.engine.proxy_control_begin(Some(retry)), None);
}
