// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Pure-Rust integration tests for Slice 3C-1 captive portal, forwarding, and
//! network compatibility orchestration in [`macdns_agent::captive_orch`].

use macdns_agent::captive_orch::{
    format_detector_polling_notice, format_detector_transition_notice,
};
use macdns_agent::engine::{AgentEngine, AgentEngineConfig};
use macdns_agent::lifecycle::CaptiveBypassApprovalRecord;
use macdns_agent::network_ready::NetworkReadyGate;
use macdns_agent::traits::{
    AgentClock, AgentPlatformHost, AgentResolverBackend, AllowlistListError,
    AllowlistResolverBackend, BlocklistResolverBackend, CaptiveDetectorBackend,
    CaptivePortalStatus, CaptiveRecheckTrigger, DarwinNotificationKind, EphemeralRoute,
    NetworkProfileSnapshot, ProxyControlStateReport, ResolverLifecycleState, ResolverOptions,
    ResolverStatsSnapshot, SessionBlocklistApplyResult, SessionBlocklistUpdateResult,
};
use macdns_captive::connectivity::{
    CaptiveConnectivityOutcome, CaptiveHttpProbeEvidence, DirectDoHProbeEvidence,
    NetworkDnsProbeEvidence,
};
use macdns_captive::decision::CaptivePortalFullBypassApproval;
use macdns_captive::detector::CaptiveTransitionDiagnostics;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::TempDir;

// ---- Controllable Fakes -----------------------------------------------------

struct FakeClock {
    now_unix: Mutex<f64>,
}

impl FakeClock {
    fn new(initial_unix: f64) -> Self {
        Self {
            now_unix: Mutex::new(initial_unix),
        }
    }

    fn advance(&self, delta_secs: f64) {
        let mut guard = self.now_unix.lock().unwrap();
        *guard += delta_secs;
    }

    fn now(&self) -> f64 {
        *self.now_unix.lock().unwrap()
    }
}

impl AgentClock for FakeClock {
    fn now_unix_secs(&self) -> f64 {
        *self.now_unix.lock().unwrap()
    }
}

type StartHook = Arc<dyn Fn(u16, &ResolverOptions) -> Result<(), String> + Send + Sync>;
type DisableForwardingHook = Arc<dyn Fn() -> bool + Send + Sync>;
type EnableForwardingHook = Arc<dyn Fn(&[String]) -> bool + Send + Sync>;

struct MockResolver {
    events: Arc<Mutex<Vec<String>>>,
    lifecycle_state: Mutex<ResolverLifecycleState>,
    session_gen: AtomicU64,
    start_hook: Mutex<Option<StartHook>>,
    enable_forwarding_hook: Mutex<Option<EnableForwardingHook>>,
    disable_forwarding_hook: Mutex<Option<DisableForwardingHook>>,
    enable_forwarding_results: Mutex<VecDeque<bool>>,
    disable_forwarding_ok: AtomicBool,
    set_bypass_ok: AtomicBool,
    bypass_requests: Mutex<Vec<bool>>,
    forwarding_servers: Mutex<Vec<Vec<String>>>,
    applied_routes: Mutex<Vec<Vec<EphemeralRoute>>>,
    applied_profiles: Mutex<Vec<NetworkProfileSnapshot>>,
    network_change_calls: AtomicU64,
    flush_cache_calls: AtomicU64,
}

impl MockResolver {
    fn new(events: Arc<Mutex<Vec<String>>>) -> Self {
        Self {
            events,
            lifecycle_state: Mutex::new(ResolverLifecycleState::Stopped),
            session_gen: AtomicU64::new(0),
            start_hook: Mutex::new(None),
            enable_forwarding_hook: Mutex::new(None),
            disable_forwarding_hook: Mutex::new(None),
            enable_forwarding_results: Mutex::new(VecDeque::new()),
            disable_forwarding_ok: AtomicBool::new(true),
            set_bypass_ok: AtomicBool::new(true),
            bypass_requests: Mutex::new(Vec::new()),
            forwarding_servers: Mutex::new(Vec::new()),
            applied_routes: Mutex::new(Vec::new()),
            applied_profiles: Mutex::new(Vec::new()),
            network_change_calls: AtomicU64::new(0),
            flush_cache_calls: AtomicU64::new(0),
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
        SessionBlocklistUpdateResult::Unchanged
    }
}

impl AllowlistResolverBackend for MockResolver {
    fn list_allowed_domains(&self) -> Result<Vec<String>, AllowlistListError> {
        Ok(Vec::new())
    }

    fn replace_allowed_domains(&self, _domains: &[String]) -> bool {
        true
    }
}

impl AgentResolverBackend for MockResolver {
    fn start(&self, port: u16, options: &ResolverOptions) -> Result<(), String> {
        self.record(format!("resolver.start({port})"));
        let hook = self.start_hook.lock().unwrap().clone();
        if let Some(hook) = hook {
            let res = hook(port, options);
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

    fn stop(&self, force: bool, _deadline_ms: Option<u64>) -> bool {
        self.record(format!("resolver.stop(force={force})"));
        self.set_lifecycle(ResolverLifecycleState::Stopped);
        self.session_gen.store(0, Ordering::SeqCst);
        true
    }

    fn wait_until_stopped(&self, _timeout_ms: u64) -> bool {
        self.set_lifecycle(ResolverLifecycleState::Stopped);
        true
    }

    fn can_apply_resolver_options(&self, _options: &ResolverOptions) -> bool {
        true
    }

    fn update_resolver_options(&self, _options: &ResolverOptions) -> bool {
        true
    }

    fn apply_policy_snapshot(&self, _snapshot: &[u8]) -> Result<(), String> {
        Ok(())
    }

    fn enable_forwarding(&self, servers: &[String]) -> bool {
        self.record(format!("resolver.enable_forwarding({servers:?})"));
        let hook = self.enable_forwarding_hook.lock().unwrap().clone();
        let ok = if let Some(hook) = hook {
            hook(servers)
        } else {
            self.enable_forwarding_results
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(true)
        };
        if ok {
            self.forwarding_servers
                .lock()
                .unwrap()
                .push(servers.to_vec());
        }
        ok
    }

    fn disable_forwarding(&self) -> bool {
        self.record("resolver.disable_forwarding");
        let hook = self.disable_forwarding_hook.lock().unwrap().clone();
        if let Some(hook) = hook {
            return hook();
        }
        self.disable_forwarding_ok.load(Ordering::SeqCst)
    }

    fn set_proxy_bypass_requested(&self, requested: bool) -> bool {
        self.record(format!("resolver.set_proxy_bypass_requested({requested})"));
        self.bypass_requests.lock().unwrap().push(requested);
        self.set_bypass_ok.load(Ordering::SeqCst)
    }

    fn start_blocklist_scheduler(&self, _expected_session: u64) -> bool {
        true
    }

    fn configure_history(&self, _: bool, _: u32, _: u32, _: u32) -> bool {
        true
    }

    fn query_history(&self, _: &str) -> Result<String, String> {
        Ok("{}".to_owned())
    }

    fn clear_history(&self) -> bool {
        true
    }

    fn flush_cache(&self) -> bool {
        self.flush_cache_calls.fetch_add(1, Ordering::SeqCst);
        self.record("resolver.flush_cache");
        true
    }

    fn stats_snapshot(&self) -> Option<ResolverStatsSnapshot> {
        None
    }

    fn start_maintenance_timer(&self) {}

    fn stop_maintenance_timer(&self) {}

    fn apply_ephemeral_routes(&self, routes: &[EphemeralRoute]) -> bool {
        self.record(format!("resolver.apply_ephemeral_routes({})", routes.len()));
        self.applied_routes.lock().unwrap().push(routes.to_vec());
        true
    }

    fn apply_network_snapshot(&self, profile: &NetworkProfileSnapshot) -> bool {
        self.record("resolver.apply_network_snapshot");
        self.applied_profiles.lock().unwrap().push(profile.clone());
        true
    }

    fn on_network_change(&self) {
        self.network_change_calls.fetch_add(1, Ordering::SeqCst);
        self.record("resolver.on_network_change");
    }
}

struct MockDetector {
    events: Arc<Mutex<Vec<String>>>,
    status: Mutex<CaptivePortalStatus>,
    invalidations: AtomicU64,
    supersedes: AtomicU64,
    rechecks: Mutex<Vec<(CaptiveRecheckTrigger, u64)>>,
    prep_retries: Mutex<Vec<(u64, i32, i32)>>,
}

impl MockDetector {
    fn new(events: Arc<Mutex<Vec<String>>>) -> Self {
        Self {
            events,
            status: Mutex::new(CaptivePortalStatus::Unknown),
            invalidations: AtomicU64::new(0),
            supersedes: AtomicU64::new(0),
            rechecks: Mutex::new(Vec::new()),
            prep_retries: Mutex::new(Vec::new()),
        }
    }

    fn set_status(&self, status: CaptivePortalStatus) {
        *self.status.lock().unwrap() = status;
    }

    fn record(&self, event: impl Into<String>) {
        self.events.lock().unwrap().push(event.into());
    }
}

impl CaptiveDetectorBackend for MockDetector {
    fn invalidate_for_network_transition(&self) {
        self.invalidations.fetch_add(1, Ordering::SeqCst);
        *self.status.lock().unwrap() = CaptivePortalStatus::Unknown;
        self.record("detector.invalidate_for_network_transition");
    }

    fn supersede_pending_callbacks(&self) {
        self.supersedes.fetch_add(1, Ordering::SeqCst);
        self.record("detector.supersede_pending_callbacks");
    }

    fn get_current_status(&self) -> CaptivePortalStatus {
        *self.status.lock().unwrap()
    }

    fn force_recheck(&self, trigger: CaptiveRecheckTrigger, lifecycle_generation: u64) {
        self.rechecks
            .lock()
            .unwrap()
            .push((trigger, lifecycle_generation));
        self.record(format!(
            "detector.force_recheck({},{lifecycle_generation})",
            trigger.as_str()
        ));
    }

    fn schedule_retry_after_resolver_prep_failure(
        &self,
        lifecycle_generation: u64,
        failure_count: i32,
        max_failures: i32,
    ) {
        self.prep_retries
            .lock()
            .unwrap()
            .push((lifecycle_generation, failure_count, max_failures));
        self.record(format!(
            "detector.schedule_prep_retry({lifecycle_generation},{failure_count},{max_failures})"
        ));
    }
}

struct MockHost {
    events: Arc<Mutex<Vec<String>>>,
    dir: std::path::PathBuf,
    network_connected: AtomicBool,
    license_allowed: AtomicBool,
    network_identity: Mutex<Option<String>>,
    dhcp_servers: Mutex<Vec<String>>,
    ephemeral_routes: Mutex<Vec<EphemeralRoute>>,
    ephemeral_route_calls: AtomicU64,
    network_profile: Mutex<NetworkProfileSnapshot>,
    profile_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    notifications: Mutex<Vec<DarwinNotificationKind>>,
    notices: Mutex<Vec<String>>,
    wake_reconcile_calls: AtomicU64,
    intercept_network_ready: AtomicBool,
    network_ready_reasons: Mutex<Vec<String>>,
}

impl MockHost {
    fn new(events: Arc<Mutex<Vec<String>>>, dir: &TempDir) -> Self {
        Self {
            events,
            dir: dir.path().to_path_buf(),
            network_connected: AtomicBool::new(true),
            license_allowed: AtomicBool::new(true),
            network_identity: Mutex::new(Some("wifi:hotel-lobby".to_owned())),
            dhcp_servers: Mutex::new(vec!["192.168.1.1".to_owned()]),
            ephemeral_routes: Mutex::new(Vec::new()),
            ephemeral_route_calls: AtomicU64::new(0),
            network_profile: Mutex::new(NetworkProfileSnapshot {
                primary_interface: Some("en0".to_owned()),
                interface_index: 0,
                network_identity: Some("wifi:hotel-lobby".to_owned()),
                dns_servers: vec!["192.168.1.1".to_owned()],
                search_domains: Vec::new(),
                is_connected: true,
                has_ipv4: true,
                has_ipv6: false,
            }),
            profile_hook: Mutex::new(None),
            notifications: Mutex::new(Vec::new()),
            notices: Mutex::new(Vec::new()),
            wake_reconcile_calls: AtomicU64::new(0),
            intercept_network_ready: AtomicBool::new(false),
            network_ready_reasons: Mutex::new(Vec::new()),
        }
    }

    fn record(&self, event: impl Into<String>) {
        self.events.lock().unwrap().push(event.into());
    }

    fn set_network_identity(&self, identity: Option<&str>) {
        *self.network_identity.lock().unwrap() = identity.map(str::to_owned);
    }

    fn set_dhcp_servers(&self, servers: &[&str]) {
        *self.dhcp_servers.lock().unwrap() = servers.iter().map(|s| (*s).to_owned()).collect();
    }

    fn notifications(&self) -> Vec<DarwinNotificationKind> {
        self.notifications.lock().unwrap().clone()
    }

    fn notices(&self) -> Vec<String> {
        self.notices.lock().unwrap().clone()
    }
}

impl AgentPlatformHost for MockHost {
    fn ensure_directories_exist(&self) -> Result<(), String> {
        std::fs::create_dir_all(&self.dir).map_err(|e| e.to_string())?;
        std::fs::create_dir_all(self.dir.join("blocklists")).map_err(|e| e.to_string())?;
        Ok(())
    }

    fn start_network_monitor(&self, _lifecycle_generation: u64) -> bool {
        true
    }

    fn stop_network_monitor(&self) {}

    fn start_wake_monitor(&self, _lifecycle_generation: u64) {}

    fn stop_wake_monitor(&self) {}

    fn is_network_connected(&self) -> bool {
        self.network_connected.load(Ordering::SeqCst)
    }

    fn proxy_control_ensure_session(&self) {}

    fn proxy_control_disconnect(&self) {}

    fn proxy_control_state_report(&self, _timeout_ms: u64) -> ProxyControlStateReport {
        ProxyControlStateReport::default()
    }

    fn post_darwin_notification(&self, kind: DarwinNotificationKind) {
        self.record(format!("host.post({kind:?})"));
        self.notifications.lock().unwrap().push(kind);
    }

    fn license_cached_service_allowed(&self) -> bool {
        self.license_allowed.load(Ordering::SeqCst)
    }

    fn license_set_services_running(&self, _running: bool) {}

    fn current_network_profile(&self) -> NetworkProfileSnapshot {
        let hook = self.profile_hook.lock().unwrap().clone();
        if let Some(hook) = hook {
            hook();
        }
        self.network_profile.lock().unwrap().clone()
    }

    fn current_network_identity(&self) -> Option<String> {
        self.network_identity.lock().unwrap().clone()
    }

    fn dhcp_dns_servers(&self) -> Vec<String> {
        self.dhcp_servers.lock().unwrap().clone()
    }

    fn current_ephemeral_routes(&self) -> Vec<EphemeralRoute> {
        self.ephemeral_route_calls.fetch_add(1, Ordering::SeqCst);
        self.ephemeral_routes.lock().unwrap().clone()
    }

    fn license_reconcile_after_wake(&self) {
        self.wake_reconcile_calls.fetch_add(1, Ordering::SeqCst);
        self.record("host.license_reconcile_after_wake");
    }

    fn emit_notice(&self, message: &str) {
        self.notices.lock().unwrap().push(message.to_owned());
        self.record(format!("notice:{message}"));
    }

    fn on_network_ready(
        &self,
        reason: &str,
        _stop_generation: u64,
        _captive_outcome_generation: u64,
        _network_ready_generation: u64,
    ) -> bool {
        if self.intercept_network_ready.load(Ordering::SeqCst) {
            self.network_ready_reasons
                .lock()
                .unwrap()
                .push(reason.to_owned());
            self.record(format!("host.on_network_ready({reason})"));
            return true;
        }
        false
    }
}

struct CaptiveHarness {
    dir: TempDir,
    events: Arc<Mutex<Vec<String>>>,
    clock: Arc<FakeClock>,
    resolver: Arc<MockResolver>,
    host: Arc<MockHost>,
    detector: Arc<MockDetector>,
    gate: NetworkReadyGate,
    engine: Arc<AgentEngine>,
}

impl CaptiveHarness {
    fn new(gate: NetworkReadyGate) -> Self {
        Self::with_config(gate, |_| {})
    }

    fn with_config(gate: NetworkReadyGate, tweak: impl FnOnce(&mut AgentEngineConfig)) -> Self {
        let dir = TempDir::new().unwrap();
        let events = Arc::new(Mutex::new(Vec::new()));
        let clock = Arc::new(FakeClock::new(1_700_000_000.0));
        let resolver = Arc::new(MockResolver::new(Arc::clone(&events)));
        let host = Arc::new(MockHost::new(Arc::clone(&events), &dir));
        let detector = Arc::new(MockDetector::new(Arc::clone(&events)));

        let mut config = AgentEngineConfig::new(
            dir.path().join("state.json"),
            dir.path().join("blocklist_settings.json"),
            dir.path().join("blocklists").to_string_lossy().into_owned(),
        );
        tweak(&mut config);

        let engine = Arc::new(AgentEngine::new(
            config,
            Arc::clone(&resolver) as Arc<dyn AgentResolverBackend>,
            Arc::clone(&host) as Arc<dyn AgentPlatformHost>,
            Arc::clone(&clock) as Arc<dyn AgentClock>,
            gate.clone(),
            None,
            None,
        ));
        engine.set_captive_detector(Arc::clone(&detector) as Arc<dyn CaptiveDetectorBackend>);
        engine.start_captive_worker();
        engine.bootstrap_required_files();

        Self {
            dir,
            events,
            clock,
            resolver,
            host,
            detector,
            gate,
            engine,
        }
    }

    fn write_state(&self, content: &str) {
        std::fs::write(self.dir.path().join("state.json"), content).unwrap();
    }

    fn write_enabled_state(&self, enabled: bool) {
        let doc = format!(r#"{{"schemaVersion":1,"configRevision":1,"isEnabled":{enabled}}}"#);
        self.write_state(&doc);
    }

    fn start_running(&self) -> u64 {
        self.write_enabled_state(true);
        assert!(self.engine.start_services(true, None, None, false));
        self.engine.drain_captive_queue();
        self.engine.snapshot_lifecycle_state().lifecycle_generation
    }

    fn clear_records(&self) {
        self.events.lock().unwrap().clear();
        self.host.notifications.lock().unwrap().clear();
        self.host.notices.lock().unwrap().clear();
        self.detector.rechecks.lock().unwrap().clear();
        self.detector.prep_retries.lock().unwrap().clear();
        self.resolver.bypass_requests.lock().unwrap().clear();
        self.resolver.forwarding_servers.lock().unwrap().clear();
    }
}

// ---- 1. Healthy outcome & NetworkReadyGate ----------------------------------

#[test]
fn healthy_outcome_releases_network_ready_gate_and_respects_generation_invalidation() {
    let h = CaptiveHarness::new(NetworkReadyGate::new());
    let gen = h.start_running();
    assert!(!h.gate.is_ready());

    // A stale lifecycle generation is ignored.
    h.engine
        .on_captive_outcome_confirmed(None, CaptiveConnectivityOutcome::Healthy, gen + 99);
    h.engine.drain_captive_queue();
    assert!(!h.gate.is_ready());

    // A healthy outcome followed immediately by a network change on the same
    // lifecycle generation is invalidated before it can release the gate.
    h.engine.update_captive_bridge_state(|s| {
        s.network_ready_generation = s.network_ready_generation.wrapping_add(1);
    });
    // Trigger an actual healthy confirmation at the current lifecycle generation.
    h.engine
        .on_captive_outcome_confirmed(None, CaptiveConnectivityOutcome::Healthy, gen);
    h.engine.drain_captive_queue();
    assert!(
        h.gate.is_ready(),
        "confirmed healthy outcome must release NetworkReadyGate"
    );

    // Host override (`on_network_ready` returning true) receives the reason
    // instead of releasing the Rust gate directly.
    let h2 = CaptiveHarness::new(NetworkReadyGate::new());
    h2.host
        .intercept_network_ready
        .store(true, Ordering::SeqCst);
    let gen2 = h2.start_running();
    h2.engine
        .on_captive_outcome_confirmed(None, CaptiveConnectivityOutcome::Healthy, gen2);
    h2.engine.drain_captive_queue();
    assert!(!h2.gate.is_ready());
    assert_eq!(
        *h2.host.network_ready_reasons.lock().unwrap(),
        vec!["direct-doh-healthy".to_owned()]
    );
}

#[test]
fn network_transition_invalidates_queued_healthy_network_ready_release() {
    let h = CaptiveHarness::new(NetworkReadyGate::new());
    let gen = h.start_running();
    assert!(!h.gate.is_ready());

    // Enter forwarding first so healthy outcome must run `disable_forwarding`,
    // giving us a deterministic hook right before the gate check.
    h.engine
        .on_captive_outcome_confirmed(None, CaptiveConnectivityOutcome::Captive, gen);
    h.engine.drain_captive_queue();
    assert!(h.engine.snapshot_lifecycle_state().is_in_forwarding_mode);

    let engine_for_hook = Arc::clone(&h.engine);
    *h.resolver.disable_forwarding_hook.lock().unwrap() = Some(Arc::new(move || {
        // Simulate a concurrent network transition advancing `network_ready_generation`
        // while direct DoH recovery is finishing.
        engine_for_hook.update_captive_bridge_state(|s| {
            s.network_ready_generation = s.network_ready_generation.wrapping_add(1);
        });
        true
    }));

    h.engine
        .on_captive_outcome_confirmed(None, CaptiveConnectivityOutcome::Healthy, gen);
    h.engine.drain_captive_queue();

    assert!(
        !h.gate.is_ready(),
        "stale healthy outcome after network_ready_generation bump must not release NetworkReadyGate"
    );
}

// ---- 2. Suspected captive without approval -> scoped forwarding -------------

#[test]
fn suspected_captive_without_approval_enters_scoped_forwarding_never_bypass() {
    let h = CaptiveHarness::new(NetworkReadyGate::new());
    let gen = h.start_running();
    h.clear_records();

    h.detector.set_status(CaptivePortalStatus::Captive);
    h.engine
        .on_captive_outcome_confirmed(None, CaptiveConnectivityOutcome::Captive, gen);
    h.engine.drain_captive_queue();

    let ls = h.engine.snapshot_lifecycle_state();
    assert!(ls.is_in_forwarding_mode);
    assert!(!ls.captive_portal_bypass_enabled);
    assert!(!h.gate.is_ready());
    assert_eq!(
        *h.resolver.forwarding_servers.lock().unwrap(),
        vec![vec!["192.168.1.1".to_owned()]]
    );
    assert!(
        !h.host
            .notifications()
            .contains(&DarwinNotificationKind::CaptivePortalDetected),
        "unapproved captive must never emit CaptivePortalDetected"
    );
    assert!(
        h.host
            .notices()
            .iter()
            .any(|m| m.starts_with("Network compatibility mode enabled with DHCP DNS")),
        "expected scoped forwarding notice, got {:?}",
        h.host.notices()
    );

    // Even when DHCP DNS is empty, unapproved portal suspicion must NOT open
    // full bypass or emit CaptivePortalDetected.
    let h_no_dhcp = CaptiveHarness::new(NetworkReadyGate::new());
    h_no_dhcp.host.set_dhcp_servers(&[]);
    let gen2 = h_no_dhcp.start_running();
    h_no_dhcp.clear_records();
    h_no_dhcp.detector.set_status(CaptivePortalStatus::Captive);
    h_no_dhcp
        .engine
        .on_captive_outcome_confirmed(None, CaptiveConnectivityOutcome::Captive, gen2);
    h_no_dhcp.engine.drain_captive_queue();

    let ls2 = h_no_dhcp.engine.snapshot_lifecycle_state();
    assert!(!ls2.captive_portal_bypass_enabled);
    assert!(!ls2.is_in_forwarding_mode);
    assert!(!h_no_dhcp
        .host
        .notifications()
        .contains(&DarwinNotificationKind::CaptivePortalDetected));
}

// ---- 3. Approving bypass on identifiable vs unidentified network ------------

#[test]
fn approve_captive_bypass_grants_900s_applies_immediately_and_refuses_unknown_network() {
    let h = CaptiveHarness::new(NetworkReadyGate::already_ready());
    let _gen = h.start_running();
    h.clear_records();

    // Unidentifiable network -> refused.
    h.host.set_network_identity(None);
    assert!(!h.engine.approve_captive_bypass());
    assert!(!h.engine.snapshot_lifecycle_state().has_approval());
    assert!(h
        .engine
        .captive_approval_timer_deadline_unix_secs()
        .is_none());

    // Identifiable network while detector status is Captive -> grants 900 s and applies immediately.
    h.host.set_network_identity(Some("wifi:airport-guest"));
    h.detector.set_status(CaptivePortalStatus::Captive);
    let granted_at = h.clock.now();
    assert!(h.engine.approve_captive_bypass());
    h.engine.drain_captive_queue();

    let ls = h.engine.snapshot_lifecycle_state();
    assert!(ls.captive_portal_bypass_enabled);
    let record = ls
        .captive_full_bypass_approval
        .as_ref()
        .expect("approval record must be stored");
    assert_eq!(record.network_identity, "wifi:airport-guest");
    let policy = record.to_policy_approval();
    assert!(
        (policy.expires_at_epoch_secs
            - (granted_at + CaptivePortalFullBypassApproval::WINDOW_SECS))
            .abs()
            < 1e-6
    );
    let deadline = h
        .engine
        .captive_approval_timer_deadline_unix_secs()
        .expect("wall-clock timer must be armed");
    assert!((deadline - (granted_at + 900.0)).abs() < 1e-6);

    assert!(h
        .host
        .notifications()
        .contains(&DarwinNotificationKind::CaptivePortalDetected));
    assert!(h
        .host
        .notifications()
        .contains(&DarwinNotificationKind::BypassEnable));
    assert!(h
        .host
        .notices()
        .iter()
        .any(|m| m.starts_with("Captive-portal full bypass approved by the user")));
    assert!(h
        .host
        .notices()
        .iter()
        .any(|m| m == "Captive portal bypass enabled"));

    // Also verify immediate activation when detector status is DnsIntercepted.
    let h2 = CaptiveHarness::new(NetworkReadyGate::already_ready());
    let _ = h2.start_running();
    h2.detector.set_status(CaptivePortalStatus::DnsIntercepted);
    assert!(h2.engine.approve_captive_bypass());
    h2.engine.drain_captive_queue();
    assert!(
        h2.engine
            .snapshot_lifecycle_state()
            .captive_portal_bypass_enabled
    );
}

// ---- 4. Network change revokes bypass, disables forwarding, refreshes cfg ---

#[test]
fn network_change_revokes_bypass_disables_forwarding_and_discards_stale_outcomes() {
    let h = CaptiveHarness::new(NetworkReadyGate::already_ready());
    let gen = h.start_running();

    // Enter scoped forwarding, then approve bypass so both flags are active.
    h.detector.set_status(CaptivePortalStatus::Captive);
    h.engine
        .on_captive_outcome_confirmed(None, CaptiveConnectivityOutcome::Captive, gen);
    h.engine.drain_captive_queue();
    assert!(h.engine.snapshot_lifecycle_state().is_in_forwarding_mode);

    assert!(h.engine.approve_captive_bypass());
    h.engine.drain_captive_queue();
    let ls = h.engine.snapshot_lifecycle_state();
    assert!(ls.captive_portal_bypass_enabled);
    assert!(ls.is_in_forwarding_mode);

    // Move to a different network and fire network_status_changed.
    h.clear_records();
    h.host.set_network_identity(Some("wifi:home-fiber"));
    h.engine.network_status_changed(true, gen);
    h.engine.drain_captive_queue();

    let ls = h.engine.snapshot_lifecycle_state();
    assert!(!ls.is_in_forwarding_mode);
    assert!(!ls.captive_portal_bypass_enabled);
    assert!(!ls.has_approval());
    assert!(h
        .engine
        .captive_approval_timer_deadline_unix_secs()
        .is_none());
    assert!(h
        .host
        .notices()
        .iter()
        .any(|m| m == "Network status changed: connected=true"));
    assert!(h
        .host
        .notices()
        .iter()
        .any(|m| m == "Forwarding mode disabled due to network change"));
    assert!(h
        .host
        .notices()
        .iter()
        .any(|m| m == "Captive portal bypass disabled - DNS back to local backend"));

    // Stale lifecycle generation is ignored by network_status_changed.
    let invalidations_before = h.detector.invalidations.load(Ordering::SeqCst);
    h.engine.network_status_changed(true, gen + 50);
    h.engine.drain_captive_queue();
    assert_eq!(
        h.detector.invalidations.load(Ordering::SeqCst),
        invalidations_before
    );
}

#[test]
fn network_config_changed_runs_ordered_orchestrator_and_refreshes_forwarding_targets() {
    let h = CaptiveHarness::new(NetworkReadyGate::already_ready());
    let gen = h.start_running();

    // Enter scoped forwarding first.
    h.engine
        .on_captive_outcome_confirmed(None, CaptiveConnectivityOutcome::Captive, gen);
    h.engine.drain_captive_queue();
    assert!(h.engine.snapshot_lifecycle_state().is_in_forwarding_mode);

    h.clear_records();
    *h.host.ephemeral_routes.lock().unwrap() = vec![EphemeralRoute {
        domain: "corp.internal".to_owned(),
        servers: vec!["10.0.0.53".to_owned()],
    }];
    h.host.set_dhcp_servers(&["10.0.0.1", "10.0.0.2"]);

    h.engine.network_config_changed(true, gen);
    h.engine.drain_captive_queue();

    let events = h.events.lock().unwrap().clone();
    let pos = |needle: &str| {
        events
            .iter()
            .position(|e| e.contains(needle))
            .unwrap_or_else(|| panic!("missing {needle:?} in {events:?}"))
    };
    assert!(
        pos("detector.invalidate_for_network_transition")
            < pos("resolver.apply_ephemeral_routes(1)")
    );
    assert!(pos("resolver.apply_ephemeral_routes(1)") < pos("resolver.on_network_change"));
    assert!(pos("resolver.on_network_change") < pos("resolver.apply_network_snapshot"));
    assert!(pos("resolver.apply_network_snapshot") < pos("resolver.enable_forwarding("));
    assert!(
        pos("resolver.enable_forwarding(") < pos("detector.force_recheck(network-configuration,")
    );
    assert_eq!(
        *h.resolver.forwarding_servers.lock().unwrap(),
        vec![vec!["10.0.0.1".to_owned(), "10.0.0.2".to_owned()]]
    );
}

// ---- 5. Wall-clock 900s expiry + system_did_wake ----------------------------

#[test]
fn wall_clock_900s_expiry_and_wake_revoke_bypass_reconcile_license_and_enter_constrained_forwarding(
) {
    let h = CaptiveHarness::new(NetworkReadyGate::already_ready());
    let gen = h.start_running();

    h.detector.set_status(CaptivePortalStatus::Captive);
    assert!(h.engine.approve_captive_bypass());
    h.engine.drain_captive_queue();
    assert!(
        h.engine
            .snapshot_lifecycle_state()
            .captive_portal_bypass_enabled
    );

    h.clear_records();
    // Advance wall-clock past the 900 s window (simulating macOS sleep without
    // relying on monotonic time) and fire system_did_wake.
    h.clock.advance(901.0);
    h.engine.system_did_wake(gen);
    h.engine.drain_captive_queue();

    let ls = h.engine.snapshot_lifecycle_state();
    assert!(!ls.captive_portal_bypass_enabled);
    assert!(!ls.has_approval());
    assert!(
        ls.is_in_forwarding_mode,
        "when detector still reports Captive, revoking expired bypass must return to constrained forwarding"
    );
    assert_eq!(h.host.wake_reconcile_calls.load(Ordering::SeqCst), 1);
    assert_eq!(h.detector.supersedes.load(Ordering::SeqCst), 1);
    assert_eq!(
        h.resolver.network_change_calls.load(Ordering::SeqCst),
        0,
        "wake must never call on_network_change"
    );
    assert_eq!(
        h.resolver.flush_cache_calls.load(Ordering::SeqCst),
        0,
        "wake must never call flush_cache"
    );
    assert!(
        h.detector
            .rechecks
            .lock()
            .unwrap()
            .contains(&(CaptiveRecheckTrigger::Wake, gen)),
        "wake must enqueue a Wake recheck"
    );

    // Also verify pure wall-clock timer expiry WITHOUT system_did_wake.
    let h2 = CaptiveHarness::new(NetworkReadyGate::already_ready());
    let _gen2 = h2.start_running();
    h2.detector.set_status(CaptivePortalStatus::Captive);
    assert!(h2.engine.approve_captive_bypass());
    h2.engine.drain_captive_queue();
    assert!(
        h2.engine
            .snapshot_lifecycle_state()
            .captive_portal_bypass_enabled
    );

    // Detector now reports Normal, clock advances past 900 s -> timer fires and
    // restores normal local protection (neither bypass nor forwarding).
    h2.detector.set_status(CaptivePortalStatus::Normal);
    h2.clock.advance(900.0);
    h2.engine.drain_captive_queue();

    let ls2 = h2.engine.snapshot_lifecycle_state();
    assert!(!ls2.captive_portal_bypass_enabled);
    assert!(!ls2.is_in_forwarding_mode);
    assert!(!ls2.has_approval());
}

// ---- 6. Direct DoH recovery -------------------------------------------------

#[test]
fn direct_doh_recovery_disables_forwarding_publishes_readiness_and_never_calls_on_network_change() {
    let h = CaptiveHarness::new(NetworkReadyGate::new());
    let gen = h.start_running();

    // Enter scoped forwarding.
    h.detector.set_status(CaptivePortalStatus::DnsIntercepted);
    h.engine.on_captive_outcome_confirmed(
        None,
        CaptiveConnectivityOutcome::CompatibilityRequired {
            portal_cleared: false,
        },
        gen,
    );
    h.engine.drain_captive_queue();
    assert!(h.engine.snapshot_lifecycle_state().is_in_forwarding_mode);

    h.clear_records();
    let profiles_before = h.resolver.applied_profiles.lock().unwrap().len();
    h.detector.set_status(CaptivePortalStatus::Normal);
    h.engine.on_captive_outcome_confirmed(
        Some(CaptiveConnectivityOutcome::CompatibilityRequired {
            portal_cleared: false,
        }),
        CaptiveConnectivityOutcome::Healthy,
        gen,
    );
    h.engine.drain_captive_queue();

    let ls = h.engine.snapshot_lifecycle_state();
    assert!(!ls.is_in_forwarding_mode);
    assert!(!ls.captive_portal_bypass_enabled);
    assert!(h.gate.is_ready());
    assert_eq!(h.resolver.network_change_calls.load(Ordering::SeqCst), 0);
    assert!(h.resolver.applied_profiles.lock().unwrap().len() > profiles_before);
    assert!(h
        .host
        .notices()
        .iter()
        .any(|m| { m == "Direct DoH health restored; network compatibility forwarding disabled" }));
}

#[test]
fn direct_doh_recovery_reconciles_forwarding_flag_when_invalidated_mid_flight() {
    let h = CaptiveHarness::new(NetworkReadyGate::new());
    let gen = h.start_running();

    h.engine.on_captive_outcome_confirmed(
        None,
        CaptiveConnectivityOutcome::CompatibilityRequired {
            portal_cleared: false,
        },
        gen,
    );
    h.engine.drain_captive_queue();
    assert!(h.engine.snapshot_lifecycle_state().is_in_forwarding_mode);

    // Simulate a wake advancing `captive_outcome_generation` right as
    // `resolver.disable_forwarding()` succeeds.
    let engine_hook = Arc::clone(&h.engine);
    *h.resolver.disable_forwarding_hook.lock().unwrap() = Some(Arc::new(move || {
        engine_hook.update_captive_bridge_state(|s| {
            s.captive_outcome_generation = s.captive_outcome_generation.wrapping_add(1);
        });
        true
    }));

    h.engine
        .on_captive_outcome_confirmed(None, CaptiveConnectivityOutcome::Healthy, gen);
    h.engine.drain_captive_queue();

    // Even though recovery became stale, `disable_forwarding()` already ran on
    // the resolver so `is_in_forwarding_mode` MUST be reconciled to `false`.
    let ls = h.engine.snapshot_lifecycle_state();
    assert!(!ls.is_in_forwarding_mode);
    assert!(!ls.captive_portal_bypass_enabled);
    assert!(!h.gate.is_ready());
}

// ---- 7. Approval-lapsed restoration retries across unreadable state.json ----

#[test]
fn approval_lapsed_restoration_retries_across_unreadable_state_and_transient_start_failure() {
    let h = CaptiveHarness::with_config(NetworkReadyGate::already_ready(), |cfg| {
        cfg.captive_protection_restore_retry_interval = Duration::from_secs(10);
    });
    let _gen = h.start_running();

    // Grant bypass, then simulate resolver having stopped behind the approved bypass
    // (e.g. bypass publication fell back to stopping resolver) while state.json
    // temporarily holds `blocklist.last_updated = 1e310` (unreadable).
    h.detector.set_status(CaptivePortalStatus::Captive);
    assert!(h.engine.approve_captive_bypass());
    h.engine.drain_captive_queue();
    assert!(
        h.engine
            .snapshot_lifecycle_state()
            .captive_portal_bypass_enabled
    );

    // Stop resolver directly without tearing down bypass state, simulating
    // fail-safe stop behind approved bypass.
    h.resolver.set_lifecycle(ResolverLifecycleState::Stopped);

    // Put state.json with blocklist.last_updated = 1e310 (unreadable to normalization)
    // so `start_services` fails on first restoration attempt, AND persisted preference
    // reports `.unreadable` -> retry MUST stay armed!
    h.write_state(
        r#"{"schemaVersion":1,"configRevision":2,"isEnabled":true,"blocklist":{"enabled":true,"last_updated":1e310,"categories":[]}}"#,
    );

    // Advance past 900s to trigger approval expiry.
    h.clock.advance(901.0);
    h.engine.drain_captive_queue();

    // First restoration failed to start resolver (`start_services` rejected unreadable state.json),
    // leaving bypass cleared? Wait: `handle_captive_portal_resolved` returned false while
    // `captive_portal_bypass_enabled` was still true -> retries in 10s!
    assert!(
        h.engine
            .captive_approval_timer_deadline_unix_secs()
            .is_some(),
        "retry timer must stay armed while state.json is unreadable"
    );

    // Now test the `captive_protection_restore_pending` path explicitly:
    // clear bypass while resolver is stopped and state.json is still unreadable,
    // advance by 10s -> retry must stay pending & re-armed!
    h.engine.update_captive_bridge_state(|s| {
        s.captive_portal_bypass_enabled = false;
        s.captive_protection_restore_pending = true;
    });
    h.clock.advance(10.0);
    h.engine.drain_captive_queue();
    assert!(
        h.engine
            .snapshot_lifecycle_state()
            .captive_protection_restore_pending,
        "unreadable state.json (1e310) must preserve pending restoration retry"
    );
    assert!(h
        .engine
        .captive_approval_timer_deadline_unix_secs()
        .is_some());

    // Restore valid state.json (`isEnabled: true`), but inject one transient
    // `resolver.start` failure -> retry stays pending and re-arms!
    h.write_enabled_state(true);
    let fail_once = Arc::new(AtomicBool::new(true));
    let fail_once_hook = Arc::clone(&fail_once);
    *h.resolver.start_hook.lock().unwrap() = Some(Arc::new(move |_, _| {
        if fail_once_hook.swap(false, Ordering::SeqCst) {
            Err("transient bind error".to_owned())
        } else {
            Ok(())
        }
    }));

    h.clock.advance(10.0);
    h.engine.drain_captive_queue();
    assert!(!h.resolver.is_running());
    assert!(
        h.engine
            .snapshot_lifecycle_state()
            .captive_protection_restore_pending,
        "transient start_services failure must keep pending retry armed"
    );
    assert!(h
        .engine
        .captive_approval_timer_deadline_unix_secs()
        .is_some());

    // Re-confirm Captive status after the failed start's rollback invalidated the detector.
    h.detector.set_status(CaptivePortalStatus::Captive);

    // Next retry succeeds, clears `captive_protection_restore_pending`, restarts
    // resolver, and enters constrained forwarding because status is still Captive!
    h.clock.advance(10.0);
    h.engine.drain_captive_queue();
    assert!(h.resolver.is_running());
    let ls = h.engine.snapshot_lifecycle_state();
    assert!(!ls.captive_protection_restore_pending);
    assert!(ls.is_in_forwarding_mode);
}

#[test]
fn approval_lapsed_restoration_stops_on_explicit_disable_in_state_json() {
    let h = CaptiveHarness::with_config(NetworkReadyGate::already_ready(), |cfg| {
        cfg.captive_protection_restore_retry_interval = Duration::from_secs(10);
    });
    let _gen = h.start_running();

    h.resolver.set_lifecycle(ResolverLifecycleState::Stopped);
    h.write_enabled_state(false);
    h.engine.update_captive_bridge_state(|s| {
        s.captive_portal_bypass_enabled = false;
        s.captive_protection_restore_pending = true;
    });
    h.engine.start_captive_approval_expiry_timer(10.0);

    h.clock.advance(10.0);
    h.engine.drain_captive_queue();

    assert!(!h.resolver.is_running());
    assert!(
        !h.engine
            .snapshot_lifecycle_state()
            .captive_protection_restore_pending
    );
    assert!(h
        .engine
        .captive_approval_timer_deadline_unix_secs()
        .is_none());
}

// ---- 8. Resolver preparation behind approved bypass -------------------------

#[test]
fn captive_resolver_prep_restarts_with_keep_bypass_clears_guard_on_panic_and_bounds_retries() {
    let h = CaptiveHarness::with_config(NetworkReadyGate::already_ready(), |cfg| {
        cfg.max_captive_resolver_preparation_failures = 3;
    });
    let gen = h.start_running();

    // Approve and enter full bypass.
    h.detector.set_status(CaptivePortalStatus::Captive);
    assert!(h.engine.approve_captive_bypass());
    h.engine.drain_captive_queue();
    assert!(
        h.engine
            .snapshot_lifecycle_state()
            .captive_portal_bypass_enabled
    );

    // Stop resolver while preserving approved captive bypass (matching fail-safe stop).
    assert!(h.engine.stop_all_services(false, true, None, false));
    let bypass_gen = h.engine.snapshot_lifecycle_state().lifecycle_generation;
    assert_ne!(bypass_gen, gen);
    assert!(!h.resolver.is_running());

    // 1. Failing start schedules bounded retries with incrementing failure counts (1, 2, 3),
    // and duplicate probe_generation is deduplicated.
    *h.resolver.start_hook.lock().unwrap() = Some(Arc::new(|_, _| Err("start failed".to_owned())));
    for (i, probe_gen) in [11_u64, 12, 13].into_iter().enumerate() {
        let cur_gen = h.engine.snapshot_lifecycle_state().lifecycle_generation;
        h.engine
            .on_captive_resolver_prep_requested(probe_gen, cur_gen);
        h.engine.drain_captive_queue();
        assert!(!h.engine.is_preparing_captive_resolver());
        let retries = h.detector.prep_retries.lock().unwrap();
        assert_eq!(retries.len(), i + 1);
        assert_eq!(retries[i].1, (i + 1) as i32);
        assert_eq!(retries[i].2, 3);
    }

    // Duplicate probe_generation (13) is deduplicated without running again.
    let retries_before_dup = h.detector.prep_retries.lock().unwrap().len();
    let cur_gen = h.engine.snapshot_lifecycle_state().lifecycle_generation;
    h.engine.on_captive_resolver_prep_requested(13, cur_gen);
    h.engine.drain_captive_queue();
    assert_eq!(
        h.detector.prep_retries.lock().unwrap().len(),
        retries_before_dup
    );

    // 2. Successful prep restarts resolver with `keep_proxy_bypass = true` and
    // enqueues a `ServiceStart` recheck.
    h.clear_records();
    *h.resolver.start_hook.lock().unwrap() = None;
    let cur_gen = h.engine.snapshot_lifecycle_state().lifecycle_generation;
    h.engine.on_captive_resolver_prep_requested(14, cur_gen);
    h.engine.drain_captive_queue();

    assert!(h.resolver.is_running());
    assert!(!h.engine.is_preparing_captive_resolver());
    assert!(
        h.engine
            .snapshot_lifecycle_state()
            .captive_portal_bypass_enabled,
        "prep restart must keep bypass active until probes confirm health"
    );
    assert!(
        h.resolver.bypass_requests.lock().unwrap().last() == Some(&true),
        "start_services(keep_proxy_bypass=true) must publish bypass_requested=true"
    );
    let new_gen = h.engine.snapshot_lifecycle_state().lifecycle_generation;
    assert!(
        h.detector
            .rechecks
            .lock()
            .unwrap()
            .contains(&(CaptiveRecheckTrigger::ServiceStart, new_gen)),
        "prep restart must enqueue a fresh ServiceStart recheck"
    );

    // 3. Panic inside `resolver.start` still clears `is_preparing_captive_resolver` via RAII guard.
    let h_panic = CaptiveHarness::new(NetworkReadyGate::already_ready());
    let _ = h_panic.start_running();
    h_panic.detector.set_status(CaptivePortalStatus::Captive);
    assert!(h_panic.engine.approve_captive_bypass());
    h_panic.engine.drain_captive_queue();
    assert!(h_panic.engine.stop_all_services(false, true, None, false));
    let panic_gen = h_panic
        .engine
        .snapshot_lifecycle_state()
        .lifecycle_generation;
    *h_panic.resolver.start_hook.lock().unwrap() =
        Some(Arc::new(|_, _| panic!("simulated prep panic")));
    h_panic
        .engine
        .on_captive_resolver_prep_requested(20, panic_gen);
    h_panic.engine.drain_captive_queue();
    assert!(
        !h_panic.engine.is_preparing_captive_resolver(),
        "RAII PrepGuard must clear is_preparing_captive_resolver on panic"
    );
}

// ---- 9. get_captive_status wire formatting & precedence ---------------------

#[test]
fn get_captive_status_formats_status_and_mode_with_bypass_outranking_forwarding() {
    let h = CaptiveHarness::new(NetworkReadyGate::already_ready());

    h.detector.set_status(CaptivePortalStatus::Unknown);
    assert_eq!(h.engine.get_captive_status(), "unknown|normal");

    h.detector.set_status(CaptivePortalStatus::Normal);
    assert_eq!(h.engine.get_captive_status(), "normal|normal");

    h.detector.set_status(CaptivePortalStatus::DnsIntercepted);
    h.engine.update_captive_bridge_state(|s| {
        s.is_in_forwarding_mode = true;
        s.captive_portal_bypass_enabled = false;
    });
    assert_eq!(h.engine.get_captive_status(), "dnsIntercepted|forwarding");

    // Bypass outranks forwarding even when both flags are true.
    h.detector.set_status(CaptivePortalStatus::Captive);
    h.engine.update_captive_bridge_state(|s| {
        s.is_in_forwarding_mode = true;
        s.captive_portal_bypass_enabled = true;
    });
    assert_eq!(h.engine.get_captive_status(), "captive|bypass");
}

// ---- 10. Replacement grant race & compatibility transitions -----------------

#[test]
fn replacement_grant_is_never_erased_by_stale_reconciliation_or_older_cas() {
    let h = CaptiveHarness::new(NetworkReadyGate::already_ready());
    let _gen = h.start_running();

    // Grant #1 on wifi:net-1.
    h.host.set_network_identity(Some("wifi:net-1"));
    h.detector.set_status(CaptivePortalStatus::Captive);
    assert!(h.engine.approve_captive_bypass());
    h.engine.drain_captive_queue();
    let older_record = h
        .engine
        .snapshot_lifecycle_state()
        .captive_full_bypass_approval
        .clone()
        .expect("older grant must exist");

    // Advance time slightly and grant #2 on wifi:net-2 (simulating a replacement
    // grant landing while an older reconciliation pass held `older_record`).
    h.clock.advance(50.0);
    h.host.set_network_identity(Some("wifi:net-2"));
    assert!(h.engine.approve_captive_bypass());
    h.engine.drain_captive_queue();
    let newer_record = h
        .engine
        .snapshot_lifecycle_state()
        .captive_full_bypass_approval
        .clone()
        .expect("newer grant must exist");
    assert_ne!(older_record, newer_record);

    // Stale CAS with older_record MUST fail and leave newer_record + bypass intact.
    assert!(!h
        .engine
        .clear_captive_approval_if_matching(Some(&older_record)));
    let ls = h.engine.snapshot_lifecycle_state();
    assert_eq!(
        ls.captive_full_bypass_approval.as_ref(),
        Some(&newer_record)
    );
    assert!(ls.captive_portal_bypass_enabled);

    // Also test a replacement grant arriving mid-revocation (while
    // `disable_forwarding` is executing for an expired grant): the revocation
    // must observe stale generation and leave the replacement grant intact.
    let h2 = CaptiveHarness::new(NetworkReadyGate::already_ready());
    let gen2 = h2.start_running();
    h2.detector.set_status(CaptivePortalStatus::Captive);
    h2.engine
        .on_captive_outcome_confirmed(None, CaptiveConnectivityOutcome::Captive, gen2);
    h2.engine.drain_captive_queue();
    assert!(h2.engine.approve_captive_bypass());
    h2.engine.drain_captive_queue();

    let engine_for_hook = Arc::clone(&h2.engine);
    let clock_for_hook = Arc::clone(&h2.clock);
    *h2.resolver.disable_forwarding_hook.lock().unwrap() = Some(Arc::new(move || {
        // User clicks Approve Bypass again right as the expired grant is revoking!
        clock_for_hook.advance(1.0);
        assert!(engine_for_hook.approve_captive_bypass());
        true
    }));

    // Expire the first grant so reconciliation runs `handle_captive_portal_resolved`
    // -> `disable_forwarding` (which triggers the replacement grant).
    h2.clock.advance(901.0);
    h2.engine.drain_captive_queue();

    let ls2 = h2.engine.snapshot_lifecycle_state();
    assert!(
        ls2.has_approval(),
        "replacement grant installed mid-revocation must survive"
    );
    assert!(
        ls2.captive_portal_bypass_enabled,
        "bypass owned by replacement grant must remain enabled"
    );
    // Avoid unused import warning for CaptiveBypassApprovalRecord by verifying conversion.
    let policy = ls2
        .captive_full_bypass_approval
        .as_ref()
        .map(CaptiveBypassApprovalRecord::to_policy_approval)
        .unwrap();
    assert!(policy.expires_at_epoch_secs > h2.clock.now());
}

#[test]
fn portal_cleared_restores_scoped_forwarding_from_bypass_and_uncertain_keeps_bypass() {
    let h = CaptiveHarness::new(NetworkReadyGate::already_ready());
    let gen = h.start_running();

    // Enter scoped forwarding, then approve full bypass so both flags are set.
    h.detector.set_status(CaptivePortalStatus::Captive);
    h.engine
        .on_captive_outcome_confirmed(None, CaptiveConnectivityOutcome::Captive, gen);
    h.engine.drain_captive_queue();
    assert!(h.engine.approve_captive_bypass());
    h.engine.drain_captive_queue();
    assert!(
        h.engine
            .snapshot_lifecycle_state()
            .captive_portal_bypass_enabled
    );
    assert!(h.engine.snapshot_lifecycle_state().is_in_forwarding_mode);

    // Uncertain compatibility (`portal_cleared: false`) keeps approved bypass.
    h.clear_records();
    h.engine.on_captive_outcome_confirmed(
        Some(CaptiveConnectivityOutcome::Captive),
        CaptiveConnectivityOutcome::CompatibilityRequired {
            portal_cleared: false,
        },
        gen,
    );
    h.engine.drain_captive_queue();
    assert!(
        h.engine
            .snapshot_lifecycle_state()
            .captive_portal_bypass_enabled
    );

    // Portal cleared (`portal_cleared: true`) exits bypass and restores scoped forwarding.
    h.clear_records();
    h.engine.on_captive_outcome_confirmed(
        Some(CaptiveConnectivityOutcome::Captive),
        CaptiveConnectivityOutcome::CompatibilityRequired {
            portal_cleared: true,
        },
        gen,
    );
    h.engine.drain_captive_queue();

    let ls = h.engine.snapshot_lifecycle_state();
    assert!(!ls.captive_portal_bypass_enabled);
    assert!(ls.is_in_forwarding_mode);
    assert!(h
        .host
        .notifications()
        .contains(&DarwinNotificationKind::BypassDisable));
    assert!(h
        .host
        .notifications()
        .contains(&DarwinNotificationKind::CaptivePortalResolved));
    assert!(h
        .host
        .notices()
        .iter()
        .any(|m| m == "Portal cleared; restored scoped network compatibility forwarding"));
}

#[test]
fn detector_notice_formatters_match_persistence_contract_verbatim() {
    let diag = CaptiveTransitionDiagnostics {
        http: CaptiveHttpProbeEvidence::Normal,
        direct_doh: DirectDoHProbeEvidence::Failure,
        network_dns: NetworkDnsProbeEvidence::Answered,
        warming_up: false,
        trigger: CaptiveRecheckTrigger::NetworkConfiguration,
        announcing_polling: false,
        polling_interval_secs: 10,
    };
    let line = format_detector_transition_notice(
        None,
        CaptiveConnectivityOutcome::CompatibilityRequired {
            portal_cleared: true,
        },
        7,
        &diag,
    );
    assert_eq!(
        line,
        "Captive connectivity transition http=normal direct-doh=failure network-dns=answered warming=false old=unknown new=compatibility-required(portal-cleared=true) status=dnsIntercepted trigger=network-configuration generation=7"
    );

    assert_eq!(
        format_detector_polling_notice(10),
        "Captive portal detected, polling every 10s"
    );
}

#[test]
fn fail_safe_during_approved_bypass_preserves_newer_network_config_generation() {
    let h = CaptiveHarness::new(NetworkReadyGate::already_ready());
    assert!(h.engine.start_services(false, None, None, false));
    h.engine.drain_captive_queue();
    let gen = h.engine.snapshot_lifecycle_state().lifecycle_generation;

    // Enter approved full bypass with forwarding currently off (captive -> approve).
    h.detector.set_status(CaptivePortalStatus::Captive);
    assert!(h.engine.approve_captive_bypass());
    h.engine.drain_captive_queue();
    assert!(
        h.engine
            .snapshot_lifecycle_state()
            .captive_portal_bypass_enabled
    );
    assert!(!h.engine.snapshot_lifecycle_state().is_in_forwarding_mode);

    // While scoped forwarding is resuming (portal_cleared = true), inject a
    // concurrent `network_config_changed` right inside `enable_forwarding`, so
    // the older transition becomes stale and enters fail-safe while bypass is
    // already active. Fail-safe must preserve the newer config generation.
    let engine_for_hook = Arc::clone(&h.engine);
    let fired = Arc::new(AtomicBool::new(false));
    let fired_clone = Arc::clone(&fired);
    *h.resolver.enable_forwarding_hook.lock().unwrap() = Some(Arc::new(move |_| {
        if !fired_clone.swap(true, Ordering::SeqCst) {
            engine_for_hook.network_config_changed(true, gen);
        }
        true
    }));
    let before_network_changes = h.resolver.network_change_calls.load(Ordering::SeqCst);

    h.engine.on_captive_outcome_confirmed(
        Some(CaptiveConnectivityOutcome::Captive),
        CaptiveConnectivityOutcome::CompatibilityRequired {
            portal_cleared: true,
        },
        gen,
    );
    h.engine.drain_captive_queue();

    assert!(fired.load(Ordering::SeqCst));
    assert_eq!(
        h.resolver.network_change_calls.load(Ordering::SeqCst) - before_network_changes,
        1,
        "fail-safe must not clobber the newer network_config_changed generation"
    );
}

#[test]
fn is_network_ready_current_rejects_after_roam_or_wake() {
    let h = CaptiveHarness::new(NetworkReadyGate::new());
    h.host.intercept_network_ready.store(true, Ordering::SeqCst);
    assert!(h.engine.start_services(false, None, None, false));
    h.engine.drain_captive_queue();

    let snap = h.engine.snapshot_lifecycle_state();
    assert!(h.engine.is_network_ready_current(
        snap.stop_generation,
        snap.captive_outcome_generation,
        snap.network_ready_generation,
    ));

    // A roam bumps network_ready_generation; the captured generations are now stale.
    h.engine
        .network_status_changed(true, snap.lifecycle_generation);
    h.engine.drain_captive_queue();
    assert!(!h.engine.is_network_ready_current(
        snap.stop_generation,
        snap.captive_outcome_generation,
        snap.network_ready_generation,
    ));

    // Re-capture after roam; wake bumps both captive_outcome_generation and network_ready_generation.
    let after_roam = h.engine.snapshot_lifecycle_state();
    assert!(h.engine.is_network_ready_current(
        after_roam.stop_generation,
        after_roam.captive_outcome_generation,
        after_roam.network_ready_generation,
    ));
    h.engine.system_did_wake(after_roam.lifecycle_generation);
    h.engine.drain_captive_queue();
    assert!(!h.engine.is_network_ready_current(
        after_roam.stop_generation,
        after_roam.captive_outcome_generation,
        after_roam.network_ready_generation,
    ));
}

// ---- 11. Wake superseding & network-config preservation + notice contract ---

#[test]
fn system_did_wake_supersedes_pre_sleep_healthy_outcome_without_invalidating_detector() {
    let h = CaptiveHarness::new(NetworkReadyGate::new());
    let gen = h.start_running();

    // Enter scoped forwarding first so a queued `.healthy` would attempt direct-DoH recovery.
    h.engine
        .on_captive_outcome_confirmed(None, CaptiveConnectivityOutcome::Captive, gen);
    h.engine.drain_captive_queue();
    assert!(h.engine.snapshot_lifecycle_state().is_in_forwarding_mode);
    assert!(!h.gate.is_ready());

    let invalidations_before = h.detector.invalidations.load(Ordering::SeqCst);

    // Pause the FIFO worker inside the first wake's `republish_network_profile`
    // so a pre-sleep `.healthy` callback sits queued when the second wake fires.
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_rx = Arc::new(Mutex::new(Some(release_rx)));
    let entered_tx = Arc::new(Mutex::new(Some(entered_tx)));
    let intercept_once = Arc::new(AtomicBool::new(true));
    *h.host.profile_hook.lock().unwrap() = Some(Arc::new(move || {
        if intercept_once.swap(false, Ordering::SeqCst) {
            if let Some(tx) = entered_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = release_rx.lock().unwrap().take() {
                let _ = rx.recv_timeout(Duration::from_secs(5));
            }
        }
    }));

    h.engine.system_did_wake(gen);
    entered_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("captive worker must pause inside republish_network_profile");

    let supersedes_before = h.detector.supersedes.load(Ordering::SeqCst);
    let wake_rechecks_before = h
        .detector
        .rechecks
        .lock()
        .unwrap()
        .iter()
        .filter(|(t, g)| *t == CaptiveRecheckTrigger::Wake && *g == gen)
        .count();

    // Queue a pre-sleep `.healthy` outcome while the FIFO worker is paused.
    h.engine.on_captive_outcome_confirmed(
        Some(CaptiveConnectivityOutcome::Captive),
        CaptiveConnectivityOutcome::Healthy,
        gen,
    );

    // Fire wake before the queued `.healthy` runs.
    h.engine.system_did_wake(gen);
    assert_eq!(
        h.detector.supersedes.load(Ordering::SeqCst),
        supersedes_before + 1,
        "system_did_wake must synchronously call supersede_pending_callbacks()"
    );
    assert_eq!(
        h.detector.invalidations.load(Ordering::SeqCst),
        invalidations_before,
        "system_did_wake must not invalidate the detector"
    );

    release_tx.send(()).unwrap();
    h.engine.drain_captive_queue();

    let wake_rechecks_after = h
        .detector
        .rechecks
        .lock()
        .unwrap()
        .iter()
        .filter(|(t, g)| *t == CaptiveRecheckTrigger::Wake && *g == gen)
        .count();
    assert!(
        wake_rechecks_after >= wake_rechecks_before + 2,
        "system_did_wake must enqueue fresh .wake rechecks"
    );
    assert!(
        !h.gate.is_ready(),
        "pre-sleep .healthy must not release NetworkReadyGate after wake"
    );
    assert!(
        h.engine.snapshot_lifecycle_state().is_in_forwarding_mode,
        "pre-sleep .healthy must not disable forwarding after wake"
    );
}

#[test]
fn system_did_wake_preserves_queued_network_configuration_update() {
    let h = CaptiveHarness::new(NetworkReadyGate::already_ready());
    let gen = h.start_running();

    // Pause the FIFO worker inside an initial wake's `republish_network_profile`
    // so a queued `network_config_changed` sits waiting when a second wake fires.
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_rx = Arc::new(Mutex::new(Some(release_rx)));
    let entered_tx = Arc::new(Mutex::new(Some(entered_tx)));
    let intercept_once = Arc::new(AtomicBool::new(true));
    *h.host.profile_hook.lock().unwrap() = Some(Arc::new(move || {
        if intercept_once.swap(false, Ordering::SeqCst) {
            if let Some(tx) = entered_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = release_rx.lock().unwrap().take() {
                let _ = rx.recv_timeout(Duration::from_secs(5));
            }
        }
    }));

    h.engine.system_did_wake(gen);
    entered_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("captive worker must pause inside republish_network_profile");

    let ephemeral_before = h.host.ephemeral_route_calls.load(Ordering::SeqCst);
    h.host.set_dhcp_servers(&["198.51.100.53"]);
    h.engine.network_config_changed(true, gen);

    // Fire wake immediately after queuing network_config_changed.
    h.engine.system_did_wake(gen);
    release_tx.send(()).unwrap();
    h.engine.drain_captive_queue();

    assert!(
        h.host.ephemeral_route_calls.load(Ordering::SeqCst) > ephemeral_before,
        "system_did_wake must not cancel an already-queued network_config_changed ephemeral route update"
    );
    assert!(
        h.detector
            .rechecks
            .lock()
            .unwrap()
            .contains(&(CaptiveRecheckTrigger::NetworkConfiguration, gen)),
        "system_did_wake must not cancel an already-queued network_config_changed recheck"
    );
}

#[test]
fn all_nine_captive_forwarding_and_bypass_transitions_emit_persistent_notices() {
    const EXPECTED_PREFIXES: [&str; 9] = [
        "Network status changed: connected=",
        "Forwarding mode disabled due to network change",
        "Network compatibility mode enabled with DHCP DNS",
        "Portal cleared; restored scoped network compatibility forwarding",
        "Direct DoH health restored; network compatibility forwarding disabled",
        "Captive portal bypass enabled",
        "Captive portal bypass disabled - DNS back to local backend",
        "Captive-portal bypass approval dropped",
        "Captive-portal full bypass approved by the user",
    ];

    // 1. Structural check on captive_orch.rs source: every one of the 9 messages
    // is emitted via `emit_notice(`.
    let captive_orch_src = include_str!("../src/captive_orch.rs");
    let prod_src = captive_orch_src
        .split_once("#[cfg(test)]")
        .map_or(captive_orch_src, |(prod, _)| prod);
    for prefix in EXPECTED_PREFIXES {
        let needle = format!("\"{prefix}");
        let pos = prod_src
            .find(&needle)
            .unwrap_or_else(|| panic!("missing transition notice literal {prefix:?}"));
        let start = pos.saturating_sub(240);
        let window = &prod_src[start..pos];
        let call_pos = window
            .rfind("emit_notice(")
            .unwrap_or_else(|| panic!("expected emit_notice( before {prefix:?}"));
        let between = &window[call_pos + "emit_notice(".len()..];
        assert!(
            !between.contains(';'),
            "expected emit_notice( directly before {prefix:?}, got {between:?}"
        );
    }

    // 2. Behavioral verification: drive all 9 transitions through AgentEngine
    // and assert every prefix is captured by `host.emit_notice`.
    let h = CaptiveHarness::new(NetworkReadyGate::new());
    let gen = h.start_running();
    h.clear_records();

    // (a) Suspected captive without approval -> "Network compatibility mode enabled with DHCP DNS"
    h.detector.set_status(CaptivePortalStatus::Captive);
    h.engine
        .on_captive_outcome_confirmed(None, CaptiveConnectivityOutcome::Captive, gen);
    h.engine.drain_captive_queue();

    // (b) Network status change while in scoped forwarding ->
    //     "Network status changed: connected=" + "Forwarding mode disabled due to network change"
    h.engine.network_status_changed(true, gen);
    h.engine.drain_captive_queue();

    // (c) Re-enter scoped forwarding, then user approves full bypass while Captive ->
    //     "Captive-portal full bypass approved by the user" + "Captive portal bypass enabled"
    h.detector.set_status(CaptivePortalStatus::Captive);
    h.engine
        .on_captive_outcome_confirmed(None, CaptiveConnectivityOutcome::Captive, gen);
    h.engine.drain_captive_queue();
    assert!(h.engine.approve_captive_bypass());
    h.engine.drain_captive_queue();

    // (d) Portal cleared while bypassing with forwarding ->
    //     "Portal cleared; restored scoped network compatibility forwarding"
    h.engine.on_captive_outcome_confirmed(
        Some(CaptiveConnectivityOutcome::Captive),
        CaptiveConnectivityOutcome::CompatibilityRequired {
            portal_cleared: true,
        },
        gen,
    );
    h.engine.drain_captive_queue();

    // (e) Healthy while scoped forwarding ->
    //     "Direct DoH health restored; network compatibility forwarding disabled"
    h.detector.set_status(CaptivePortalStatus::Normal);
    h.engine.on_captive_outcome_confirmed(
        Some(CaptiveConnectivityOutcome::CompatibilityRequired {
            portal_cleared: true,
        }),
        CaptiveConnectivityOutcome::Healthy,
        gen,
    );
    h.engine.drain_captive_queue();

    // (f) Enter approved bypass, then resolve via Healthy ->
    //     "Captive portal bypass disabled - DNS back to local backend"
    h.detector.set_status(CaptivePortalStatus::Captive);
    assert!(h.engine.approve_captive_bypass());
    h.engine.drain_captive_queue();
    h.detector.set_status(CaptivePortalStatus::Normal);
    h.engine.on_captive_outcome_confirmed(
        Some(CaptiveConnectivityOutcome::Captive),
        CaptiveConnectivityOutcome::Healthy,
        gen,
    );
    h.engine.drain_captive_queue();

    // (g) Grant approval while Normal (not bypassing), then advance clock past 900s ->
    //     "Captive-portal bypass approval dropped"
    h.detector.set_status(CaptivePortalStatus::Normal);
    assert!(h.engine.approve_captive_bypass());
    h.engine.drain_captive_queue();
    h.clock.advance(901.0);
    h.engine.drain_captive_queue();

    let notices = h.host.notices();
    for prefix in EXPECTED_PREFIXES {
        assert!(
            notices.iter().any(|n| n.starts_with(prefix)),
            "expected captured host notice starting with {prefix:?}, got: {notices:#?}"
        );
    }
}
