// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Unified pure-Rust [`AgentEngine`] uniting lifecycle management, config save
//! transactions, runtime state snapshots, blocklist/allowlist orchestration,
//! update checking, and history/cache commands.

use crate::allowlist_ops::AllowlistOrchestrator;
use crate::blocklist_ops::{
    BlocklistOrchestrator, BlocklistSettingsStore, StateFileBlocklistSettingsStore,
};
use crate::captive_orch::{
    CaptiveOrchState, DEFAULT_CAPTIVE_PROTECTION_RESTORE_RETRY_SECS,
    DEFAULT_MAX_CAPTIVE_RESOLVER_PREPARATION_FAILURES,
};
use crate::lifecycle::LifecycleState;
use crate::network_monitor::DEFAULT_NETWORK_CHANGE_DEBOUNCE;
use crate::network_ready::NetworkReadyGate;
use crate::network_state::NetworkChangeMonitor;
use crate::proxy_control::ProxyControlLink;
use crate::traits::{
    AgentClock, AgentPlatformHost, AgentResolverBackend, AllowlistListError,
    AllowlistResolverBackend, BlocklistResolverBackend, CaptiveDetectorBackend, LicenseAdmission,
    NoopCaptiveDetector, ResolverLifecycleState, SessionBlocklistApplyResult,
    SessionBlocklistUpdateResult, UpdateHttpTransport,
};
use crate::update_checker::{
    CancelToken, UpdateChecker, UpdateInfo, APPCAST_FEED_URL, CHECK_INTERVAL_SECS,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant};

/// Default local resolver port matching `MacDNSAgent` live configuration.
pub const DEFAULT_RESOLVER_PORT: u16 = 5335;

/// Default boot-time fallback delay before releasing [`NetworkReadyGate`].
pub const DEFAULT_NETWORK_READY_TIMEOUT_SECS: u64 = 30;

/// Configuration for constructing an [`AgentEngine`].
#[derive(Debug, Clone)]
pub struct AgentEngineConfig {
    pub state_file: PathBuf,
    pub legacy_blocklist_projection_file: PathBuf,
    pub blocklists_dir: String,
    pub allowlist_db_path: Option<String>,
    pub resolver_port: u16,
    pub maintenance_enabled: bool,
    pub update_checker_enabled: bool,
    pub arm_network_ready_timeout_fallback: bool,
    pub appcast_feed_url: String,
    pub captive_protection_restore_retry_interval: Duration,
    pub max_captive_resolver_preparation_failures: i32,
    pub network_change_debounce: Duration,
}

impl AgentEngineConfig {
    pub fn new(
        state_file: PathBuf,
        legacy_blocklist_projection_file: PathBuf,
        blocklists_dir: impl Into<String>,
    ) -> Self {
        Self {
            state_file,
            legacy_blocklist_projection_file,
            blocklists_dir: blocklists_dir.into(),
            allowlist_db_path: None,
            resolver_port: DEFAULT_RESOLVER_PORT,
            maintenance_enabled: false,
            update_checker_enabled: false,
            arm_network_ready_timeout_fallback: false,
            appcast_feed_url: APPCAST_FEED_URL.to_owned(),
            captive_protection_restore_retry_interval: Duration::from_secs(
                DEFAULT_CAPTIVE_PROTECTION_RESTORE_RETRY_SECS,
            ),
            max_captive_resolver_preparation_failures:
                DEFAULT_MAX_CAPTIVE_RESOLVER_PREPARATION_FAILURES,
            network_change_debounce: DEFAULT_NETWORK_CHANGE_DEBOUNCE,
        }
    }
}

/// Thin adapter exposing an `Arc<dyn AgentResolverBackend>` as a
/// [`BlocklistResolverBackend`] without relying on trait-object upcasting.
struct BlocklistResolverAdapter(Arc<dyn AgentResolverBackend>);

impl BlocklistResolverBackend for BlocklistResolverAdapter {
    fn is_running(&self) -> bool {
        self.0.is_running()
    }

    fn lifecycle_state(&self) -> ResolverLifecycleState {
        self.0.lifecycle_state()
    }

    fn current_session_generation(&self) -> u64 {
        self.0.current_session_generation()
    }

    fn configure_blocklist(
        &self,
        state_file: &str,
        blocklists_dir: Option<&str>,
        expected_session: u64,
    ) -> SessionBlocklistApplyResult {
        self.0
            .configure_blocklist(state_file, blocklists_dir, expected_session)
    }

    fn reload_blocklist(
        &self,
        state_file: Option<&str>,
        blocklists_dir: Option<&str>,
        expected_session: u64,
    ) -> SessionBlocklistApplyResult {
        self.0
            .reload_blocklist(state_file, blocklists_dir, expected_session)
    }

    fn force_blocklist_update(&self, expected_session: u64) -> SessionBlocklistUpdateResult {
        self.0.force_blocklist_update(expected_session)
    }

    fn core_admission_session(&self, session: u64) -> Option<u64> {
        self.0.core_admission_session(session)
    }

    fn is_session_admitted(&self, expected_session: u64) -> bool {
        self.0.is_session_admitted(expected_session)
    }
}

/// Thin adapter exposing an `Arc<dyn AgentResolverBackend>` as an
/// [`AllowlistResolverBackend`].
struct AllowlistResolverAdapter(Arc<dyn AgentResolverBackend>);

impl AllowlistResolverBackend for AllowlistResolverAdapter {
    fn list_allowed_domains(&self) -> Result<Vec<String>, AllowlistListError> {
        self.0.list_allowed_domains()
    }

    fn replace_allowed_domains(&self, domains: &[String]) -> bool {
        self.0.replace_allowed_domains(domains)
    }

    fn sync_allowlist_from_state(&self, state_file: &str) -> bool {
        self.0.sync_allowlist_from_state(state_file)
    }
}

/// Pure-Rust orchestration core of the MacDNS Agent.
pub struct AgentEngine {
    pub(crate) config: AgentEngineConfig,
    pub(crate) state_file_str: String,
    pub(crate) resolver: Arc<dyn AgentResolverBackend>,
    pub(crate) host: Arc<dyn AgentPlatformHost>,
    pub(crate) clock: Arc<dyn AgentClock>,
    pub(crate) network_ready_gate: NetworkReadyGate,
    pub(crate) blocklist: BlocklistOrchestrator,
    pub(crate) allowlist: AllowlistOrchestrator,
    pub(crate) update_checker: Option<Arc<UpdateChecker>>,
    pub(crate) scheduled_update_cancel: CancelToken,
    pub(crate) scheduled_updates_started: AtomicBool,
    pub(crate) runtime_handle: Option<tokio::runtime::Handle>,
    pub(crate) lifecycle_mu: Mutex<LifecycleState>,
    pub(crate) lifecycle_cv: Condvar,
    pub(crate) captive_detector: RwLock<Arc<dyn CaptiveDetectorBackend>>,
    pub(crate) captive_orch: CaptiveOrchState,
    pub(crate) network_monitor: Mutex<NetworkChangeMonitor>,
    pub(crate) proxy_control_link: Mutex<ProxyControlLink>,
    pub(crate) license: RwLock<Option<Arc<dyn LicenseAdmission>>>,
    pub(crate) license_runtime: RwLock<Option<tokio::runtime::Handle>>,
}

impl AgentEngine {
    /// Constructs a new [`AgentEngine`] without performing launch I/O.
    ///
    /// Call [`Self::bootstrap_required_files`], [`Self::configure_history_at_launch`],
    /// or [`Self::initialize_launch`] when ready to run startup initialization.
    /// `update_transport` is the platform transport (macOS `URLSession`, which
    /// honors the system proxy and PAC). Nothing here builds its own.
    pub fn new(
        config: AgentEngineConfig,
        resolver: Arc<dyn AgentResolverBackend>,
        host: Arc<dyn AgentPlatformHost>,
        clock: Arc<dyn AgentClock>,
        network_ready_gate: NetworkReadyGate,
        update_transport: Arc<dyn UpdateHttpTransport>,
        runtime_handle: Option<tokio::runtime::Handle>,
    ) -> Self {
        let state_file_str = config.state_file.to_string_lossy().into_owned();

        let admission_resolver = Arc::clone(&resolver);
        let blocklist_store = Arc::new(
            StateFileBlocklistSettingsStore::new(
                config.state_file.clone(),
                config.legacy_blocklist_projection_file.clone(),
                config.blocklists_dir.clone(),
                Arc::clone(&clock),
            )
            .with_session_admission_checker(Arc::new(move |session| {
                admission_resolver.is_session_admitted(session)
            })),
        );
        let blocklist = BlocklistOrchestrator::new(
            Arc::new(BlocklistResolverAdapter(Arc::clone(&resolver))),
            blocklist_store,
            config.blocklists_dir.clone(),
            network_ready_gate.clone(),
        );
        let allowlist =
            AllowlistOrchestrator::new(Arc::new(AllowlistResolverAdapter(Arc::clone(&resolver))));

        let update_checker = config.update_checker_enabled.then(|| {
            let version_host = Arc::clone(&host);
            let notify_host = Arc::clone(&host);
            let checker = Arc::new(UpdateChecker::new(
                config.appcast_feed_url.clone(),
                update_transport,
                Arc::new(move || version_host.current_bundle_version()),
            ));
            checker.set_on_update_available(Some(Arc::new(move || {
                notify_host.on_update_available();
            })));
            checker
        });

        Self {
            config,
            state_file_str,
            resolver,
            host,
            clock,
            network_ready_gate,
            blocklist,
            allowlist,
            update_checker,
            scheduled_update_cancel: CancelToken::new(),
            scheduled_updates_started: AtomicBool::new(false),
            runtime_handle,
            lifecycle_mu: Mutex::new(LifecycleState::default()),
            lifecycle_cv: Condvar::new(),
            captive_detector: RwLock::new(Arc::new(NoopCaptiveDetector)),
            captive_orch: CaptiveOrchState::default(),
            network_monitor: Mutex::new(NetworkChangeMonitor::default()),
            proxy_control_link: Mutex::new(ProxyControlLink::default()),
            license: RwLock::new(None),
            license_runtime: RwLock::new(None),
        }
    }

    /// Builder helper to replace the default [`BlocklistSettingsStore`] with a
    /// resolver-coupled store (e.g. holding the scheduler commit guard).
    pub fn with_blocklist_store(mut self, store: Arc<dyn BlocklistSettingsStore>) -> Self {
        self.blocklist = BlocklistOrchestrator::new(
            Arc::new(BlocklistResolverAdapter(Arc::clone(&self.resolver))),
            store,
            self.config.blocklists_dir.clone(),
            self.network_ready_gate.clone(),
        );
        self
    }

    /// Installs or replaces the [`CaptiveDetectorBackend`] after construction
    /// (allowing the detector's event sink to hold a `Weak<AgentEngine>`).
    pub fn set_captive_detector(&self, detector: Arc<dyn CaptiveDetectorBackend>) {
        *self
            .captive_detector
            .write()
            .unwrap_or_else(|e| e.into_inner()) = detector;
    }

    /// Returns the currently installed [`CaptiveDetectorBackend`].
    pub fn captive_detector(&self) -> Arc<dyn CaptiveDetectorBackend> {
        Arc::clone(
            &self
                .captive_detector
                .read()
                .unwrap_or_else(|e| e.into_inner()),
        )
    }

    /// Runs the launch sequence matching `MacDNSAgent.init`:
    /// bootstraps required files, registers the allowlist DB path, configures
    /// lookup history at launch, arms the 30 s network-ready fallback when
    /// enabled, and starts the maintenance timer when enabled.
    pub fn initialize_launch(&self) {
        let _ = self.bootstrap_required_files();

        if let Some(allowlist_db) = &self.config.allowlist_db_path {
            if !self.resolver.set_allowlist_path(allowlist_db) {
                log::error!(
                    "resolver: setAllowlistPath failed for {allowlist_db} — allowlist FFI disabled, UI will show empty list"
                );
            }
        }

        let _ = self.configure_history_at_launch();

        if self.config.arm_network_ready_timeout_fallback {
            if let Some(handle) = self.async_handle() {
                let gate = self.network_ready_gate.clone();
                handle.spawn(async move {
                    gate.arm_timeout_fallback(Duration::from_secs(
                        DEFAULT_NETWORK_READY_TIMEOUT_SECS,
                    ));
                });
            }
        }

        if let Some(checker) = self.update_checker.clone() {
            if let Some(handle) = self.async_handle() {
                if !self.scheduled_updates_started.swap(true, Ordering::AcqRel) {
                    let gate = self.network_ready_gate.clone();
                    let cancel = self.scheduled_update_cancel.clone();
                    let retry_cancel = cancel.clone();
                    log::info!("Scheduled update checks deferred until network-ready");
                    handle.spawn(async move {
                        UpdateChecker::run_scheduled_checks(
                            Duration::from_secs_f64(CHECK_INTERVAL_SECS),
                            gate,
                            Some(cancel),
                            move || {
                                let checker = Arc::clone(&checker);
                                let retry_cancel = retry_cancel.clone();
                                async move {
                                    let _ = checker
                                        .check_for_updates_with_bounded_retry(Some(&retry_cancel))
                                        .await;
                                }
                            },
                        )
                        .await;
                    });
                }
            }
        }

        if self.config.maintenance_enabled {
            self.resolver.start_maintenance_timer();
        }
    }

    /// Boot sequence the platform shell runs once after [`Self::initialize_launch`]:
    /// copies the `state.json` allowlist into LMDB, loads the persisted license,
    /// then restores services when `isEnabled` is set. The restore reads the
    /// license state, so it runs last. Returns whether services were restored.
    pub async fn launch(self: &Arc<Self>) -> bool {
        let engine = Arc::clone(self);
        let prepared = tokio::task::spawn_blocking(move || {
            let started_at = Instant::now();
            engine.sync_allowlist_to_lmdb();
            log::info!(
                "Allowlist startup sync completed in {:.1}s",
                started_at.elapsed().as_secs_f64()
            );
            engine.license_initialize();
        })
        .await;
        if let Err(err) = prepared {
            log::error!("Launch stopped before restoring services: {err}");
            return false;
        }
        self.restore_services_if_enabled_async().await
    }

    pub fn config(&self) -> &AgentEngineConfig {
        &self.config
    }

    pub fn state_file(&self) -> &Path {
        &self.config.state_file
    }

    pub fn resolver(&self) -> &Arc<dyn AgentResolverBackend> {
        &self.resolver
    }

    pub fn host(&self) -> &Arc<dyn AgentPlatformHost> {
        &self.host
    }

    pub fn network_ready_gate(&self) -> &NetworkReadyGate {
        &self.network_ready_gate
    }

    pub fn blocklist(&self) -> &BlocklistOrchestrator {
        &self.blocklist
    }

    pub fn allowlist(&self) -> &AllowlistOrchestrator {
        &self.allowlist
    }

    pub fn update_checker(&self) -> Option<&Arc<UpdateChecker>> {
        self.update_checker.as_ref()
    }

    /// Returns the most recently cached update check result, if any.
    pub fn get_cached_update_info(&self) -> Option<UpdateInfo> {
        self.update_checker
            .as_ref()
            .and_then(|checker| checker.get_cached_update_info())
    }

    pub fn scheduled_update_cancel(&self) -> &CancelToken {
        &self.scheduled_update_cancel
    }

    pub fn cancel_scheduled_updates(&self) {
        self.scheduled_update_cancel.cancel();
    }

    /// Reconciles the allowlist persisted in `state.json` into LMDB at boot.
    pub fn sync_allowlist_to_lmdb(&self) -> bool {
        self.allowlist.sync_boot_from_state(&self.state_file_str)
    }

    /// Evicts cached answers, cache dump, provider connections, and forward-zone resolvers.
    pub fn flush_cache(&self) -> bool {
        log::info!("Cache flush requested by the App");
        self.resolver.flush_cache()
    }

    /// Executes a lookup-history query JSON request against the resolver.
    pub fn query_history(&self, query_json: &str) -> Result<String, String> {
        self.resolver.query_history(query_json)
    }

    /// Deletes the lookup-history database, returning `true` only when confirmed.
    pub fn clear_history(&self) -> bool {
        let cleared = self.resolver.clear_history();
        if !cleared {
            log::error!("Lookup history clear was not confirmed by the resolver");
        }
        cleared
    }

    pub(crate) fn async_handle(&self) -> Option<tokio::runtime::Handle> {
        self.runtime_handle
            .clone()
            .or_else(|| tokio::runtime::Handle::try_current().ok())
    }
}

impl Drop for AgentEngine {
    fn drop(&mut self) {
        self.cancel_scheduled_updates();
        self.captive_orch.shutdown_worker();
        self.shutdown_license_manager();
    }
}
