// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Pure-Rust license lifecycle integration for [`AgentEngine`].
//!
//! Owns an optional in-process [`macdns_license::manager::LicenseManager`].
//! When attached (production `.live` mode), all admission checks, validation
//! timers, wake reconciliation, XPC info/validate/activate queries, and
//! status-change lifecycle reactions run directly in Rust without bouncing
//! through Swift. When no manager is attached and
//! `config.use_host_license_admission` is `true` (hermetic tests), lifecycle
//! hooks delegate to [`crate::traits::AgentPlatformHost`]. When no manager is
//! attached and `config.use_host_license_admission` is `false`, every check
//! fails closed.

use crate::engine::AgentEngine;
use crate::policies::LicenseStatusChangeAction;
use macdns_license::manager::{LicenseActivationResult, LicenseManager};
use macdns_license::models::LicenseInfo;
use serde_json::json;
use std::sync::Arc;

/// Encodes [`LicenseInfo`] into the exact JSON wire format expected by
/// `Shared.LicenseInfo` (`JSONCoding.decoder`).
pub fn encode_license_info_json(info: &LicenseInfo) -> String {
    serde_json::to_string(info).unwrap_or_else(|_| fail_closed_license_info_json())
}

/// Fail-closed `LicenseInfo` JSON matching `Shared.LicenseInfo.unavailable`.
pub fn fail_closed_license_info_json() -> String {
    serde_json::to_string(&LicenseInfo::fail_closed(0.0)).unwrap_or_else(|_| {
        r#"{"status":"unknown","statusDescription":"Checking license...","isServiceAllowed":false}"#
            .to_owned()
    })
}

/// Encodes [`LicenseActivationResult`] into the exact JSON wire format
/// expected by `Shared.LicenseActivationResult` (`JSONCoding.decoder`).
pub fn encode_license_activation_result_json(result: &LicenseActivationResult) -> String {
    match result {
        LicenseActivationResult::Success(message) => json!({
            "type": "success",
            "message": message,
        }),
        LicenseActivationResult::Error(message) => json!({
            "type": "error",
            "message": message,
        }),
        LicenseActivationResult::AlreadyActivated => json!({
            "type": "alreadyActivated",
        }),
        LicenseActivationResult::MachineLimit(limit) => json!({
            "type": "machineLimit",
            "limit": limit,
        }),
        LicenseActivationResult::InvalidKey => json!({
            "type": "invalidKey",
        }),
        LicenseActivationResult::NetworkError(message) => json!({
            "type": "networkError",
            "message": message,
        }),
    }
    .to_string()
}

/// RAII guard ensuring `is_restoring_services` is cleared via `abort_restore()`
/// if an async restore panics, unwinds, or is cancelled before handing off to
/// `finish_restore_after_license_check`.
struct RestoreAbortGuard {
    engine: Arc<AgentEngine>,
    disarmed: bool,
}

impl RestoreAbortGuard {
    fn new(engine: Arc<AgentEngine>) -> Self {
        Self {
            engine,
            disarmed: false,
        }
    }

    fn disarm(&mut self) {
        self.disarmed = true;
    }
}

impl Drop for RestoreAbortGuard {
    fn drop(&mut self) {
        if !self.disarmed {
            self.engine.abort_restore();
        }
    }
}

impl AgentEngine {
    /// Installs or replaces the in-process [`LicenseManager`].
    pub fn set_license_manager(&self, manager: LicenseManager) {
        let previous = self
            .license_manager
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .replace(manager);
        if let Some(old) = previous {
            old.shutdown();
        }
    }

    /// Installs or replaces the in-process [`LicenseManager`] along with the
    /// dedicated Tokio runtime handle it should use for timers and async ops.
    pub fn set_license_manager_with_runtime(
        &self,
        manager: LicenseManager,
        runtime: tokio::runtime::Handle,
    ) {
        *self
            .license_runtime
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(runtime);
        self.set_license_manager(manager);
    }

    /// Returns whether an in-process [`LicenseManager`] is attached.
    pub fn has_license_manager(&self) -> bool {
        self.license_manager
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    /// Permanently shuts down any attached [`LicenseManager`], cancelling its
    /// background periodic validation timers and retry loops.
    pub fn shutdown_license_manager(&self) {
        let removed = self
            .license_manager
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(manager) = removed {
            manager.shutdown();
        }
    }

    fn license_manager(&self) -> Option<LicenseManager> {
        self.license_manager
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn license_rt_handle(&self) -> Option<tokio::runtime::Handle> {
        self.license_runtime
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .or_else(|| self.async_handle())
    }

    /// Loads persisted license state from disk once. No-op if no in-process
    /// [`LicenseManager`] or runtime handle is attached.
    pub fn license_initialize(&self) {
        let Some(manager) = self.license_manager() else {
            return;
        };
        let Some(rt) = self.license_rt_handle() else {
            log::error!("Cannot initialize license manager: no async runtime attached");
            return;
        };
        rt.block_on(manager.initialize());
    }

    /// Synchronous cached service admission decision.
    ///
    /// Uses the attached [`LicenseManager`] when present; falls back to
    /// `self.host` only when `use_host_license_admission` is enabled; fails
    /// closed (`false`) otherwise.
    pub fn license_cached_service_allowed(&self) -> bool {
        if let Some(manager) = self.license_manager() {
            return manager.cached_service_allowed();
        }
        if self.config.use_host_license_admission {
            return self.host.license_cached_service_allowed();
        }
        false
    }

    /// Runs full license verification / first-run trial registration.
    /// Fails closed (`false`) if no [`LicenseManager`] or runtime is attached.
    pub fn license_ensure_valid(&self) -> bool {
        let Some(manager) = self.license_manager() else {
            return false;
        };
        let Some(rt) = self.license_rt_handle() else {
            log::error!("Cannot validate license: no async runtime attached");
            return false;
        };
        rt.block_on(manager.ensure_valid_license())
    }

    /// Async counterpart of [`Self::license_ensure_valid`] safe to `.await`
    /// from inside a Tokio worker thread.
    pub async fn license_ensure_valid_async(&self) -> bool {
        let Some(manager) = self.license_manager() else {
            return false;
        };
        manager.ensure_valid_license().await
    }

    /// Updates whether periodic license validation should run.
    ///
    /// Callers in [`crate::lifecycle`] MUST invoke this ONLY while holding
    /// `lifecycle_mu` so a stop racing a start always leaves validation stopped.
    pub fn license_set_services_running(&self, running: bool) {
        if let Some(manager) = self.license_manager() {
            if let Some(rt) = self.license_rt_handle() {
                let _guard = rt.enter();
                manager.set_services_running(running);
            } else {
                log::warn!(
                    "Cannot update license validation timer (running={running}): no async runtime attached"
                );
            }
            return;
        }
        if self.config.use_host_license_admission {
            self.host.license_set_services_running(running);
        }
    }

    /// Re-evaluates wall-clock license deadlines after macOS wakes from sleep.
    pub fn license_reconcile_after_wake(&self) {
        if let Some(manager) = self.license_manager() {
            if let Some(rt) = self.license_rt_handle() {
                let _guard = rt.enter();
                manager.reconcile_after_wake();
            } else {
                log::warn!("Cannot reconcile license after wake: no async runtime attached");
            }
            return;
        }
        if self.config.use_host_license_admission {
            self.host.license_reconcile_after_wake();
        }
    }

    /// Returns the current `LicenseInfo` serialized as `Shared.LicenseInfo` JSON.
    /// Fails closed with `.unknown` / `isServiceAllowed: false` when unavailable.
    pub fn license_get_info_json(&self) -> String {
        let Some(manager) = self.license_manager() else {
            return fail_closed_license_info_json();
        };
        let Some(rt) = self.license_rt_handle() else {
            log::error!("Cannot read license info: no async runtime attached");
            return fail_closed_license_info_json();
        };
        rt.block_on(manager.get_license_info_json())
            .unwrap_or_else(|(_, err)| {
                log::error!("Failed to encode LicenseInfo: {err}");
                fail_closed_license_info_json()
            })
    }

    /// Activates `key` and returns the result serialized as
    /// `Shared.LicenseActivationResult` JSON. Fails closed when unavailable.
    pub fn license_activate_json(&self, key: &str) -> String {
        let Some(manager) = self.license_manager() else {
            return encode_license_activation_result_json(&LicenseActivationResult::Error(
                "License activation failed".to_owned(),
            ));
        };
        let Some(rt) = self.license_rt_handle() else {
            log::error!("Cannot activate license: no async runtime attached");
            return encode_license_activation_result_json(&LicenseActivationResult::Error(
                "License activation failed".to_owned(),
            ));
        };
        let result = rt.block_on(manager.activate_license(key));
        encode_license_activation_result_json(&result)
    }

    /// Triggers an on-demand license validation / refresh and returns the
    /// updated `LicenseInfo` serialized as `Shared.LicenseInfo` JSON.
    pub fn license_validate_json(&self) -> String {
        let Some(manager) = self.license_manager() else {
            return fail_closed_license_info_json();
        };
        let Some(rt) = self.license_rt_handle() else {
            log::error!("Cannot refresh license: no async runtime attached");
            return fail_closed_license_info_json();
        };
        rt.block_on(manager.validate_license_json())
            .unwrap_or_else(|(_, err)| {
                log::error!("Failed to encode LicenseInfo after validation: {err}");
                fail_closed_license_info_json()
            })
    }

    /// Async restore flow invoked on license recovery: claims restore ownership,
    /// validates the license asynchronously with an RAII abort guard, and
    /// finishes restore (or stops services on denial).
    pub async fn restore_services_if_enabled_async(self: &Arc<Self>) -> bool {
        let engine_begin = Arc::clone(self);
        let session = match tokio::task::spawn_blocking(move || {
            engine_begin.begin_restore_if_enabled()
        })
        .await
        {
            Ok(Some(session)) => session,
            Ok(None) => return false,
            Err(err) => {
                log::error!("begin_restore_if_enabled task failed: {err}");
                return false;
            }
        };

        let mut abort_guard = RestoreAbortGuard::new(Arc::clone(self));
        let allowed = self.license_ensure_valid_async().await;

        let engine_finish = Arc::clone(self);
        match tokio::task::spawn_blocking(move || {
            abort_guard.disarm();
            engine_finish.finish_restore_after_license_check(session, allowed)
        })
        .await
        {
            Ok(started) => started,
            Err(err) => {
                log::error!("finish_restore_after_license_check task failed: {err}");
                false
            }
        }
    }

    /// Reacts to an in-process [`LicenseManager`] status transition: posts the
    /// Darwin status notification and schedules restore or stop asynchronously
    /// so the license callback never deadlocks against `LicenseManager` locks.
    pub fn handle_license_status_change(self: &Arc<Self>, allowed: bool) {
        let action = self.on_license_status_change(allowed);
        match action {
            LicenseStatusChangeAction::RestoreServices => {
                let engine = Arc::clone(self);
                if let Some(rt) = self.async_handle().or_else(|| self.license_rt_handle()) {
                    rt.spawn(async move {
                        let _ = engine.restore_services_if_enabled_async().await;
                    });
                } else {
                    log::warn!(
                        "Cannot restore services after license status change: no async runtime attached"
                    );
                }
            }
            LicenseStatusChangeAction::StopServices => {
                // `LicenseManager::notify_status_change` already invokes this
                // callback on a dedicated blocking thread and awaits it before
                // running any subsequent validation/recovery. Stopping
                // synchronously guarantees a recovery immediately after wake
                // observes the stopped resolver and restores protection.
                self.stop_all_services(false, false, None, false);
            }
            LicenseStatusChangeAction::None => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::AgentEngineConfig;
    use crate::network_ready::NetworkReadyGate;
    use crate::traits::{
        AgentPlatformHost, AgentResolverBackend, AllowlistListError, AllowlistResolverBackend,
        BlocklistResolverBackend, DarwinNotificationKind, ProxyControlStateReport,
        ResolverLifecycleState, ResolverOptions, ResolverStatsSnapshot,
        SessionBlocklistApplyResult, SessionBlocklistUpdateResult, SystemAgentClock,
    };
    use macdns_license::client::{
        BoxFuture, KeygenHttpRequest, KeygenHttpResponse, KeygenHttpTransport,
    };
    use macdns_license::manager::LicenseEngineConfig;
    use macdns_license::models::LicenseStatus;
    use serde_json::Value;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tempfile::TempDir;

    struct DummyResolver {
        running: AtomicBool,
        stop_delay_ms: AtomicUsize,
    }

    impl DummyResolver {
        fn new() -> Self {
            Self {
                running: AtomicBool::new(false),
                stop_delay_ms: AtomicUsize::new(0),
            }
        }
    }

    impl BlocklistResolverBackend for DummyResolver {
        fn is_running(&self) -> bool {
            self.running.load(Ordering::SeqCst)
        }
        fn lifecycle_state(&self) -> ResolverLifecycleState {
            if self.running.load(Ordering::SeqCst) {
                ResolverLifecycleState::Serving
            } else {
                ResolverLifecycleState::Stopped
            }
        }
        fn current_session_generation(&self) -> u64 {
            0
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

    impl AllowlistResolverBackend for DummyResolver {
        fn list_allowed_domains(&self) -> Result<Vec<String>, AllowlistListError> {
            Ok(Vec::new())
        }
        fn replace_allowed_domains(&self, _domains: &[String]) -> bool {
            true
        }
        fn sync_allowlist_from_state(&self, _state_file: &str) -> bool {
            true
        }
    }

    impl AgentResolverBackend for DummyResolver {
        fn start(&self, _port: u16, _options: &ResolverOptions) -> Result<(), String> {
            self.running.store(true, Ordering::SeqCst);
            Ok(())
        }
        fn stop(&self, _force: bool, _deadline_ms: Option<u64>) -> bool {
            let delay = self.stop_delay_ms.load(Ordering::SeqCst);
            if delay > 0 {
                std::thread::sleep(std::time::Duration::from_millis(delay as u64));
            }
            self.running.store(false, Ordering::SeqCst);
            true
        }
        fn wait_until_stopped(&self, _timeout_ms: u64) -> bool {
            !self.running.load(Ordering::SeqCst)
        }
        fn is_stopped(&self) -> bool {
            !self.running.load(Ordering::SeqCst)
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
        fn disable_forwarding(&self) -> bool {
            true
        }
        fn set_proxy_bypass_requested(&self, _requested: bool) -> bool {
            true
        }
        fn start_blocklist_scheduler(&self, _expected_session: u64) -> bool {
            true
        }
        fn configure_history(&self, _e: bool, _r: u32, _pc: u32, _pd: u32) -> bool {
            true
        }
        fn query_history(&self, _q: &str) -> Result<String, String> {
            Ok("{}".to_owned())
        }
        fn clear_history(&self) -> bool {
            true
        }
        fn flush_cache(&self) -> bool {
            true
        }
        fn stats_snapshot(&self) -> Option<ResolverStatsSnapshot> {
            None
        }
        fn start_maintenance_timer(&self) {}
        fn stop_maintenance_timer(&self) {}
    }

    struct RecordingHost {
        allowed: AtomicBool,
        set_running_calls: AtomicUsize,
        reconcile_calls: AtomicUsize,
    }

    impl RecordingHost {
        fn new(allowed: bool) -> Self {
            Self {
                allowed: AtomicBool::new(allowed),
                set_running_calls: AtomicUsize::new(0),
                reconcile_calls: AtomicUsize::new(0),
            }
        }
    }

    impl AgentPlatformHost for RecordingHost {
        fn ensure_directories_exist(&self) -> Result<(), String> {
            Ok(())
        }
        fn start_network_monitor(&self, _lifecycle_generation: u64) -> bool {
            true
        }
        fn stop_network_monitor(&self) {}
        fn start_wake_monitor(&self, _lifecycle_generation: u64) {}
        fn stop_wake_monitor(&self) {}
        fn is_network_connected(&self) -> bool {
            false
        }
        fn proxy_control_ensure_session(&self) {}
        fn proxy_control_disconnect(&self) {}
        fn proxy_control_state_report(&self, _timeout_ms: u64) -> ProxyControlStateReport {
            ProxyControlStateReport::default()
        }
        fn post_darwin_notification(&self, _kind: DarwinNotificationKind) {}
        fn license_cached_service_allowed(&self) -> bool {
            self.allowed.load(Ordering::SeqCst)
        }
        fn license_set_services_running(&self, _running: bool) {
            self.set_running_calls.fetch_add(1, Ordering::SeqCst);
        }
        fn license_reconcile_after_wake(&self) {
            self.reconcile_calls.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct OfflineTransport;

    impl KeygenHttpTransport for OfflineTransport {
        fn send<'a>(
            &'a self,
            _request: KeygenHttpRequest,
        ) -> BoxFuture<'a, Result<KeygenHttpResponse, String>> {
            Box::pin(async { Err("offline".to_owned()) })
        }
    }

    fn make_engine(
        dir: &TempDir,
        use_host_license_admission: bool,
        host: Arc<RecordingHost>,
        rt: Option<tokio::runtime::Handle>,
    ) -> Arc<AgentEngine> {
        let mut cfg = AgentEngineConfig::new(
            dir.path().join("state.json"),
            dir.path().join("blocklist_settings.json"),
            dir.path().join("blocklists").to_string_lossy().into_owned(),
        );
        cfg.use_host_license_admission = use_host_license_admission;
        Arc::new(AgentEngine::new(
            cfg,
            Arc::new(DummyResolver::new()),
            host,
            Arc::new(SystemAgentClock),
            NetworkReadyGate::already_ready(),
            None,
            rt,
        ))
    }

    #[test]
    fn without_license_manager_and_host_disabled_everything_fails_closed() {
        let dir = TempDir::new().unwrap();
        let host = Arc::new(RecordingHost::new(true));
        let engine = make_engine(&dir, false, Arc::clone(&host), None);

        assert!(!engine.has_license_manager());
        assert!(!engine.license_cached_service_allowed());
        assert!(!engine.license_ensure_valid());

        engine.license_initialize();
        engine.license_set_services_running(true);
        engine.license_reconcile_after_wake();
        assert_eq!(host.set_running_calls.load(Ordering::SeqCst), 0);
        assert_eq!(host.reconcile_calls.load(Ordering::SeqCst), 0);

        let info: Value = serde_json::from_str(&engine.license_get_info_json()).unwrap();
        assert_eq!(info["status"], json!("unknown"));
        assert_eq!(info["isServiceAllowed"], json!(false));

        let validated: Value = serde_json::from_str(&engine.license_validate_json()).unwrap();
        assert_eq!(validated["status"], json!("unknown"));
        assert_eq!(validated["isServiceAllowed"], json!(false));

        let activated: Value =
            serde_json::from_str(&engine.license_activate_json("KEY-123")).unwrap();
        assert_eq!(activated["type"], json!("error"));
    }

    #[test]
    fn host_routing_forwards_when_no_manager_attached_and_host_enabled() {
        let dir = TempDir::new().unwrap();
        let host = Arc::new(RecordingHost::new(true));
        let engine = make_engine(&dir, true, Arc::clone(&host), None);

        assert!(engine.license_cached_service_allowed());
        engine.license_set_services_running(true);
        engine.license_reconcile_after_wake();
        assert_eq!(host.set_running_calls.load(Ordering::SeqCst), 1);
        assert_eq!(host.reconcile_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn attached_license_manager_bypasses_host_and_controls_validation_timer() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let dir = TempDir::new().unwrap();
        let host = Arc::new(RecordingHost::new(true));
        let engine = make_engine(&dir, true, Arc::clone(&host), Some(rt.handle().clone()));

        let lic_cfg = LicenseEngineConfig {
            license_path: dir.path().join("license.json").display().to_string(),
            account_id: "acct-test".to_owned(),
            trial_policy_id: "trial-pol".to_owned(),
            product_id: "prod-1".to_owned(),
            public_key_hex: "00".repeat(32),
            expected_host: "api.keygen.sh".to_owned(),
            base_url_override: None,
            request_timeout_secs: 1.0,
            trial_token: None,
            retry_base_delay_secs: 0.01,
            retry_multiplier: 1.0,
            retry_max_delay_secs: 0.01,
            retry_max_attempts: Some(0),
            validation_wait_timeout_secs: 1.0,
            machine_name: "Test Mac".to_owned(),
            username: "tester".to_owned(),
            hostname: "test.local".to_owned(),
        };
        let manager = {
            let _guard = rt.enter();
            LicenseManager::new(
                lic_cfg,
                Arc::new(OfflineTransport),
                Arc::new(|| 1_700_006_400.0),
                Arc::new(|| 0.0),
                Arc::new(|| Some("fp-1".to_owned())),
                None,
                Some(Arc::new(|_| {})),
            )
        };
        let mgr_observer = manager.clone();
        engine.set_license_manager_with_runtime(manager, rt.handle().clone());

        assert!(engine.has_license_manager());
        // Host says true, but attached LicenseManager starts fail-closed (false).
        assert!(!engine.license_cached_service_allowed());

        engine.license_initialize();
        engine.license_set_services_running(true);
        assert!(mgr_observer.is_validation_scheduled());
        engine.license_reconcile_after_wake();
        engine.license_set_services_running(false);
        assert!(!mgr_observer.is_validation_scheduled());

        // Host must never be called when LicenseManager is attached.
        assert_eq!(host.set_running_calls.load(Ordering::SeqCst), 0);
        assert_eq!(host.reconcile_calls.load(Ordering::SeqCst), 0);

        let info: Value = serde_json::from_str(&engine.license_get_info_json()).unwrap();
        assert_eq!(info["status"], json!("unknown"));
        assert_eq!(info["isServiceAllowed"], json!(false));

        engine.shutdown_license_manager();
        assert!(!engine.has_license_manager());
    }

    #[test]
    fn activation_result_wire_json_matches_shared_codable_variants() {
        let cases = [
            (
                LicenseActivationResult::Success("ok".to_owned()),
                json!({"type": "success", "message": "ok"}),
            ),
            (
                LicenseActivationResult::Error("boom".to_owned()),
                json!({"type": "error", "message": "boom"}),
            ),
            (
                LicenseActivationResult::AlreadyActivated,
                json!({"type": "alreadyActivated"}),
            ),
            (
                LicenseActivationResult::MachineLimit(3),
                json!({"type": "machineLimit", "limit": 3}),
            ),
            (
                LicenseActivationResult::InvalidKey,
                json!({"type": "invalidKey"}),
            ),
            (
                LicenseActivationResult::NetworkError("offline".to_owned()),
                json!({"type": "networkError", "message": "offline"}),
            ),
        ];
        for (input, expected) in cases {
            let encoded: Value =
                serde_json::from_str(&encode_license_activation_result_json(&input)).unwrap();
            assert_eq!(encoded, expected);
        }

        let info = LicenseInfo {
            status: LicenseStatus::Unknown,
            status_description: "Checking license...".to_owned(),
            expires_at: None,
            trial_days_remaining: None,
            trial_hours_remaining: None,
            license_key: None,
            is_service_allowed: false,
            block_reason: None,
        };
        let encoded_info: Value = serde_json::from_str(&encode_license_info_json(&info)).unwrap();
        assert_eq!(encoded_info["status"], json!("unknown"));
        assert_eq!(
            encoded_info["statusDescription"],
            json!("Checking license...")
        );
        assert_eq!(encoded_info["isServiceAllowed"], json!(false));
    }

    #[test]
    fn denial_status_change_completes_stop_synchronously_before_recovery() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let dir = TempDir::new().unwrap();
        let state_file = dir.path().join("state.json");
        std::fs::write(&state_file, r#"{"schemaVersion":1,"isEnabled":true}"#).unwrap();

        let host = Arc::new(RecordingHost::new(true));
        let resolver = Arc::new(DummyResolver::new());
        resolver.stop_delay_ms.store(40, Ordering::SeqCst);

        let mut cfg = AgentEngineConfig::new(
            state_file,
            dir.path().join("blocklist_settings.json"),
            dir.path().join("blocklists").display().to_string(),
        );
        cfg.use_host_license_admission = true;
        let engine = Arc::new(AgentEngine::new(
            cfg,
            Arc::clone(&resolver) as Arc<dyn AgentResolverBackend>,
            Arc::clone(&host) as Arc<dyn AgentPlatformHost>,
            Arc::new(SystemAgentClock),
            NetworkReadyGate::already_ready(),
            None,
            Some(rt.handle().clone()),
        ));

        assert!(engine.start_services(false, None, None, false));
        assert!(resolver.is_running());

        // Denial must complete `stop_all_services` synchronously before returning,
        // so an immediate recovery sees the stopped resolver instead of skipping restore.
        engine.handle_license_status_change(false);
        assert!(
            !resolver.is_running(),
            "handle_license_status_change(false) must finish stopping the resolver before returning"
        );
        assert_eq!(
            engine.on_license_status_change(true),
            LicenseStatusChangeAction::RestoreServices
        );
    }

    #[test]
    fn get_license_info_and_validate_preserve_exact_expires_at_timestamp() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let dir = TempDir::new().unwrap();
        let license_path = dir.path().join("license.json");
        let exact_expires = "817779037.0000001";
        std::fs::write(
            &license_path,
            format!(
                r#"{{"status":"valid","licenseKey":"MACDNS-TEST-KEY","licenseId":"lic-1","machineId":"mach-1","expiresAt":{exact_expires},"lastValidatedAt":790000000.0}}"#
            ),
        )
        .unwrap();

        let host = Arc::new(RecordingHost::new(false));
        let engine = make_engine(&dir, false, Arc::clone(&host), Some(rt.handle().clone()));
        let lic_cfg = LicenseEngineConfig {
            license_path: license_path.display().to_string(),
            account_id: "acct-test".to_owned(),
            trial_policy_id: "trial-pol".to_owned(),
            product_id: "prod-1".to_owned(),
            public_key_hex: "00".repeat(32),
            expected_host: "api.keygen.sh".to_owned(),
            base_url_override: None,
            request_timeout_secs: 1.0,
            trial_token: None,
            retry_base_delay_secs: 0.01,
            retry_multiplier: 1.0,
            retry_max_delay_secs: 0.01,
            retry_max_attempts: Some(0),
            validation_wait_timeout_secs: 1.0,
            machine_name: "Test Mac".to_owned(),
            username: "tester".to_owned(),
            hostname: "test.local".to_owned(),
        };
        let manager = {
            let _guard = rt.enter();
            LicenseManager::new(
                lic_cfg,
                Arc::new(OfflineTransport),
                Arc::new(|| 1_770_000_000.0),
                Arc::new(|| 0.0),
                Arc::new(|| Some("fp-1".to_owned())),
                None,
                Some(Arc::new(|_| {})),
            )
        };
        engine.set_license_manager_with_runtime(manager, rt.handle().clone());

        let info_json = engine.license_get_info_json();
        assert!(
            info_json.contains(&format!(r#""expiresAt":{exact_expires}"#)),
            "get_license_info_json must preserve exact stored expiresAt: {info_json}"
        );

        let validated_json = engine.license_validate_json();
        assert!(
            validated_json.contains(&format!(r#""expiresAt":{exact_expires}"#)),
            "validate_license_json must preserve exact stored expiresAt: {validated_json}"
        );

        engine.shutdown_license_manager();
    }
}
