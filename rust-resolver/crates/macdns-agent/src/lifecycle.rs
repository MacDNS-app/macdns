// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Unified service lifecycle orchestration for [`AgentEngine`]: bootstrap,
//! start/stop ordering (`J16`), RAII transition guards (`J17`), concurrent stop
//! coalescing, shutdown termination budget, restore-after-license-check, and
//! policy replay on start (`J19`).

use crate::config_tx::validate_dns_policy;
use crate::engine::AgentEngine;
use crate::policies::{self, LicenseStatusChangeAction, ProxyReadinessAction};
use crate::traits::{
    CaptiveRecheckTrigger, DarwinNotificationKind, APPLE_REFERENCE_DATE_EPOCH_OFFSET,
};
use macdns_captive::decision::CaptivePortalFullBypassApproval;
use macdns_config::abi::{self as config_abi, AbiPart};
use macdns_config::file_lock;
use macdns_config::json_codec::{JsonObject, RawJsonValue};
use macdns_config::normalization;
use macdns_config::state_file::{self, StateRead};
use macdns_config::store_revision::{self, SchemaCompatibility};
use serde_json::{json, Value};
use std::future::Future;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// Default upper bound when coalescing behind an in-flight `stop_all_services`.
pub const IN_FLIGHT_STOP_WAIT_SECS: u64 = 15;

/// Current `state.json` schema version supported by this build.
const CURRENT_SCHEMA_VERSION: i64 = 1;

/// User-granted authorization to bypass interception on one network identity
/// for one bounded window, owned exclusively under `lifecycle_mu`.
#[derive(Debug, Clone, PartialEq)]
pub struct CaptiveBypassApprovalRecord {
    pub network_identity: String,
    pub granted_at_ref_secs: f64,
    pub expires_at_ref_secs: f64,
}

impl CaptiveBypassApprovalRecord {
    pub fn from_grant(
        approval: &CaptivePortalFullBypassApproval,
        granted_at_unix_secs: f64,
    ) -> Self {
        Self {
            network_identity: approval.network_identity.clone(),
            granted_at_ref_secs: granted_at_unix_secs - APPLE_REFERENCE_DATE_EPOCH_OFFSET,
            expires_at_ref_secs: approval.expires_at_epoch_secs - APPLE_REFERENCE_DATE_EPOCH_OFFSET,
        }
    }

    pub fn to_policy_approval(&self) -> CaptivePortalFullBypassApproval {
        CaptivePortalFullBypassApproval::new(
            self.network_identity.clone(),
            self.expires_at_ref_secs + APPLE_REFERENCE_DATE_EPOCH_OFFSET,
        )
    }
}

/// Preconditions and state updates for [`AgentEngine::commit_captive_bypass_exit`].
#[derive(Debug, Clone, Default)]
pub struct CommitCaptiveBypassExitRequest {
    pub expected_lifecycle_gen: Option<u64>,
    pub expected_stop_gen: Option<u64>,
    pub expected_forwarding_gen: Option<u64>,
    pub expected_outcome_gen: Option<u64>,
    pub expected_forwarding_mode: Option<bool>,
    pub require_resolver_running: bool,
    pub require_bypass_enabled: bool,
    pub new_forwarding_mode: Option<bool>,
    pub clear_approval: bool,
    pub bump_forwarding_gen: bool,
}

/// Outcome of [`AgentEngine::commit_captive_bypass_exit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitCaptiveBypassExitResult {
    Committed {
        was_bypassing: bool,
        lifecycle_generation: u64,
        forwarding_transition_generation: u64,
    },
    Stale,
    ReadinessRejected,
}

/// Mutable lifecycle flags and generation counters guarded by `lifecycle_mu`.
///
/// The mutex is NEVER held across `resolver.start()`, `resolver.stop()`,
/// `file_lock::acquire()`, or blocking `host.*` calls. Only lock-free atomic
/// operations (`resolver.is_running()`, `resolver.set_proxy_bypass_requested()`)
/// and `host.license_set_services_running()` (per the periodic-validation lock
/// invariant) run under `lifecycle_mu`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct LifecycleState {
    pub is_starting_services: bool,
    pub is_stopping_services: bool,
    pub is_restoring_services: bool,
    pub stop_generation: u64,
    pub explicit_stop_generation: u64,
    pub lifecycle_generation: u64,
    pub accepts_network_callbacks: bool,
    pub captive_portal_bypass_enabled: bool,
    pub is_in_forwarding_mode: bool,
    pub captive_full_bypass_approval: Option<CaptiveBypassApprovalRecord>,
    pub captive_protection_restore_pending: bool,
    pub forwarding_transition_generation: u64,
    pub captive_outcome_generation: u64,
    pub network_ready_generation: u64,
}

impl LifecycleState {
    pub fn has_approval(&self) -> bool {
        self.captive_full_bypass_approval.is_some()
    }

    /// Clears `captive_full_bypass_approval` only when it matches `expected`.
    /// Returns `true` when the approval matched (including `None == None`),
    /// and `false` when a different grant now owns the slot.
    pub fn clear_approval_if_matching(
        &mut self,
        expected: Option<&CaptiveBypassApprovalRecord>,
    ) -> bool {
        if self.captive_full_bypass_approval.as_ref() != expected {
            return false;
        }
        self.captive_full_bypass_approval = None;
        true
    }
}

/// Which transition flag a [`LifecycleTransitionGuard`] owns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LifecycleFlag {
    Starting,
    Stopping,
    Restoring,
}

/// RAII guard that clears its lifecycle transition flag under `lifecycle_mu`
/// and wakes all `lifecycle_cv` waiters on EVERY return path or panic (`J17`).
pub(crate) struct LifecycleTransitionGuard<'a> {
    mu: &'a Mutex<LifecycleState>,
    cv: &'a Condvar,
    flag: LifecycleFlag,
    disarmed: bool,
}

impl<'a> LifecycleTransitionGuard<'a> {
    pub(crate) fn new(mu: &'a Mutex<LifecycleState>, cv: &'a Condvar, flag: LifecycleFlag) -> Self {
        Self {
            mu,
            cv,
            flag,
            disarmed: false,
        }
    }

    pub(crate) fn disarm(&mut self) {
        self.disarmed = true;
    }
}

impl Drop for LifecycleTransitionGuard<'_> {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        {
            let mut state = self.mu.lock().unwrap_or_else(|e| e.into_inner());
            match self.flag {
                LifecycleFlag::Starting => state.is_starting_services = false,
                LifecycleFlag::Stopping => state.is_stopping_services = false,
                LifecycleFlag::Restoring => state.is_restoring_services = false,
            }
        }
        self.cv.notify_all();
    }
}

/// Outcome of `bootstrap_state` during [`AgentEngine::bootstrap_required_files`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateBootstrapDecision {
    UseExisting,
    CreateDefaults,
    QuarantineThenCreateDefaults {
        quarantine_name: String,
        reason: String,
    },
    RefuseIncompatible {
        version: i64,
    },
    RefuseUnreadable {
        reason: String,
    },
}

/// Token captured by [`AgentEngine::begin_restore_if_enabled`] and consumed by
/// [`AgentEngine::finish_restore_after_license_check`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestoreSession {
    pub captured_lifecycle_generation: u64,
    pub captured_stop_generation: u64,
}

pub(crate) fn remaining_milliseconds_until(deadline: Instant) -> u64 {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return 0;
    }
    let millis = u64::try_from(remaining.as_millis()).unwrap_or(u64::MAX);
    millis.max(1)
}

impl AgentEngine {
    /// Returns a consistent snapshot of the current [`LifecycleState`].
    pub fn snapshot_lifecycle_state(&self) -> LifecycleState {
        self.lifecycle_mu
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Mutates captive-portal / forwarding bridge fields under `lifecycle_mu`
    /// and notifies waiters, keeping Rust as the single source of truth while
    /// captive orchestration finishes migrating.
    pub fn update_captive_bridge_state(&self, update: impl FnOnce(&mut LifecycleState)) {
        {
            let mut state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
            update(&mut state);
        }
        self.lifecycle_cv.notify_all();
    }

    /// Atomically verifies preconditions, publishes resolver readiness
    /// (`set_proxy_bypass_requested(false)`), and commits the bypass-exit state
    /// under a single `lifecycle_mu` hold so a concurrent network change or stop
    /// can never leave resolver readiness out of sync with `LifecycleState`.
    pub fn commit_captive_bypass_exit(
        &self,
        req: &CommitCaptiveBypassExitRequest,
    ) -> CommitCaptiveBypassExitResult {
        let outcome = {
            let mut state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
            let current_ok = !state.is_stopping_services
                && req
                    .expected_lifecycle_gen
                    .is_none_or(|g| state.lifecycle_generation == g)
                && req
                    .expected_stop_gen
                    .is_none_or(|g| state.stop_generation == g)
                && req
                    .expected_forwarding_gen
                    .is_none_or(|g| state.forwarding_transition_generation == g)
                && req
                    .expected_outcome_gen
                    .is_none_or(|g| state.captive_outcome_generation == g)
                && req
                    .expected_forwarding_mode
                    .is_none_or(|m| state.is_in_forwarding_mode == m)
                && (!req.require_resolver_running || self.resolver.is_running())
                && (!req.require_bypass_enabled || state.captive_portal_bypass_enabled);

            if !current_ok {
                CommitCaptiveBypassExitResult::Stale
            } else if !self.resolver.set_proxy_bypass_requested(false) {
                CommitCaptiveBypassExitResult::ReadinessRejected
            } else {
                let was_bypassing = state.captive_portal_bypass_enabled;
                state.captive_portal_bypass_enabled = false;
                if let Some(mode) = req.new_forwarding_mode {
                    state.is_in_forwarding_mode = mode;
                }
                if req.clear_approval {
                    state.captive_full_bypass_approval = None;
                }
                if req.bump_forwarding_gen {
                    state.forwarding_transition_generation =
                        state.forwarding_transition_generation.wrapping_add(1);
                }
                CommitCaptiveBypassExitResult::Committed {
                    was_bypassing,
                    lifecycle_generation: state.lifecycle_generation,
                    forwarding_transition_generation: state.forwarding_transition_generation,
                }
            }
        };
        if matches!(outcome, CommitCaptiveBypassExitResult::Committed { .. }) {
            self.lifecycle_cv.notify_all();
        }
        outcome
    }

    /// Clears `captive_full_bypass_approval` under `lifecycle_mu` only when it
    /// still matches `expected`, preventing a stale observer from erasing a
    /// newer user grant.
    pub fn clear_captive_approval_if_matching(
        &self,
        expected: Option<&CaptiveBypassApprovalRecord>,
    ) -> bool {
        let cleared = {
            let mut state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
            state.clear_approval_if_matching(expected)
        };
        if cleared {
            self.lifecycle_cv.notify_all();
        }
        cleared
    }

    /// Monotonically advances `forwarding_transition_generation` from the
    /// current state under `lifecycle_mu` and returns the new generation.
    pub fn bump_forwarding_transition_generation(&self) -> u64 {
        let next = {
            let mut state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
            state.forwarding_transition_generation =
                state.forwarding_transition_generation.wrapping_add(1);
            state.forwarding_transition_generation
        };
        self.lifecycle_cv.notify_all();
        next
    }

    /// Computes the action to take when license admission changes and posts
    /// `DarwinNotificationKind::LicenseStatusChanged`.
    pub fn on_license_status_change(&self, allowed: bool) -> LicenseStatusChangeAction {
        let is_restoring = self
            .lifecycle_mu
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_restoring_services;
        let resolver_running = self.resolver.is_running();
        let action =
            policies::license_status_change_action(allowed, is_restoring, resolver_running);
        self.host
            .post_darwin_notification(DarwinNotificationKind::LicenseStatusChanged);
        action
    }

    /// Creates required directories, runs `bootstrap_state` through
    /// `macdns-config`, logs the recovery decision, and bootstraps blocklist
    /// settings only when `state.json` is usable.
    pub fn bootstrap_required_files(&self) -> Option<StateBootstrapDecision> {
        if let Err(err) = self.host.ensure_directories_exist() {
            log::error!("Failed to create required directories: {err}");
        }

        let recovery = self.recover_state_file();

        match &recovery {
            Some(
                StateBootstrapDecision::UseExisting
                | StateBootstrapDecision::CreateDefaults
                | StateBootstrapDecision::QuarantineThenCreateDefaults { .. },
            ) => {
                let _ = self.blocklist.bootstrap_settings();
            }
            Some(
                StateBootstrapDecision::RefuseIncompatible { .. }
                | StateBootstrapDecision::RefuseUnreadable { .. },
            )
            | None => {}
        }

        recovery
    }

    fn recover_state_file(&self) -> Option<StateBootstrapDecision> {
        let meta = json!({
            "op": "bootstrap_state",
            "state_path": self.state_file_str,
            "timestamp": self.clock.now_cf_absolute_secs(),
        });
        let meta_text = meta.to_string();
        let raw = match self
            .host
            .config_store_override(meta_text.as_bytes(), None, None)
        {
            Some(Ok(raw)) => raw,
            Some(Err(err)) => {
                log::error!("Failed to bootstrap state.json: {err}");
                return None;
            }
            None => match config_abi::store_json(
                AbiPart::Bytes(meta_text.as_bytes()),
                AbiPart::Absent,
                AbiPart::Absent,
            ) {
                Ok(raw) => raw,
                Err(err) => {
                    log::error!("Failed to bootstrap state.json: {err}");
                    return None;
                }
            },
        };
        let envelope: Value = match serde_json::from_str(&raw) {
            Ok(v) => v,
            Err(err) => {
                log::error!("state.json bootstrap gave malformed answer: {err}");
                return None;
            }
        };
        if envelope["ok"] != json!(true) {
            let msg = envelope["error"]["message"]
                .as_str()
                .unwrap_or("unknown protocol error");
            log::error!("state.json bootstrap gave no usable answer: {msg}");
            return None;
        }
        let data = &envelope["data"];
        let decision = match data["decision"].as_str() {
            Some("use_existing") => StateBootstrapDecision::UseExisting,
            Some("create_defaults") => {
                log::info!("Created default state.json");
                StateBootstrapDecision::CreateDefaults
            }
            Some("quarantine_then_create_defaults") => {
                let quarantine_name = data["quarantine_name"]
                    .as_str()
                    .unwrap_or("state.json.quarantine-0")
                    .to_owned();
                let reason = data["reason"]
                    .as_str()
                    .unwrap_or("unusable state.json")
                    .to_owned();
                log::error!(
                    "Quarantined unusable state.json as {quarantine_name} ({reason}) and recreated defaults"
                );
                StateBootstrapDecision::QuarantineThenCreateDefaults {
                    quarantine_name,
                    reason,
                }
            }
            Some("refuse_incompatible") => {
                let version = data["version"].as_i64().unwrap_or(0);
                log::error!(
                    "Keeping state.json untouched: schema v{version} was written by a newer MacDNS (this build supports v{CURRENT_SCHEMA_VERSION})"
                );
                StateBootstrapDecision::RefuseIncompatible { version }
            }
            Some("refuse_unreadable") => {
                let reason = data["reason"]
                    .as_str()
                    .unwrap_or("unreadable state.json")
                    .to_owned();
                log::error!("Refusing to replace unreadable state.json: {reason}");
                StateBootstrapDecision::RefuseUnreadable { reason }
            }
            other => {
                log::error!("state.json bootstrap returned unexpected decision: {other:?}");
                return None;
            }
        };
        Some(decision)
    }

    /// Configures lookup history once at launch from persisted `state.json`.
    /// Invalid persisted values leave history off without blocking launch.
    pub fn configure_history_at_launch(&self) -> bool {
        let config = self.load_full_config();
        let settings = match normalization::history_settings(&config) {
            Ok(settings) => settings,
            Err(err) => {
                log::error!("Lookup history stays off: {err}");
                return false;
            }
        };
        self.resolver.configure_history(
            settings.enabled,
            settings.retention_days as u32,
            settings.popular_count as u32,
            settings.popular_days as u32,
        )
    }

    /// Replays `dnsOverrides` and `customZones` from `config` into the resolver
    /// as one atomic validated snapshot (`J19`).
    pub(crate) fn apply_overrides_and_zones(&self, config: &JsonObject) -> bool {
        match self.build_runtime_policy_snapshot_with_host(config) {
            Ok(snapshot) => self.publish_policy_snapshot(&snapshot),
            Err(err) => {
                log::error!(
                    "resolver: overrides/zones candidate not applied — previous overrides and zones retained: {}",
                    err.reason()
                );
                false
            }
        }
    }

    /// Publishes an already-built runtime policy snapshot into the resolver.
    pub(crate) fn publish_policy_snapshot(&self, snapshot: &[u8]) -> bool {
        match self.resolver.apply_policy_snapshot(snapshot) {
            Ok(()) => true,
            Err(rejection) => {
                log::error!(
                    "resolver: policy snapshot rejected — previous overrides and zones retained: {rejection}"
                );
                false
            }
        }
    }

    /// Starts the resolver, configures blocklist/policy, brings up monitors,
    /// publishes readiness (`J16`), installs proxy-control session, and enables
    /// network callbacks.
    pub fn start_services(
        &self,
        skip_license_check: bool,
        expected_lifecycle_generation: Option<u64>,
        expected_stop_generation: Option<u64>,
        keep_proxy_bypass: bool,
    ) -> bool {
        let generation_at_entry: u64;
        let mut reconcile_running_resolver = false;

        {
            let mut state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                let lifecycle_changed = expected_lifecycle_generation
                    .is_some_and(|expected| state.lifecycle_generation != expected);
                let stop_changed = expected_stop_generation
                    .is_some_and(|expected| state.stop_generation != expected);
                if lifecycle_changed || stop_changed {
                    drop(state);
                    log::info!("Service start cancelled by a concurrent lifecycle request");
                    return false;
                }

                if state.is_starting_services || state.is_stopping_services {
                    log::debug!("Waiting for in-progress service transition");
                    state = self
                        .lifecycle_cv
                        .wait(state)
                        .unwrap_or_else(|e| e.into_inner());
                    continue;
                }

                let resolver_running = self.resolver.is_running();
                if resolver_running {
                    if policies::should_reconcile_running_resolver(
                        true,
                        state.accepts_network_callbacks,
                    ) {
                        reconcile_running_resolver = true;
                    } else {
                        state.captive_protection_restore_pending = false;
                        // Published under the lock, so a stop that follows always clears it.
                        self.license_set_services_running(true);
                        return true;
                    }
                }

                state.is_starting_services = true;
                state.lifecycle_generation = state.lifecycle_generation.wrapping_add(1);
                state.accepts_network_callbacks = false;
                generation_at_entry = state.stop_generation;
                break;
            }
        }

        let _start_guard = LifecycleTransitionGuard::new(
            &self.lifecycle_mu,
            &self.lifecycle_cv,
            LifecycleFlag::Starting,
        );

        let rollback_start = || {
            self.stop_all_services(false, keep_proxy_bypass, None, true);
        };

        if !skip_license_check && !self.license_cached_service_allowed() {
            log::debug!("Cannot start: license not valid");
            rollback_start();
            return false;
        }

        let Some(startup_config) = self.load_full_config_for_mutation() else {
            log::error!("Cannot start: state.json is invalid or unreadable");
            rollback_start();
            return false;
        };

        if let Err(rejection) = validate_dns_policy(&startup_config) {
            log::error!("Cannot start: persisted DNS policy is invalid — {rejection}");
            rollback_start();
            return false;
        }

        if reconcile_running_resolver {
            if !self.resolver.disable_forwarding() {
                log::error!("Cannot reconcile running resolver after failed stop");
                rollback_start();
                return false;
            }
        } else {
            let options = policies::resolver_options_from_config(&startup_config);
            if let Err(err) = self.resolver.start(self.config.resolver_port, &options) {
                log::error!("Error starting resolver module: {err}");
                rollback_start();
                return false;
            }
        }

        let session_generation = self.resolver.current_session_generation();
        let blocklist_result = self.resolver.configure_blocklist(
            &self.state_file_str,
            Some(&self.config.blocklists_dir),
            session_generation,
        );
        if !blocklist_result.is_applied() {
            log::error!("Stopping services: the resolver rejected the blocklist configuration");
            rollback_start();
            return false;
        }

        // Boot blocklist scheduler downloads over reqwest and must wait behind
        // `NetworkReadyGate` (`J18`).
        self.schedule_gated_blocklist_scheduler(session_generation);

        if !self.apply_overrides_and_zones(&startup_config) {
            rollback_start();
            return false;
        }

        self.republish_ephemeral_routes();
        self.republish_network_profile();

        let callback_lifecycle_generation = {
            let state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
            if state.stop_generation != generation_at_entry || state.is_stopping_services {
                drop(state);
                log::info!("Stop occurred during start — aborting");
                rollback_start();
                return false;
            }
            state.lifecycle_generation
        };

        if !self
            .host
            .start_network_monitor(callback_lifecycle_generation)
        {
            log::error!("Cannot start network monitor");
            rollback_start();
            return false;
        }
        self.host.start_wake_monitor(callback_lifecycle_generation);

        let monitors_still_current = {
            let state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
            state.stop_generation == generation_at_entry
                && state.lifecycle_generation == callback_lifecycle_generation
                && !state.is_stopping_services
        };
        if !monitors_still_current {
            self.host.stop_wake_monitor();
            self.host.stop_network_monitor();
            log::info!("Stop occurred during start — aborting");
            rollback_start();
            return false;
        }

        if !self.apply_proxy_readiness_actions(&policies::proxy_readiness_start_actions(
            keep_proxy_bypass,
        )) {
            log::error!("Resolver readiness publication failed — stopping services");
            rollback_start();
            return false;
        }

        self.host.proxy_control_ensure_session();

        let committed_running = {
            let mut state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
            if state.stop_generation == generation_at_entry
                && state.lifecycle_generation == callback_lifecycle_generation
                && !state.is_stopping_services
            {
                state.accepts_network_callbacks = true;
                state.captive_protection_restore_pending = false;
                // Published under the lock, so a stop that follows always clears it.
                self.license_set_services_running(true);
                true
            } else {
                false
            }
        };
        if !committed_running {
            log::info!("Stop occurred during start — cleaning up");
            rollback_start();
            return false;
        }

        if self.host.is_network_connected() {
            self.enqueue_captive_recheck_internal(
                CaptiveRecheckTrigger::ServiceStart,
                callback_lifecycle_generation,
            );
        }

        true
    }

    fn schedule_gated_blocklist_scheduler(&self, expected_session: u64) {
        if let Some(handle) = self.async_handle() {
            let gate = self.network_ready_gate.clone();
            let resolver = Arc::clone(&self.resolver);
            handle.spawn(async move {
                gate.run(|| async move {
                    let _ = resolver.start_blocklist_scheduler(expected_session);
                })
                .await;
            });
        } else if self.network_ready_gate.is_ready() {
            let _ = self.resolver.start_blocklist_scheduler(expected_session);
        } else {
            log::warn!(
                "Cannot schedule gated blocklist scheduler for session {expected_session}: no async runtime attached while network-ready gate is closed"
            );
        }
    }

    /// Stops all MacDNS services, raising bypass and notifying the extension
    /// BEFORE tearing down the resolver (`J16`).
    ///
    /// Returns `true` only when the resolver is confirmed stopped.
    pub fn stop_all_services(
        &self,
        force: bool,
        preserve_approved_captive_bypass: bool,
        deadline: Option<Instant>,
        is_internal_start_rollback: bool,
    ) -> bool {
        let preserve_captive_state: bool;
        let stop_generation_at_entry: u64;
        let callback_lifecycle_generation: u64;

        {
            let mut state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
            self.license_set_services_running(false);
            state.stop_generation = state.stop_generation.wrapping_add(1);
            if !is_internal_start_rollback {
                state.explicit_stop_generation = state.explicit_stop_generation.wrapping_add(1);
                state.captive_protection_restore_pending = false;
            }
            state.accepts_network_callbacks = false;

            if state.is_stopping_services {
                let joined_lifecycle_generation = state.lifecycle_generation;
                drop(state);

                let resolver_stopped = self.await_in_flight_stop(deadline);

                state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
                if state.lifecycle_generation != joined_lifecycle_generation {
                    drop(state);
                    if !is_internal_start_rollback {
                        self.stop_captive_approval_expiry_timer();
                    }
                    return self.resolver.is_stopped();
                }
                if state.is_stopping_services {
                    drop(state);
                    if !is_internal_start_rollback {
                        self.stop_captive_approval_expiry_timer();
                    }
                    return self.resolver.is_stopped();
                }
                let captive_bypass_still_active =
                    state.captive_portal_bypass_enabled || state.has_approval();
                let needs_retry = !resolver_stopped
                    || (!preserve_approved_captive_bypass && captive_bypass_still_active);
                if !needs_retry {
                    drop(state);
                    if !is_internal_start_rollback {
                        self.stop_captive_approval_expiry_timer();
                    }
                    return resolver_stopped;
                }
                if deadline.is_some_and(|d| Instant::now() >= d) {
                    drop(state);
                    if !is_internal_start_rollback {
                        self.stop_captive_approval_expiry_timer();
                    }
                    return self.resolver.is_stopped();
                }
                // Retry directly under this same lock hold so no newer Enable can
                // slip in between the generation check and claiming the stop.
                self.license_set_services_running(false);
                state.stop_generation = state.stop_generation.wrapping_add(1);
                if !is_internal_start_rollback {
                    state.explicit_stop_generation = state.explicit_stop_generation.wrapping_add(1);
                    state.captive_protection_restore_pending = false;
                }
                state.accepts_network_callbacks = false;
            }

            preserve_captive_state = preserve_approved_captive_bypass
                && state.captive_portal_bypass_enabled
                && state.has_approval();
            state.is_stopping_services = true;
            if !preserve_captive_state {
                state.captive_portal_bypass_enabled = false;
                state.captive_full_bypass_approval = None;
            }
            state.is_in_forwarding_mode = false;
            state.lifecycle_generation = state.lifecycle_generation.wrapping_add(1);
            state.forwarding_transition_generation =
                state.forwarding_transition_generation.wrapping_add(1);
            state.captive_outcome_generation = state.captive_outcome_generation.wrapping_add(1);
            state.network_ready_generation = state.network_ready_generation.wrapping_add(1);
            stop_generation_at_entry = state.stop_generation;
            callback_lifecycle_generation = state.lifecycle_generation;
        }

        let _stop_guard = LifecycleTransitionGuard::new(
            &self.lifecycle_mu,
            &self.lifecycle_cv,
            LifecycleFlag::Stopping,
        );

        if !preserve_captive_state {
            self.stop_captive_approval_expiry_timer();
        }
        self.host.stop_wake_monitor();
        self.captive_detector().invalidate_for_network_transition();

        // Request bypass and wake the Extension before resolver teardown (`J16`).
        let _ = self.apply_proxy_readiness_actions(&policies::proxy_readiness_stop_actions());

        self.host.proxy_control_disconnect();

        let mut resolver_stopped = true;
        if !self.resolver.is_stopped() {
            let remaining_ms = deadline.map(remaining_milliseconds_until);
            resolver_stopped = self.resolver.stop(force, remaining_ms);
        }
        if !resolver_stopped && self.resolver.is_running() {
            // The resolver still serves queries, so periodic validation must keep running.
            let _state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
            self.license_set_services_running(true);
        }

        self.host.stop_network_monitor();

        if preserve_captive_state {
            let should_restore_monitoring = {
                let state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
                state.stop_generation == stop_generation_at_entry
                    && state.lifecycle_generation == callback_lifecycle_generation
                    && state.captive_portal_bypass_enabled
                    && state.has_approval()
            };
            if should_restore_monitoring {
                let monitoring_restored = self
                    .host
                    .start_network_monitor(callback_lifecycle_generation);
                if monitoring_restored {
                    self.host.start_wake_monitor(callback_lifecycle_generation);
                    let committed = {
                        let mut state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
                        if state.stop_generation == stop_generation_at_entry
                            && state.lifecycle_generation == callback_lifecycle_generation
                            && state.captive_portal_bypass_enabled
                            && state.has_approval()
                        {
                            state.accepts_network_callbacks = true;
                            true
                        } else {
                            false
                        }
                    };
                    if !committed {
                        self.host.stop_wake_monitor();
                        self.host.stop_network_monitor();
                    }
                } else {
                    log::error!(
                        "Approved captive bypass remains active without network monitoring"
                    );
                }
            }
        }

        resolver_stopped
    }

    fn await_in_flight_stop(&self, deadline: Option<Instant>) -> bool {
        let wait_deadline = deadline
            .unwrap_or_else(|| Instant::now() + Duration::from_secs(IN_FLIGHT_STOP_WAIT_SECS));
        let mut state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
        while state.is_stopping_services {
            let now = Instant::now();
            if now >= wait_deadline {
                log::warn!(
                    "Timed out waiting for an in-flight stop; reporting the observed resolver state"
                );
                break;
            }
            let (next_state, wait_result) = self
                .lifecycle_cv
                .wait_timeout(state, wait_deadline.saturating_duration_since(now))
                .unwrap_or_else(|e| e.into_inner());
            state = next_state;
            if wait_result.timed_out() && state.is_stopping_services {
                log::warn!(
                    "Timed out waiting for an in-flight stop; reporting the observed resolver state"
                );
                break;
            }
        }
        drop(state);
        self.resolver.is_stopped()
    }

    /// Graceful shutdown enforcing one monotonic `Instant::now() + termination_budget`
    /// across `stop_all_services`, `stop_maintenance_timer` (if `maintenance_enabled`),
    /// and `wait_until_stopped(remaining_ms)`.
    pub fn shutdown_services(&self, termination_budget: Duration) -> bool {
        let deadline = Instant::now() + termination_budget;
        self.scheduled_update_cancel.cancel();

        let stopped = self.stop_all_services(false, false, Some(deadline), false);
        if self.config.maintenance_enabled {
            self.resolver.stop_maintenance_timer();
        }

        let confirmed_stopped = if stopped && self.resolver.is_stopped() {
            true
        } else {
            let remaining_ms = remaining_milliseconds_until(deadline);
            if remaining_ms > 0 {
                self.resolver.wait_until_stopped(remaining_ms)
            } else {
                self.resolver.is_stopped()
            }
        };

        confirmed_stopped && self.resolver.is_stopped()
    }

    /// Runs [`Self::shutdown_services`] on a dedicated thread bounded by
    /// `termination_budget` so a wedged teardown still returns `false` at the deadline.
    pub fn shutdown_services_bounded(engine: Arc<Self>, termination_budget: Duration) -> bool {
        let deadline = Instant::now() + termination_budget;
        let done = Arc::new((Mutex::new(None::<bool>), Condvar::new()));
        let done_worker = Arc::clone(&done);
        let engine_worker = Arc::clone(&engine);

        std::thread::Builder::new()
            .name("macdns-agent-shutdown".to_owned())
            .spawn(move || {
                let result = engine_worker.shutdown_services(termination_budget);
                let (mu, cv) = &*done_worker;
                *mu.lock().unwrap_or_else(|e| e.into_inner()) = Some(result);
                cv.notify_all();
            })
            .ok();

        let (mu, cv) = &*done;
        let mut guard = mu.lock().unwrap_or_else(|e| e.into_inner());
        while guard.is_none() {
            let now = Instant::now();
            if now >= deadline {
                log::warn!(
                    "Shutdown exceeded termination budget ({:.3}s)",
                    termination_budget.as_secs_f64()
                );
                return false;
            }
            let (next, wait_result) = cv
                .wait_timeout(guard, deadline.saturating_duration_since(now))
                .unwrap_or_else(|e| e.into_inner());
            guard = next;
            if wait_result.timed_out() && guard.is_none() {
                log::warn!(
                    "Shutdown exceeded termination budget ({:.3}s)",
                    termination_budget.as_secs_f64()
                );
                return false;
            }
        }
        guard.unwrap_or(false) && engine.resolver.is_stopped()
    }

    /// Interprets ordered [`ProxyReadinessAction`] steps against the resolver
    /// and Darwin notification host (`J16`).
    pub fn apply_proxy_readiness_actions(&self, actions: &[ProxyReadinessAction]) -> bool {
        let mut succeeded = true;
        for &action in actions {
            match action {
                ProxyReadinessAction::SetBypassRequested(requested) => {
                    if !self.resolver.set_proxy_bypass_requested(requested) {
                        succeeded = false;
                        log::error!("Resolver rejected proxy bypass readiness={requested}");
                    }
                }
                ProxyReadinessAction::NotifyProxyEnable => {
                    self.host
                        .post_darwin_notification(DarwinNotificationKind::ProxyEnable);
                }
                ProxyReadinessAction::NotifyProxyDisable => {
                    self.host
                        .post_darwin_notification(DarwinNotificationKind::ProxyDisable);
                }
                ProxyReadinessAction::WakeBypassProbe => {
                    if self.resolver.is_running() {
                        if actions.contains(&ProxyReadinessAction::SetBypassRequested(true)) {
                            self.host
                                .post_darwin_notification(DarwinNotificationKind::BypassEnable);
                        } else {
                            self.host
                                .post_darwin_notification(DarwinNotificationKind::BypassDisable);
                        }
                    } else {
                        self.host
                            .post_darwin_notification(DarwinNotificationKind::BypassEnable);
                    }
                }
            }
        }
        succeeded
    }

    /// Requests fail-closed bypass without waiting for teardown.
    pub(crate) fn request_fail_closed_bypass(&self) {
        if !self.apply_proxy_readiness_actions(&policies::proxy_readiness_captive_bypass_actions())
        {
            log::error!("Resolver rejected the fail-closed bypass request");
        }
    }

    /// Phase 1 of `restoreServicesIfEnabled`: claims `is_restoring_services`,
    /// checks `isEnabled` in `state.json`, and returns a [`RestoreSession`]
    /// while releasing every lock so license validation can run without holding
    /// `lifecycle_mu`.
    ///
    /// Callers MUST pair every `Some(session)` with
    /// [`Self::finish_restore_after_license_check`].
    pub fn begin_restore_if_enabled(&self) -> Option<RestoreSession> {
        let (captured_lifecycle, captured_stop) = {
            let mut state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
            if state.is_restoring_services {
                return None;
            }
            state.is_restoring_services = true;
            (state.lifecycle_generation, state.stop_generation)
        };

        let mut guard = LifecycleTransitionGuard::new(
            &self.lifecycle_mu,
            &self.lifecycle_cv,
            LifecycleFlag::Restoring,
        );

        if !self.is_enabled_in_config() {
            return None;
        }

        log::info!("Restoring MacDNS services (isEnabled=true)...");
        // Transfer ownership of `is_restoring_services` to the matching
        // `finish_restore_after_license_check` call.
        guard.disarm();
        Some(RestoreSession {
            captured_lifecycle_generation: captured_lifecycle,
            captured_stop_generation: captured_stop,
        })
    }

    /// Phase 2 of `restoreServicesIfEnabled`: clears `is_restoring_services` via
    /// [`LifecycleTransitionGuard`] on every path, stops services if the license
    /// was denied, or verifies [`policies::can_restore_after_license_check`] and
    /// calls [`Self::start_services`].
    pub fn finish_restore_after_license_check(
        &self,
        session: RestoreSession,
        license_allowed: bool,
    ) -> bool {
        let _restore_guard = LifecycleTransitionGuard::new(
            &self.lifecycle_mu,
            &self.lifecycle_cv,
            LifecycleFlag::Restoring,
        );

        if !license_allowed {
            log::debug!("Cannot restore: license not valid");
            self.stop_all_services(false, false, None, false);
            return false;
        }

        let still_enabled = self.is_enabled_in_config();
        let (current_lifecycle, current_stop, transition_in_progress) = {
            let state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
            (
                state.lifecycle_generation,
                state.stop_generation,
                state.is_starting_services || state.is_stopping_services,
            )
        };

        if !policies::can_restore_after_license_check(
            still_enabled,
            current_lifecycle,
            current_stop,
            session.captured_lifecycle_generation,
            session.captured_stop_generation,
            transition_in_progress,
        ) {
            log::info!("Service restore cancelled by a concurrent lifecycle request");
            return false;
        }

        self.start_services(true, Some(current_lifecycle), Some(current_stop), false)
    }

    /// Aborts a pending two-phase restore (for example if the async caller is
    /// cancelled while awaiting license validation), clearing
    /// `is_restoring_services` via a guarded [`LifecycleTransitionGuard`].
    pub fn abort_restore(&self) {
        let _restore_guard = LifecycleTransitionGuard::new(
            &self.lifecycle_mu,
            &self.lifecycle_cv,
            LifecycleFlag::Restoring,
        );
    }

    /// Full async `restoreServicesIfEnabled` helper that guarantees
    /// `is_restoring_services` is cleared even if the future is cancelled while
    /// awaiting `ensure_valid_license`.
    pub async fn restore_services_if_enabled<F, Fut>(&self, ensure_valid_license: F) -> bool
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = bool>,
    {
        let Some(session) = self.begin_restore_if_enabled() else {
            return false;
        };
        let mut cancel_guard = LifecycleTransitionGuard::new(
            &self.lifecycle_mu,
            &self.lifecycle_cv,
            LifecycleFlag::Restoring,
        );
        let allowed = ensure_valid_license().await;
        // Hand the flag back to `finish_restore_after_license_check` so it
        // clears `is_restoring_services` only after `start_services` / `stop_all_services`.
        cancel_guard.disarm();
        self.finish_restore_after_license_check(session, allowed)
    }

    fn is_enabled_in_config(&self) -> bool {
        match self.load_full_config().get("isEnabled") {
            Some(RawJsonValue::Bool(b)) => *b,
            Some(RawJsonValue::Number(n)) => matches!(n.to_exact_i64(), Some(1)),
            _ => false,
        }
    }

    /// Loads normalized `state.json` under `state.json.lock`, falling back to
    /// defaults on missing, incompatible, invalid, or I/O failure without
    /// modifying the file.
    pub(crate) fn load_full_config(&self) -> JsonObject {
        let _lock = match file_lock::acquire(&self.config.state_file) {
            Ok(guard) => guard,
            Err(err) => {
                log::error!(
                    "Failed to load state.json at {}: {err}",
                    self.state_file_str
                );
                return normalization::defaults();
            }
        };
        match state_file::read(&self.config.state_file) {
            StateRead::Missing => {
                log::warn!(
                    "state.json missing at {}, using defaults",
                    self.state_file_str
                );
                normalization::defaults()
            }
            StateRead::Valid(state) => match store_revision::schema_compatibility(&state) {
                SchemaCompatibility::Incompatible { version } => {
                    log::error!(
                        "state.json at {} uses schema v{version}, newer than the supported v{CURRENT_SCHEMA_VERSION}: using defaults without touching the file",
                        self.state_file_str
                    );
                    normalization::defaults()
                }
                SchemaCompatibility::Malformed => {
                    log::error!(
                        "Invalid state.json at {}: unreadable schemaVersion",
                        self.state_file_str
                    );
                    normalization::defaults()
                }
                SchemaCompatibility::Current => {
                    if normalization::blocklist_holds_number_beyond_f64(&state) {
                        log::error!(
                            "Invalid state.json at {}: blocklist holds a number beyond f64",
                            self.state_file_str
                        );
                        normalization::defaults()
                    } else {
                        match normalization::normalize_full_config(&state, None) {
                            Ok(normalized) => normalized,
                            Err(rejection) => {
                                log::error!(
                                    "Invalid state.json at {}: {}",
                                    self.state_file_str,
                                    rejection.0
                                );
                                normalization::defaults()
                            }
                        }
                    }
                }
            },
            StateRead::Invalid(reason) => {
                log::error!("Invalid state.json at {}: {reason}", self.state_file_str);
                normalization::defaults()
            }
            StateRead::TooLarge(bytes) => {
                log::error!(
                    "Failed to load state.json at {}: file is {bytes} bytes",
                    self.state_file_str
                );
                normalization::defaults()
            }
            StateRead::Io(reason) => {
                log::error!(
                    "Failed to load state.json at {}: {reason}",
                    self.state_file_str
                );
                normalization::defaults()
            }
        }
    }

    /// Loads normalized `state.json` for mutation or service startup. Returns
    /// `None` for incompatible schemas, invalid JSON, malformed policy, or I/O errors.
    pub(crate) fn load_full_config_for_mutation(&self) -> Option<JsonObject> {
        let _lock = file_lock::acquire(&self.config.state_file).ok()?;
        match state_file::read(&self.config.state_file) {
            StateRead::Missing => Some(normalization::defaults()),
            StateRead::Valid(state) => match store_revision::schema_compatibility(&state) {
                SchemaCompatibility::Incompatible { version } => {
                    log::error!(
                        "Refusing to modify state.json: schema v{version} was written by a newer MacDNS (this build supports v{CURRENT_SCHEMA_VERSION})"
                    );
                    None
                }
                SchemaCompatibility::Malformed => None,
                SchemaCompatibility::Current => {
                    if normalization::blocklist_holds_number_beyond_f64(&state) {
                        log::error!(
                            "Invalid state.json at {}: blocklist holds a number beyond f64",
                            self.state_file_str
                        );
                        None
                    } else {
                        normalization::normalize_full_config(&state, None).ok()
                    }
                }
            },
            StateRead::Invalid(_) | StateRead::TooLarge(_) | StateRead::Io(_) => None,
        }
    }
}
