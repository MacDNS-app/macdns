// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Pure-Rust captive portal, forwarding, and network compatibility orchestration
//! for [`AgentEngine`].
//!
//! Replaces Swift's `captivePortalQueue`, wall-clock `DispatchSourceTimer`, and
//! captive/forwarding transition handlers with a single dedicated FIFO worker
//! thread and wall-clock deadline evaluation against [`AgentClock`].

use crate::config_tx::validate_dns_policy;
use crate::engine::AgentEngine;
use crate::lifecycle::{
    CaptiveBypassApprovalRecord, CommitCaptiveBypassExitRequest, CommitCaptiveBypassExitResult,
    LifecycleState,
};
use crate::policies;
use crate::traits::{AgentClock, DarwinNotificationKind};
use macdns_captive::connectivity::{
    CaptiveConnectivityOutcome, CaptivePortalStatus, DirectDoHProbeEvidence,
    NetworkDnsProbeEvidence,
};
use macdns_captive::decision::{
    CaptiveApprovalActivationPolicy, CaptiveFullBypassContinuation, CaptivePortalDecisionPolicy,
    CaptivePortalFullBypassApproval,
};
use macdns_captive::detector::{CaptiveRecheckTrigger, CaptiveTransitionDiagnostics};
use macdns_captive::forwarding::{
    CompatibilityTransitionAction, CompatibilityTransitionPolicy, DirectDoHRecoveryAction,
    DirectDoHRecoveryCompletionResult, DirectDoHRecoveryNextStep, DirectDoHRecoveryPhase,
    DirectDoHRecoveryStep, EnterFailSafeStep, FailSafeBypassStep, FinishCaptiveResolutionAction,
    ForwardingFailSafeAction, ForwardingFailSafeAuthorizationPolicy,
    ForwardingFailSafeCommitResult, ForwardingReadinessCommitResult, ForwardingTransitionIntent,
    ForwardingTransitionOrchestrator, ForwardingTransitionPolicy, ForwardingTransitionSnapshot,
};
use macdns_config::file_lock;
use macdns_config::json_codec::RawJsonValue;
use macdns_config::normalization;
use macdns_config::state_file::{self, StateRead};
use macdns_config::store_revision::{self, SchemaCompatibility};
use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::thread::JoinHandle;
use std::time::Duration;

/// Lower bound for a re-armed deadline, preventing a window that rounds to zero
/// from spinning reconciliation against itself.
pub const CAPTIVE_APPROVAL_RECHECK_FLOOR_SECS: f64 = 1.0;

/// Default delay before retrying a protection restoration that did not take.
pub const DEFAULT_CAPTIVE_PROTECTION_RESTORE_RETRY_SECS: u64 = 30;

/// Default retry budget for preparing the resolver behind an approved bypass.
pub const DEFAULT_MAX_CAPTIVE_RESOLVER_PREPARATION_FAILURES: i32 = 5;

/// Cap on each condvar wait slice while a wall-clock deadline is armed, so clock
/// jumps or macOS sleep without a wake notification still observe expiry promptly.
const WORKER_TIMER_WAIT_SLICE_SECS: f64 = 1.0;

#[derive(Debug)]
enum CaptiveOrchTask {
    NetworkStatusTransition {
        intent: ForwardingTransitionIntent,
    },
    NetworkConfigChanged {
        intent: ForwardingTransitionIntent,
        is_connected: bool,
        callback_lifecycle_generation: u64,
    },
    OutcomeConfirmed {
        new_outcome: CaptiveConnectivityOutcome,
        intent: ForwardingTransitionIntent,
        captured_outcome_gen: u64,
        captured_network_ready_gen: u64,
    },
    Recheck {
        trigger: CaptiveRecheckTrigger,
        callback_lifecycle_generation: u64,
    },
    RepublishNetworkProfileOnWake {
        callback_lifecycle_generation: u64,
    },
    PrepareResolver {
        probe_generation: u64,
        callback_lifecycle_generation: u64,
    },
    ApplyGrantedApproval {
        intent: ForwardingTransitionIntent,
    },
    ReconcileApproval,
}

#[derive(Default)]
struct CaptiveOrchQueueState {
    tasks: VecDeque<CaptiveOrchTask>,
    timer_deadline_unix_secs: Option<f64>,
    in_flight: bool,
    worker_started: bool,
    shutdown: bool,
}

struct CaptiveOrchQueue {
    state: Mutex<CaptiveOrchQueueState>,
    cv: Condvar,
    idle_cv: Condvar,
}

impl Default for CaptiveOrchQueue {
    fn default() -> Self {
        Self {
            state: Mutex::new(CaptiveOrchQueueState::default()),
            cv: Condvar::new(),
            idle_cv: Condvar::new(),
        }
    }
}

#[derive(Debug, Default)]
struct CaptivePrepState {
    is_preparing_captive_resolver: bool,
    captive_resolver_preparation_generation: Option<u64>,
    captive_resolver_preparation_failures: i32,
}

/// Owned by [`AgentEngine`] to manage the dedicated FIFO captive transition
/// worker, wall-clock approval/retry deadline, and single-flight resolver prep.
pub(crate) struct CaptiveOrchState {
    queue: Arc<CaptiveOrchQueue>,
    worker_handle: Mutex<Option<JoinHandle<()>>>,
    prep_mu: Mutex<CaptivePrepState>,
}

impl Default for CaptiveOrchState {
    fn default() -> Self {
        Self {
            queue: Arc::new(CaptiveOrchQueue::default()),
            worker_handle: Mutex::new(None),
            prep_mu: Mutex::new(CaptivePrepState::default()),
        }
    }
}

impl CaptiveOrchState {
    pub(crate) fn shutdown_worker(&self) {
        {
            let mut state = self.queue.state.lock().unwrap_or_else(|e| e.into_inner());
            state.shutdown = true;
            state.timer_deadline_unix_secs = None;
            state.tasks.clear();
        }
        self.queue.cv.notify_all();
        self.queue.idle_cv.notify_all();

        let handle = self
            .worker_handle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(handle) = handle {
            if handle.thread().id() != std::thread::current().id() {
                let _ = handle.join();
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PersistedProtectionPreference {
    Enabled,
    Disabled,
    Unreadable,
}

struct PrepGuard<'a>(&'a Mutex<CaptivePrepState>);

impl Drop for PrepGuard<'_> {
    fn drop(&mut self) {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_preparing_captive_resolver = false;
    }
}

/// Formats the persistent `.notice` message emitted when the captive detector
/// confirms a connectivity transition. Matches `NetworkTransitionLogPersistenceTests`.
pub fn format_detector_transition_notice(
    old_outcome: Option<CaptiveConnectivityOutcome>,
    new_outcome: CaptiveConnectivityOutcome,
    probe_generation: u64,
    diagnostics: &CaptiveTransitionDiagnostics,
) -> String {
    let http = diagnostics.http.as_str();
    let direct_doh = match diagnostics.direct_doh {
        DirectDoHProbeEvidence::NotRun => "notRun",
        DirectDoHProbeEvidence::Success => "success",
        DirectDoHProbeEvidence::Failure => "failure",
    };
    let network_dns = match diagnostics.network_dns {
        NetworkDnsProbeEvidence::NotRun => "notRun",
        NetworkDnsProbeEvidence::Answered => "answered",
        NetworkDnsProbeEvidence::Unanswered => "unanswered",
    };
    let old = old_outcome
        .map(|o| o.to_string())
        .unwrap_or_else(|| "unknown".to_owned());
    let status = match new_outcome.status() {
        CaptivePortalStatus::Unknown => "unknown",
        CaptivePortalStatus::Normal => "normal",
        CaptivePortalStatus::Captive => "captive",
        CaptivePortalStatus::DnsIntercepted => "dnsIntercepted",
    };
    let trigger = diagnostics.trigger.as_str();
    format!(
        "Captive connectivity transition http={http} direct-doh={direct_doh} network-dns={network_dns} warming={} old={old} new={new_outcome} status={status} trigger={trigger} generation={probe_generation}",
        diagnostics.warming_up
    )
}

/// Formats the persistent `.notice` message emitted when the captive detector
/// enters intensive captive polling. Matches `NetworkTransitionLogPersistenceTests`.
pub fn format_detector_polling_notice(interval_secs: u16) -> String {
    format!("Captive portal detected, polling every {interval_secs}s")
}

fn worker_loop(
    queue: Arc<CaptiveOrchQueue>,
    engine_weak: Weak<AgentEngine>,
    clock: Arc<dyn AgentClock>,
) {
    loop {
        enum Work {
            Task(CaptiveOrchTask),
            TimerFired,
            Exit,
        }

        let work = {
            let mut state = queue.state.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                if state.shutdown {
                    break Work::Exit;
                }
                if let Some(task) = state.tasks.pop_front() {
                    state.in_flight = true;
                    break Work::Task(task);
                }
                if let Some(deadline) = state.timer_deadline_unix_secs {
                    let now = clock.now_unix_secs();
                    if now >= deadline {
                        state.timer_deadline_unix_secs = None;
                        state.in_flight = true;
                        break Work::TimerFired;
                    }
                    state.in_flight = false;
                    queue.idle_cv.notify_all();
                    let remaining = (deadline - now).max(0.0);
                    let wait_dur =
                        Duration::from_secs_f64(remaining.min(WORKER_TIMER_WAIT_SLICE_SECS));
                    let (next_state, _) = queue
                        .cv
                        .wait_timeout(state, wait_dur)
                        .unwrap_or_else(|e| e.into_inner());
                    state = next_state;
                } else {
                    state.in_flight = false;
                    queue.idle_cv.notify_all();
                    state = queue.cv.wait(state).unwrap_or_else(|e| e.into_inner());
                }
            }
        };

        match work {
            Work::Exit => return,
            Work::Task(task) => {
                let Some(engine) = engine_weak.upgrade() else {
                    let mut state = queue.state.lock().unwrap_or_else(|e| e.into_inner());
                    state.in_flight = false;
                    queue.idle_cv.notify_all();
                    return;
                };
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    engine.execute_captive_task(task);
                }));
                if outcome.is_err() {
                    log::error!(
                        "Captive orchestration worker caught a panic while executing a task"
                    );
                }
                drop(engine);
                let mut state = queue.state.lock().unwrap_or_else(|e| e.into_inner());
                state.in_flight = false;
                if state.tasks.is_empty() {
                    queue.idle_cv.notify_all();
                }
            }
            Work::TimerFired => {
                let Some(engine) = engine_weak.upgrade() else {
                    let mut state = queue.state.lock().unwrap_or_else(|e| e.into_inner());
                    state.in_flight = false;
                    queue.idle_cv.notify_all();
                    return;
                };
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    engine.reconcile_captive_full_bypass_authorization();
                }));
                if outcome.is_err() {
                    log::error!(
                        "Captive orchestration worker caught a panic during approval reconciliation"
                    );
                }
                drop(engine);
                let mut state = queue.state.lock().unwrap_or_else(|e| e.into_inner());
                state.in_flight = false;
                if state.tasks.is_empty() {
                    queue.idle_cv.notify_all();
                }
            }
        }
    }
}

impl AgentEngine {
    /// Starts the dedicated FIFO captive orchestration worker thread if it has
    /// not been started yet. Idempotent and safe to call from multiple threads.
    pub fn start_captive_worker(self: &Arc<Self>) {
        self.ensure_captive_worker();
    }

    pub(crate) fn ensure_captive_worker(self: &Arc<Self>) {
        let should_spawn = {
            let mut state = self
                .captive_orch
                .queue
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if state.worker_started || state.shutdown {
                false
            } else {
                state.worker_started = true;
                true
            }
        };
        if !should_spawn {
            return;
        }

        let queue = Arc::clone(&self.captive_orch.queue);
        let engine_weak = Arc::downgrade(self);
        let clock = Arc::clone(&self.clock);
        match std::thread::Builder::new()
            .name("macdns-captive-orch".to_owned())
            .spawn(move || worker_loop(queue, engine_weak, clock))
        {
            Ok(handle) => {
                let mut slot = self
                    .captive_orch
                    .worker_handle
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                *slot = Some(handle);
            }
            Err(err) => {
                log::error!("Failed to spawn macdns-captive-orch thread: {err}");
                let mut state = self
                    .captive_orch
                    .queue
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                state.worker_started = false;
            }
        }
    }

    /// Blocks until every queued FIFO transition task and any already-elapsed
    /// wall-clock approval/retry deadline have finished executing.
    pub fn drain_captive_queue(self: &Arc<Self>) {
        self.ensure_captive_worker();
        let mut state = self
            .captive_orch
            .queue
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        self.captive_orch.queue.cv.notify_all();
        while !state.shutdown
            && (!state.tasks.is_empty()
                || state.in_flight
                || state
                    .timer_deadline_unix_secs
                    .is_some_and(|deadline| self.clock.now_unix_secs() >= deadline))
        {
            state = self
                .captive_orch
                .queue
                .idle_cv
                .wait(state)
                .unwrap_or_else(|e| e.into_inner());
        }
    }

    /// Wakes the captive orchestration worker so it re-evaluates its wall-clock
    /// deadline immediately (useful in deterministic tests with a fake clock).
    pub fn notify_captive_worker(&self) {
        self.captive_orch.queue.cv.notify_all();
    }

    /// Returns whether single-flight captive resolver preparation is currently active.
    pub fn is_preparing_captive_resolver(&self) -> bool {
        self.captive_orch
            .prep_mu
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_preparing_captive_resolver
    }

    /// Returns the currently armed wall-clock approval/retry timer deadline
    /// (Unix epoch seconds), if any.
    pub fn captive_approval_timer_deadline_unix_secs(&self) -> Option<f64> {
        self.captive_orch
            .queue
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .timer_deadline_unix_secs
    }

    fn push_captive_task(&self, task: CaptiveOrchTask) {
        {
            let mut state = self
                .captive_orch
                .queue
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if state.shutdown {
                return;
            }
            state.tasks.push_back(task);
        }
        self.captive_orch.queue.cv.notify_all();
    }

    pub(crate) fn enqueue_captive_recheck_internal(
        &self,
        trigger: CaptiveRecheckTrigger,
        callback_lifecycle_generation: u64,
    ) {
        self.push_captive_task(CaptiveOrchTask::Recheck {
            trigger,
            callback_lifecycle_generation,
        });
    }

    /// Enqueues a connectivity recheck on the serialized captive worker.
    pub fn enqueue_captive_recheck(
        self: &Arc<Self>,
        trigger: CaptiveRecheckTrigger,
        callback_lifecycle_generation: u64,
    ) {
        self.ensure_captive_worker();
        self.enqueue_captive_recheck_internal(trigger, callback_lifecycle_generation);
    }

    /// Arms the wall-clock approval expiry / restoration retry deadline.
    pub fn start_captive_approval_expiry_timer(&self, delay_secs: f64) {
        let deadline = self.clock.now_unix_secs() + delay_secs.max(0.0);
        {
            let mut state = self
                .captive_orch
                .queue
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if state.shutdown {
                return;
            }
            state.timer_deadline_unix_secs = Some(deadline);
        }
        self.captive_orch.queue.cv.notify_all();
    }

    /// Disarms the wall-clock approval expiry / restoration retry deadline.
    pub fn stop_captive_approval_expiry_timer(&self) {
        {
            let mut state = self
                .captive_orch
                .queue
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            state.timer_deadline_unix_secs = None;
        }
        self.captive_orch.queue.cv.notify_all();
    }

    /// Replaces the resolver's ephemeral split-DNS routes from the host's
    /// attached network search domains.
    pub fn republish_ephemeral_routes(&self) {
        let routes = self.host.current_ephemeral_routes();
        if !self.resolver.apply_ephemeral_routes(&routes) {
            return;
        }
        if !routes.is_empty() {
            let domains: Vec<&str> = routes.iter().map(|r| r.domain.as_str()).collect();
            log::info!(
                "Submitted discovered search-domain route candidates to resolver: {domains:?}"
            );
        }
    }

    /// Publishes the attached network's profile snapshot to the resolver so it
    /// re-derives DNS64 and network-scoped state.
    pub fn republish_network_profile(&self) {
        let profile = self.host.current_network_profile();
        let _ = self.resolver.apply_network_snapshot(&profile);
    }

    // ---- Public Network / Wake / Detector / XPC Entrypoints -----------------

    /// Handles a host network connectivity transition.
    pub fn network_status_changed(
        self: &Arc<Self>,
        is_connected: bool,
        callback_lifecycle_generation: u64,
    ) {
        self.host
            .emit_notice(&format!("Network status changed: connected={is_connected}"));

        let entry_snap = self.snapshot_lifecycle_state();
        let callback_current = entry_snap.accepts_network_callbacks
            && !entry_snap.is_stopping_services
            && entry_snap.lifecycle_generation == callback_lifecycle_generation;
        if !callback_current {
            return;
        }

        // Invalidate synchronously before claiming the transition generation so
        // an old-network probe cannot slip in and cancel the queued update.
        self.captive_detector().invalidate_for_network_transition();

        self.increment_network_ready_generation();
        let Some(intent) = self.capture_forwarding_intent(callback_lifecycle_generation) else {
            return;
        };
        self.reset_captive_resolver_preparation_state();

        self.ensure_captive_worker();
        self.push_captive_task(CaptiveOrchTask::NetworkStatusTransition { intent });
        self.push_captive_task(CaptiveOrchTask::ReconcileApproval);
    }

    /// Handles a debounced host network configuration change (roam, VPN, DNS change).
    pub fn network_config_changed(
        self: &Arc<Self>,
        is_connected: bool,
        callback_lifecycle_generation: u64,
    ) {
        let entry_snap = self.snapshot_lifecycle_state();
        let callback_current = entry_snap.accepts_network_callbacks
            && !entry_snap.is_stopping_services
            && entry_snap.lifecycle_generation == callback_lifecycle_generation;
        if !callback_current {
            return;
        }

        self.captive_detector().invalidate_for_network_transition();

        self.increment_network_ready_generation();
        let Some(intent) = self.capture_forwarding_intent(callback_lifecycle_generation) else {
            return;
        };
        self.reset_captive_resolver_preparation_state();

        self.ensure_captive_worker();
        self.push_captive_task(CaptiveOrchTask::NetworkConfigChanged {
            intent,
            is_connected,
            callback_lifecycle_generation,
        });
        self.push_captive_task(CaptiveOrchTask::ReconcileApproval);
    }

    /// Handles macOS system wake: supersedes pre-sleep detector probes, advances
    /// outcome/network-ready generations, reconciles license and bypass approval,
    /// republishes the network profile, and requests a wake recheck without
    /// flushing the cache or calling `on_network_change`.
    pub fn system_did_wake(self: &Arc<Self>, callback_lifecycle_generation: u64) {
        let entry_snap = self.snapshot_lifecycle_state();
        let callback_current = entry_snap.accepts_network_callbacks
            && !entry_snap.is_stopping_services
            && entry_snap.lifecycle_generation == callback_lifecycle_generation;
        if !callback_current {
            return;
        }

        self.captive_detector().supersede_pending_callbacks();

        let updated = {
            let mut state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
            if state.accepts_network_callbacks
                && !state.is_stopping_services
                && state.lifecycle_generation == callback_lifecycle_generation
            {
                state.captive_outcome_generation = state.captive_outcome_generation.wrapping_add(1);
                state.network_ready_generation = state.network_ready_generation.wrapping_add(1);
                true
            } else {
                false
            }
        };
        if !updated {
            return;
        }
        self.lifecycle_cv.notify_all();

        self.license_reconcile_after_wake();
        self.ensure_captive_worker();
        self.push_captive_task(CaptiveOrchTask::ReconcileApproval);
        self.push_captive_task(CaptiveOrchTask::RepublishNetworkProfileOnWake {
            callback_lifecycle_generation,
        });
        self.enqueue_captive_recheck_internal(
            CaptiveRecheckTrigger::Wake,
            callback_lifecycle_generation,
        );
    }

    /// Handles a confirmed connectivity outcome from the captive detector.
    pub fn on_captive_outcome_confirmed(
        self: &Arc<Self>,
        _old_outcome: Option<CaptiveConnectivityOutcome>,
        new_outcome: CaptiveConnectivityOutcome,
        callback_lifecycle_generation: u64,
    ) {
        let Some((intent, captured_outcome_gen, captured_network_ready_gen)) =
            self.capture_forwarding_intent_with_generations(callback_lifecycle_generation)
        else {
            return;
        };

        self.ensure_captive_worker();
        self.push_captive_task(CaptiveOrchTask::OutcomeConfirmed {
            new_outcome,
            intent,
            captured_outcome_gen,
            captured_network_ready_gen,
        });
    }

    /// Handles a detector request to restart the local resolver behind an active
    /// approved captive bypass so direct DoH health can be probed.
    pub fn on_captive_resolver_prep_requested(
        self: &Arc<Self>,
        probe_generation: u64,
        callback_lifecycle_generation: u64,
    ) {
        self.ensure_captive_worker();
        self.push_captive_task(CaptiveOrchTask::PrepareResolver {
            probe_generation,
            callback_lifecycle_generation,
        });
    }

    /// Grants a fixed-window (900 s) user approval for full captive-portal bypass
    /// bound to the currently attached network identity.
    pub fn approve_captive_bypass(self: &Arc<Self>) -> bool {
        let Some(identity) = self.host.current_network_identity() else {
            log::warn!(
                "Refusing captive-portal bypass approval: current network cannot be identified"
            );
            return false;
        };

        let now = self.clock.now_unix_secs();
        let approval = CaptivePortalFullBypassApproval::grant(identity, now);
        let record = CaptiveBypassApprovalRecord::from_grant(&approval, now);
        {
            let mut state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
            state.captive_full_bypass_approval = Some(record);
            state.captive_protection_restore_pending = false;
            if state.captive_portal_bypass_enabled {
                // Supersede any in-flight revocation of an expired approval so
                // the replacement grant owns the active bypass.
                state.forwarding_transition_generation =
                    state.forwarding_transition_generation.wrapping_add(1);
            }
        }
        self.lifecycle_cv.notify_all();

        let duration = (approval.expires_at_epoch_secs - now).max(0.0);
        self.ensure_captive_worker();
        self.start_captive_approval_expiry_timer(duration);
        self.host.emit_notice(&format!(
            "Captive-portal full bypass approved by the user for {duration}s on this network"
        ));

        self.apply_granted_captive_full_bypass_approval();
        true
    }

    /// Returns the wire `"<status>|<mode>"` string for `getCaptivePortalStatus`.
    pub fn get_captive_status(&self) -> String {
        let status = self.captive_detector().get_current_status();
        let snap = self.snapshot_lifecycle_state();
        policies::captive_status_wire_string(
            status,
            snap.captive_portal_bypass_enabled,
            snap.is_in_forwarding_mode,
        )
    }

    /// Reconciles `is_in_forwarding_mode` with a resolver FFI mutation that
    /// already ran before its transition became stale, as long as no stop ran
    /// after `expected_stop_generation`.
    pub fn reconcile_effective_forwarding_mode(
        &self,
        expected_stop_generation: u64,
        forwarding_enabled: bool,
    ) {
        let updated = {
            let mut state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
            let ok = !state.is_stopping_services
                && state.stop_generation == expected_stop_generation
                && (!forwarding_enabled || self.resolver.is_running());
            if ok {
                state.is_in_forwarding_mode = forwarding_enabled;
                true
            } else {
                false
            }
        };
        if updated {
            self.lifecycle_cv.notify_all();
        }
    }

    // ---- FIFO Worker Execution ----------------------------------------------

    fn execute_captive_task(&self, task: CaptiveOrchTask) {
        match task {
            CaptiveOrchTask::NetworkStatusTransition { intent } => {
                self.run_network_status_transition(intent);
            }
            CaptiveOrchTask::NetworkConfigChanged {
                intent,
                is_connected,
                callback_lifecycle_generation,
            } => {
                self.run_network_config_changed(
                    intent,
                    is_connected,
                    callback_lifecycle_generation,
                );
            }
            CaptiveOrchTask::OutcomeConfirmed {
                new_outcome,
                intent,
                captured_outcome_gen,
                captured_network_ready_gen,
            } => {
                self.run_outcome_confirmed(
                    new_outcome,
                    intent,
                    captured_outcome_gen,
                    captured_network_ready_gen,
                );
            }
            CaptiveOrchTask::Recheck {
                trigger,
                callback_lifecycle_generation,
            } => {
                let snap = self.snapshot_lifecycle_state();
                let is_current = snap.accepts_network_callbacks
                    && !snap.is_stopping_services
                    && snap.lifecycle_generation == callback_lifecycle_generation;
                if is_current && self.host.is_network_connected() {
                    self.captive_detector()
                        .force_recheck(trigger, callback_lifecycle_generation);
                }
            }
            CaptiveOrchTask::RepublishNetworkProfileOnWake {
                callback_lifecycle_generation,
            } => {
                let snap = self.snapshot_lifecycle_state();
                let is_current = snap.accepts_network_callbacks
                    && !snap.is_stopping_services
                    && snap.lifecycle_generation == callback_lifecycle_generation;
                if is_current {
                    self.republish_network_profile();
                }
            }
            CaptiveOrchTask::PrepareResolver {
                probe_generation,
                callback_lifecycle_generation,
            } => {
                self.prepare_resolver_for_captive_probe(
                    probe_generation,
                    callback_lifecycle_generation,
                );
            }
            CaptiveOrchTask::ApplyGrantedApproval { intent } => {
                if self.forwarding_intent_is_current(intent) {
                    self.handle_captive_portal_suspected(intent);
                }
            }
            CaptiveOrchTask::ReconcileApproval => {
                self.reconcile_captive_full_bypass_authorization();
            }
        }
    }

    fn run_network_status_transition(&self, intent: ForwardingTransitionIntent) {
        let Some(transition) = self.forwarding_snapshot_if_current(intent) else {
            return;
        };

        if transition.forwarding_enabled {
            let Some(disabled_transition) = self.disable_forwarding_mode(intent) else {
                log::warn!("Forwarding disable failed during network change");
                let current_forwarding = self.snapshot_lifecycle_state().is_in_forwarding_mode;
                self.enter_forwarding_fail_safe(intent, current_forwarding);
                return;
            };
            self.host
                .emit_notice("Forwarding mode disabled due to network change");
            let _ = self.forwarding_intent_is_current(disabled_transition.intent());
        }
    }

    fn run_network_config_changed(
        &self,
        intent: ForwardingTransitionIntent,
        is_connected: bool,
        callback_lifecycle_generation: u64,
    ) {
        policies::network_config_change_orchestrator(
            || self.forwarding_intent_is_current(intent),
            || {},
            || self.republish_ephemeral_routes(),
            || {
                log::info!("Network configuration changed, flushing infra cache");
                self.resolver.on_network_change();
            },
            || self.republish_network_profile(),
            || self.snapshot_lifecycle_state().is_in_forwarding_mode,
            || self.refresh_forwarding_targets(intent),
            is_connected,
            || {
                self.captive_detector().force_recheck(
                    CaptiveRecheckTrigger::NetworkConfiguration,
                    callback_lifecycle_generation,
                );
            },
        );
    }

    /// Returns whether the captured stop, outcome, and network-ready generations
    /// are still current and protection is in normal (non-bypass, non-forwarding)
    /// mode. Called both synchronously in Rust and asynchronously by the host's
    /// `NetworkReadySignal.markReady(ifStillCurrent:)` closure before opening
    /// boot-time network work.
    pub fn is_network_ready_current(
        &self,
        stop_generation: u64,
        captive_outcome_generation: u64,
        network_ready_generation: u64,
    ) -> bool {
        let snap = self.snapshot_lifecycle_state();
        !snap.is_stopping_services
            && snap.stop_generation == stop_generation
            && snap.captive_outcome_generation == captive_outcome_generation
            && snap.network_ready_generation == network_ready_generation
            && !snap.captive_portal_bypass_enabled
            && !snap.is_in_forwarding_mode
    }

    fn run_outcome_confirmed(
        &self,
        new_outcome: CaptiveConnectivityOutcome,
        intent: ForwardingTransitionIntent,
        captured_outcome_gen: u64,
        captured_network_ready_gen: u64,
    ) {
        let (current_snap, resolver_running) = self.snapshot_with_resolver_running();
        if current_snap.captive_outcome_generation != captured_outcome_gen
            || !Self::forwarding_intent_is_current_in(intent, &current_snap, resolver_running)
        {
            return;
        }

        match new_outcome {
            CaptiveConnectivityOutcome::Captive => {
                self.handle_captive_portal_suspected(intent);
            }
            CaptiveConnectivityOutcome::Healthy => {
                let state_snap = self.snapshot_lifecycle_state();
                if state_snap.captive_portal_bypass_enabled {
                    self.handle_captive_portal_resolved(intent);
                } else if state_snap.is_in_forwarding_mode {
                    self.complete_verified_direct_doh_recovery(intent, Some(captured_outcome_gen));
                }

                let is_network_ready_still_current = || {
                    self.is_network_ready_current(
                        intent.stop_generation,
                        captured_outcome_gen,
                        captured_network_ready_gen,
                    )
                };
                if !is_network_ready_still_current() {
                    return;
                }
                if !self.host.on_network_ready(
                    "direct-doh-healthy",
                    intent.stop_generation,
                    captured_outcome_gen,
                    captured_network_ready_gen,
                ) {
                    self.network_ready_gate
                        .mark_ready("direct-doh-healthy", Some(&is_network_ready_still_current));
                }
            }
            CaptiveConnectivityOutcome::CompatibilityRequired { portal_cleared } => {
                self.handle_network_compatibility_required(intent, portal_cleared);
            }
        }
    }

    fn apply_granted_captive_full_bypass_approval(&self) {
        let snap = self.snapshot_lifecycle_state();
        if !CaptiveApprovalActivationPolicy::applies_immediately(
            self.captive_detector().get_current_status(),
            snap.captive_portal_bypass_enabled,
        ) {
            return;
        }
        let Some(intent) = self.capture_forwarding_intent(snap.lifecycle_generation) else {
            return;
        };
        self.push_captive_task(CaptiveOrchTask::ApplyGrantedApproval { intent });
    }

    // ---- Resolver Preparation Behind Approved Bypass ------------------------

    fn prepare_resolver_for_captive_probe(
        &self,
        probe_generation: u64,
        callback_lifecycle_generation: u64,
    ) {
        if !self.host.is_network_connected() {
            return;
        }
        if !self.captive_full_bypass_is_authorized() {
            self.reconcile_captive_full_bypass_authorization();
            return;
        }

        let snap = self.snapshot_lifecycle_state();
        if !(snap.accepts_network_callbacks
            && !snap.is_stopping_services
            && snap.lifecycle_generation == callback_lifecycle_generation
            && snap.captive_portal_bypass_enabled)
        {
            return;
        }
        let expected_stop_generation = snap.stop_generation;

        let claimed = {
            let mut prep = self
                .captive_orch
                .prep_mu
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if prep.is_preparing_captive_resolver
                || prep.captive_resolver_preparation_generation == Some(probe_generation)
            {
                false
            } else {
                prep.is_preparing_captive_resolver = true;
                prep.captive_resolver_preparation_generation = Some(probe_generation);
                true
            }
        };
        if !claimed {
            return;
        }
        let _prep_guard = PrepGuard(&self.captive_orch.prep_mu);

        if self.resolver.is_running() {
            let generation = self.snapshot_lifecycle_state().lifecycle_generation;
            self.enqueue_captive_recheck_internal(CaptiveRecheckTrigger::ServiceStart, generation);
            return;
        }

        let restarted = self.start_services(false, None, Some(expected_stop_generation), true);
        if !restarted {
            let Some(retry_lifecycle_generation) = self.captive_bypass_monitoring_generation()
            else {
                return;
            };
            if !self.captive_full_bypass_is_authorized() {
                self.reconcile_captive_full_bypass_authorization();
                return;
            }
            let failure_count = {
                let mut prep = self
                    .captive_orch
                    .prep_mu
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                prep.captive_resolver_preparation_failures =
                    prep.captive_resolver_preparation_failures.saturating_add(1);
                prep.captive_resolver_preparation_failures
            };
            self.captive_detector()
                .schedule_retry_after_resolver_prep_failure(
                    retry_lifecycle_generation,
                    failure_count,
                    self.config.max_captive_resolver_preparation_failures,
                );
            return;
        }

        {
            let mut prep = self
                .captive_orch
                .prep_mu
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            prep.captive_resolver_preparation_failures = 0;
        }
        if !self.captive_full_bypass_is_authorized() {
            self.reconcile_captive_full_bypass_authorization();
        }
    }

    fn captive_bypass_monitoring_generation(&self) -> Option<u64> {
        let snap = self.snapshot_lifecycle_state();
        if snap.is_starting_services
            || snap.is_stopping_services
            || !snap.accepts_network_callbacks
            || !snap.captive_portal_bypass_enabled
            || !snap.has_approval()
        {
            return None;
        }
        Some(snap.lifecycle_generation)
    }

    fn reset_captive_resolver_preparation_state(&self) {
        let mut prep = self
            .captive_orch
            .prep_mu
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        prep.captive_resolver_preparation_generation = None;
        prep.captive_resolver_preparation_failures = 0;
    }

    // ---- Approval Reconciliation & Restoration ------------------------------

    fn captive_full_bypass_is_authorized(&self) -> bool {
        let approval = self
            .snapshot_lifecycle_state()
            .captive_full_bypass_approval
            .as_ref()
            .map(CaptiveBypassApprovalRecord::to_policy_approval);
        let network_identity = self.host.current_network_identity();
        let now = self.clock.now_unix_secs();
        CaptivePortalDecisionPolicy::mode(true, network_identity.as_deref(), approval.as_ref(), now)
            == macdns_captive::decision::CaptivePortalCompatibilityMode::ApprovedFullBypass
    }

    fn reconcile_captive_full_bypass_authorization(&self) {
        let network_identity = self.host.current_network_identity();
        let snap = self.snapshot_lifecycle_state();
        let approval_record = snap.captive_full_bypass_approval.clone();
        let approval = approval_record
            .as_ref()
            .map(CaptiveBypassApprovalRecord::to_policy_approval);
        let full_bypass_active = snap.captive_portal_bypass_enabled;
        let captured_lifecycle_gen = snap.lifecycle_generation;
        let captured_explicit_stop_gen = snap.explicit_stop_generation;
        let now = self.clock.now_unix_secs();

        match CaptivePortalDecisionPolicy::continuation(
            full_bypass_active,
            network_identity.as_deref(),
            approval.as_ref(),
            now,
        ) {
            CaptiveFullBypassContinuation::None => {
                self.retry_pending_captive_protection_restoration_if_needed();
            }
            CaptiveFullBypassContinuation::KeepBypass => {
                self.rearm_captive_approval_expiry_timer(approval.as_ref());
            }
            CaptiveFullBypassContinuation::DropApproval => {
                if !self.clear_captive_full_bypass_approval(approval_record.as_ref()) {
                    return;
                }
                self.host.emit_notice(
                    "Captive-portal bypass approval dropped: window lapsed or the attached network changed",
                );
            }
            CaptiveFullBypassContinuation::RevokeBypass => {
                // A grant that landed after this pass read the state owns the
                // decision now. Restoring here would revoke it before its own
                // transition runs.
                if !self.clear_captive_full_bypass_approval(approval_record.as_ref()) {
                    return;
                }
                if approval.is_some() {
                    log::warn!(
                        "Captive-portal bypass approval is no longer valid; returning to the constrained compatibility mode"
                    );
                }
                self.restore_protection_after_approval_lapsed(
                    captured_lifecycle_gen,
                    captured_explicit_stop_gen,
                );
            }
        }
    }

    fn clear_captive_full_bypass_approval(
        &self,
        granted: Option<&CaptiveBypassApprovalRecord>,
    ) -> bool {
        if !self.clear_captive_approval_if_matching(granted) {
            return false;
        }
        self.stop_captive_approval_expiry_timer();
        true
    }

    fn rearm_captive_approval_expiry_timer(
        &self,
        approval: Option<&CaptivePortalFullBypassApproval>,
    ) {
        let Some(approval) = approval else {
            return;
        };
        let remaining = (approval.expires_at_epoch_secs - self.clock.now_unix_secs())
            .max(CAPTIVE_APPROVAL_RECHECK_FLOOR_SECS);
        self.start_captive_approval_expiry_timer(remaining);
    }

    fn restore_protection_after_approval_lapsed(
        &self,
        expected_lifecycle_generation: u64,
        expected_explicit_stop_generation: u64,
    ) {
        let retry_secs = self
            .config
            .captive_protection_restore_retry_interval
            .as_secs_f64();

        let Some(resolution_intent) =
            self.capture_approval_restoration_intent(expected_lifecycle_generation)
        else {
            let snap = self.snapshot_lifecycle_state();
            if snap.captive_portal_bypass_enabled && !snap.is_stopping_services {
                log::error!(
                    "Could not capture restoration intent after bypass approval lapsed; retrying"
                );
                self.start_captive_approval_expiry_timer(retry_secs);
            } else {
                self.schedule_pending_captive_protection_restore_retry_if_needed(
                    expected_explicit_stop_generation,
                );
            }
            return;
        };

        let restored = self.handle_captive_portal_resolved(resolution_intent);

        let after_snap = self.snapshot_lifecycle_state();
        if after_snap.captive_portal_bypass_enabled {
            if after_snap.has_approval() {
                // A replacement user grant landed while restoration was in
                // flight; leave its active bypass and 900 s deadline intact.
                return;
            }
            log::error!(
                "Failed to restore DNS protection after the bypass approval lapsed; retrying"
            );
            self.start_captive_approval_expiry_timer(retry_secs);
            return;
        }

        if !restored && !self.resolver.is_running() {
            self.schedule_pending_captive_protection_restore_retry_if_needed(
                expected_explicit_stop_generation,
            );
            return;
        }

        if !CaptiveApprovalActivationPolicy::needs_constrained_forwarding(
            self.captive_detector().get_current_status(),
        ) {
            return;
        }
        let latest_lifecycle_generation = self.snapshot_lifecycle_state().lifecycle_generation;
        let Some(constrained_intent) =
            self.capture_approval_restoration_intent(latest_lifecycle_generation)
        else {
            return;
        };
        self.handle_network_compatibility_required(constrained_intent, false);
    }

    fn persisted_protection_preference(&self) -> PersistedProtectionPreference {
        let _lock = match file_lock::acquire(&self.config.state_file) {
            Ok(guard) => guard,
            Err(_) => return PersistedProtectionPreference::Unreadable,
        };
        match state_file::read(&self.config.state_file) {
            StateRead::Missing => PersistedProtectionPreference::Disabled,
            StateRead::Valid(state) => match store_revision::schema_compatibility(&state) {
                SchemaCompatibility::Incompatible { .. } | SchemaCompatibility::Malformed => {
                    PersistedProtectionPreference::Unreadable
                }
                SchemaCompatibility::Current => {
                    if normalization::blocklist_holds_number_beyond_f64(&state) {
                        return PersistedProtectionPreference::Unreadable;
                    }
                    match normalization::normalize_full_config(&state, None) {
                        Ok(normalized) => {
                            if validate_dns_policy(&normalized).is_err() {
                                return PersistedProtectionPreference::Unreadable;
                            }
                            match normalized.get("isEnabled") {
                                Some(RawJsonValue::Bool(true)) => {
                                    PersistedProtectionPreference::Enabled
                                }
                                Some(RawJsonValue::Number(n))
                                    if matches!(n.to_exact_i64(), Some(1)) =>
                                {
                                    PersistedProtectionPreference::Enabled
                                }
                                _ => PersistedProtectionPreference::Disabled,
                            }
                        }
                        Err(_) => PersistedProtectionPreference::Unreadable,
                    }
                }
            },
            StateRead::Invalid(_) | StateRead::TooLarge(_) | StateRead::Io(_) => {
                PersistedProtectionPreference::Unreadable
            }
        }
    }

    fn schedule_pending_captive_protection_restore_retry_if_needed(
        &self,
        expected_explicit_stop_generation: u64,
    ) {
        if self.resolver.is_running() {
            return;
        }
        if self.persisted_protection_preference() == PersistedProtectionPreference::Disabled {
            return;
        }
        if !self.license_cached_service_allowed() {
            return;
        }

        let should_schedule = {
            let mut state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
            let ok = !state.is_stopping_services
                && state.explicit_stop_generation == expected_explicit_stop_generation
                && !state.captive_portal_bypass_enabled
                && !state.has_approval()
                && !self.resolver.is_running();
            if ok {
                state.captive_protection_restore_pending = true;
                true
            } else {
                false
            }
        };
        if !should_schedule {
            return;
        }
        self.lifecycle_cv.notify_all();

        log::error!("Failed to restart DNS protection after the bypass approval lapsed; retrying");
        self.start_captive_approval_expiry_timer(
            self.config
                .captive_protection_restore_retry_interval
                .as_secs_f64(),
        );
    }

    fn retry_pending_captive_protection_restoration_if_needed(&self) {
        let (snap, resolver_running) = self.snapshot_with_resolver_running();
        if !(snap.captive_protection_restore_pending
            && !snap.is_stopping_services
            && !snap.captive_portal_bypass_enabled
            && !snap.has_approval())
        {
            return;
        }
        let retry_secs = self
            .config
            .captive_protection_restore_retry_interval
            .as_secs_f64();
        if snap.is_starting_services {
            self.start_captive_approval_expiry_timer(retry_secs);
            return;
        }
        if resolver_running {
            self.set_captive_protection_restore_pending(false);
            return;
        }
        match self.persisted_protection_preference() {
            PersistedProtectionPreference::Disabled => {
                self.set_captive_protection_restore_pending(false);
                return;
            }
            PersistedProtectionPreference::Unreadable => {
                log::warn!(
                    "Deferring captive protection restoration retry: state.json is temporarily unreadable"
                );
                self.schedule_pending_captive_protection_restore_retry_if_needed(
                    snap.explicit_stop_generation,
                );
                return;
            }
            PersistedProtectionPreference::Enabled => {}
        }
        if !self.license_cached_service_allowed() {
            self.set_captive_protection_restore_pending(false);
            return;
        }

        let restarted = self.start_services(false, None, Some(snap.stop_generation), false);
        if restarted && self.resolver.is_running() {
            self.set_captive_protection_restore_pending(false);
            if !CaptiveApprovalActivationPolicy::needs_constrained_forwarding(
                self.captive_detector().get_current_status(),
            ) {
                return;
            }
            let latest_lifecycle_generation = self.snapshot_lifecycle_state().lifecycle_generation;
            let Some(constrained_intent) =
                self.capture_approval_restoration_intent(latest_lifecycle_generation)
            else {
                return;
            };
            self.handle_network_compatibility_required(constrained_intent, false);
            return;
        }

        self.schedule_pending_captive_protection_restore_retry_if_needed(
            snap.explicit_stop_generation,
        );
    }

    fn set_captive_protection_restore_pending(&self, pending: bool) {
        {
            let mut state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
            state.captive_protection_restore_pending = pending;
        }
        self.lifecycle_cv.notify_all();
    }

    // ---- Captive Portal & Forwarding Transitions ----------------------------

    fn handle_captive_portal_suspected(&self, expected_intent: ForwardingTransitionIntent) {
        if !self.captive_full_bypass_is_authorized() {
            self.handle_network_compatibility_required(expected_intent, false);
            return;
        }
        let forwarding_enabled = self.snapshot_lifecycle_state().is_in_forwarding_mode;
        self.handle_captive_portal_detected(expected_intent, forwarding_enabled);
    }

    fn handle_captive_portal_detected(
        &self,
        expected_intent: ForwardingTransitionIntent,
        forwarding_enabled: bool,
    ) {
        if !self.captive_full_bypass_is_authorized() {
            log::warn!(
                "Captive-portal full bypass is not approved for this network; keeping DNS protection active"
            );
            return;
        }

        let result = self.enter_forwarding_fail_safe(expected_intent, forwarding_enabled);
        if result == ForwardingFailSafeCommitResult::NoLongerNeeded {
            return;
        }
        if result == ForwardingFailSafeCommitResult::BypassRejected {
            log::error!("Failed to publish captive-portal bypass readiness; stopping resolver");
        } else {
            self.host.emit_notice("Captive portal bypass enabled");
        }
        self.notify_captive_portal_detected();
    }

    fn handle_captive_portal_resolved(&self, intent: ForwardingTransitionIntent) -> bool {
        let (entry_snap, resolver_running) = self.snapshot_with_resolver_running();
        if !Self::forwarding_intent_is_current_in(intent, &entry_snap, resolver_running) {
            return false;
        }
        let was_bypassing = entry_snap.captive_portal_bypass_enabled;
        let was_forwarding = entry_snap.is_in_forwarding_mode;
        if !was_bypassing {
            return false;
        }

        let mut sequence_intent = intent;

        if was_forwarding {
            let resolver_was_running = self.resolver.is_running();
            let Some(disabled_transition) = self.disable_forwarding_mode(sequence_intent) else {
                if resolver_was_running {
                    log::error!(
                        "Failed to disable forwarding after captive portal; keeping bypass enabled"
                    );
                }
                let current_forwarding = self.snapshot_lifecycle_state().is_in_forwarding_mode;
                self.enter_forwarding_fail_safe(intent, current_forwarding);
                return false;
            };
            sequence_intent = ForwardingTransitionIntent {
                stop_generation: intent.stop_generation,
                transition_generation: disabled_transition.transition_generation,
            };
        }

        if !self.resolver.is_running() {
            log::warn!("Local DNS backend not running - restarting via full startServices");
            let restarted = match ForwardingTransitionOrchestrator::restart_step(
                self.forwarding_intent_is_current(sequence_intent),
                sequence_intent.stop_generation,
            ) {
                Some(original_stop_generation) => {
                    self.start_services(false, None, Some(original_stop_generation), true)
                }
                None => false,
            };
            if !restarted {
                log::error!("Failed to restart services - keeping bypass enabled");
                return false;
            }
        }

        let Some(transition) = self.forwarding_snapshot_if_current(sequence_intent) else {
            log::info!("Discarded stale captive-portal resolution");
            self.enter_forwarding_fail_safe(intent, false);
            return false;
        };

        let result = self.commit_captive_portal_resolved_if_current(transition);
        match ForwardingTransitionOrchestrator::finish_captive_resolution_action(result) {
            FinishCaptiveResolutionAction::RepublishAndWake => {
                self.republish_network_profile();
                self.notify_bypass_disable();
                self.notify_captive_portal_resolved();
            }
            FinishCaptiveResolutionAction::EnterFailSafe => {
                self.enter_forwarding_fail_safe(intent, false);
            }
        }

        match result {
            ForwardingReadinessCommitResult::Committed { .. } => {
                self.host
                    .emit_notice("Captive portal bypass disabled - DNS back to local backend");
                true
            }
            ForwardingReadinessCommitResult::Stale => {
                log::info!("Discarded stale captive-portal resolution");
                false
            }
            ForwardingReadinessCommitResult::ReadinessRejected => {
                log::error!("Failed to publish resolver readiness; keeping captive bypass enabled");
                false
            }
        }
    }

    fn handle_network_compatibility_required(
        &self,
        expected_intent: ForwardingTransitionIntent,
        portal_cleared: bool,
    ) {
        let Some(transition) = self.begin_forwarding_transition(expected_intent) else {
            return;
        };

        let full_bypass_active = self
            .snapshot_lifecycle_state()
            .captive_portal_bypass_enabled;
        let compatibility_action = CompatibilityTransitionPolicy::action(
            transition.forwarding_enabled,
            full_bypass_active,
            portal_cleared,
        );
        match compatibility_action {
            CompatibilityTransitionAction::KeepScopedForwarding => {
                log::info!(
                    "Direct DoH remains unavailable; keeping scoped network compatibility forwarding"
                );
                return;
            }
            CompatibilityTransitionAction::KeepApprovedBypass => {
                log::info!(
                    "Portal state remains uncertain; preserving the approved bypass until its deadline"
                );
                self.reconcile_captive_full_bypass_authorization();
                return;
            }
            CompatibilityTransitionAction::RestoreScopedForwardingFromBypass => {
                match self.commit_forwarding_readiness_if_current(transition) {
                    ForwardingReadinessCommitResult::Committed { was_bypassing } => {
                        if was_bypassing {
                            self.notify_bypass_disable();
                            self.notify_captive_portal_resolved();
                        }
                        self.host.emit_notice(
                            "Portal cleared; restored scoped network compatibility forwarding",
                        );
                    }
                    ForwardingReadinessCommitResult::Stale => {
                        log::debug!("Discarded stale scoped forwarding restoration");
                    }
                    ForwardingReadinessCommitResult::ReadinessRejected => {
                        self.enter_forwarding_fail_safe(transition.intent(), true);
                    }
                }
                return;
            }
            CompatibilityTransitionAction::EstablishScopedForwarding => {}
        }

        if !transition.resolver_running {
            log::error!("Forwarding enable rejected; keeping bypass enabled");
            self.handle_captive_portal_detected(transition.intent(), false);
            return;
        }

        let dhcp_dns = self.host.dhcp_dns_servers();
        if dhcp_dns.is_empty() {
            log::warn!("No DHCP DNS servers, falling back to bypass");
            self.handle_captive_portal_detected(transition.intent(), false);
            return;
        }

        if !self.forwarding_transition_is_current(transition) {
            log::info!("Discarded stale forwarding enable before FFI");
            return;
        }
        if !self.resolver.enable_forwarding(&dhcp_dns) {
            log::error!("Forwarding enable rejected; keeping bypass enabled");
            self.handle_captive_portal_detected(transition.intent(), false);
            return;
        }

        let was_bypassing = match self.commit_forwarding_readiness_if_current(transition) {
            ForwardingReadinessCommitResult::Committed { was_bypassing } => was_bypassing,
            ForwardingReadinessCommitResult::Stale => {
                self.enter_forwarding_fail_safe(transition.intent(), true);
                self.reconcile_effective_forwarding_mode(transition.stop_generation, true);
                log::info!("Discarded stale forwarding enable");
                return;
            }
            ForwardingReadinessCommitResult::ReadinessRejected => {
                log::error!("Failed to publish forwarding readiness; falling back to bypass");
                self.enter_forwarding_fail_safe(transition.intent(), true);
                self.reconcile_effective_forwarding_mode(transition.stop_generation, true);
                return;
            }
        };

        if was_bypassing {
            self.notify_bypass_disable();
            self.notify_captive_portal_resolved();
        }

        self.host.emit_notice(&format!(
            "Network compatibility mode enabled with DHCP DNS: {dhcp_dns:?}"
        ));
    }

    fn disable_forwarding_mode(
        &self,
        expected_intent: ForwardingTransitionIntent,
    ) -> Option<ForwardingTransitionSnapshot> {
        let transition = self.begin_forwarding_transition(expected_intent)?;
        if !transition.resolver_running {
            let cleared = {
                let mut state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
                if state.stop_generation == transition.stop_generation
                    && state.forwarding_transition_generation == transition.transition_generation
                {
                    state.is_in_forwarding_mode = false;
                    true
                } else {
                    false
                }
            };
            if cleared {
                self.lifecycle_cv.notify_all();
                return Some(transition);
            }
            return None;
        }

        let resolver_disabled = self.resolver.disable_forwarding();
        let disabled =
            ForwardingTransitionOrchestrator::disable_and_publish_step(resolver_disabled)
                && self.publish_forwarding_mode_if_current(false, transition);
        if !disabled {
            if resolver_disabled {
                self.reconcile_effective_forwarding_mode(transition.stop_generation, false);
            }
            log::info!("Discarded stale forwarding disable result");
            return None;
        }
        Some(transition)
    }

    fn refresh_forwarding_targets(&self, expected_intent: ForwardingTransitionIntent) {
        let Some(transition) = self.forwarding_snapshot_if_current(expected_intent) else {
            return;
        };
        if !(transition.forwarding_enabled && transition.resolver_running) {
            return;
        }

        let dhcp_dns = self.host.dhcp_dns_servers();
        if dhcp_dns.is_empty() {
            log::warn!(
                "DHCP DNS refresh returned no targets; keeping the previous forwarding snapshot"
            );
            return;
        }

        if !self.forwarding_transition_is_current(transition) {
            return;
        }
        if !self.resolver.enable_forwarding(&dhcp_dns) {
            log::warn!("DHCP DNS refresh was rejected; keeping the previous forwarding snapshot");
            return;
        }
        log::debug!("Refreshed network compatibility forwarding targets: {dhcp_dns:?}");
    }

    fn complete_verified_direct_doh_recovery(
        &self,
        expected_intent: ForwardingTransitionIntent,
        expected_outcome_generation: Option<u64>,
    ) {
        let Some(transition) = self.begin_forwarding_transition(expected_intent) else {
            return;
        };
        if !(transition.forwarding_enabled && transition.resolver_running) {
            return;
        }

        let is_current = || {
            let (snap, resolver_running) = self.snapshot_with_resolver_running();
            let outcome_current =
                expected_outcome_generation.is_none_or(|g| snap.captive_outcome_generation == g);
            outcome_current
                && ForwardingTransitionPolicy::may_publish(
                    transition,
                    Self::forwarding_snapshot_from(&snap, resolver_running),
                )
        };

        let mut phase = DirectDoHRecoveryPhase::BeforeDisable;
        let mut ok_value = Some(is_current());
        let mut was_bypassing_value = None;
        let mut atomic_commit_result: Option<ForwardingReadinessCommitResult> = None;

        let completion = loop {
            match ForwardingTransitionOrchestrator::direct_doh_recovery_step(
                phase,
                ok_value,
                was_bypassing_value,
            ) {
                DirectDoHRecoveryStep::Next(DirectDoHRecoveryNextStep::DisableForwarding) => {
                    phase = DirectDoHRecoveryPhase::AfterDisable;
                    ok_value = Some(self.resolver.disable_forwarding());
                    was_bypassing_value = None;
                }
                DirectDoHRecoveryStep::Next(
                    DirectDoHRecoveryNextStep::CheckCurrentAfterDisable,
                ) => {
                    phase = DirectDoHRecoveryPhase::AfterDisableCurrent;
                    ok_value = Some(is_current());
                    was_bypassing_value = None;
                }
                DirectDoHRecoveryStep::Next(DirectDoHRecoveryNextStep::PublishReadiness) => {
                    phase = DirectDoHRecoveryPhase::AfterPublishReadiness;
                    let commit_result = self.commit_direct_doh_recovery_state_if_current(
                        transition,
                        expected_outcome_generation,
                    );
                    atomic_commit_result = Some(commit_result);
                    ok_value = Some(!matches!(
                        commit_result,
                        ForwardingReadinessCommitResult::ReadinessRejected
                    ));
                    was_bypassing_value = None;
                }
                DirectDoHRecoveryStep::Next(DirectDoHRecoveryNextStep::CommitDisabledState) => {
                    phase = DirectDoHRecoveryPhase::AfterCommit;
                    ok_value = None;
                    was_bypassing_value = match atomic_commit_result {
                        Some(ForwardingReadinessCommitResult::Committed { was_bypassing }) => {
                            Some(was_bypassing)
                        }
                        _ => None,
                    };
                }
                DirectDoHRecoveryStep::Done { action, result } => {
                    match action {
                        DirectDoHRecoveryAction::EnterFailSafe { forwarding_enabled } => {
                            self.enter_forwarding_fail_safe(
                                transition.intent(),
                                forwarding_enabled,
                            );
                            if !forwarding_enabled {
                                self.reconcile_effective_forwarding_mode(
                                    transition.stop_generation,
                                    false,
                                );
                            }
                        }
                        DirectDoHRecoveryAction::RepublishNetworkProfile => {
                            self.republish_network_profile();
                        }
                    }
                    break result;
                }
            }
        };

        match completion {
            DirectDoHRecoveryCompletionResult::Committed { was_bypassing } => {
                if was_bypassing {
                    self.notify_bypass_disable();
                    self.notify_captive_portal_resolved();
                }
                self.host.emit_notice(
                    "Direct DoH health restored; network compatibility forwarding disabled",
                );
            }
            DirectDoHRecoveryCompletionResult::Stale => {
                log::debug!("Discarded stale direct DoH recovery commit");
            }
            DirectDoHRecoveryCompletionResult::DisableRejected => {
                log::error!("Direct DoH recovery could not confirm forwarding disable");
            }
            DirectDoHRecoveryCompletionResult::ReadinessRejected => {
                log::error!("Direct DoH recovery could not publish resolver readiness");
            }
        }
    }

    fn enter_forwarding_fail_safe(
        &self,
        expected_intent: ForwardingTransitionIntent,
        forwarding_enabled: bool,
    ) -> ForwardingFailSafeCommitResult {
        let full_bypass_authorized = self.captive_full_bypass_is_authorized();
        let opening_decision =
            self.fail_safe_authorization(expected_intent, full_bypass_authorized);

        let commit =
            match ForwardingTransitionOrchestrator::fail_safe_bypass_opening_step(opening_decision)
            {
                FailSafeBypassStep::Done {
                    result,
                    restore_interception,
                } => {
                    if restore_interception {
                        self.restore_interception_instead_of_bypass();
                    }
                    result
                }
                FailSafeBypassStep::PublishAndCommit => {
                    let bypass_published = self.resolver.set_proxy_bypass_requested(true);
                    // Re-decided after the publish (outside `lifecycle_mu`): approval
                    // may have lapsed while publish was in flight.
                    let still_authorized = self.captive_full_bypass_is_authorized();
                    let (raw_result, must_restore_interception, mutated) = {
                        let mut state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
                        let decision = ForwardingFailSafeAuthorizationPolicy::action(
                            state.is_stopping_services,
                            state.stop_generation == expected_intent.stop_generation,
                            state.forwarding_transition_generation
                                == expected_intent.transition_generation,
                            state.captive_portal_bypass_enabled,
                            still_authorized,
                        );
                        if decision != ForwardingFailSafeAction::ClaimFullBypass {
                            (
                                ForwardingFailSafeCommitResult::NoLongerNeeded,
                                bypass_published && !state.captive_portal_bypass_enabled,
                                false,
                            )
                        } else {
                            let mut changed = false;
                            if state.is_in_forwarding_mode != forwarding_enabled
                                || !state.captive_portal_bypass_enabled
                            {
                                state.forwarding_transition_generation =
                                ForwardingTransitionPolicy::generation_after_fail_safe_state_change(
                                    expected_intent.transition_generation,
                                    state.forwarding_transition_generation,
                                );
                                state.is_in_forwarding_mode = forwarding_enabled;
                                state.captive_portal_bypass_enabled = true;
                                changed = true;
                            }
                            let res = if bypass_published {
                                ForwardingFailSafeCommitResult::Published
                            } else {
                                ForwardingFailSafeCommitResult::BypassRejected
                            };
                            (res, false, changed)
                        }
                    };
                    if mutated {
                        self.lifecycle_cv.notify_all();
                    }
                    match ForwardingTransitionOrchestrator::fail_safe_bypass_after_commit_step(
                        raw_result,
                        must_restore_interception,
                    ) {
                        FailSafeBypassStep::Done {
                            result,
                            restore_interception,
                        } => {
                            if restore_interception {
                                self.restore_interception_instead_of_bypass();
                            }
                            result
                        }
                        FailSafeBypassStep::PublishAndCommit => raw_result,
                    }
                }
            };

        let (stop_resolver, wake_proxy) =
            match ForwardingTransitionOrchestrator::enter_fail_safe_step(commit, None) {
                EnterFailSafeStep::Done {
                    stop_resolver,
                    wake_proxy,
                } => (stop_resolver, wake_proxy),
                EnterFailSafeStep::CheckResolverRunning => {
                    let running = self.resolver.is_running();
                    match ForwardingTransitionOrchestrator::enter_fail_safe_step(
                        commit,
                        Some(running),
                    ) {
                        EnterFailSafeStep::Done {
                            stop_resolver,
                            wake_proxy,
                        } => (stop_resolver, wake_proxy),
                        EnterFailSafeStep::CheckResolverRunning => (running, true),
                    }
                }
            };

        if stop_resolver {
            let _ = self.resolver.stop(false, None);
        }
        if wake_proxy {
            self.notify_bypass_enable();
        }
        commit
    }

    fn restore_interception_instead_of_bypass(&self) {
        match self.commit_captive_bypass_exit(&CommitCaptiveBypassExitRequest::default()) {
            CommitCaptiveBypassExitResult::Committed { was_bypassing, .. } => {
                if !was_bypassing {
                    return;
                }
                self.notify_bypass_disable();
                self.notify_captive_portal_resolved();
                log::warn!(
                    "Captive-portal full bypass ended without an approval; DNS protection restored"
                );
            }
            CommitCaptiveBypassExitResult::Stale => {}
            CommitCaptiveBypassExitResult::ReadinessRejected => {
                log::error!(
                    "Failed to publish resolver readiness while restoring DNS protection; keeping the reported bypass state"
                );
            }
        }
    }

    // ---- Intent & Generation Helpers ----------------------------------------

    fn increment_network_ready_generation(&self) {
        {
            let mut state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
            state.network_ready_generation = state.network_ready_generation.wrapping_add(1);
        }
        self.lifecycle_cv.notify_all();
    }

    fn snapshot_with_resolver_running(&self) -> (LifecycleState, bool) {
        let state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
        let running = self.resolver.is_running();
        (state.clone(), running)
    }

    fn capture_forwarding_intent_with_generations(
        &self,
        callback_lifecycle_generation: u64,
    ) -> Option<(ForwardingTransitionIntent, u64, u64)> {
        let captured = {
            let mut state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
            let resolver_running = self.resolver.is_running();
            let intent = ForwardingTransitionPolicy::next_intent(
                state.stop_generation,
                state.forwarding_transition_generation,
                state.lifecycle_generation,
                callback_lifecycle_generation,
                state.accepts_network_callbacks,
                state.is_stopping_services,
                resolver_running,
                state.captive_portal_bypass_enabled,
            )?;
            state.forwarding_transition_generation = intent.transition_generation;
            (
                intent,
                state.captive_outcome_generation,
                state.network_ready_generation,
            )
        };
        self.lifecycle_cv.notify_all();
        Some(captured)
    }

    fn capture_forwarding_intent(
        &self,
        callback_lifecycle_generation: u64,
    ) -> Option<ForwardingTransitionIntent> {
        self.capture_forwarding_intent_with_generations(callback_lifecycle_generation)
            .map(|(intent, _, _)| intent)
    }

    fn capture_approval_restoration_intent(
        &self,
        expected_lifecycle_generation: u64,
    ) -> Option<ForwardingTransitionIntent> {
        let intent = {
            let mut state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
            let resolver_running = self.resolver.is_running();
            let intent = ForwardingTransitionPolicy::next_approval_restoration_intent(
                state.stop_generation,
                state.forwarding_transition_generation,
                state.lifecycle_generation,
                expected_lifecycle_generation,
                state.is_stopping_services,
                resolver_running,
                state.captive_portal_bypass_enabled,
            )?;
            state.forwarding_transition_generation = intent.transition_generation;
            intent
        };
        self.lifecycle_cv.notify_all();
        Some(intent)
    }

    fn begin_forwarding_transition(
        &self,
        intent: ForwardingTransitionIntent,
    ) -> Option<ForwardingTransitionSnapshot> {
        let snapshot = {
            let mut state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
            let resolver_running = self.resolver.is_running();
            if !Self::forwarding_intent_is_current_in(intent, &state, resolver_running) {
                return None;
            }
            state.forwarding_transition_generation =
                state.forwarding_transition_generation.wrapping_add(1);
            Self::forwarding_snapshot_from(&state, resolver_running)
        };
        self.lifecycle_cv.notify_all();
        Some(snapshot)
    }

    fn forwarding_snapshot_from(
        snap: &LifecycleState,
        resolver_running: bool,
    ) -> ForwardingTransitionSnapshot {
        ForwardingTransitionSnapshot {
            stop_generation: snap.stop_generation,
            transition_generation: snap.forwarding_transition_generation,
            resolver_running,
            forwarding_enabled: snap.is_in_forwarding_mode,
        }
    }

    fn forwarding_intent_is_current(&self, intent: ForwardingTransitionIntent) -> bool {
        let (snap, resolver_running) = self.snapshot_with_resolver_running();
        Self::forwarding_intent_is_current_in(intent, &snap, resolver_running)
    }

    fn forwarding_intent_is_current_in(
        intent: ForwardingTransitionIntent,
        snap: &LifecycleState,
        resolver_running: bool,
    ) -> bool {
        ForwardingTransitionPolicy::is_current_intent(
            intent,
            snap.stop_generation,
            snap.forwarding_transition_generation,
            snap.is_stopping_services,
            resolver_running,
            snap.captive_portal_bypass_enabled,
        )
    }

    fn forwarding_snapshot_if_current(
        &self,
        intent: ForwardingTransitionIntent,
    ) -> Option<ForwardingTransitionSnapshot> {
        let (snap, resolver_running) = self.snapshot_with_resolver_running();
        if !Self::forwarding_intent_is_current_in(intent, &snap, resolver_running) {
            return None;
        }
        Some(Self::forwarding_snapshot_from(&snap, resolver_running))
    }

    fn forwarding_transition_is_current(&self, captured: ForwardingTransitionSnapshot) -> bool {
        let (snap, resolver_running) = self.snapshot_with_resolver_running();
        ForwardingTransitionPolicy::may_publish(
            captured,
            Self::forwarding_snapshot_from(&snap, resolver_running),
        )
    }

    fn publish_forwarding_mode_if_current(
        &self,
        enabled: bool,
        captured: ForwardingTransitionSnapshot,
    ) -> bool {
        let published = {
            let mut state = self.lifecycle_mu.lock().unwrap_or_else(|e| e.into_inner());
            let resolver_running = self.resolver.is_running();
            let current = Self::forwarding_snapshot_from(&state, resolver_running);
            if ForwardingTransitionPolicy::may_publish(captured, current) {
                state.is_in_forwarding_mode = enabled;
                true
            } else {
                false
            }
        };
        if published {
            self.lifecycle_cv.notify_all();
        }
        published
    }

    fn commit_forwarding_readiness_if_current(
        &self,
        captured: ForwardingTransitionSnapshot,
    ) -> ForwardingReadinessCommitResult {
        if !captured.resolver_running {
            return ForwardingReadinessCommitResult::Stale;
        }
        Self::map_bypass_exit_result(self.commit_captive_bypass_exit(
            &CommitCaptiveBypassExitRequest {
                expected_stop_gen: Some(captured.stop_generation),
                expected_forwarding_gen: Some(captured.transition_generation),
                expected_forwarding_mode: Some(captured.forwarding_enabled),
                require_resolver_running: true,
                new_forwarding_mode: Some(true),
                ..CommitCaptiveBypassExitRequest::default()
            },
        ))
    }

    fn commit_captive_portal_resolved_if_current(
        &self,
        captured: ForwardingTransitionSnapshot,
    ) -> ForwardingReadinessCommitResult {
        if !captured.resolver_running {
            return ForwardingReadinessCommitResult::Stale;
        }
        Self::map_bypass_exit_result(self.commit_captive_bypass_exit(
            &CommitCaptiveBypassExitRequest {
                expected_stop_gen: Some(captured.stop_generation),
                expected_forwarding_gen: Some(captured.transition_generation),
                expected_forwarding_mode: Some(captured.forwarding_enabled),
                require_resolver_running: true,
                ..CommitCaptiveBypassExitRequest::default()
            },
        ))
    }

    fn commit_direct_doh_recovery_state_if_current(
        &self,
        captured: ForwardingTransitionSnapshot,
        expected_outcome_generation: Option<u64>,
    ) -> ForwardingReadinessCommitResult {
        if !captured.resolver_running {
            return ForwardingReadinessCommitResult::Stale;
        }
        Self::map_bypass_exit_result(self.commit_captive_bypass_exit(
            &CommitCaptiveBypassExitRequest {
                expected_stop_gen: Some(captured.stop_generation),
                expected_forwarding_gen: Some(captured.transition_generation),
                expected_outcome_gen: expected_outcome_generation,
                expected_forwarding_mode: Some(captured.forwarding_enabled),
                require_resolver_running: true,
                new_forwarding_mode: Some(false),
                ..CommitCaptiveBypassExitRequest::default()
            },
        ))
    }

    fn map_bypass_exit_result(
        res: CommitCaptiveBypassExitResult,
    ) -> ForwardingReadinessCommitResult {
        match res {
            CommitCaptiveBypassExitResult::Committed { was_bypassing, .. } => {
                ForwardingReadinessCommitResult::Committed { was_bypassing }
            }
            CommitCaptiveBypassExitResult::Stale => ForwardingReadinessCommitResult::Stale,
            CommitCaptiveBypassExitResult::ReadinessRejected => {
                ForwardingReadinessCommitResult::ReadinessRejected
            }
        }
    }

    fn fail_safe_authorization(
        &self,
        expected_intent: ForwardingTransitionIntent,
        full_bypass_authorized: bool,
    ) -> ForwardingFailSafeAction {
        let snap = self.snapshot_lifecycle_state();
        ForwardingFailSafeAuthorizationPolicy::action(
            snap.is_stopping_services,
            snap.stop_generation == expected_intent.stop_generation,
            snap.forwarding_transition_generation == expected_intent.transition_generation,
            snap.captive_portal_bypass_enabled,
            full_bypass_authorized,
        )
    }

    fn notify_bypass_enable(&self) {
        self.host
            .post_darwin_notification(DarwinNotificationKind::BypassEnable);
    }

    fn notify_bypass_disable(&self) {
        self.host
            .post_darwin_notification(DarwinNotificationKind::BypassDisable);
    }

    fn notify_captive_portal_detected(&self) {
        self.host
            .post_darwin_notification(DarwinNotificationKind::CaptivePortalDetected);
    }

    fn notify_captive_portal_resolved(&self) {
        self.host
            .post_darwin_notification(DarwinNotificationKind::CaptivePortalResolved);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::AgentEngineConfig;
    use crate::network_ready::NetworkReadyGate;
    use crate::traits::{
        AgentPlatformHost, AgentResolverBackend, AllowlistListError, AllowlistResolverBackend,
        BlocklistResolverBackend, CaptiveDetectorBackend, ProxyControlStateReport,
        ResolverLifecycleState, ResolverOptions, ResolverStatsSnapshot,
        SessionBlocklistApplyResult, SessionBlocklistUpdateResult,
    };
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use tempfile::TempDir;

    fn prod_source() -> &'static str {
        let src = include_str!("captive_orch.rs");
        src.split_once("#[cfg(test)]").map_or(src, |(prod, _)| prod)
    }

    fn method_body<'a>(src: &'a str, declaration: &str) -> &'a str {
        let start = src
            .find(declaration)
            .unwrap_or_else(|| panic!("{declaration} not found in captive_orch.rs"));
        let rest = &src[start + declaration.len()..];
        let end = rest.find("\n    }").unwrap_or(rest.len());
        &rest[..end]
    }

    fn kept_bypass_has_scoped_rearm(body: &str) -> bool {
        let Some(start) = body.find("CaptiveFullBypassContinuation::KeepBypass => {") else {
            return false;
        };
        let rest = &body[start + "CaptiveFullBypassContinuation::KeepBypass => {".len()..];
        let Some(end) = rest.find("\n            }") else {
            return false;
        };
        rest[..end].trim() == "self.rearm_captive_approval_expiry_timer(approval.as_ref());"
    }

    fn restoration_has_scoped_retry(body: &str) -> bool {
        let condition = "if after_snap.captive_portal_bypass_enabled {";
        let Some(start) = body.find(condition) else {
            return false;
        };
        let rest = &body[start + condition.len()..];
        let Some(end) = rest.find("\n        }") else {
            return false;
        };
        let branch = &rest[..end];
        let call = "self.start_captive_approval_expiry_timer(retry_secs);";
        let Some(retry_pos) = branch.find(call) else {
            return false;
        };
        let before_retry = &branch[..retry_pos];
        let after_approval_guard = before_retry
            .find("            }")
            .map_or(before_retry, |idx| {
                &before_retry[idx + "            }".len()..]
            });
        !after_approval_guard
            .lines()
            .any(|line| line.trim_start().starts_with("return"))
    }

    #[test]
    fn approval_wiring_and_wall_clock_source_guards() {
        let src = prod_source();

        // 1. Grant is network-bound and refuses unidentifiable networks.
        let approve_body = method_body(src, "pub fn approve_captive_bypass");
        assert!(approve_body.contains("self.host.current_network_identity()"));
        assert!(approve_body.contains("CaptivePortalFullBypassApproval::grant(identity, now)"));
        assert!(approve_body.contains("return false;"));

        // 2. Approval expiry uses wall-clock time, never monotonic Instant::now().
        let timer_body = method_body(src, "pub fn start_captive_approval_expiry_timer");
        assert!(timer_body.contains("self.clock.now_unix_secs()"));
        assert!(!timer_body.contains("Instant::now()"));

        // 3. Wake reconciles both license deadlines and captive approval expiry.
        let wake_body = method_body(src, "pub fn system_did_wake");
        assert!(wake_body.contains("self.license_reconcile_after_wake()"));
        assert!(wake_body.contains("CaptiveOrchTask::ReconcileApproval"));

        // 4. Direct DoH recovery reconciles effective forwarding mode when invalidated mid-flight.
        let recovery_body = method_body(src, "fn complete_verified_direct_doh_recovery");
        assert!(recovery_body.contains("self.reconcile_effective_forwarding_mode("));

        // 5. Revocation checks CAS clear before restoring protection (never erases replacement grant),
        //    and KeepBypass directly rearms the wall-clock deadline.
        let reconcile_body = method_body(src, "fn reconcile_captive_full_bypass_authorization");
        let revoke_pos = reconcile_body
            .find("CaptiveFullBypassContinuation::RevokeBypass => {")
            .expect("RevokeBypass branch must exist");
        let revocation = &reconcile_body[revoke_pos..];
        let clear_pos = revocation
            .find("if !self.clear_captive_full_bypass_approval(approval_record.as_ref()) {")
            .expect("CAS clear guard must run in RevokeBypass");
        let restore_pos = revocation
            .find("self.restore_protection_after_approval_lapsed(")
            .expect("restore_protection_after_approval_lapsed must run in RevokeBypass");
        assert!(
            clear_pos < restore_pos,
            "CAS clear guard must run before restoring protection"
        );
        assert!(
            kept_bypass_has_scoped_rearm(reconcile_body),
            "KeepBypass branch must directly rearm the wall-clock deadline"
        );

        // Negative mutation checks on the KeepBypass rearm guard.
        let moved_rearm = reconcile_body.replacen(
            "CaptiveFullBypassContinuation::KeepBypass => {\n                self.rearm_captive_approval_expiry_timer(approval.as_ref());\n            }",
            "CaptiveFullBypassContinuation::KeepBypass => {\n                return;\n            }",
            1,
        );
        assert_ne!(moved_rearm, reconcile_body);
        assert!(!kept_bypass_has_scoped_rearm(&moved_rearm));

        // 6. Restoration schedules retry strictly inside the still-bypassed branch.
        let restore_body = method_body(src, "fn restore_protection_after_approval_lapsed");
        assert!(
            restoration_has_scoped_retry(restore_body),
            "restoration retry must be scoped under `if after_snap.captive_portal_bypass_enabled`"
        );
        let call = "self.start_captive_approval_expiry_timer(retry_secs);";
        let moved_retry = format!("{}\n{call}", restore_body.replace(call, ""));
        assert!(!restoration_has_scoped_retry(&moved_retry));
        let inverted_retry = restore_body.replace(
            "if after_snap.captive_portal_bypass_enabled {",
            "if !after_snap.captive_portal_bypass_enabled {",
        );
        assert_ne!(inverted_retry, restore_body);
        assert!(!restoration_has_scoped_retry(&inverted_retry));
    }

    struct UnitClock(Mutex<f64>);
    impl UnitClock {
        fn new(t: f64) -> Self {
            Self(Mutex::new(t))
        }
        fn advance(&self, dt: f64) {
            *self.0.lock().unwrap() += dt;
        }
        fn now(&self) -> f64 {
            *self.0.lock().unwrap()
        }
    }
    impl AgentClock for UnitClock {
        fn now_unix_secs(&self) -> f64 {
            *self.0.lock().unwrap()
        }
    }

    struct UnitResolver {
        running: AtomicBool,
        set_bypass_ok: AtomicBool,
        session_gen: AtomicU64,
    }
    impl UnitResolver {
        fn new() -> Self {
            Self {
                running: AtomicBool::new(false),
                set_bypass_ok: AtomicBool::new(true),
                session_gen: AtomicU64::new(0),
            }
        }
    }
    impl BlocklistResolverBackend for UnitResolver {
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
            self.session_gen.load(Ordering::SeqCst)
        }
        fn configure_blocklist(
            &self,
            _: &str,
            _: Option<&str>,
            _: u64,
        ) -> SessionBlocklistApplyResult {
            SessionBlocklistApplyResult::Applied
        }
        fn reload_blocklist(
            &self,
            _: Option<&str>,
            _: Option<&str>,
            _: u64,
        ) -> SessionBlocklistApplyResult {
            SessionBlocklistApplyResult::Applied
        }
        fn force_blocklist_update(&self, _: u64) -> SessionBlocklistUpdateResult {
            SessionBlocklistUpdateResult::Unchanged
        }
    }
    impl AllowlistResolverBackend for UnitResolver {
        fn list_allowed_domains(&self) -> Result<Vec<String>, AllowlistListError> {
            Ok(Vec::new())
        }
        fn replace_allowed_domains(&self, _: &[String]) -> bool {
            true
        }
    }
    impl AgentResolverBackend for UnitResolver {
        fn start(&self, _: u16, _: &ResolverOptions) -> Result<(), String> {
            self.session_gen.fetch_add(1, Ordering::SeqCst);
            self.running.store(true, Ordering::SeqCst);
            Ok(())
        }
        fn stop(&self, _: bool, _: Option<u64>) -> bool {
            self.running.store(false, Ordering::SeqCst);
            self.session_gen.store(0, Ordering::SeqCst);
            true
        }
        fn wait_until_stopped(&self, _: u64) -> bool {
            true
        }
        fn can_apply_resolver_options(&self, _: &ResolverOptions) -> bool {
            true
        }
        fn update_resolver_options(&self, _: &ResolverOptions) -> bool {
            true
        }
        fn apply_policy_snapshot(&self, _: &[u8]) -> Result<(), String> {
            Ok(())
        }
        fn disable_forwarding(&self) -> bool {
            true
        }
        fn set_proxy_bypass_requested(&self, _: bool) -> bool {
            self.set_bypass_ok.load(Ordering::SeqCst)
        }
        fn start_blocklist_scheduler(&self, _: u64) -> bool {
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
            true
        }
        fn stats_snapshot(&self) -> Option<ResolverStatsSnapshot> {
            None
        }
        fn start_maintenance_timer(&self) {}
        fn stop_maintenance_timer(&self) {}
    }

    struct UnitHost {
        dir: std::path::PathBuf,
        identity: Mutex<Option<String>>,
    }
    impl AgentPlatformHost for UnitHost {
        fn ensure_directories_exist(&self) -> Result<(), String> {
            std::fs::create_dir_all(&self.dir).map_err(|e| e.to_string())?;
            std::fs::create_dir_all(self.dir.join("blocklists")).map_err(|e| e.to_string())?;
            Ok(())
        }
        fn start_network_monitor(&self, _: u64) -> bool {
            true
        }
        fn stop_network_monitor(&self) {}
        fn start_wake_monitor(&self, _: u64) {}
        fn stop_wake_monitor(&self) {}
        fn is_network_connected(&self) -> bool {
            true
        }
        fn proxy_control_ensure_session(&self) {}
        fn proxy_control_disconnect(&self) {}
        fn proxy_control_state_report(&self, _: u64) -> ProxyControlStateReport {
            ProxyControlStateReport::default()
        }
        fn post_darwin_notification(&self, _: DarwinNotificationKind) {}
        fn license_cached_service_allowed(&self) -> bool {
            true
        }
        fn license_set_services_running(&self, _: bool) {}
        fn current_network_identity(&self) -> Option<String> {
            self.identity.lock().unwrap().clone()
        }
    }

    struct UnitDetector(Mutex<CaptivePortalStatus>);
    impl CaptiveDetectorBackend for UnitDetector {
        fn invalidate_for_network_transition(&self) {}
        fn supersede_pending_callbacks(&self) {}
        fn get_current_status(&self) -> CaptivePortalStatus {
            *self.0.lock().unwrap()
        }
        fn force_recheck(&self, _: CaptiveRecheckTrigger, _: u64) {}
        fn schedule_retry_after_resolver_prep_failure(&self, _: u64, _: i32, _: i32) {}
    }

    #[test]
    fn wall_clock_rearm_replacement_grant_and_still_bypassed_retry_behavior() {
        let dir = TempDir::new().unwrap();
        let clock = Arc::new(UnitClock::new(1_700_000_000.0));
        let resolver = Arc::new(UnitResolver::new());
        let host = Arc::new(UnitHost {
            dir: dir.path().to_path_buf(),
            identity: Mutex::new(Some("wifi:unit-hotel".to_owned())),
        });
        let detector = Arc::new(UnitDetector(Mutex::new(CaptivePortalStatus::Captive)));

        let mut config = AgentEngineConfig::new(
            dir.path().join("state.json"),
            dir.path().join("blocklist_settings.json"),
            dir.path().join("blocklists").to_string_lossy().into_owned(),
        );
        config.captive_protection_restore_retry_interval = Duration::from_secs(15);

        let engine = Arc::new(
            AgentEngine::new(
                config,
                Arc::clone(&resolver) as Arc<dyn AgentResolverBackend>,
                Arc::clone(&host) as Arc<dyn AgentPlatformHost>,
                Arc::clone(&clock) as Arc<dyn AgentClock>,
                NetworkReadyGate::already_ready(),
                None,
                None,
            )
            .with_captive_detector(detector),
        );
        engine.bootstrap_required_files();
        assert!(engine.start_services(true, None, None, false));
        engine.drain_captive_queue();

        // 1. Grant sets wall-clock deadline (now + 900s) and activates bypass.
        let granted_at = clock.now();
        assert!(engine.approve_captive_bypass());
        engine.drain_captive_queue();
        assert!(
            engine
                .snapshot_lifecycle_state()
                .captive_portal_bypass_enabled
        );
        let initial_deadline = engine
            .captive_approval_timer_deadline_unix_secs()
            .expect("wall-clock timer armed");
        assert!((initial_deadline - (granted_at + 900.0)).abs() < 1e-6);

        // 2. KeepBypass rearms wall-clock timer to the exact remaining wall-clock deadline.
        clock.advance(400.0);
        engine.stop_captive_approval_expiry_timer();
        assert!(engine.captive_approval_timer_deadline_unix_secs().is_none());
        engine.reconcile_captive_full_bypass_authorization();
        let rearmed = engine
            .captive_approval_timer_deadline_unix_secs()
            .expect("KeepBypass must rearm deadline");
        assert!((rearmed - (granted_at + 900.0)).abs() < 1e-6);

        // 3. Replacement grant is never erased by clearing an older record.
        let old_record = engine
            .snapshot_lifecycle_state()
            .captive_full_bypass_approval
            .clone()
            .unwrap();
        clock.advance(10.0);
        assert!(engine.approve_captive_bypass());
        engine.drain_captive_queue();
        let new_record = engine
            .snapshot_lifecycle_state()
            .captive_full_bypass_approval
            .clone()
            .unwrap();
        assert_ne!(old_record, new_record);
        assert!(!engine.clear_captive_full_bypass_approval(Some(&old_record)));
        assert_eq!(
            engine
                .snapshot_lifecycle_state()
                .captive_full_bypass_approval
                .as_ref(),
            Some(&new_record)
        );

        // 4. When restoration fails to publish readiness (still bypassed, no approval),
        //    retry timer IS armed at wall-clock `now + retry_interval`.
        resolver.set_bypass_ok.store(false, Ordering::SeqCst);
        clock.advance(901.0);
        let expiry_now = clock.now();
        engine.reconcile_captive_full_bypass_authorization();
        assert!(
            engine
                .snapshot_lifecycle_state()
                .captive_portal_bypass_enabled
        );
        let retry_deadline = engine
            .captive_approval_timer_deadline_unix_secs()
            .expect("retry timer must arm while still bypassed");
        assert!((retry_deadline - (expiry_now + 15.0)).abs() < 1e-6);

        // 5. Once readiness succeeds, bypass clears and NO retry timer remains armed.
        resolver.set_bypass_ok.store(true, Ordering::SeqCst);
        engine.stop_captive_approval_expiry_timer();
        engine.reconcile_captive_full_bypass_authorization();
        assert!(
            !engine
                .snapshot_lifecycle_state()
                .captive_portal_bypass_enabled
        );
        assert!(
            engine.captive_approval_timer_deadline_unix_secs().is_none(),
            "no retry timer may be armed once bypass has been exited"
        );
    }
}
