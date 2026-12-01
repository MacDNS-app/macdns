// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Async captive-portal detector state machine.
//!
//! Coordinates HTTP probe evidence, direct DoH / network DNS probe results,
//! consecutive confirmation tracking, health-check warm/cold scheduling, and
//! bounded intensive captive polling.

use crate::connectivity::{
    CaptiveConnectivityConfirmationTracker, CaptiveConnectivityConfirmationUpdate,
    CaptiveConnectivityOutcome, CaptiveConnectivityPolicy, CaptiveHttpProbeEvidence,
    CaptivePortalStatus, DirectDoHProbeEvidence, NetworkDnsProbeEvidence,
    ResolverProbeAvailability,
};
use crate::polling::{CaptivePollingDecision, CaptivePollingPhase};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::task::AbortHandle;
use tokio::time::Instant;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptivePortalConfig {
    pub confirmations_required: usize,
    pub determination_interval: Duration,
    pub max_determination_attempts: usize,
    pub health_check_warm_interval: Duration,
    pub health_check_cold_interval: Duration,
    pub health_check_warm_duration: Duration,
    pub captive_polling_interval: Duration,
    pub max_captive_polling_attempts: usize,
    pub error_retry_interval: Duration,
    pub max_consecutive_errors: usize,
    pub http_probe_timeout: Duration,
}

impl Default for CaptivePortalConfig {
    fn default() -> Self {
        Self {
            confirmations_required: 2,
            determination_interval: Duration::from_secs(3),
            max_determination_attempts: 10,
            health_check_warm_interval: Duration::from_secs(60),
            health_check_cold_interval: Duration::from_secs(120),
            health_check_warm_duration: Duration::from_secs(900),
            captive_polling_interval: Duration::from_secs(10),
            max_captive_polling_attempts: 30,
            error_retry_interval: Duration::from_secs(5),
            max_consecutive_errors: 5,
            http_probe_timeout: Duration::from_secs(5),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptiveRecheckTrigger {
    ServiceStart,
    Wake,
    NetworkConfiguration,
}

impl CaptiveRecheckTrigger {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ServiceStart => "service-start",
            Self::Wake => "wake",
            Self::NetworkConfiguration => "network-configuration",
        }
    }

    pub const fn from_code(code: i32) -> Option<Self> {
        match code {
            0 => Some(Self::ServiceStart),
            1 => Some(Self::Wake),
            2 => Some(Self::NetworkConfiguration),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaptiveTransitionDiagnostics {
    pub http: CaptiveHttpProbeEvidence,
    pub direct_doh: DirectDoHProbeEvidence,
    pub network_dns: NetworkDnsProbeEvidence,
    pub warming_up: bool,
    pub trigger: CaptiveRecheckTrigger,
    pub announcing_polling: bool,
    pub polling_interval_secs: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptiveDetectorEvent {
    OutcomeConfirmed {
        old_outcome: Option<CaptiveConnectivityOutcome>,
        new_outcome: CaptiveConnectivityOutcome,
        probe_generation: u64,
        lifecycle_generation: u64,
        diagnostics: CaptiveTransitionDiagnostics,
    },
    ResolverPreparationRequested {
        probe_generation: u64,
        lifecycle_generation: u64,
    },
}

pub trait CaptiveProbeRuntime: Send + Sync + 'static {
    fn probe_http(&self) -> Pin<Box<dyn Future<Output = CaptiveHttpProbeEvidence> + Send + '_>>;

    fn probe_resolver_and_network(
        &self,
        http: CaptiveHttpProbeEvidence,
    ) -> Pin<
        Box<
            dyn Future<
                    Output = (
                        DirectDoHProbeEvidence,
                        NetworkDnsProbeEvidence,
                        ResolverProbeAvailability,
                    ),
                > + Send
                + '_,
        >,
    >;
}

pub trait CaptiveEventSink: Send + Sync + 'static {
    fn emit(&self, event: CaptiveDetectorEvent);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DetectorPhase {
    Idle,
    Determining,
    HealthCheck,
    CaptivePolling,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingTimer {
    id: u64,
    generation: u64,
    deadline: Instant,
}

struct DetectorState {
    config: CaptivePortalConfig,
    phase: DetectorPhase,
    callback_lifecycle_generation: u64,
    probe_generation: u64,
    active_trigger: CaptiveRecheckTrigger,
    confirmation_tracker: CaptiveConnectivityConfirmationTracker,
    consecutive_error_count: usize,
    determination_attempts: usize,
    preparation_requested_generation: Option<u64>,
    captive_polling: CaptivePollingPhase,
    health_check_start_time: Option<Instant>,
    next_timer_id: u64,
    pending_timer: Option<PendingTimer>,
    in_flight_probe: Option<AbortHandle>,
    shutdown: bool,
}

struct DetectorInner {
    rt: tokio::runtime::Handle,
    runtime: Arc<dyn CaptiveProbeRuntime>,
    sink: Arc<dyn CaptiveEventSink>,
    current_status: AtomicU8,
    current_probe_generation: AtomicU64,
    state: Mutex<DetectorState>,
    notify: Notify,
}

#[derive(Clone)]
pub struct CaptiveDetectorHandle {
    inner: Arc<DetectorInner>,
}

impl CaptiveDetectorHandle {
    pub fn spawn(
        rt: &tokio::runtime::Handle,
        config: CaptivePortalConfig,
        runtime: Arc<dyn CaptiveProbeRuntime>,
        sink: Arc<dyn CaptiveEventSink>,
    ) -> Self {
        let confirmations_required = config.confirmations_required.max(1);
        let confirmation_tracker =
            CaptiveConnectivityConfirmationTracker::new(confirmations_required)
                .expect("confirmations_required is at least 1");
        let max_captive_attempts =
            i64::try_from(config.max_captive_polling_attempts).unwrap_or(i64::MAX);

        let state = DetectorState {
            config,
            phase: DetectorPhase::Idle,
            callback_lifecycle_generation: 0,
            probe_generation: 0,
            active_trigger: CaptiveRecheckTrigger::ServiceStart,
            confirmation_tracker,
            consecutive_error_count: 0,
            determination_attempts: 0,
            preparation_requested_generation: None,
            captive_polling: CaptivePollingPhase::new(max_captive_attempts),
            health_check_start_time: None,
            next_timer_id: 0,
            pending_timer: None,
            in_flight_probe: None,
            shutdown: false,
        };

        let inner = Arc::new(DetectorInner {
            rt: rt.clone(),
            runtime,
            sink,
            current_status: AtomicU8::new(status_to_u8(CaptivePortalStatus::Unknown)),
            current_probe_generation: AtomicU64::new(0),
            state: Mutex::new(state),
            notify: Notify::new(),
        });

        let loop_inner = Arc::clone(&inner);
        rt.spawn(async move {
            timer_loop(loop_inner).await;
        });

        Self { inner }
    }

    pub fn current_probe_generation(&self) -> u64 {
        self.inner.current_probe_generation.load(Ordering::Acquire)
    }

    pub fn invalidate_for_network_transition(&self) {
        {
            let mut state = lock_state(&self.inner.state);
            state.probe_generation = state.probe_generation.wrapping_add(1);
            self.inner
                .current_probe_generation
                .store(state.probe_generation, Ordering::Release);
            state.cancel_timer();
            state.abort_in_flight_probe();
            state.phase = DetectorPhase::Idle;
            self.inner.current_status.store(
                status_to_u8(CaptivePortalStatus::Unknown),
                Ordering::Release,
            );
            state.confirmation_tracker.invalidate_network();
            state.reset_counters();
        }
        self.inner.notify.notify_one();
    }

    /// Cancels any in-flight or scheduled probe and advances `probe_generation`
    /// without clearing the last confirmed connectivity status.
    ///
    /// Used on system wake so a pre-sleep probe result cannot land after wake
    /// and release `NetworkReadySignal` or mutate forwarding state before the
    /// wake recheck confirms current connectivity. Clears the confirmation
    /// tracker's `confirmed_outcome` while preserving `current_status` so the
    /// post-wake recheck always re-emits its first confirmed outcome even when
    /// it matches the pre-sleep status.
    pub fn supersede_pending_probes(&self) {
        {
            let mut state = lock_state(&self.inner.state);
            state.probe_generation = state.probe_generation.wrapping_add(1);
            self.inner
                .current_probe_generation
                .store(state.probe_generation, Ordering::Release);
            state.cancel_timer();
            state.abort_in_flight_probe();
            state.phase = DetectorPhase::Idle;
            state.confirmation_tracker.invalidate_network();
        }
        self.inner.notify.notify_one();
    }

    pub fn get_current_status(&self) -> CaptivePortalStatus {
        status_from_u8(self.inner.current_status.load(Ordering::Acquire))
    }

    pub fn force_recheck(&self, trigger: CaptiveRecheckTrigger, lifecycle_generation: u64) {
        {
            let mut state = lock_state(&self.inner.state);
            if state.shutdown {
                return;
            }
            state.probe_generation = state.probe_generation.wrapping_add(1);
            self.inner
                .current_probe_generation
                .store(state.probe_generation, Ordering::Release);
            state.callback_lifecycle_generation = lifecycle_generation;
            state.active_trigger = trigger;
            state.cancel_timer();
            state.abort_in_flight_probe();
            state.reset_counters();
            state.phase = DetectorPhase::Determining;
            let generation = state.probe_generation;
            state.start_probe(&self.inner, generation);
        }
        self.inner.notify.notify_one();
    }

    pub fn schedule_retry_after_resolver_prep_failure(
        &self,
        lifecycle_generation: u64,
        failure_count: i32,
        max_failures: i32,
    ) {
        let _guard = self.inner.rt.enter();
        {
            let mut state = lock_state(&self.inner.state);
            if state.shutdown {
                return;
            }
            state.probe_generation = state.probe_generation.wrapping_add(1);
            self.inner
                .current_probe_generation
                .store(state.probe_generation, Ordering::Release);
            state.callback_lifecycle_generation = lifecycle_generation;
            state.active_trigger = CaptiveRecheckTrigger::ServiceStart;
            state.cancel_timer();
            state.abort_in_flight_probe();
            state.confirmation_tracker.reset_candidate();
            state.preparation_requested_generation = None;

            if failure_count >= max_failures {
                state.phase = DetectorPhase::Idle;
                log::error!(
                    "Resolver preparation retry budget exhausted; preserving approved captive bypass"
                );
            } else {
                state.phase = DetectorPhase::Determining;
                let count = usize::try_from(failure_count.max(0)).unwrap_or(0);
                state.consecutive_error_count = count;
                state.determination_attempts = count;
                let interval = state.config.error_retry_interval;
                state.schedule_next_probe(interval);
            }
        }
        self.inner.notify.notify_one();
    }

    pub fn set_config(&self, config: CaptivePortalConfig) {
        let mut state = lock_state(&self.inner.state);
        let confirmations_required = config.confirmations_required.max(1);
        if confirmations_required != state.confirmation_tracker.confirmations_required() {
            if let Ok(tracker) = CaptiveConnectivityConfirmationTracker::from_state(
                confirmations_required,
                state.confirmation_tracker.confirmed_outcome(),
                state.confirmation_tracker.candidate(),
                state.confirmation_tracker.candidate_streak(),
            ) {
                state.confirmation_tracker = tracker;
            }
        }
        let max_captive_attempts =
            i64::try_from(config.max_captive_polling_attempts).unwrap_or(i64::MAX);
        if max_captive_attempts != state.captive_polling.max_attempts() {
            state.captive_polling = CaptivePollingPhase::from_state(
                max_captive_attempts,
                state.captive_polling.attempts(),
                state.captive_polling.is_exhausted(),
            );
        }
        state.config = config;
    }

    pub fn shutdown(&self) {
        {
            let mut state = lock_state(&self.inner.state);
            state.shutdown = true;
            state.probe_generation = state.probe_generation.wrapping_add(1);
            self.inner
                .current_probe_generation
                .store(state.probe_generation, Ordering::Release);
            state.cancel_timer();
            state.abort_in_flight_probe();
            state.phase = DetectorPhase::Idle;
        }
        self.inner.notify.notify_one();
    }
}

impl DetectorState {
    fn reset_counters(&mut self) {
        self.confirmation_tracker.reset_candidate();
        self.consecutive_error_count = 0;
        self.determination_attempts = 0;
        self.preparation_requested_generation = None;
        self.captive_polling.reset();
        self.health_check_start_time = None;
    }

    fn cancel_timer(&mut self) {
        self.pending_timer = None;
    }

    fn abort_in_flight_probe(&mut self) {
        if let Some(handle) = self.in_flight_probe.take() {
            handle.abort();
        }
    }

    fn schedule_next_probe(&mut self, interval: Duration) {
        self.next_timer_id = self.next_timer_id.wrapping_add(1);
        self.pending_timer = Some(PendingTimer {
            id: self.next_timer_id,
            generation: self.probe_generation,
            deadline: Instant::now() + interval,
        });
    }

    fn start_probe(&mut self, inner: &Arc<DetectorInner>, generation: u64) {
        if self.shutdown || self.phase == DetectorPhase::Idle || self.probe_generation != generation
        {
            return;
        }

        self.abort_in_flight_probe();
        self.determination_attempts = self.determination_attempts.saturating_add(1);

        let probe_inner = Arc::clone(inner);
        let join_handle = inner.rt.spawn(async move {
            run_probe(probe_inner, generation).await;
        });
        self.in_flight_probe = Some(join_handle.abort_handle());
    }

    fn handle_probe_evidence(
        &mut self,
        current_status: &AtomicU8,
        http: CaptiveHttpProbeEvidence,
        direct_doh: DirectDoHProbeEvidence,
        network_dns: NetworkDnsProbeEvidence,
        resolver: ResolverProbeAvailability,
        generation: u64,
    ) -> Option<CaptiveDetectorEvent> {
        if self.shutdown || self.phase == DetectorPhase::Idle || self.probe_generation != generation
        {
            return None;
        }

        let decision = CaptiveConnectivityPolicy::decide(http, direct_doh, network_dns, resolver);
        let old_outcome = self.confirmation_tracker.confirmed_outcome();

        match self.confirmation_tracker.consume(decision) {
            CaptiveConnectivityConfirmationUpdate::Pending => {
                self.consecutive_error_count = 0;
                self.schedule_determination_probe();
                None
            }
            CaptiveConnectivityConfirmationUpdate::Retry => {
                self.consecutive_error_count = self.consecutive_error_count.saturating_add(1);
                self.schedule_retry();
                None
            }
            CaptiveConnectivityConfirmationUpdate::PrepareResolver => {
                if self.preparation_requested_generation == Some(generation) {
                    return None;
                }
                self.preparation_requested_generation = Some(generation);
                self.cancel_timer();
                Some(CaptiveDetectorEvent::ResolverPreparationRequested {
                    probe_generation: generation,
                    lifecycle_generation: self.callback_lifecycle_generation,
                })
            }
            CaptiveConnectivityConfirmationUpdate::Confirmed { outcome, changed } => {
                self.consecutive_error_count = 0;
                current_status.store(status_to_u8(outcome.status()), Ordering::Release);
                self.confirmation_tracker.reset_candidate();

                let mut announcing_polling = false;
                match outcome {
                    CaptiveConnectivityOutcome::Healthy
                    | CaptiveConnectivityOutcome::CompatibilityRequired { .. } => {
                        self.transition_to_health_check();
                    }
                    CaptiveConnectivityOutcome::Captive => {
                        let decision = self
                            .captive_polling
                            .confirm_captive(changed, self.phase == DetectorPhase::CaptivePolling);
                        match decision {
                            CaptivePollingDecision::EnterIntensivePolling => {
                                announcing_polling = true;
                                self.transition_to_captive_polling();
                            }
                            CaptivePollingDecision::ContinueIntensivePolling => {
                                self.transition_to_captive_polling();
                            }
                            CaptivePollingDecision::RemainInHealthCheck => {
                                self.transition_to_health_check();
                            }
                        }
                    }
                }

                if changed {
                    let warming_up = matches!(
                        resolver,
                        ResolverProbeAvailability::Available { warming_up: true }
                    );
                    let polling_interval_secs =
                        u16::try_from(self.config.captive_polling_interval.as_secs())
                            .unwrap_or(u16::MAX);
                    Some(CaptiveDetectorEvent::OutcomeConfirmed {
                        old_outcome,
                        new_outcome: outcome,
                        probe_generation: generation,
                        lifecycle_generation: self.callback_lifecycle_generation,
                        diagnostics: CaptiveTransitionDiagnostics {
                            http,
                            direct_doh,
                            network_dns,
                            warming_up,
                            trigger: self.active_trigger,
                            announcing_polling,
                            polling_interval_secs,
                        },
                    })
                } else {
                    None
                }
            }
        }
    }

    fn schedule_determination_probe(&mut self) {
        if self.determination_attempts >= self.config.max_determination_attempts {
            log::warn!(
                "Captive detection exhausted determination attempts; preserving last confirmed outcome"
            );
            self.transition_to_health_check();
            return;
        }
        self.schedule_next_probe(self.config.determination_interval);
    }

    fn schedule_retry(&mut self) {
        if self.consecutive_error_count >= self.config.max_consecutive_errors
            || self.determination_attempts >= self.config.max_determination_attempts
        {
            log::warn!(
                "Captive detection exhausted retry budget; preserving last confirmed outcome"
            );
            self.transition_to_health_check();
            return;
        }
        self.schedule_next_probe(self.config.error_retry_interval);
    }

    fn transition_to_health_check(&mut self) {
        let entering_from_other_phase = self.phase != DetectorPhase::HealthCheck;
        self.phase = DetectorPhase::HealthCheck;
        self.determination_attempts = 0;
        self.confirmation_tracker.reset_candidate();

        let now = Instant::now();
        // A recheck inside health check keeps the running warm window.
        if entering_from_other_phase {
            self.health_check_start_time = Some(now);
            log::info!(
                "Health check started (warm {}s -> cold {}s)",
                self.config.health_check_warm_interval.as_secs(),
                self.config.health_check_cold_interval.as_secs(),
            );
        }

        let elapsed = self
            .health_check_start_time
            .map(|start| now.saturating_duration_since(start))
            .unwrap_or(Duration::ZERO);
        let interval = if elapsed < self.config.health_check_warm_duration {
            self.config.health_check_warm_interval
        } else {
            self.config.health_check_cold_interval
        };
        self.schedule_next_probe(interval);
    }

    fn transition_to_captive_polling(&mut self) {
        self.phase = DetectorPhase::CaptivePolling;
        self.determination_attempts = 0;
        self.confirmation_tracker.reset_candidate();
        self.schedule_next_probe(self.config.captive_polling_interval);
    }
}

async fn run_probe(inner: Arc<DetectorInner>, generation: u64) {
    let http = inner.runtime.probe_http().await;

    let (direct_doh, network_dns, resolver) = if http == CaptiveHttpProbeEvidence::Captive {
        (
            DirectDoHProbeEvidence::NotRun,
            NetworkDnsProbeEvidence::NotRun,
            ResolverProbeAvailability::Unavailable,
        )
    } else {
        let is_current = {
            let state = lock_state(&inner.state);
            !state.shutdown
                && state.phase != DetectorPhase::Idle
                && state.probe_generation == generation
        };
        if !is_current {
            return;
        }
        inner.runtime.probe_resolver_and_network(http).await
    };

    let event = {
        let mut state = lock_state(&inner.state);
        if state.probe_generation == generation {
            state.in_flight_probe = None;
        }
        state.handle_probe_evidence(
            &inner.current_status,
            http,
            direct_doh,
            network_dns,
            resolver,
            generation,
        )
    };
    inner.notify.notify_one();

    // Emit outside the state lock so re-entrant callers can inspect or
    // invalidate the detector without deadlocking, re-checking generation right
    // before delivery so an invalidation after unlock never emits a stale event.
    if let Some(event) = event {
        if inner.current_probe_generation.load(Ordering::Acquire) == generation {
            inner.sink.emit(event);
        }
    }
}

async fn timer_loop(inner: Arc<DetectorInner>) {
    loop {
        let next_timer = {
            let state = lock_state(&inner.state);
            if state.shutdown {
                return;
            }
            state.pending_timer
        };

        match next_timer {
            None => {
                inner.notify.notified().await;
            }
            Some(timer) => {
                let notified = inner.notify.notified();
                tokio::pin!(notified);
                tokio::select! {
                    biased;
                    () = &mut notified => {
                        continue;
                    }
                    () = tokio::time::sleep_until(timer.deadline) => {
                        let mut state = lock_state(&inner.state);
                        if state.shutdown {
                            return;
                        }
                        if state.pending_timer != Some(timer) {
                            continue;
                        }
                        state.pending_timer = None;
                        if state.probe_generation != timer.generation {
                            continue;
                        }
                        match state.phase {
                            DetectorPhase::Idle => {}
                            DetectorPhase::Determining => {
                                state.start_probe(&inner, timer.generation);
                            }
                            DetectorPhase::HealthCheck => {
                                state.determination_attempts = 0;
                                state.start_probe(&inner, timer.generation);
                            }
                            DetectorPhase::CaptivePolling => {
                                if !state.captive_polling.record_attempt() {
                                    log::info!("Captive polling timeout, continuing health checks");
                                    state.transition_to_health_check();
                                } else {
                                    state.determination_attempts = 0;
                                    state.start_probe(&inner, timer.generation);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn lock_state(mutex: &Mutex<DetectorState>) -> MutexGuard<'_, DetectorState> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

const fn status_to_u8(status: CaptivePortalStatus) -> u8 {
    match status {
        CaptivePortalStatus::Unknown => 0,
        CaptivePortalStatus::Normal => 1,
        CaptivePortalStatus::Captive => 2,
        CaptivePortalStatus::DnsIntercepted => 3,
    }
}

const fn status_from_u8(raw: u8) -> CaptivePortalStatus {
    match raw {
        1 => CaptivePortalStatus::Normal,
        2 => CaptivePortalStatus::Captive,
        3 => CaptivePortalStatus::DnsIntercepted,
        _ => CaptivePortalStatus::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

    type ResolverProbeResult = (
        DirectDoHProbeEvidence,
        NetworkDnsProbeEvidence,
        ResolverProbeAvailability,
    );

    struct MockRuntime {
        http_results: Mutex<VecDeque<CaptiveHttpProbeEvidence>>,
        default_http: Mutex<CaptiveHttpProbeEvidence>,
        resolver_results: Mutex<VecDeque<ResolverProbeResult>>,
        default_resolver: Mutex<ResolverProbeResult>,
        http_calls: AtomicUsize,
        resolver_calls: AtomicUsize,
        gate: Mutex<Option<Arc<Notify>>>,
    }

    impl MockRuntime {
        fn new(
            default_http: CaptiveHttpProbeEvidence,
            default_resolver: ResolverProbeResult,
        ) -> Self {
            Self {
                http_results: Mutex::new(VecDeque::new()),
                default_http: Mutex::new(default_http),
                resolver_results: Mutex::new(VecDeque::new()),
                default_resolver: Mutex::new(default_resolver),
                http_calls: AtomicUsize::new(0),
                resolver_calls: AtomicUsize::new(0),
                gate: Mutex::new(None),
            }
        }

        fn set_default_http(&self, http: CaptiveHttpProbeEvidence) {
            *self.default_http.lock().unwrap() = http;
        }

        fn set_gate(&self, gate: Option<Arc<Notify>>) {
            *self.gate.lock().unwrap() = gate;
        }

        fn http_calls(&self) -> usize {
            self.http_calls.load(AtomicOrdering::SeqCst)
        }

        fn resolver_calls(&self) -> usize {
            self.resolver_calls.load(AtomicOrdering::SeqCst)
        }
    }

    impl CaptiveProbeRuntime for MockRuntime {
        fn probe_http(
            &self,
        ) -> Pin<Box<dyn Future<Output = CaptiveHttpProbeEvidence> + Send + '_>> {
            Box::pin(async move {
                self.http_calls.fetch_add(1, AtomicOrdering::SeqCst);
                let gate = self.gate.lock().unwrap().clone();
                if let Some(notify) = gate {
                    notify.notified().await;
                }
                if let Some(next) = self.http_results.lock().unwrap().pop_front() {
                    next
                } else {
                    *self.default_http.lock().unwrap()
                }
            })
        }

        fn probe_resolver_and_network(
            &self,
            _http: CaptiveHttpProbeEvidence,
        ) -> Pin<Box<dyn Future<Output = ResolverProbeResult> + Send + '_>> {
            Box::pin(async move {
                self.resolver_calls.fetch_add(1, AtomicOrdering::SeqCst);
                if let Some(next) = self.resolver_results.lock().unwrap().pop_front() {
                    next
                } else {
                    *self.default_resolver.lock().unwrap()
                }
            })
        }
    }

    struct RecordingSink {
        events: Mutex<Vec<CaptiveDetectorEvent>>,
    }

    impl RecordingSink {
        fn new() -> Self {
            Self {
                events: Mutex::new(Vec::new()),
            }
        }

        fn events(&self) -> Vec<CaptiveDetectorEvent> {
            self.events.lock().unwrap().clone()
        }
    }

    impl CaptiveEventSink for RecordingSink {
        fn emit(&self, event: CaptiveDetectorEvent) {
            self.events.lock().unwrap().push(event);
        }
    }

    async fn settle() {
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
    }

    #[test]
    fn trigger_codes_and_strings() {
        assert_eq!(
            CaptiveRecheckTrigger::from_code(0),
            Some(CaptiveRecheckTrigger::ServiceStart)
        );
        assert_eq!(
            CaptiveRecheckTrigger::from_code(1),
            Some(CaptiveRecheckTrigger::Wake)
        );
        assert_eq!(
            CaptiveRecheckTrigger::from_code(2),
            Some(CaptiveRecheckTrigger::NetworkConfiguration)
        );
        assert_eq!(CaptiveRecheckTrigger::from_code(-1), None);
        assert_eq!(CaptiveRecheckTrigger::from_code(3), None);

        assert_eq!(
            CaptiveRecheckTrigger::ServiceStart.as_str(),
            "service-start"
        );
        assert_eq!(CaptiveRecheckTrigger::Wake.as_str(), "wake");
        assert_eq!(
            CaptiveRecheckTrigger::NetworkConfiguration.as_str(),
            "network-configuration"
        );
    }

    #[test]
    fn default_config_matches_swift_constants() {
        let cfg = CaptivePortalConfig::default();
        assert_eq!(cfg.confirmations_required, 2);
        assert_eq!(cfg.determination_interval, Duration::from_secs(3));
        assert_eq!(cfg.max_determination_attempts, 10);
        assert_eq!(cfg.health_check_warm_interval, Duration::from_secs(60));
        assert_eq!(cfg.health_check_cold_interval, Duration::from_secs(120));
        assert_eq!(cfg.health_check_warm_duration, Duration::from_secs(900));
        assert_eq!(cfg.captive_polling_interval, Duration::from_secs(10));
        assert_eq!(cfg.max_captive_polling_attempts, 30);
        assert_eq!(cfg.error_retry_interval, Duration::from_secs(5));
        assert_eq!(cfg.max_consecutive_errors, 5);
        assert_eq!(cfg.http_probe_timeout, Duration::from_secs(5));
    }

    #[tokio::test(start_paused = true)]
    async fn two_consecutive_healthy_probes_confirm_normal() {
        let runtime = Arc::new(MockRuntime::new(
            CaptiveHttpProbeEvidence::Normal,
            (
                DirectDoHProbeEvidence::Success,
                NetworkDnsProbeEvidence::NotRun,
                ResolverProbeAvailability::Available { warming_up: false },
            ),
        ));
        let sink = Arc::new(RecordingSink::new());
        let handle = CaptiveDetectorHandle::spawn(
            &tokio::runtime::Handle::current(),
            CaptivePortalConfig::default(),
            runtime.clone(),
            sink.clone(),
        );

        assert_eq!(handle.get_current_status(), CaptivePortalStatus::Unknown);
        handle.force_recheck(CaptiveRecheckTrigger::ServiceStart, 42);
        settle().await;

        assert_eq!(runtime.http_calls(), 1);
        assert_eq!(handle.get_current_status(), CaptivePortalStatus::Unknown);
        assert!(sink.events().is_empty());

        tokio::time::advance(Duration::from_secs(3)).await;
        settle().await;

        assert_eq!(runtime.http_calls(), 2);
        assert_eq!(handle.get_current_status(), CaptivePortalStatus::Normal);
        assert_eq!(
            sink.events(),
            vec![CaptiveDetectorEvent::OutcomeConfirmed {
                old_outcome: None,
                new_outcome: CaptiveConnectivityOutcome::Healthy,
                probe_generation: 1,
                lifecycle_generation: 42,
                diagnostics: CaptiveTransitionDiagnostics {
                    http: CaptiveHttpProbeEvidence::Normal,
                    direct_doh: DirectDoHProbeEvidence::Success,
                    network_dns: NetworkDnsProbeEvidence::NotRun,
                    warming_up: false,
                    trigger: CaptiveRecheckTrigger::ServiceStart,
                    announcing_polling: false,
                    polling_interval_secs: 10,
                },
            }]
        );

        handle.shutdown();
    }

    #[tokio::test(start_paused = true)]
    async fn captive_http_skips_resolver_probe_and_enters_intensive_polling() {
        let runtime = Arc::new(MockRuntime::new(
            CaptiveHttpProbeEvidence::Captive,
            (
                DirectDoHProbeEvidence::Success,
                NetworkDnsProbeEvidence::NotRun,
                ResolverProbeAvailability::Available { warming_up: false },
            ),
        ));
        let sink = Arc::new(RecordingSink::new());
        let handle = CaptiveDetectorHandle::spawn(
            &tokio::runtime::Handle::current(),
            CaptivePortalConfig::default(),
            runtime.clone(),
            sink.clone(),
        );

        handle.force_recheck(CaptiveRecheckTrigger::NetworkConfiguration, 7);
        settle().await;
        assert_eq!(runtime.http_calls(), 1);
        assert_eq!(runtime.resolver_calls(), 0);

        tokio::time::advance(Duration::from_secs(3)).await;
        settle().await;
        assert_eq!(runtime.http_calls(), 2);
        assert_eq!(runtime.resolver_calls(), 0);
        assert_eq!(handle.get_current_status(), CaptivePortalStatus::Captive);
        assert_eq!(
            sink.events(),
            vec![CaptiveDetectorEvent::OutcomeConfirmed {
                old_outcome: None,
                new_outcome: CaptiveConnectivityOutcome::Captive,
                probe_generation: 1,
                lifecycle_generation: 7,
                diagnostics: CaptiveTransitionDiagnostics {
                    http: CaptiveHttpProbeEvidence::Captive,
                    direct_doh: DirectDoHProbeEvidence::NotRun,
                    network_dns: NetworkDnsProbeEvidence::NotRun,
                    warming_up: false,
                    trigger: CaptiveRecheckTrigger::NetworkConfiguration,
                    announcing_polling: true,
                    polling_interval_secs: 10,
                },
            }]
        );

        // Intensive captive polling fires after 10s.
        tokio::time::advance(Duration::from_secs(10)).await;
        settle().await;
        assert_eq!(runtime.http_calls(), 3);
        assert_eq!(runtime.resolver_calls(), 0);

        handle.shutdown();
    }

    #[tokio::test(start_paused = true)]
    async fn captive_polling_exhausts_budget_and_falls_back_to_health_check() {
        // Each two-probe confirmation round in CaptivePolling consumes 2 timer
        // ticks (+10s poll tick and +3s confirmation tick), so budget=4 covers
        // two complete rounds before the 5th tick exhausts to HealthCheck.
        let cfg = CaptivePortalConfig {
            max_captive_polling_attempts: 4,
            ..Default::default()
        };

        let runtime = Arc::new(MockRuntime::new(
            CaptiveHttpProbeEvidence::Captive,
            (
                DirectDoHProbeEvidence::NotRun,
                NetworkDnsProbeEvidence::NotRun,
                ResolverProbeAvailability::Unavailable,
            ),
        ));
        let sink = Arc::new(RecordingSink::new());
        let handle = CaptiveDetectorHandle::spawn(
            &tokio::runtime::Handle::current(),
            cfg,
            runtime.clone(),
            sink.clone(),
        );

        handle.force_recheck(CaptiveRecheckTrigger::ServiceStart, 1);
        settle().await;
        tokio::time::advance(Duration::from_secs(3)).await;
        settle().await;
        assert_eq!(handle.get_current_status(), CaptivePortalStatus::Captive);
        assert_eq!(runtime.http_calls(), 2);
        assert_eq!(sink.events().len(), 1);

        // Attempt 1 of 2: tick at +10s, confirmation at +3s.
        tokio::time::advance(Duration::from_secs(10)).await;
        settle().await;
        tokio::time::advance(Duration::from_secs(3)).await;
        settle().await;
        assert_eq!(runtime.http_calls(), 4);
        assert_eq!(sink.events().len(), 1);

        // Attempt 2 of 2: tick at +10s, confirmation at +3s.
        tokio::time::advance(Duration::from_secs(10)).await;
        settle().await;
        tokio::time::advance(Duration::from_secs(3)).await;
        settle().await;
        assert_eq!(runtime.http_calls(), 6);

        // Attempt 3 exceeds max (2): transitions to health check without probing.
        tokio::time::advance(Duration::from_secs(10)).await;
        settle().await;
        assert_eq!(runtime.http_calls(), 6);

        // No probe at +30s (still waiting for 60s warm health check).
        tokio::time::advance(Duration::from_secs(30)).await;
        settle().await;
        assert_eq!(runtime.http_calls(), 6);

        // Warm health check fires at +60s total since fallback.
        tokio::time::advance(Duration::from_secs(30)).await;
        settle().await;
        assert_eq!(runtime.http_calls(), 7);

        handle.shutdown();
    }

    #[tokio::test(start_paused = true)]
    async fn health_check_transitions_from_warm_to_cold_interval() {
        let cfg = CaptivePortalConfig {
            confirmations_required: 1,
            health_check_warm_interval: Duration::from_secs(60),
            health_check_cold_interval: Duration::from_secs(120),
            health_check_warm_duration: Duration::from_secs(150),
            ..Default::default()
        };

        let runtime = Arc::new(MockRuntime::new(
            CaptiveHttpProbeEvidence::Normal,
            (
                DirectDoHProbeEvidence::Success,
                NetworkDnsProbeEvidence::NotRun,
                ResolverProbeAvailability::Available { warming_up: false },
            ),
        ));
        let sink = Arc::new(RecordingSink::new());
        let handle = CaptiveDetectorHandle::spawn(
            &tokio::runtime::Handle::current(),
            cfg,
            runtime.clone(),
            sink.clone(),
        );

        // T=0: confirms immediately, enters HealthCheck (warm, 60s).
        handle.force_recheck(CaptiveRecheckTrigger::ServiceStart, 1);
        settle().await;
        assert_eq!(runtime.http_calls(), 1);

        // T=60: warm probe #1 (< 150s -> next is 60s).
        tokio::time::advance(Duration::from_secs(60)).await;
        settle().await;
        assert_eq!(runtime.http_calls(), 2);

        // T=120: warm probe #2 (< 150s -> next is 60s).
        tokio::time::advance(Duration::from_secs(60)).await;
        settle().await;
        assert_eq!(runtime.http_calls(), 3);

        // T=180: probe fires; elapsed=180 >= 150 -> switches to cold (120s).
        tokio::time::advance(Duration::from_secs(60)).await;
        settle().await;
        assert_eq!(runtime.http_calls(), 4);

        // T=240 (+60s): should NOT fire yet under cold interval.
        tokio::time::advance(Duration::from_secs(60)).await;
        settle().await;
        assert_eq!(runtime.http_calls(), 4);

        // T=300 (+120s): cold probe fires.
        tokio::time::advance(Duration::from_secs(60)).await;
        settle().await;
        assert_eq!(runtime.http_calls(), 5);

        handle.shutdown();
    }

    #[tokio::test(start_paused = true)]
    async fn unavailable_resolver_requests_preparation_once_per_generation() {
        let runtime = Arc::new(MockRuntime::new(
            CaptiveHttpProbeEvidence::Normal,
            (
                DirectDoHProbeEvidence::NotRun,
                NetworkDnsProbeEvidence::NotRun,
                ResolverProbeAvailability::Unavailable,
            ),
        ));
        let sink = Arc::new(RecordingSink::new());
        let handle = CaptiveDetectorHandle::spawn(
            &tokio::runtime::Handle::current(),
            CaptivePortalConfig::default(),
            runtime.clone(),
            sink.clone(),
        );

        handle.force_recheck(CaptiveRecheckTrigger::ServiceStart, 9);
        settle().await;

        assert_eq!(
            sink.events(),
            vec![CaptiveDetectorEvent::ResolverPreparationRequested {
                probe_generation: 1,
                lifecycle_generation: 9,
            }]
        );

        // Timer is cancelled while awaiting resolver preparation.
        tokio::time::advance(Duration::from_secs(120)).await;
        settle().await;
        assert_eq!(runtime.http_calls(), 1);
        assert_eq!(sink.events().len(), 1);

        handle.shutdown();
    }

    #[tokio::test(start_paused = true)]
    async fn resolver_prep_failure_retry_and_budget_exhaustion() {
        let runtime = Arc::new(MockRuntime::new(
            CaptiveHttpProbeEvidence::Normal,
            (
                DirectDoHProbeEvidence::NotRun,
                NetworkDnsProbeEvidence::NotRun,
                ResolverProbeAvailability::Unavailable,
            ),
        ));
        let sink = Arc::new(RecordingSink::new());
        let handle = CaptiveDetectorHandle::spawn(
            &tokio::runtime::Handle::current(),
            CaptivePortalConfig::default(),
            runtime.clone(),
            sink.clone(),
        );

        handle.schedule_retry_after_resolver_prep_failure(5, 1, 3);
        settle().await;
        assert_eq!(runtime.http_calls(), 0);

        tokio::time::advance(Duration::from_secs(5)).await;
        settle().await;
        assert_eq!(runtime.http_calls(), 1);
        assert_eq!(
            sink.events(),
            vec![CaptiveDetectorEvent::ResolverPreparationRequested {
                probe_generation: 1,
                lifecycle_generation: 5,
            }]
        );

        // Exhaust budget: enters Idle and never probes again.
        handle.schedule_retry_after_resolver_prep_failure(5, 3, 3);
        tokio::time::advance(Duration::from_secs(60)).await;
        settle().await;
        assert_eq!(runtime.http_calls(), 1);

        handle.shutdown();
    }

    #[tokio::test(start_paused = true)]
    async fn invalidate_resets_synchronously_and_drops_stale_in_flight_probe() {
        let runtime = Arc::new(MockRuntime::new(
            CaptiveHttpProbeEvidence::Normal,
            (
                DirectDoHProbeEvidence::Success,
                NetworkDnsProbeEvidence::NotRun,
                ResolverProbeAvailability::Available { warming_up: false },
            ),
        ));
        let sink = Arc::new(RecordingSink::new());
        let cfg = CaptivePortalConfig {
            confirmations_required: 1,
            ..Default::default()
        };
        let handle = CaptiveDetectorHandle::spawn(
            &tokio::runtime::Handle::current(),
            cfg,
            runtime.clone(),
            sink.clone(),
        );

        handle.force_recheck(CaptiveRecheckTrigger::ServiceStart, 1);
        settle().await;
        assert_eq!(handle.get_current_status(), CaptivePortalStatus::Normal);
        assert_eq!(sink.events().len(), 1);

        // Gate the next probe so it stays in-flight when we invalidate.
        let gate = Arc::new(Notify::new());
        runtime.set_gate(Some(Arc::clone(&gate)));
        handle.force_recheck(CaptiveRecheckTrigger::Wake, 2);
        settle().await;

        handle.invalidate_for_network_transition();
        assert_eq!(handle.get_current_status(), CaptivePortalStatus::Unknown);

        gate.notify_waiters();
        settle().await;
        tokio::time::advance(Duration::from_secs(120)).await;
        settle().await;

        assert_eq!(handle.get_current_status(), CaptivePortalStatus::Unknown);
        assert_eq!(sink.events().len(), 1);

        handle.shutdown();
    }

    #[tokio::test(start_paused = true)]
    async fn retry_budget_exhaustion_preserves_last_confirmed_outcome() {
        let cfg = CaptivePortalConfig {
            confirmations_required: 1,
            max_consecutive_errors: 3,
            ..Default::default()
        };

        let runtime = Arc::new(MockRuntime::new(
            CaptiveHttpProbeEvidence::Normal,
            (
                DirectDoHProbeEvidence::Success,
                NetworkDnsProbeEvidence::NotRun,
                ResolverProbeAvailability::Available { warming_up: false },
            ),
        ));
        let sink = Arc::new(RecordingSink::new());
        let handle = CaptiveDetectorHandle::spawn(
            &tokio::runtime::Handle::current(),
            cfg,
            runtime.clone(),
            sink.clone(),
        );

        handle.force_recheck(CaptiveRecheckTrigger::ServiceStart, 1);
        settle().await;
        assert_eq!(handle.get_current_status(), CaptivePortalStatus::Normal);

        // Switch HTTP probe to Error and force recheck.
        runtime.set_default_http(CaptiveHttpProbeEvidence::Error);
        handle.force_recheck(CaptiveRecheckTrigger::Wake, 2);
        settle().await;
        assert_eq!(runtime.http_calls(), 2);

        // Retry 2 at +5s, retry 3 at +5s -> exhausts max_consecutive_errors (3).
        tokio::time::advance(Duration::from_secs(5)).await;
        settle().await;
        assert_eq!(runtime.http_calls(), 3);

        tokio::time::advance(Duration::from_secs(5)).await;
        settle().await;
        assert_eq!(runtime.http_calls(), 4);

        // Must have moved to HealthCheck (60s), not another 5s retry, and preserved Normal.
        tokio::time::advance(Duration::from_secs(10)).await;
        settle().await;
        assert_eq!(runtime.http_calls(), 4);
        assert_eq!(handle.get_current_status(), CaptivePortalStatus::Normal);
        assert_eq!(sink.events().len(), 1);

        handle.shutdown();
    }

    #[tokio::test(start_paused = true)]
    async fn reentrant_sink_calling_invalidate_and_get_status_does_not_deadlock() {
        struct ReentrantSink {
            handle: Mutex<Option<CaptiveDetectorHandle>>,
            observed_status: Mutex<Option<CaptivePortalStatus>>,
        }

        impl CaptiveEventSink for ReentrantSink {
            fn emit(&self, _event: CaptiveDetectorEvent) {
                let handle = self.handle.lock().unwrap().clone().expect("handle set");
                let status = handle.get_current_status();
                *self.observed_status.lock().unwrap() = Some(status);
                handle.invalidate_for_network_transition();
            }
        }

        let runtime = Arc::new(MockRuntime::new(
            CaptiveHttpProbeEvidence::Normal,
            (
                DirectDoHProbeEvidence::Success,
                NetworkDnsProbeEvidence::NotRun,
                ResolverProbeAvailability::Available { warming_up: false },
            ),
        ));
        let sink = Arc::new(ReentrantSink {
            handle: Mutex::new(None),
            observed_status: Mutex::new(None),
        });
        let cfg = CaptivePortalConfig {
            confirmations_required: 1,
            ..Default::default()
        };
        let handle = CaptiveDetectorHandle::spawn(
            &tokio::runtime::Handle::current(),
            cfg,
            runtime,
            sink.clone(),
        );
        *sink.handle.lock().unwrap() = Some(handle.clone());

        handle.force_recheck(CaptiveRecheckTrigger::ServiceStart, 1);
        settle().await;

        assert_eq!(
            *sink.observed_status.lock().unwrap(),
            Some(CaptivePortalStatus::Normal)
        );
        assert_eq!(handle.get_current_status(), CaptivePortalStatus::Unknown);

        handle.shutdown();
    }

    #[tokio::test(start_paused = true)]
    async fn compatibility_required_with_network_dns_answered() {
        let runtime = Arc::new(MockRuntime::new(
            CaptiveHttpProbeEvidence::Normal,
            (
                DirectDoHProbeEvidence::Failure,
                NetworkDnsProbeEvidence::Answered,
                ResolverProbeAvailability::Available { warming_up: false },
            ),
        ));
        let sink = Arc::new(RecordingSink::new());
        let handle = CaptiveDetectorHandle::spawn(
            &tokio::runtime::Handle::current(),
            CaptivePortalConfig::default(),
            runtime,
            sink.clone(),
        );

        handle.force_recheck(CaptiveRecheckTrigger::ServiceStart, 3);
        settle().await;
        tokio::time::advance(Duration::from_secs(3)).await;
        settle().await;

        assert_eq!(
            handle.get_current_status(),
            CaptivePortalStatus::DnsIntercepted
        );
        assert_eq!(
            sink.events(),
            vec![CaptiveDetectorEvent::OutcomeConfirmed {
                old_outcome: None,
                new_outcome: CaptiveConnectivityOutcome::CompatibilityRequired {
                    portal_cleared: true,
                },
                probe_generation: 1,
                lifecycle_generation: 3,
                diagnostics: CaptiveTransitionDiagnostics {
                    http: CaptiveHttpProbeEvidence::Normal,
                    direct_doh: DirectDoHProbeEvidence::Failure,
                    network_dns: NetworkDnsProbeEvidence::Answered,
                    warming_up: false,
                    trigger: CaptiveRecheckTrigger::ServiceStart,
                    announcing_polling: false,
                    polling_interval_secs: 10,
                },
            }]
        );

        handle.shutdown();
    }

    #[tokio::test(start_paused = true)]
    async fn current_probe_generation_increments_and_blocks_stale_emission() {
        let gate = Arc::new(Notify::new());
        let runtime = Arc::new(MockRuntime::new(
            CaptiveHttpProbeEvidence::Normal,
            (
                DirectDoHProbeEvidence::Success,
                NetworkDnsProbeEvidence::NotRun,
                ResolverProbeAvailability::Available { warming_up: false },
            ),
        ));
        runtime.set_gate(Some(Arc::clone(&gate)));
        let sink = Arc::new(RecordingSink::new());
        let cfg = CaptivePortalConfig {
            confirmations_required: 1,
            ..Default::default()
        };
        let handle = CaptiveDetectorHandle::spawn(
            &tokio::runtime::Handle::current(),
            cfg,
            runtime,
            sink.clone(),
        );

        assert_eq!(handle.current_probe_generation(), 0);

        handle.force_recheck(CaptiveRecheckTrigger::ServiceStart, 10);
        settle().await;
        assert_eq!(handle.current_probe_generation(), 1);

        // Invalidate while the generation-1 probe is suspended inside the runtime.
        handle.invalidate_for_network_transition();
        assert_eq!(handle.current_probe_generation(), 2);

        // Release the stale generation-1 probe; it must emit nothing and leave status Unknown.
        gate.notify_waiters();
        settle().await;

        assert!(sink.events().is_empty());
        assert_eq!(handle.get_current_status(), CaptivePortalStatus::Unknown);

        handle.shutdown();
    }

    #[tokio::test(start_paused = true)]
    async fn supersede_pending_probes_cancels_in_flight_probe_and_preserves_status() {
        let gate = Arc::new(Notify::new());
        let runtime = Arc::new(MockRuntime::new(
            CaptiveHttpProbeEvidence::Captive,
            (
                DirectDoHProbeEvidence::Failure,
                NetworkDnsProbeEvidence::Answered,
                ResolverProbeAvailability::Available { warming_up: false },
            ),
        ));
        let sink = Arc::new(RecordingSink::new());
        let cfg = CaptivePortalConfig {
            confirmations_required: 1,
            ..Default::default()
        };
        let handle = CaptiveDetectorHandle::spawn(
            &tokio::runtime::Handle::current(),
            cfg,
            runtime.clone(),
            sink.clone(),
        );

        handle.force_recheck(CaptiveRecheckTrigger::ServiceStart, 7);
        settle().await;
        assert_eq!(handle.get_current_status(), CaptivePortalStatus::Captive);
        let events_after_captive = sink.events().len();
        assert_eq!(events_after_captive, 1);

        // Start a pre-sleep probe that would report Healthy if allowed to land.
        runtime.set_default_http(CaptiveHttpProbeEvidence::Normal);
        *runtime.default_resolver.lock().unwrap() = (
            DirectDoHProbeEvidence::Success,
            NetworkDnsProbeEvidence::NotRun,
            ResolverProbeAvailability::Available { warming_up: false },
        );
        runtime.set_gate(Some(Arc::clone(&gate)));
        handle.force_recheck(CaptiveRecheckTrigger::ServiceStart, 7);
        settle().await;
        let gen_before_wake = handle.current_probe_generation();

        handle.supersede_pending_probes();
        assert_eq!(handle.current_probe_generation(), gen_before_wake + 1);
        assert_eq!(
            handle.get_current_status(),
            CaptivePortalStatus::Captive,
            "supersede_pending_probes must preserve last confirmed status"
        );

        gate.notify_waiters();
        settle().await;

        assert_eq!(
            sink.events().len(),
            events_after_captive,
            "superseded pre-sleep probe must not emit Healthy after wake"
        );
        assert_eq!(handle.get_current_status(), CaptivePortalStatus::Captive);

        // A post-wake recheck that confirms the same Captive outcome must still
        // emit an event (reconciling any discarded pre-sleep callback).
        runtime.set_gate(None);
        runtime.set_default_http(CaptiveHttpProbeEvidence::Captive);
        *runtime.default_resolver.lock().unwrap() = (
            DirectDoHProbeEvidence::Failure,
            NetworkDnsProbeEvidence::Answered,
            ResolverProbeAvailability::Available { warming_up: false },
        );
        handle.force_recheck(CaptiveRecheckTrigger::Wake, 7);
        settle().await;

        assert_eq!(
            sink.events().len(),
            events_after_captive + 1,
            "post-wake recheck must re-emit even when the confirmed outcome matches pre-sleep status"
        );
        assert_eq!(handle.get_current_status(), CaptivePortalStatus::Captive);

        handle.shutdown();
    }
}
