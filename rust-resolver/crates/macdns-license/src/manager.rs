// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Stateful license lifecycle manager for MacDNS.
//!
//! Direct port of `Sources/MacDNSAgent/Services/LicenseManager.swift` and
//! `LicenseRetryController.swift`, preserving every fail-closed, offline-grace,
//! trusted-clock, single-flight, and durability invariant.

use crate::budget;
use crate::client::{
    make_nonce, KeygenClientConfig, KeygenHttpRequest, KeygenHttpTransport, MachineHostMetadata,
    ReqwestKeygenTransport,
};
use crate::clock::{self, LicenseTrustedClock};
use crate::fail_closed::{self, LicenseFailClosedLatch, LicenseOfflineProof};
use crate::models::{
    KeygenApiError, LicenseAdmissionJournalEntry, LicenseFailClosedReason, LicenseFailClosedState,
    LicenseInfo, LicenseState, LicenseStatus, LicenseValidationReceipt,
};
use crate::retry::LicenseRetryPolicy;
use crate::store::{
    AdmissionJournalLoadResult, FailClosedStateLoadResult, LicenseStateFileStore,
    RawValidatedLoadResult,
};
use crate::verdict::{
    is_trial_data, offline_proof_from_body, parse_installed_key_validation_verdict,
    parse_scoped_key_validation_verdict, parse_trial_lookup_verdict,
    verified_paid_license_id_from_receipt_body, KeyValidationVerdict, TrialLookupVerdict,
};
use crate::verifier::{
    self, parse_iso8601_date, AuthoritativeEvidence, LicenseResponseVerifier,
    ResponseVerificationInput,
};
use macdns_config::base64;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{watch, Notify, OnceCell};
use tokio::task::{AbortHandle, JoinHandle};

/// Default trial duration fallback when Keygen omits `attributes.expiry` (7 days).
const TRIAL_DURATION_SECS: f64 = 7.0 * 24.0 * 60.0 * 60.0;

/// Maximum interval between periodic validations while services run (2 hours).
const VALIDATION_INTERVAL_SECS: f64 = 2.0 * 60.0 * 60.0;

/// Maps [`LicenseStatus`] to the stable integer code used by the C FFI status callback.
pub const fn license_status_code(status: LicenseStatus) -> i32 {
    match status {
        LicenseStatus::Trial => 0,
        LicenseStatus::TrialExpired => 1,
        LicenseStatus::Valid => 2,
        LicenseStatus::Expired => 3,
        LicenseStatus::Invalid => 4,
        LicenseStatus::Unknown => 5,
    }
}

fn default_account_id() -> String {
    verifier::ACCOUNT_ID.to_string()
}

fn default_trial_policy_id() -> String {
    verifier::TRIAL_POLICY_ID.to_string()
}

fn default_product_id() -> String {
    verifier::PRODUCT_ID.to_string()
}

fn default_public_key_hex() -> String {
    verifier::ACCOUNT_PUBLIC_KEY_HEX.to_string()
}

fn default_expected_host() -> String {
    verifier::EXPECTED_HOST.to_string()
}

fn default_request_timeout_secs() -> f64 {
    budget::PER_REQUEST_SECS
}

fn default_retry_base_delay_secs() -> f64 {
    LicenseRetryPolicy::default().base_delay_secs
}

fn default_retry_multiplier() -> f64 {
    LicenseRetryPolicy::default().multiplier
}

fn default_retry_max_delay_secs() -> f64 {
    LicenseRetryPolicy::default().max_delay_secs
}

fn default_validation_wait_timeout_secs() -> f64 {
    budget::OPERATION_SECS
}

fn default_machine_name() -> String {
    String::new()
}

/// Configuration passed to construct a [`LicenseManager`] (and decoded from
/// JSON by `dns_license_engine_create`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LicenseEngineConfig {
    pub license_path: String,
    #[serde(default = "default_account_id")]
    pub account_id: String,
    #[serde(default = "default_trial_policy_id")]
    pub trial_policy_id: String,
    #[serde(default = "default_product_id")]
    pub product_id: String,
    #[serde(default = "default_public_key_hex")]
    pub public_key_hex: String,
    #[serde(default = "default_expected_host")]
    pub expected_host: String,
    #[serde(default)]
    pub base_url_override: Option<String>,
    #[serde(default = "default_request_timeout_secs")]
    pub request_timeout_secs: f64,
    #[serde(default)]
    pub trial_token: Option<String>,
    #[serde(default = "default_retry_base_delay_secs")]
    pub retry_base_delay_secs: f64,
    #[serde(default = "default_retry_multiplier")]
    pub retry_multiplier: f64,
    #[serde(default = "default_retry_max_delay_secs")]
    pub retry_max_delay_secs: f64,
    #[serde(default)]
    pub retry_max_attempts: Option<usize>,
    #[serde(default = "default_validation_wait_timeout_secs")]
    pub validation_wait_timeout_secs: f64,
    #[serde(default = "default_machine_name")]
    pub machine_name: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub hostname: String,
}

/// Outcome of [`LicenseManager::activate_license`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LicenseActivationResult {
    Success(String),
    Error(String),
    AlreadyActivated,
    MachineLimit(i64),
    InvalidKey,
    NetworkError(String),
}

impl LicenseActivationResult {
    pub const fn is_success(&self) -> bool {
        matches!(self, Self::Success(_) | Self::AlreadyActivated)
    }

    pub fn error_message(&self) -> Option<String> {
        match self {
            Self::Success(_) | Self::AlreadyActivated => None,
            Self::Error(msg) | Self::NetworkError(msg) => Some(msg.clone()),
            Self::InvalidKey => Some("Invalid license key".to_string()),
            Self::MachineLimit(limit) => Some(format!("Machine limit reached ({limit})")),
        }
    }
}

/// Deadline-bound admission decision produced by a validation attempt.
#[derive(Debug, Clone, Copy, PartialEq)]
struct LicenseAdmissionDecision {
    allowed: bool,
    expires_at: Option<f64>,
}

impl LicenseAdmissionDecision {
    const DENIED: Self = Self {
        allowed: false,
        expires_at: None,
    };

    const fn granted(until: f64) -> Self {
        Self {
            allowed: true,
            expires_at: Some(until),
        }
    }
}

/// Preserves exact Apple Reference Date `f64` values loaded from `license.json`
/// so saving an unmodified timestamp (or formatting `LicenseInfo`) never drops
/// 1 ULP across the `+978_307_200.0` / `-978_307_200.0` epoch shift.
#[derive(Default, Clone, Copy)]
struct LoadedRawTimestamps {
    expires_at: Option<(f64, f64)>,
    last_validated_at: Option<(f64, f64)>,
}

#[derive(Default)]
struct ActorState {
    state: LicenseState,
    loaded_raw_timestamps: LoadedRawTimestamps,
    admission_decision: Option<LicenseAdmissionDecision>,
    verified_admission_seq: u64,
    last_verified_allowed: Option<bool>,
    admission_journal_armed: bool,
    admission_recovery_required: bool,
    machine_identity_unavailable: bool,
}

impl ActorState {
    /// Resolves the recorded decision at `now`.
    ///
    /// Returns `None` when no decision applies and persisted state decides. An
    /// expired positive decision denies instead of falling through, otherwise
    /// persisted state would silently re-admit service past its deadline.
    fn resolve_admission(&self, now: f64) -> Option<bool> {
        let decision = self.admission_decision?;
        if !decision.allowed {
            return Some(false);
        }
        let Some(expires_at) = decision.expires_at else {
            return Some(false);
        };
        Some(now < expires_at)
    }
}

struct NotificationState {
    last_notified_status: Option<LicenseStatus>,
    last_notified_allowed: Option<bool>,
    callback: Option<Arc<dyn Fn(LicenseStatus, bool) + Send + Sync>>,
}

enum ValidationTarget<'a> {
    CandidateKey,
    /// Validates an already-installed paid license using either an
    /// already-verified license ID (from an earlier signed response in this
    /// operation) or the stored signed receipt (never trusting the
    /// user-writable `licenseId` field in `license.json`).
    InstalledLicense {
        verified_license_id: Option<&'a str>,
        stored_receipt: Option<&'a LicenseValidationReceipt>,
    },
}

struct TimerState {
    services_running: bool,
    requested_deadline: Option<f64>,
    scheduled_due_unix: Option<f64>,
    generation: u64,
    handle: Option<JoinHandle<()>>,
    active_validation: Option<AbortHandle>,
}

struct RetryState {
    handle: Option<JoinHandle<()>>,
    done_rx: Option<watch::Receiver<bool>>,
    done_tx: Option<watch::Sender<bool>>,
    retry_requested: bool,
}

struct ValidationGuard {
    inner: Arc<LicenseManagerInner>,
}

impl Drop for ValidationGuard {
    fn drop(&mut self) {
        *self.inner.lock_op_deadline() = None;
        self.inner.validating.store(false, Ordering::Release);
        self.inner.validation_done.notify_waiters();
    }
}

struct LicenseManagerInner {
    init_once: OnceCell<()>,
    actor: Mutex<ActorState>,
    validating: AtomicBool,
    validation_done: Notify,
    op_deadline: Mutex<Option<tokio::time::Instant>>,
    op_requests: AtomicUsize,
    shutdown: AtomicBool,
    fail_closed_latch: LicenseFailClosedLatch,
    store: LicenseStateFileStore,
    license_path: PathBuf,
    client_config: KeygenClientConfig,
    transport: Arc<dyn KeygenHttpTransport>,
    verifier: LicenseResponseVerifier,
    trusted_clock: LicenseTrustedClock,
    wall_clock: Arc<dyn Fn() -> f64 + Send + Sync>,
    fingerprint_provider: Arc<dyn Fn() -> Option<String> + Send + Sync>,
    host_metadata_provider: Option<Arc<dyn Fn() -> MachineHostMetadata + Send + Sync>>,
    retry_policy: LicenseRetryPolicy,
    retry_sleep: Option<Arc<dyn Fn(f64) + Send + Sync>>,
    validation_wait_timeout: Duration,
    trial_token: Option<String>,
    notification: Mutex<NotificationState>,
    cached_admission: AtomicBool,
    timer: Mutex<TimerState>,
    retry: Mutex<RetryState>,
}

impl LicenseManagerInner {
    fn lock_actor(&self) -> MutexGuard<'_, ActorState> {
        self.actor.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_op_deadline(&self) -> MutexGuard<'_, Option<tokio::time::Instant>> {
        self.op_deadline
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_notification(&self) -> MutexGuard<'_, NotificationState> {
        self.notification
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_timer(&self) -> MutexGuard<'_, TimerState> {
        self.timer.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_retry(&self) -> MutexGuard<'_, RetryState> {
        self.retry.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn wall_now(&self) -> f64 {
        (self.wall_clock)()
    }

    fn trusted_now(&self) -> Option<f64> {
        self.trusted_clock.now().date()
    }
}

/// Stateful license lifecycle manager.
///
/// Cheaply cloneable handle backed by `Arc`. Background timer and retry tasks
/// hold weak references, and [`Self::shutdown`] cancels all active tasks.
#[derive(Clone)]
pub struct LicenseManager {
    inner: Arc<LicenseManagerInner>,
}

impl LicenseManager {
    /// Constructs a [`LicenseManager`] wired with an optional platform HTTP
    /// transport (falling back to [`ReqwestKeygenTransport`]) and lazy host
    /// metadata hook.
    #[allow(clippy::too_many_arguments)]
    pub fn from_config_with_platform_hooks(
        config: LicenseEngineConfig,
        wall_clock: Arc<dyn Fn() -> f64 + Send + Sync>,
        mono_clock: Arc<dyn Fn() -> f64 + Send + Sync>,
        fingerprint_provider: Arc<dyn Fn() -> Option<String> + Send + Sync>,
        on_status_change: Option<Arc<dyn Fn(LicenseStatus, bool) + Send + Sync>>,
        retry_sleep: Option<Arc<dyn Fn(f64) + Send + Sync>>,
        transport: Option<Arc<dyn KeygenHttpTransport>>,
        host_metadata_provider: Option<Arc<dyn Fn() -> MachineHostMetadata + Send + Sync>>,
    ) -> Result<Self, String> {
        let transport = match transport {
            Some(custom) => custom,
            None => {
                let expected_host = if config.expected_host.is_empty() {
                    verifier::EXPECTED_HOST.to_string()
                } else {
                    config.expected_host.clone()
                };
                let timeout = Duration::from_secs_f64(config.request_timeout_secs.max(0.1));
                Arc::new(ReqwestKeygenTransport::new(
                    timeout,
                    config.base_url_override.clone(),
                    expected_host,
                )?)
            }
        };
        Ok(Self::new_with_host_metadata(
            config,
            transport,
            wall_clock,
            mono_clock,
            fingerprint_provider,
            host_metadata_provider,
            on_status_change,
            retry_sleep,
        ))
    }

    /// Constructs a [`LicenseManager`] with a caller-supplied [`KeygenHttpTransport`].
    pub fn new(
        config: LicenseEngineConfig,
        transport: Arc<dyn KeygenHttpTransport>,
        wall_clock: Arc<dyn Fn() -> f64 + Send + Sync>,
        mono_clock: Arc<dyn Fn() -> f64 + Send + Sync>,
        fingerprint_provider: Arc<dyn Fn() -> Option<String> + Send + Sync>,
        on_status_change: Option<Arc<dyn Fn(LicenseStatus, bool) + Send + Sync>>,
        retry_sleep: Option<Arc<dyn Fn(f64) + Send + Sync>>,
    ) -> Self {
        Self::new_with_host_metadata(
            config,
            transport,
            wall_clock,
            mono_clock,
            fingerprint_provider,
            None,
            on_status_change,
            retry_sleep,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn new_with_host_metadata(
        config: LicenseEngineConfig,
        transport: Arc<dyn KeygenHttpTransport>,
        wall_clock: Arc<dyn Fn() -> f64 + Send + Sync>,
        mono_clock: Arc<dyn Fn() -> f64 + Send + Sync>,
        fingerprint_provider: Arc<dyn Fn() -> Option<String> + Send + Sync>,
        host_metadata_provider: Option<Arc<dyn Fn() -> MachineHostMetadata + Send + Sync>>,
        on_status_change: Option<Arc<dyn Fn(LicenseStatus, bool) + Send + Sync>>,
        retry_sleep: Option<Arc<dyn Fn(f64) + Send + Sync>>,
    ) -> Self {
        let license_path = PathBuf::from(&config.license_path);
        let account_id = if config.account_id.is_empty() {
            verifier::ACCOUNT_ID.to_string()
        } else {
            config.account_id
        };
        let trial_policy_id = if config.trial_policy_id.is_empty() {
            verifier::TRIAL_POLICY_ID.to_string()
        } else {
            config.trial_policy_id
        };
        let product_id = if config.product_id.is_empty() {
            verifier::PRODUCT_ID.to_string()
        } else {
            config.product_id
        };
        let public_key_hex = if config.public_key_hex.is_empty() {
            verifier::ACCOUNT_PUBLIC_KEY_HEX.to_string()
        } else {
            config.public_key_hex
        };
        let expected_host = if config.expected_host.is_empty() {
            verifier::EXPECTED_HOST.to_string()
        } else {
            config.expected_host
        };
        let store = LicenseStateFileStore::new(&license_path);
        let fail_closed_latch = LicenseFailClosedLatch::new(store.clone());
        let verifier = LicenseResponseVerifier::new(
            &account_id,
            &public_key_hex,
            &expected_host,
            verifier::DEFAULT_FRESHNESS_TOLERANCE_SECS,
        );
        let clock_wall = Arc::clone(&wall_clock);
        let clock_mono = Arc::clone(&mono_clock);
        let trusted_clock = LicenseTrustedClock::new(
            store.clone(),
            move || (clock_wall)(),
            move || (clock_mono)(),
            clock::DEFAULT_TOLERANCE_SECS,
        );
        let request_timeout = Duration::from_secs_f64(config.request_timeout_secs.max(0.1));
        let client_config = KeygenClientConfig {
            account_id,
            trial_policy_id,
            product_id,
            expected_host,
            request_timeout,
            machine_name: config.machine_name,
            username: config.username,
            hostname: config.hostname,
        };
        let retry_policy = LicenseRetryPolicy {
            base_delay_secs: config.retry_base_delay_secs.max(0.0),
            multiplier: config.retry_multiplier.max(1.0),
            max_delay_secs: config.retry_max_delay_secs.max(0.0),
            max_attempts: config.retry_max_attempts,
        };
        let validation_wait_timeout =
            Duration::from_secs_f64(config.validation_wait_timeout_secs.max(0.05));
        let trial_token = config
            .trial_token
            .filter(|t| !t.is_empty() && !t.starts_with("@@"));

        Self {
            inner: Arc::new(LicenseManagerInner {
                init_once: OnceCell::new(),
                actor: Mutex::new(ActorState::default()),
                validating: AtomicBool::new(false),
                validation_done: Notify::new(),
                op_deadline: Mutex::new(None),
                op_requests: AtomicUsize::new(0),
                shutdown: AtomicBool::new(false),
                fail_closed_latch,
                store,
                license_path,
                client_config,
                transport,
                verifier,
                trusted_clock,
                wall_clock,
                fingerprint_provider,
                host_metadata_provider,
                retry_policy,
                retry_sleep,
                validation_wait_timeout,
                trial_token,
                notification: Mutex::new(NotificationState {
                    last_notified_status: None,
                    last_notified_allowed: None,
                    callback: on_status_change,
                }),
                cached_admission: AtomicBool::new(false),
                timer: Mutex::new(TimerState {
                    services_running: false,
                    requested_deadline: None,
                    scheduled_due_unix: None,
                    generation: 0,
                    handle: None,
                    active_validation: None,
                }),
                retry: Mutex::new(RetryState {
                    handle: None,
                    done_rx: None,
                    done_tx: None,
                    retry_requested: false,
                }),
            }),
        }
    }

    /// Permanently cancels all background timer, active validation, and retry
    /// tasks so dropping never leaks tasks or rearms after destruction.
    pub fn shutdown(&self) {
        self.inner.shutdown.store(true, Ordering::Release);
        {
            let mut timer = self.inner.lock_timer();
            timer.services_running = false;
            timer.scheduled_due_unix = None;
            timer.generation = timer.generation.wrapping_add(1);
            if let Some(handle) = timer.handle.take() {
                handle.abort();
            }
            if let Some(active) = timer.active_validation.take() {
                active.abort();
            }
        }
        let mut retry = self.inner.lock_retry();
        if let Some(handle) = retry.handle.take() {
            handle.abort();
        }
        if let Some(tx) = retry.done_tx.take() {
            let _ = tx.send(true);
        }
        retry.done_rx = None;
        retry.retry_requested = false;
    }

    // MARK: - Public Interface

    /// Loads persisted state from disk once. Does NOT validate or create a trial.
    pub async fn initialize(&self) {
        self.inner
            .init_once
            .get_or_init(|| async {
                log::info!("Initializing license manager...");
                if !self.inner.verifier.is_configured() {
                    log::error!(
                        "Keygen account verify key is not configured: license responses cannot be trusted"
                    );
                }
                self.inner.trusted_clock.restore();
                self.restore_fail_closed_latch();
                self.restore_admission_journal();
                let _ = self.load_state();
                let status = self.get_state().status;
                log::info!("License state loaded: {}", status.as_str());
            })
            .await;
    }

    /// Returns whether service may start. Creates a trial on first run (no
    /// license to validate) and validates otherwise.
    ///
    /// One absolute `validation_wait_timeout` deadline bounds both waiting for
    /// a concurrent operation and any follow-up validation if that operation
    /// ended without deciding the installed license, so the Agent always
    /// answers before the App's XPC deadline expires.
    pub async fn ensure_valid_license(&self) -> bool {
        self.initialize().await;
        let deadline = tokio::time::Instant::now() + self.inner.validation_wait_timeout;
        let mut waited_for_concurrent = false;
        loop {
            let seq_before = self.inner.lock_actor().verified_admission_seq;
            let op_deadline = waited_for_concurrent.then_some(deadline);
            if let Some(_guard) = self.try_begin_validation_with_deadline(op_deadline) {
                if waited_for_concurrent
                    && deadline
                        .saturating_duration_since(tokio::time::Instant::now())
                        .is_zero()
                {
                    log::warn!("License operation deadline exceeded before validation could start");
                    self.arm_license_retry();
                    return self.publish_admission(false);
                }
                let result = self.perform_ensure_valid_license_logic().await;
                self.record_verified_admission(result);
                return self.publish_admission(result);
            }
            waited_for_concurrent = true;
            log::debug!("License validation already in progress, waiting...");
            if !self.wait_for_validation_idle(deadline).await {
                log::warn!("Timeout waiting for concurrent license validation");
                return self.publish_admission(false);
            }
            let concurrent_verdict = {
                let actor = self.inner.lock_actor();
                if actor.verified_admission_seq != seq_before {
                    actor.last_verified_allowed
                } else {
                    None
                }
            };
            if let Some(verified_allowed) = concurrent_verdict {
                if !verified_allowed {
                    return self.publish_admission(false);
                }
                return self.current_admission();
            }
            log::debug!(
                "Concurrent license operation ended without deciding installed license; validating now"
            );
        }
    }

    /// The App's Refresh. Without any license reference it runs trial
    /// resolution just like Enable.
    pub async fn validate_license(&self) -> LicenseInfo {
        self.initialize().await;
        let state = self.get_state();
        if state.license_key.is_none() && state.license_id.is_none() {
            let _ = self.ensure_valid_license().await;
        } else {
            self.perform_validation().await;
        }
        self.get_license_info().await
    }

    /// Activates a paid license key after validating it with Keygen.
    pub async fn activate_license(&self, key: &str) -> LicenseActivationResult {
        self.initialize().await;
        let Some(_guard) = self.try_begin_validation() else {
            return LicenseActivationResult::Error(
                "License operation already in progress".to_string(),
            );
        };
        self.perform_activation(key).await
    }

    /// Returns the current [`LicenseInfo`] snapshot for XPC / App display.
    pub async fn get_license_info(&self) -> LicenseInfo {
        self.initialize().await;
        let current_state = self.get_state();
        let is_allowed = self.is_service_allowed().await;
        let block_reason = if is_allowed {
            None
        } else {
            self.block_reason()
        };
        LicenseInfo::from_state(
            &current_state,
            is_allowed,
            block_reason,
            self.inner.wall_now(),
        )
    }

    /// Whether service is currently allowed (including verified offline grace).
    pub async fn is_service_allowed(&self) -> bool {
        self.initialize().await;
        self.current_admission()
    }

    /// Last computed admission decision, readable synchronously without blocking.
    pub fn cached_service_allowed(&self) -> bool {
        self.inner.cached_admission.load(Ordering::Acquire)
    }

    /// Periodic validation runs only while services are running.
    pub fn set_services_running(&self, running: bool) {
        if self.inner.shutdown.load(Ordering::Acquire) {
            return;
        }
        let deadline = {
            let mut timer = self.inner.lock_timer();
            timer.services_running = running;
            if !running {
                timer.scheduled_due_unix = None;
                timer.generation = timer.generation.wrapping_add(1);
                if let Some(handle) = timer.handle.take() {
                    handle.abort();
                }
                return;
            }
            timer.requested_deadline
        };
        let effective_deadline = deadline.or_else(|| self.get_state().expires_at);
        self.start_validation_timer(effective_deadline);
    }

    /// Re-evaluates admission against wall-clock time after macOS wakes from
    /// sleep. `tokio::time::sleep` pauses while the Mac sleeps, so an offline
    /// grace, license expiry, or periodic check deadline that passed during
    /// sleep would otherwise wait up to `VALIDATION_INTERVAL_SECS` before
    /// firing, and waking shortly before the next check must preserve only the
    /// remaining wall-clock time instead of resetting a full 2 h interval.
    pub fn reconcile_after_wake(&self) {
        if self.inner.shutdown.load(Ordering::Acquire) {
            return;
        }
        let (services_running, requested_deadline, scheduled_due_unix) = {
            let timer = self.inner.lock_timer();
            (
                timer.services_running,
                timer.requested_deadline,
                timer.scheduled_due_unix,
            )
        };
        if !services_running {
            return;
        }
        let allowed = self.current_admission();
        let now = self
            .inner
            .trusted_now()
            .unwrap_or_else(|| self.inner.wall_now());
        let state = self.get_state();
        let deadline = requested_deadline.or(state.expires_at);
        let next_periodic_due = state
            .last_validated_at
            .map(|last| last + VALIDATION_INTERVAL_SECS);
        let earliest_due = [deadline, scheduled_due_unix, next_periodic_due]
            .into_iter()
            .flatten()
            .reduce(f64::min);
        let due_for_validation = !allowed || earliest_due.is_some_and(|d| now >= d);
        if !due_for_validation {
            self.start_validation_timer_with_target(deadline, earliest_due);
            return;
        }

        let mut timer = self.inner.lock_timer();
        if !timer.services_running || self.inner.shutdown.load(Ordering::Acquire) {
            return;
        }
        timer.scheduled_due_unix = None;
        timer.generation = timer.generation.wrapping_add(1);
        let generation = timer.generation;
        if let Some(prev) = timer.handle.take() {
            prev.abort();
        }
        let weak: Weak<LicenseManagerInner> = Arc::downgrade(&self.inner);
        let handle = tokio::spawn(async move {
            let Some(inner) = weak.upgrade() else {
                return;
            };
            {
                let mut t = inner.lock_timer();
                if !t.services_running
                    || t.generation != generation
                    || inner.shutdown.load(Ordering::Acquire)
                {
                    return;
                }
                let abort_handle = t.handle.take().map(|h| h.abort_handle());
                t.active_validation = abort_handle;
            }
            let manager = LicenseManager {
                inner: Arc::clone(&inner),
            };
            if !allowed {
                manager.notify_status_change(true).await;
            }
            manager.perform_validation().await;
            let mut t = inner.lock_timer();
            if t.generation == generation {
                t.active_validation = None;
            }
        });
        timer.handle = Some(handle);
    }

    /// Returns whether a periodic validation timer is currently armed.
    pub fn is_validation_scheduled(&self) -> bool {
        let timer = self.inner.lock_timer();
        timer
            .handle
            .as_ref()
            .is_some_and(|handle| !handle.is_finished())
    }

    /// Awaits the in-flight license retry loop, if any.
    pub async fn wait_for_pending_retry(&self) {
        let rx = { self.inner.lock_retry().done_rx.clone() };
        if let Some(mut rx) = rx {
            let _ = rx.wait_for(|&done| done).await;
        }
    }

    /// Handles commands that require no `.await` synchronously so callers
    /// (including reentrant callbacks or synchronous lifecycle locks) never
    /// invoke `Runtime::block_on`.
    ///
    /// Returns `None` for async commands that must run through
    /// [`Self::execute_command_json`].
    pub fn try_execute_sync_command_json(&self, cmd_bytes: &[u8]) -> Option<String> {
        let root: Value = serde_json::from_slice(cmd_bytes).ok()?;
        let obj = root.as_object()?;
        let op = obj.get("op").and_then(Value::as_str)?;
        let result: Result<Value, (&'static str, String)> = match op {
            "cached_service_allowed" => Ok(json!({ "allowed": self.cached_service_allowed() })),
            "set_services_running" => match obj.get("running").and_then(Value::as_bool) {
                Some(running) => {
                    self.set_services_running(running);
                    Ok(json!({}))
                }
                None => Err((
                    "invalid_argument",
                    "command.running must be a boolean".to_string(),
                )),
            },
            "is_validation_scheduled" => Ok(json!({ "scheduled": self.is_validation_scheduled() })),
            "reconcile_after_wake" => {
                self.reconcile_after_wake();
                Ok(json!({}))
            }
            _ => return None,
        };
        Some(match result {
            Ok(data) => json!({ "ok": true, "data": data }).to_string(),
            Err((code, message)) => json!({
                "ok": false,
                "error": {
                    "code": code,
                    "message": message,
                }
            })
            .to_string(),
        })
    }

    /// Dispatches one JSON engine command and returns the JSON envelope string.
    pub async fn execute_command_json(&self, cmd_bytes: &[u8]) -> String {
        if let Some(sync_reply) = self.try_execute_sync_command_json(cmd_bytes) {
            return sync_reply;
        }
        match self.execute_command_inner(cmd_bytes).await {
            Ok(data) => json!({ "ok": true, "data": data }).to_string(),
            Err((code, message)) => json!({
                "ok": false,
                "error": {
                    "code": code,
                    "message": message,
                }
            })
            .to_string(),
        }
    }

    async fn execute_command_inner(
        &self,
        cmd_bytes: &[u8],
    ) -> Result<Value, (&'static str, String)> {
        let root: Value = serde_json::from_slice(cmd_bytes)
            .map_err(|err| ("invalid_json", format!("command is not valid JSON: {err}")))?;
        let obj = root.as_object().ok_or((
            "invalid_argument",
            "command must be a JSON object".to_string(),
        ))?;
        let op = obj.get("op").and_then(Value::as_str).ok_or((
            "invalid_argument",
            "command.op must be a string".to_string(),
        ))?;

        match op {
            "initialize" => {
                self.initialize().await;
                Ok(json!({}))
            }
            "ensure_valid_license" => {
                let allowed = self.ensure_valid_license().await;
                Ok(json!({ "allowed": allowed }))
            }
            "validate_license" => {
                let info = self.validate_license().await;
                let raw_ts = self.inner.lock_actor().loaded_raw_timestamps;
                let info_json_b64 = encode_license_info_b64(&info, raw_ts)?;
                Ok(json!({ "info_json_b64": info_json_b64 }))
            }
            "activate_license" => {
                let key = obj.get("key").and_then(Value::as_str).ok_or((
                    "invalid_argument",
                    "command.key must be a string".to_string(),
                ))?;
                let result = self.activate_license(key).await;
                let (kind, message, limit) = match &result {
                    LicenseActivationResult::Success(msg) => ("success", Some(msg.as_str()), None),
                    LicenseActivationResult::AlreadyActivated => ("already_activated", None, None),
                    LicenseActivationResult::MachineLimit(limit) => {
                        ("machine_limit", None, Some(*limit))
                    }
                    LicenseActivationResult::InvalidKey => ("invalid_key", None, None),
                    LicenseActivationResult::NetworkError(msg) => {
                        ("network_error", Some(msg.as_str()), None)
                    }
                    LicenseActivationResult::Error(msg) => ("error", Some(msg.as_str()), None),
                };
                Ok(json!({
                    "kind": kind,
                    "message": message,
                    "limit": limit,
                    "error_message": result.error_message(),
                }))
            }
            "get_license_info" => {
                let info = self.get_license_info().await;
                let raw_ts = self.inner.lock_actor().loaded_raw_timestamps;
                let info_json_b64 = encode_license_info_b64(&info, raw_ts)?;
                Ok(json!({ "info_json_b64": info_json_b64 }))
            }
            "is_service_allowed" => {
                let allowed = self.is_service_allowed().await;
                Ok(json!({ "allowed": allowed }))
            }
            "wait_for_pending_retry" => {
                self.wait_for_pending_retry().await;
                Ok(json!({}))
            }
            _ => Err(("unknown_op", format!("unknown license engine op: {op}"))),
        }
    }

    // MARK: - Single-Flight Gate

    fn try_begin_validation(&self) -> Option<ValidationGuard> {
        self.try_begin_validation_with_deadline(None)
    }

    fn try_begin_validation_with_deadline(
        &self,
        deadline: Option<tokio::time::Instant>,
    ) -> Option<ValidationGuard> {
        self.inner
            .validating
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()?;
        *self.inner.lock_op_deadline() = deadline;
        self.inner.op_requests.store(0, Ordering::Release);
        Some(ValidationGuard {
            inner: Arc::clone(&self.inner),
        })
    }

    fn consume_request_budget(&self) -> Result<(), String> {
        let count = self.inner.op_requests.fetch_add(1, Ordering::AcqRel) + 1;
        if count > budget::MAX_REQUESTS_PER_OPERATION {
            log::error!(
                "License operation request budget exceeded ({count} > {})",
                budget::MAX_REQUESTS_PER_OPERATION
            );
            return Err("License operation request budget exceeded".to_string());
        }
        Ok(())
    }

    async fn wait_for_validation_idle(&self, deadline: tokio::time::Instant) -> bool {
        let wait_fut = async {
            loop {
                let notified = self.inner.validation_done.notified();
                if !self.inner.validating.load(Ordering::Acquire) {
                    return;
                }
                notified.await;
            }
        };
        tokio::time::timeout_at(deadline, wait_fut).await.is_ok()
    }

    fn record_verified_admission(&self, allowed: bool) {
        let mut actor = self.inner.lock_actor();
        actor.verified_admission_seq = actor.verified_admission_seq.wrapping_add(1);
        actor.last_verified_allowed = Some(allowed);
    }

    // MARK: - Core Lifecycle Logic

    async fn perform_ensure_valid_license_logic(&self) -> bool {
        log::info!("Checking license before starting service...");

        // Distinguish a genuinely absent `license.json` from a dangling symlink
        // (`lstat` does not follow symlinks). A dangling symlink returns `Ok`
        // and proceeds to `load_state()` which fails closed with 0 Keygen calls,
        // while an absent file (including inside a read-only parent directory)
        // skips lock creation and proceeds directly to `register_trial()`.
        if let Err(err) = std::fs::symlink_metadata(&self.inner.license_path) {
            if err.kind() == std::io::ErrorKind::NotFound {
                return self.register_trial().await;
            }
        }

        match self.load_state() {
            StateLoadOutcome::Absent => return self.register_trial().await,
            StateLoadOutcome::Untrusted => {
                log::error!("Cannot validate license: persisted state is untrusted");
                return false;
            }
            StateLoadOutcome::Loaded => {}
        }

        let current_state = self.get_state();

        // A state without any license reference cannot be validated.
        if current_state.license_key.is_none() && current_state.license_id.is_none() {
            return self.register_trial().await;
        }

        if current_state.deactivation_pending == Some(true) {
            let _ = self.complete_pending_deactivation(&current_state).await;
            return false;
        }

        let requires_admission_journal =
            current_state.license_key.is_some() || current_state.license_id.is_some();
        if requires_admission_journal && !self.begin_admission_transaction().await {
            return false;
        }

        match self.validate_state_with_api(&current_state).await {
            ValidationResult::Success {
                expires_at,
                machine_id,
                evidence,
            } => {
                let reactivated = machine_id.is_some();
                let mut candidate = self.get_state();
                rest_on(&mut candidate, &evidence);
                let is_trial = candidate.license_id.is_some() && candidate.license_key.is_none();
                candidate.status = if is_trial {
                    LicenseStatus::Trial
                } else {
                    LicenseStatus::Valid
                };
                candidate.expires_at = expires_at;
                if let Some(mid) = machine_id {
                    candidate.machine_id = Some(mid);
                    candidate.machine_reactivation_pending = Some(false);
                }
                if !self.save_candidate_state(&candidate) {
                    self.handle_persistence_failure().await;
                    return false;
                }
                if !self
                    .complete_authoritative_persistence(
                        AuthoritativeTransition::Verified(&evidence),
                        requires_admission_journal,
                        Some(candidate),
                    )
                    .await
                {
                    return false;
                }
                self.start_validation_timer(expires_at);
                self.notify_status_change(reactivated).await;
                log::info!("License validated successfully");
                true
            }

            ValidationResult::NetworkError => {
                if requires_admission_journal && !self.complete_admission_without_transition().await
                {
                    return false;
                }
                self.handle_network_error_fallback().await
            }

            ValidationResult::PersistenceFailure => false,

            ValidationResult::Blocked(reason) => {
                if requires_admission_journal && !self.complete_admission_without_transition().await
                {
                    return false;
                }
                self.set_admission_decision(Some(LicenseAdmissionDecision::DENIED));
                log::error!("License validation blocked: {reason}");
                false
            }

            ValidationResult::Expired(evidence) => {
                self.update_status_and_notify(
                    LicenseStatus::Expired,
                    &evidence,
                    requires_admission_journal,
                )
                .await;
                log::warn!("License expired (API confirmed)");
                false
            }

            ValidationResult::TrialExpired(evidence) => {
                self.update_status_and_notify(
                    LicenseStatus::TrialExpired,
                    &evidence,
                    requires_admission_journal,
                )
                .await;
                log::warn!("Trial expired (API confirmed)");
                false
            }

            ValidationResult::TrialNotFound => {
                self.recover_missing_trial(requires_admission_journal).await
            }

            ValidationResult::Suspended(evidence) | ValidationResult::Invalid(evidence) => {
                self.update_status_and_notify(
                    LicenseStatus::Invalid,
                    &evidence,
                    requires_admission_journal,
                )
                .await;
                log::warn!("License invalid/suspended (API confirmed)");
                false
            }
        }
    }

    async fn register_trial(&self) -> bool {
        log::info!("No license to validate, creating trial...");
        let success = self.start_trial_and_wait().await;
        if success {
            let expires_at = self.get_state().expires_at;
            self.start_validation_timer(expires_at);
        }
        success
    }

    async fn handle_network_error_fallback(&self) -> bool {
        let state = self.get_state();

        if self.inner.fail_closed_latch.is_engaged() {
            self.set_admission_decision(Some(LicenseAdmissionDecision::DENIED));
            log::error!("Network grace blocked by license fail-closed latch");
            self.arm_license_retry();
            return false;
        }

        // Read before the clock: the signed date of the stored answer is a floor for it.
        let proof = self.offline_proof(&state).await;

        let Some(now) = self.inner.trusted_now() else {
            self.set_admission_decision(Some(LicenseAdmissionDecision::DENIED));
            log::error!("Network grace blocked: local clock is behind verified server time");
            self.arm_license_retry();
            return false;
        };

        let Some(deadline) = fail_closed::effective_deadline(&state, proof.as_ref()) else {
            self.set_admission_decision(Some(LicenseAdmissionDecision::DENIED));
            log::warn!(
                "Network error but license state {} cannot run offline - services blocked",
                state.status.as_str()
            );
            self.arm_license_retry();
            return false;
        };

        if now < deadline {
            self.set_admission_decision(Some(LicenseAdmissionDecision::granted(deadline)));
            let hours_remaining = fail_closed::grace_hours_remaining(&state, proof.as_ref(), now);
            log::warn!(
                "Validation failed (network), within grace period ({hours_remaining}h remaining)"
            );
            self.start_validation_timer(Some(deadline));
            return true;
        }

        // Grace expired, or the license itself expired during grace.
        self.engage_fail_closed(LicenseFailClosedReason::NetworkGraceExpired);
        self.set_admission_decision(Some(LicenseAdmissionDecision::DENIED));
        log::error!("Validation failed: network error and grace period expired");
        false
    }

    async fn offline_proof(&self, state: &LicenseState) -> Option<LicenseOfflineProof> {
        let Some(receipt) = state.validation_receipt.as_ref() else {
            log::warn!("No signed license validation is stored, so the license cannot run offline");
            return None;
        };
        let validate_url = self.inner.client_config.validate_key_url();
        let evidence =
            match self
                .inner
                .verifier
                .verify_stored_receipt(receipt, "POST", &validate_url)
            {
                Ok(verified) => verified,
                Err(failure) => {
                    log::error!("Stored license validation rejected: {failure}");
                    return None;
                }
            };
        self.inner.trusted_clock.acknowledge_stored(&evidence);

        let Some(fingerprint) = self.resolved_fingerprint().await else {
            log::error!(
                "Machine identity unavailable, so the stored license validation cannot be matched to this Mac"
            );
            return None;
        };

        let proof = offline_proof_from_body(
            &receipt.body,
            evidence.server_time(),
            state.license_key.as_deref(),
            &fingerprint,
            &self.inner.client_config.trial_policy_id,
            &self.inner.client_config.product_id,
        );
        if proof.is_none() {
            log::error!("Stored license validation does not prove this machine's license");
        }
        proof
    }

    async fn update_status_and_notify(
        &self,
        status: LicenseStatus,
        evidence: &AuthoritativeEvidence,
        clearing_admission_journal: bool,
    ) {
        let mut candidate = self.get_state();
        candidate.status = status;
        candidate.validation_receipt = evidence.receipt().cloned();
        if !self.save_candidate_state(&candidate) {
            self.handle_persistence_failure().await;
            return;
        }
        if !self
            .complete_authoritative_persistence(
                AuthoritativeTransition::Verified(evidence),
                clearing_admission_journal,
                Some(candidate),
            )
            .await
        {
            return;
        }
        self.stop_validation_timer();
        self.notify_status_change(false).await;
    }

    fn block_reason(&self) -> Option<String> {
        let operation_interrupted = matches!(
            self.inner.store.load_admission_journal(),
            AdmissionJournalLoadResult::Loaded(_)
        );
        let (check_unanswered, machine_identity_unavailable) = {
            let actor = self.inner.lock_actor();
            let status = actor.state.status;
            let unanswered = actor.admission_decision == Some(LicenseAdmissionDecision::DENIED)
                && (fail_closed::is_runnable_status(status) || status == LicenseStatus::Unknown);
            (unanswered, actor.machine_identity_unavailable)
        };
        fail_closed::block_reason_message(
            self.inner.fail_closed_latch.reason(),
            self.inner.trusted_now().is_some(),
            self.inner.license_path.symlink_metadata().is_ok(),
            operation_interrupted,
            machine_identity_unavailable,
            check_unanswered,
        )
    }

    fn current_admission(&self) -> bool {
        if let Some(reason) = self.inner.fail_closed_latch.reason() {
            log::warn!(
                "Service blocked by license fail-closed latch: {}",
                reason.as_str()
            );
            return self.publish_admission(false);
        }
        let Some(now) = self.inner.trusted_now() else {
            log::error!("Service blocked: local clock is behind verified server time");
            return self.publish_admission(false);
        };
        let (decided, has_verified) = {
            let actor = self.inner.lock_actor();
            let decided = actor
                .resolve_admission(now)
                .unwrap_or_else(|| fail_closed::allows_service(&actor.state, now));
            (decided, actor.last_verified_allowed.is_some())
        };
        if !decided || has_verified {
            self.publish_admission(decided);
        }
        decided
    }

    fn publish_admission(&self, allowed: bool) -> bool {
        self.inner
            .cached_admission
            .store(allowed, Ordering::Release);
        allowed
    }

    // MARK: - Unified API Validation

    async fn validate_state_with_api(&self, state: &LicenseState) -> ValidationResult {
        if state.deactivation_pending == Some(true) {
            return ValidationResult::Blocked("License deactivation is pending".to_string());
        }

        let is_trial_license = matches!(
            state.status,
            LicenseStatus::Trial | LicenseStatus::TrialExpired
        ) || (state.status == LicenseStatus::Invalid
            && state.license_id.is_some()
            && state.license_key.is_none());

        if is_trial_license {
            return match self.lookup_trial_with_api().await {
                TrialLookupResult::Active {
                    expires_at,
                    evidence,
                    ..
                } => ValidationResult::Success {
                    expires_at,
                    machine_id: None,
                    evidence,
                },
                TrialLookupResult::Ended { evidence, .. } => {
                    ValidationResult::TrialExpired(evidence)
                }
                TrialLookupResult::NotFound => ValidationResult::TrialNotFound,
                TrialLookupResult::NetworkError(message) => {
                    log::warn!("Trial status check failed: {message}");
                    ValidationResult::NetworkError
                }
            };
        }

        if let Some(license_key) = state.license_key.as_deref() {
            return match self
                .validate_key_with_api(
                    license_key,
                    ValidationTarget::InstalledLicense {
                        verified_license_id: None,
                        stored_receipt: state.validation_receipt.as_ref(),
                    },
                )
                .await
            {
                KeyValidationResult::Valid {
                    license_id,
                    expires_at,
                    evidence,
                } => {
                    if let Some(expiry) = expires_at {
                        if evidence.server_time() >= expiry {
                            return ValidationResult::Expired(evidence);
                        }
                    }
                    if state.machine_reactivation_pending == Some(true) {
                        return self
                            .reactivate_machine_for_validation(
                                license_key,
                                &license_id,
                                expires_at,
                                Some(evidence),
                            )
                            .await;
                    }
                    ValidationResult::Success {
                        expires_at,
                        machine_id: None,
                        evidence,
                    }
                }
                KeyValidationResult::MachineActivationRequired {
                    license_id,
                    expires_at,
                    ..
                } => {
                    self.reactivate_machine_for_validation(
                        license_key,
                        &license_id,
                        expires_at,
                        None,
                    )
                    .await
                }
                KeyValidationResult::Expired { evidence } => ValidationResult::Expired(evidence),
                KeyValidationResult::Suspended { evidence } => {
                    ValidationResult::Suspended(evidence)
                }
                KeyValidationResult::Invalid { evidence } => ValidationResult::Invalid(evidence),
                KeyValidationResult::NetworkError(_) => ValidationResult::NetworkError,
            };
        }

        ValidationResult::Blocked("No license key or trial to validate".to_string())
    }

    async fn reactivate_machine_for_validation(
        &self,
        license_key: &str,
        license_id: &str,
        expires_at: Option<f64>,
        validated: Option<AuthoritativeEvidence>,
    ) -> ValidationResult {
        let mut pending = self.get_state();
        pending.license_id = Some(license_id.to_string());
        pending.machine_id = None;
        pending.machine_reactivation_pending = Some(true);
        pending.validation_receipt = None;
        if !self.save_candidate_state(&pending) {
            self.handle_persistence_failure().await;
            return ValidationResult::PersistenceFailure;
        }
        self.inner.lock_actor().state = pending;

        match self
            .activate_machine_with_api(license_key, license_id)
            .await
        {
            MachineActivationResult::Success {
                machine_id,
                evidence: activation,
            }
            | MachineActivationResult::AlreadyActivated {
                machine_id,
                evidence: activation,
            } => {
                let standing = validated.unwrap_or(activation);
                match self
                    .verdict_on_activated_key(license_key, license_id, true, standing, expires_at)
                    .await
                {
                    ActivatedKeyVerdict::Stands {
                        evidence,
                        expires_at,
                    } => ValidationResult::Success {
                        expires_at,
                        machine_id: Some(machine_id),
                        evidence,
                    },
                    ActivatedKeyVerdict::Rejected(KeyRejection::Invalid, evidence) => {
                        ValidationResult::Invalid(evidence)
                    }
                    ActivatedKeyVerdict::Rejected(KeyRejection::Expired, evidence) => {
                        ValidationResult::Expired(evidence)
                    }
                    ActivatedKeyVerdict::Rejected(KeyRejection::Suspended, evidence) => {
                        ValidationResult::Suspended(evidence)
                    }
                }
            }
            MachineActivationResult::NetworkError(_)
            | MachineActivationResult::UnrecognizedRejection(_) => ValidationResult::NetworkError,
            MachineActivationResult::MachineLimit { evidence, .. }
            | MachineActivationResult::Error { evidence, .. } => {
                ValidationResult::Invalid(evidence)
            }
        }
    }

    async fn verdict_on_activated_key(
        &self,
        key: &str,
        license_id: &str,
        is_installed: bool,
        standing: AuthoritativeEvidence,
        expires_at: Option<f64>,
    ) -> ActivatedKeyVerdict {
        let target = if is_installed {
            ValidationTarget::InstalledLicense {
                verified_license_id: Some(license_id),
                stored_receipt: None,
            }
        } else {
            ValidationTarget::CandidateKey
        };
        match self.validate_key_with_api(key, target).await {
            KeyValidationResult::Valid {
                license_id: renewed_id,
                expires_at: renewed_expiry,
                evidence,
            } if renewed_id == license_id => ActivatedKeyVerdict::Stands {
                evidence,
                expires_at: renewed_expiry,
            },
            KeyValidationResult::Valid { .. }
            | KeyValidationResult::MachineActivationRequired { .. }
            | KeyValidationResult::NetworkError(_) => ActivatedKeyVerdict::Stands {
                evidence: standing,
                expires_at,
            },
            KeyValidationResult::Invalid { evidence } => {
                ActivatedKeyVerdict::Rejected(KeyRejection::Invalid, evidence)
            }
            KeyValidationResult::Expired { evidence } => {
                ActivatedKeyVerdict::Rejected(KeyRejection::Expired, evidence)
            }
            KeyValidationResult::Suspended { evidence } => {
                ActivatedKeyVerdict::Rejected(KeyRejection::Suspended, evidence)
            }
        }
    }

    // MARK: - Activation

    async fn perform_activation(&self, key: &str) -> LicenseActivationResult {
        log::info!("Attempting to activate license...");

        if !self.begin_admission_transaction().await {
            return LicenseActivationResult::Error(
                "Failed to start durable license operation".to_string(),
            );
        }
        let current_state = self.get_state();
        let installed_key = current_state.license_key;
        let is_installed_runnable = installed_key.as_deref() == Some(key)
            && fail_closed::is_runnable_status(current_state.status)
            && current_state.validation_receipt.is_some();
        let validation_target = if is_installed_runnable {
            ValidationTarget::InstalledLicense {
                verified_license_id: None,
                stored_receipt: current_state.validation_receipt.as_ref(),
            }
        } else {
            ValidationTarget::CandidateKey
        };

        match self.validate_key_with_api(key, validation_target).await {
            KeyValidationResult::Valid {
                license_id,
                expires_at: validated_expiry,
                evidence,
            } => {
                self.finish_activation_after_key_check(
                    key,
                    &license_id,
                    validated_expiry,
                    Some(evidence),
                    installed_key.as_deref(),
                    is_installed_runnable,
                )
                .await
            }
            KeyValidationResult::MachineActivationRequired {
                license_id,
                expires_at: validated_expiry,
                ..
            } => {
                self.finish_activation_after_key_check(
                    key,
                    &license_id,
                    validated_expiry,
                    None,
                    installed_key.as_deref(),
                    is_installed_runnable,
                )
                .await
            }
            KeyValidationResult::Invalid { evidence } => {
                self.reject_activation(
                    KeyRejection::Invalid,
                    &evidence,
                    key,
                    installed_key.as_deref(),
                )
                .await
            }
            KeyValidationResult::Expired { evidence } => {
                self.reject_activation(
                    KeyRejection::Expired,
                    &evidence,
                    key,
                    installed_key.as_deref(),
                )
                .await
            }
            KeyValidationResult::Suspended { evidence } => {
                self.reject_activation(
                    KeyRejection::Suspended,
                    &evidence,
                    key,
                    installed_key.as_deref(),
                )
                .await
            }
            KeyValidationResult::NetworkError(message) => {
                if !self.complete_admission_without_transition().await {
                    return LicenseActivationResult::Error(
                        "Failed to complete durable license operation".to_string(),
                    );
                }
                LicenseActivationResult::NetworkError(message)
            }
        }
    }

    async fn finish_activation_after_key_check(
        &self,
        key: &str,
        license_id: &str,
        validated_expiry: Option<f64>,
        validated: Option<AuthoritativeEvidence>,
        installed_key: Option<&str>,
        is_installed: bool,
    ) -> LicenseActivationResult {
        let activation_result = self.activate_machine_with_api(key, license_id).await;
        match activation_result {
            MachineActivationResult::Success {
                machine_id,
                evidence: activation,
            } => {
                let standing = validated.unwrap_or(activation);
                let (evidence, expires_at) = match self
                    .verdict_on_activated_key(
                        key,
                        license_id,
                        is_installed,
                        standing,
                        validated_expiry,
                    )
                    .await
                {
                    ActivatedKeyVerdict::Stands {
                        evidence,
                        expires_at,
                    } => (evidence, expires_at),
                    ActivatedKeyVerdict::Rejected(rejection, answer) => {
                        return self
                            .reject_activation(rejection, &answer, key, installed_key)
                            .await;
                    }
                };
                if let Some(err) = self
                    .persist_activated_license(key, license_id, &machine_id, expires_at, &evidence)
                    .await
                {
                    return err;
                }
                log::info!("License activated successfully");
                LicenseActivationResult::Success("License activated successfully".to_string())
            }
            MachineActivationResult::AlreadyActivated {
                machine_id,
                evidence: activation,
            } => {
                let standing = validated.unwrap_or(activation);
                let (evidence, expires_at) = match self
                    .verdict_on_activated_key(
                        key,
                        license_id,
                        is_installed,
                        standing,
                        validated_expiry,
                    )
                    .await
                {
                    ActivatedKeyVerdict::Stands {
                        evidence,
                        expires_at,
                    } => (evidence, expires_at),
                    ActivatedKeyVerdict::Rejected(rejection, answer) => {
                        return self
                            .reject_activation(rejection, &answer, key, installed_key)
                            .await;
                    }
                };
                if let Some(err) = self
                    .persist_activated_license(key, license_id, &machine_id, expires_at, &evidence)
                    .await
                {
                    return err;
                }
                LicenseActivationResult::AlreadyActivated
            }
            MachineActivationResult::MachineLimit { limit, .. } => {
                if !self.complete_admission_without_transition().await {
                    return LicenseActivationResult::Error(
                        "Failed to complete durable license operation".to_string(),
                    );
                }
                LicenseActivationResult::MachineLimit(limit)
            }
            MachineActivationResult::NetworkError(message) => {
                if !self.complete_admission_without_transition().await {
                    return LicenseActivationResult::Error(
                        "Failed to complete durable license operation".to_string(),
                    );
                }
                LicenseActivationResult::NetworkError(message)
            }
            MachineActivationResult::Error { message, .. }
            | MachineActivationResult::UnrecognizedRejection(message) => {
                if !self.complete_admission_without_transition().await {
                    return LicenseActivationResult::Error(
                        "Failed to complete durable license operation".to_string(),
                    );
                }
                LicenseActivationResult::Error(message)
            }
        }
    }

    async fn persist_activated_license(
        &self,
        key: &str,
        license_id: &str,
        machine_id: &str,
        expires_at: Option<f64>,
        evidence: &AuthoritativeEvidence,
    ) -> Option<LicenseActivationResult> {
        let mut candidate = self.get_state();
        candidate.license_key = Some(key.to_string());
        candidate.license_id = Some(license_id.to_string());
        candidate.machine_id = Some(machine_id.to_string());
        candidate.status = LicenseStatus::Valid;
        candidate.expires_at = expires_at;
        rest_on(&mut candidate, evidence);
        candidate.deactivation_pending = Some(false);
        candidate.machine_reactivation_pending = Some(false);

        if !self.save_candidate_state(&candidate) {
            self.handle_persistence_failure().await;
            return Some(LicenseActivationResult::Error(
                "Failed to save license state".to_string(),
            ));
        }
        if !self
            .complete_authoritative_persistence(
                AuthoritativeTransition::Verified(evidence),
                true,
                Some(candidate),
            )
            .await
        {
            return Some(LicenseActivationResult::Error(
                "Failed to complete durable license operation".to_string(),
            ));
        }
        self.start_validation_timer(expires_at);
        self.notify_status_change(false).await;
        None
    }

    async fn reject_activation(
        &self,
        rejection: KeyRejection,
        evidence: &AuthoritativeEvidence,
        key: &str,
        installed_key: Option<&str>,
    ) -> LicenseActivationResult {
        let status = if rejection == KeyRejection::Expired {
            LicenseStatus::Expired
        } else {
            LicenseStatus::Invalid
        };
        if !self
            .settle_rejected_activation(key, installed_key, status, evidence)
            .await
        {
            return LicenseActivationResult::Error(
                "Failed to complete durable license operation".to_string(),
            );
        }
        match rejection {
            KeyRejection::Invalid => LicenseActivationResult::InvalidKey,
            KeyRejection::Expired => {
                LicenseActivationResult::Error("License has expired".to_string())
            }
            KeyRejection::Suspended => {
                LicenseActivationResult::Error("License has been suspended".to_string())
            }
        }
    }

    /// A rejected candidate key is only reported; the installed license stays
    /// untouched. Re-entering the installed key applies its own rejection.
    async fn settle_rejected_activation(
        &self,
        key: &str,
        installed_key: Option<&str>,
        status: LicenseStatus,
        evidence: &AuthoritativeEvidence,
    ) -> bool {
        if installed_key != Some(key) {
            return self.complete_admission_without_transition().await;
        }
        log::warn!("Installed license key was rejected: {}", status.as_str());
        self.update_status_and_notify(status, evidence, true).await;
        true
    }

    // MARK: - Pending Deactivation

    async fn complete_pending_deactivation(&self, pending_state: &LicenseState) -> bool {
        let (Some(license_key), Some(machine_id)) = (
            pending_state.license_key.as_deref(),
            pending_state.machine_id.as_deref(),
        ) else {
            return self.finalize_deactivation(pending_state).await;
        };
        if !self
            .deactivate_machine_with_api(license_key, machine_id)
            .await
        {
            return false;
        }
        self.finalize_deactivation(pending_state).await
    }

    async fn finalize_deactivation(&self, pending_state: &LicenseState) -> bool {
        let mut candidate = pending_state.clone();
        candidate.license_key = None;
        candidate.license_id = None;
        candidate.machine_id = None;
        candidate.status = LicenseStatus::TrialExpired;
        candidate.expires_at = None;
        candidate.last_validated_at = None;
        candidate.validation_receipt = None;
        candidate.deactivation_pending = Some(false);
        candidate.machine_reactivation_pending = Some(false);

        if !self.save_candidate_state(&candidate) {
            self.handle_persistence_failure().await;
            return false;
        }
        if !self
            .complete_authoritative_persistence(
                AuthoritativeTransition::RightsReducing,
                true,
                Some(candidate),
            )
            .await
        {
            return false;
        }
        self.inner.lock_actor().machine_identity_unavailable = false;
        self.notify_status_change(false).await;
        log::info!("License deactivated");
        true
    }

    // MARK: - Trial Management

    async fn start_trial_and_wait(&self) -> bool {
        if self.resolved_fingerprint().await.is_none() {
            log::error!("Cannot start trial: machine identity unavailable");
            self.set_admission_decision(Some(LicenseAdmissionDecision::DENIED));
            self.arm_license_retry();
            return false;
        }

        match self.lookup_trial_with_api().await {
            TrialLookupResult::Active {
                license_id,
                expires_at,
                evidence,
            } => {
                log::info!("Existing trial found for this machine");
                return self.adopt_trial(&license_id, expires_at, &evidence).await;
            }
            TrialLookupResult::Ended {
                license_id,
                evidence,
            } => {
                return self.adopt_ended_trial(&license_id, &evidence).await;
            }
            TrialLookupResult::NetworkError(message) => {
                return self.defer_trial_registration(&message);
            }
            TrialLookupResult::NotFound => {}
        }

        let Some(fingerprint) = self.resolved_fingerprint().await else {
            return self.defer_trial_registration("Machine identity unavailable");
        };

        match self.register_trial_with_api(&fingerprint).await {
            TrialRegistrationResult::Success {
                license_id,
                expires_at,
                evidence,
            } => {
                log::info!("Trial started, expires at {expires_at}");
                // The create answer cannot be stored as a receipt, so look up
                // once for a signed validate-key answer that can run offline.
                match self.lookup_trial_with_api().await {
                    TrialLookupResult::Active {
                        license_id: lid,
                        expires_at: exp,
                        evidence: receipt,
                    } => self.adopt_trial(&lid, exp, &receipt).await,
                    TrialLookupResult::Ended {
                        license_id: lid,
                        evidence: receipt,
                    } => self.adopt_ended_trial(&lid, &receipt).await,
                    TrialLookupResult::NotFound | TrialLookupResult::NetworkError(_) => {
                        self.adopt_trial(&license_id, Some(expires_at), &evidence)
                            .await
                    }
                }
            }
            TrialRegistrationResult::KeyTaken => match self.lookup_trial_with_api().await {
                TrialLookupResult::Active {
                    license_id,
                    expires_at,
                    evidence,
                } => {
                    log::info!("Trial already registered for this machine");
                    self.adopt_trial(&license_id, expires_at, &evidence).await
                }
                TrialLookupResult::Ended {
                    license_id,
                    evidence,
                } => self.adopt_ended_trial(&license_id, &evidence).await,
                TrialLookupResult::NotFound => {
                    self.defer_trial_registration("Trial key is taken but no trial was found")
                }
                TrialLookupResult::NetworkError(message) => self.defer_trial_registration(&message),
            },
            TrialRegistrationResult::Retryable(message) => self.defer_trial_registration(&message),
        }
    }

    async fn adopt_trial(
        &self,
        license_id: &str,
        expires_at: Option<f64>,
        evidence: &AuthoritativeEvidence,
    ) -> bool {
        self.adopt_trial_with_journal(license_id, expires_at, evidence, false)
            .await
    }

    async fn adopt_trial_with_journal(
        &self,
        license_id: &str,
        expires_at: Option<f64>,
        evidence: &AuthoritativeEvidence,
        clearing_admission_journal: bool,
    ) -> bool {
        let mut candidate = self.get_state();
        candidate.status = LicenseStatus::Trial;
        candidate.expires_at = expires_at;
        candidate.license_id = Some(license_id.to_string());
        rest_on(&mut candidate, evidence);
        candidate.deactivation_pending = Some(false);
        candidate.machine_reactivation_pending = Some(false);

        if !self.save_candidate_state(&candidate) {
            self.handle_persistence_failure().await;
            return false;
        }
        let clearing_journal =
            clearing_admission_journal || self.inner.lock_actor().admission_recovery_required;
        if !self
            .complete_authoritative_persistence(
                AuthoritativeTransition::Verified(evidence),
                clearing_journal,
                Some(candidate),
            )
            .await
        {
            return false;
        }
        self.notify_status_change(false).await;
        true
    }

    async fn adopt_ended_trial(&self, license_id: &str, evidence: &AuthoritativeEvidence) -> bool {
        self.adopt_ended_trial_with_journal(license_id, evidence, false)
            .await
    }

    async fn adopt_ended_trial_with_journal(
        &self,
        license_id: &str,
        evidence: &AuthoritativeEvidence,
        clearing_admission_journal: bool,
    ) -> bool {
        log::warn!("Trial for this machine has ended");
        let mut candidate = self.get_state();
        candidate.status = LicenseStatus::TrialExpired;
        candidate.license_id = Some(license_id.to_string());
        rest_on(&mut candidate, evidence);

        if !self.save_candidate_state(&candidate) {
            self.handle_persistence_failure().await;
            return false;
        }
        let clearing_journal =
            clearing_admission_journal || self.inner.lock_actor().admission_recovery_required;
        if !self
            .complete_authoritative_persistence(
                AuthoritativeTransition::Verified(evidence),
                clearing_journal,
                Some(candidate),
            )
            .await
        {
            return false;
        }
        self.stop_validation_timer();
        self.notify_status_change(false).await;
        false
    }

    fn defer_trial_registration(&self, message: &str) -> bool {
        log::error!("Trial registration unavailable: {message}");
        self.set_admission_decision(Some(LicenseAdmissionDecision::DENIED));
        self.arm_license_retry();
        false
    }

    /// Re-registers a trial after an unbound `NOT_FOUND` lookup while keeping
    /// the installed trial state and signed receipt intact until a new or
    /// existing server-signed trial verdict arrives. If re-registration cannot
    /// confirm a verdict, falls back to verified offline grace (fail-closed at
    /// 72 h or trial expiry) instead of dropping protection immediately.
    async fn recover_missing_trial(&self, requires_admission_journal: bool) -> bool {
        log::warn!("Trial lookup returned NOT_FOUND; attempting re-registration");
        let Some(fingerprint) = self.resolved_fingerprint().await else {
            if requires_admission_journal && !self.complete_admission_without_transition().await {
                return false;
            }
            return self.handle_network_error_fallback().await;
        };

        match self.register_trial_with_api(&fingerprint).await {
            TrialRegistrationResult::Success {
                license_id,
                expires_at,
                evidence,
            } => {
                log::info!("Trial started, expires at {expires_at}");
                let (adopted, timer_deadline) = match self.lookup_trial_with_api().await {
                    TrialLookupResult::Active {
                        license_id: lid,
                        expires_at: exp,
                        evidence: receipt,
                    } => (
                        self.adopt_trial_with_journal(
                            &lid,
                            exp,
                            &receipt,
                            requires_admission_journal,
                        )
                        .await,
                        exp,
                    ),
                    TrialLookupResult::Ended {
                        license_id: lid,
                        evidence: receipt,
                    } => {
                        let _ = self
                            .adopt_ended_trial_with_journal(
                                &lid,
                                &receipt,
                                requires_admission_journal,
                            )
                            .await;
                        return false;
                    }
                    TrialLookupResult::NotFound | TrialLookupResult::NetworkError(_) => (
                        self.adopt_trial_with_journal(
                            &license_id,
                            Some(expires_at),
                            &evidence,
                            requires_admission_journal,
                        )
                        .await,
                        Some(expires_at),
                    ),
                };
                if adopted {
                    self.start_validation_timer(timer_deadline);
                }
                adopted
            }
            TrialRegistrationResult::KeyTaken => match self.lookup_trial_with_api().await {
                TrialLookupResult::Active {
                    license_id,
                    expires_at,
                    evidence,
                } => {
                    log::info!("Trial already registered for this machine");
                    let adopted = self
                        .adopt_trial_with_journal(
                            &license_id,
                            expires_at,
                            &evidence,
                            requires_admission_journal,
                        )
                        .await;
                    if adopted {
                        self.start_validation_timer(expires_at);
                    }
                    adopted
                }
                TrialLookupResult::Ended {
                    license_id,
                    evidence,
                } => {
                    let _ = self
                        .adopt_ended_trial_with_journal(
                            &license_id,
                            &evidence,
                            requires_admission_journal,
                        )
                        .await;
                    false
                }
                TrialLookupResult::NotFound | TrialLookupResult::NetworkError(_) => {
                    if requires_admission_journal
                        && !self.complete_admission_without_transition().await
                    {
                        return false;
                    }
                    self.handle_network_error_fallback().await
                }
            },
            TrialRegistrationResult::Retryable(message) => {
                log::warn!(
                    "Trial re-registration failed ({message}); keeping stored receipt for offline grace"
                );
                if requires_admission_journal && !self.complete_admission_without_transition().await
                {
                    return false;
                }
                self.handle_network_error_fallback().await
            }
        }
    }

    // MARK: - Scheduled Validation

    async fn perform_validation(&self) {
        let Some(_guard) = self.try_begin_validation() else {
            // The operation holding the gate may end without a verdict, and
            // the timer that called this is not rearmed, so arm retry.
            log::info!("License validation already in progress, retrying later");
            self.arm_license_retry();
            return;
        };
        self.perform_validation_logic().await;
        let allowed = self.current_admission();
        self.record_verified_admission(allowed);
        let _ = self.publish_admission(allowed);
    }

    async fn perform_validation_logic(&self) {
        let current_state = self.get_state();
        let requires_admission_journal =
            current_state.license_key.is_some() || current_state.license_id.is_some();
        if requires_admission_journal && !self.begin_admission_transaction().await {
            return;
        }

        match self.validate_state_with_api(&current_state).await {
            ValidationResult::Success {
                expires_at,
                machine_id,
                evidence,
            } => {
                let previous_status = current_state.status;
                let reactivated = machine_id.is_some();
                let mut candidate = self.get_state();
                rest_on(&mut candidate, &evidence);
                let is_trial = candidate.license_id.is_some() && candidate.license_key.is_none();
                candidate.status = if is_trial {
                    LicenseStatus::Trial
                } else {
                    LicenseStatus::Valid
                };
                candidate.expires_at = expires_at;
                if let Some(mid) = machine_id {
                    candidate.machine_id = Some(mid);
                    candidate.machine_reactivation_pending = Some(false);
                }
                if !self.save_candidate_state(&candidate) {
                    self.handle_persistence_failure().await;
                    return;
                }
                if !self
                    .complete_authoritative_persistence(
                        AuthoritativeTransition::Verified(&evidence),
                        requires_admission_journal,
                        Some(candidate),
                    )
                    .await
                {
                    return;
                }
                if !matches!(previous_status, LicenseStatus::Trial | LicenseStatus::Valid) {
                    log::info!(
                        "Scheduled validation: License renewed from {}",
                        previous_status.as_str()
                    );
                }
                self.start_validation_timer(expires_at);
                self.notify_status_change(reactivated).await;
            }

            ValidationResult::NetworkError => {
                if requires_admission_journal && !self.complete_admission_without_transition().await
                {
                    return;
                }
                let allowed = self.handle_network_error_fallback().await;
                if !allowed {
                    self.notify_status_change(true).await;
                }
            }

            ValidationResult::PersistenceFailure => {}

            ValidationResult::Blocked(reason) => {
                if requires_admission_journal && !self.complete_admission_without_transition().await
                {
                    return;
                }
                self.set_admission_decision(Some(LicenseAdmissionDecision::DENIED));
                log::error!("Scheduled validation blocked: {reason}");
                self.notify_status_change(true).await;
            }

            ValidationResult::Expired(evidence) => {
                self.update_status_and_notify(
                    LicenseStatus::Expired,
                    &evidence,
                    requires_admission_journal,
                )
                .await;
                log::warn!("Scheduled validation: License expired");
            }

            ValidationResult::Suspended(evidence) | ValidationResult::Invalid(evidence) => {
                self.update_status_and_notify(
                    LicenseStatus::Invalid,
                    &evidence,
                    requires_admission_journal,
                )
                .await;
                log::warn!("Scheduled validation: License invalid/suspended");
            }

            ValidationResult::TrialExpired(evidence) => {
                self.update_status_and_notify(
                    LicenseStatus::TrialExpired,
                    &evidence,
                    requires_admission_journal,
                )
                .await;
                log::warn!("Scheduled validation: Trial expired");
            }

            ValidationResult::TrialNotFound => {
                let allowed = self.recover_missing_trial(requires_admission_journal).await;
                if !allowed {
                    self.notify_status_change(true).await;
                }
            }
        }
    }

    fn start_validation_timer(&self, deadline: Option<f64>) {
        self.start_validation_timer_with_target(deadline, deadline);
    }

    fn start_validation_timer_with_target(
        &self,
        stored_deadline: Option<f64>,
        next_check_deadline: Option<f64>,
    ) {
        if self.inner.shutdown.load(Ordering::Acquire) {
            return;
        }
        let now = self
            .inner
            .trusted_now()
            .unwrap_or_else(|| self.inner.wall_now());
        let interval = fail_closed::validation_schedule_next_interval(
            now,
            next_check_deadline,
            VALIDATION_INTERVAL_SECS,
        );

        let mut timer = self.inner.lock_timer();
        timer.requested_deadline = stored_deadline;
        if !timer.services_running || self.inner.shutdown.load(Ordering::Acquire) {
            return;
        }
        timer.scheduled_due_unix = Some(now + interval);
        timer.generation = timer.generation.wrapping_add(1);
        let generation = timer.generation;
        if let Some(prev) = timer.handle.take() {
            prev.abort();
        }
        let weak: Weak<LicenseManagerInner> = Arc::downgrade(&self.inner);
        let handle = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs_f64(interval)).await;
            let Some(inner) = weak.upgrade() else {
                return;
            };
            {
                let mut t = inner.lock_timer();
                if !t.services_running
                    || t.generation != generation
                    || inner.shutdown.load(Ordering::Acquire)
                {
                    return;
                }
                t.scheduled_due_unix = None;
                let abort_handle = t.handle.take().map(|h| h.abort_handle());
                t.active_validation = abort_handle;
            }
            let manager = LicenseManager {
                inner: Arc::clone(&inner),
            };
            manager.perform_validation().await;
            let mut t = inner.lock_timer();
            if t.generation == generation {
                t.active_validation = None;
            }
        });
        timer.handle = Some(handle);
    }

    fn stop_validation_timer(&self) {
        let mut timer = self.inner.lock_timer();
        timer.scheduled_due_unix = None;
        timer.generation = timer.generation.wrapping_add(1);
        if let Some(handle) = timer.handle.take() {
            handle.abort();
        }
    }

    // MARK: - License-Owned Retry

    fn arm_license_retry(&self) {
        if self.inner.shutdown.load(Ordering::Acquire) {
            return;
        }
        let mut retry = self.inner.lock_retry();
        if self.inner.shutdown.load(Ordering::Acquire) {
            return;
        }
        if retry.done_rx.is_some() {
            retry.retry_requested = true;
            return;
        }
        let (tx, rx) = watch::channel(false);
        retry.done_tx = Some(tx.clone());
        retry.done_rx = Some(rx);
        retry.retry_requested = false;

        let policy = self.inner.retry_policy;
        let retry_sleep = self.inner.retry_sleep.clone();
        let weak: Weak<LicenseManagerInner> = Arc::downgrade(&self.inner);
        let handle = tokio::spawn(async move {
            let mut attempt: i64 = 1;
            loop {
                if let Some(max_attempts) = policy.max_attempts {
                    if attempt > max_attempts as i64 {
                        if let Some(inner) = weak.upgrade() {
                            let mut r = inner.lock_retry();
                            r.handle = None;
                            r.done_rx = None;
                            r.done_tx = None;
                            r.retry_requested = false;
                        }
                        break;
                    }
                }
                let delay = policy.delay_for_attempt(attempt).max(0.0);
                if let Some(sleep_fn) = retry_sleep.as_ref() {
                    let sleep_fn = Arc::clone(sleep_fn);
                    let _ = tokio::task::spawn_blocking(move || (sleep_fn)(delay)).await;
                } else {
                    tokio::time::sleep(Duration::from_secs_f64(delay)).await;
                }
                let Some(inner) = weak.upgrade() else {
                    break;
                };
                if inner.shutdown.load(Ordering::Acquire) {
                    let mut r = inner.lock_retry();
                    r.handle = None;
                    r.done_rx = None;
                    r.done_tx = None;
                    r.retry_requested = false;
                    break;
                }
                {
                    let mut r = inner.lock_retry();
                    r.retry_requested = false;
                }
                let manager = LicenseManager {
                    inner: Arc::clone(&inner),
                };
                let succeeded = manager.retry_valid_license().await;
                // Decide continuation and relinquish ownership under one mutex
                // hold so a concurrent arm_license_retry() can never be dropped.
                let mut r = inner.lock_retry();
                if succeeded || !r.retry_requested || inner.shutdown.load(Ordering::Acquire) {
                    r.handle = None;
                    r.done_rx = None;
                    r.done_tx = None;
                    r.retry_requested = false;
                    break;
                }
                attempt += 1;
            }
            let _ = tx.send(true);
        });
        retry.handle = Some(handle);
    }

    async fn retry_valid_license(&self) -> bool {
        self.initialize().await;
        let Some(_guard) = self.try_begin_validation() else {
            log::info!("License retry deferred: another license operation is in progress");
            self.arm_license_retry();
            return false;
        };
        let was_allowed = self.cached_service_allowed();
        let services_running = self.inner.lock_timer().services_running;
        let result = self.perform_ensure_valid_license_logic().await;
        self.record_verified_admission(result);
        let allowed = self.publish_admission(result);
        if allowed || was_allowed || services_running {
            self.notify_status_change(true).await;
        }
        allowed
    }

    // MARK: - Machine Fingerprint

    async fn resolved_fingerprint(&self) -> Option<String> {
        let provider = Arc::clone(&self.inner.fingerprint_provider);
        let fingerprint = tokio::task::spawn_blocking(move || (provider)())
            .await
            .ok()
            .flatten();
        self.inner.lock_actor().machine_identity_unavailable = fingerprint.is_none();
        fingerprint
    }

    // MARK: - State Persistence

    fn get_state(&self) -> LicenseState {
        self.inner.lock_actor().state.clone()
    }

    fn set_admission_decision(&self, decision: Option<LicenseAdmissionDecision>) {
        self.inner.lock_actor().admission_decision = decision;
    }

    fn restore_fail_closed_latch(&self) {
        match self.inner.store.load_fail_closed_state() {
            FailClosedStateLoadResult::Missing => {}
            FailClosedStateLoadResult::Loaded(persisted) => {
                let reason = persisted.reason;
                self.inner.fail_closed_latch.restore(persisted);
                self.set_admission_decision(Some(LicenseAdmissionDecision::DENIED));
                log::warn!("Restored license fail-closed latch: {}", reason.as_str());
            }
            FailClosedStateLoadResult::Invalid(reason) => {
                log::error!("License fail-closed state is invalid: {reason}");
                self.engage_fail_closed(LicenseFailClosedReason::StateLoadFailed);
                self.set_admission_decision(Some(LicenseAdmissionDecision::DENIED));
            }
            FailClosedStateLoadResult::IoFailure(reason) => {
                log::error!("Failed to read license fail-closed state: {reason}");
                self.engage_fail_closed(LicenseFailClosedReason::StateLoadFailed);
                self.set_admission_decision(Some(LicenseAdmissionDecision::DENIED));
            }
        }
    }

    fn restore_admission_journal(&self) {
        match self.inner.store.load_admission_journal() {
            AdmissionJournalLoadResult::Missing => {}
            AdmissionJournalLoadResult::Loaded(entry) => {
                self.inner
                    .fail_closed_latch
                    .restore(LicenseFailClosedState {
                        reason: LicenseFailClosedReason::StatePersistenceFailed,
                        engaged_at: Some(entry.armed_at),
                    });
                {
                    let mut actor = self.inner.lock_actor();
                    actor.admission_journal_armed = true;
                    actor.admission_recovery_required = true;
                    actor.admission_decision = Some(LicenseAdmissionDecision::DENIED);
                }
                log::warn!(
                    "Restored incomplete authoritative license operation in fail-closed mode"
                );
            }
            AdmissionJournalLoadResult::Invalid(reason) => {
                log::error!("License admission journal is invalid: {reason}");
                self.engage_fail_closed(LicenseFailClosedReason::StateLoadFailed);
                let mut actor = self.inner.lock_actor();
                actor.admission_journal_armed = true;
                actor.admission_recovery_required = true;
                actor.admission_decision = Some(LicenseAdmissionDecision::DENIED);
            }
            AdmissionJournalLoadResult::IoFailure(reason) => {
                log::error!("Failed to read license admission journal: {reason}");
                self.engage_fail_closed(LicenseFailClosedReason::StateLoadFailed);
                let mut actor = self.inner.lock_actor();
                actor.admission_journal_armed = true;
                actor.admission_recovery_required = true;
                actor.admission_decision = Some(LicenseAdmissionDecision::DENIED);
            }
        }
    }

    fn load_state(&self) -> StateLoadOutcome {
        match self
            .inner
            .store
            .load_validated_bytes::<LicenseState>(self.inner.store.path(), "License path")
        {
            RawValidatedLoadResult::Missing => {
                log::debug!("No license file found, starting fresh");
                StateLoadOutcome::Absent
            }
            RawValidatedLoadResult::Loaded(bytes) => {
                let Ok(loaded) = serde_json::from_slice::<LicenseState>(&bytes) else {
                    log::error!("License state is invalid: failed to decode validated bytes");
                    self.engage_fail_closed(LicenseFailClosedReason::StateLoadFailed);
                    self.set_admission_decision(Some(LicenseAdmissionDecision::DENIED));
                    return StateLoadOutcome::Untrusted;
                };
                let raw_timestamps = extract_loaded_raw_timestamps(&bytes, &loaded);
                {
                    let mut actor = self.inner.lock_actor();
                    actor.state = loaded;
                    actor.loaded_raw_timestamps = raw_timestamps;
                }
                StateLoadOutcome::Loaded
            }
            RawValidatedLoadResult::Invalid(reason) => {
                log::error!("License state is invalid: {reason}");
                self.engage_fail_closed(LicenseFailClosedReason::StateLoadFailed);
                self.set_admission_decision(Some(LicenseAdmissionDecision::DENIED));
                StateLoadOutcome::Untrusted
            }
            RawValidatedLoadResult::IoFailure(reason) => {
                log::error!("Failed to read license state: {reason}");
                self.engage_fail_closed(LicenseFailClosedReason::StateLoadFailed);
                self.set_admission_decision(Some(LicenseAdmissionDecision::DENIED));
                StateLoadOutcome::Untrusted
            }
        }
    }

    fn save_candidate_state(&self, candidate: &LicenseState) -> bool {
        let raw_timestamps = self.inner.lock_actor().loaded_raw_timestamps;
        let encoded = match encode_license_state_preserving_timestamps(candidate, raw_timestamps) {
            Ok(bytes) => bytes,
            Err(err) => {
                log::error!("Failed to serialize license state: {err}");
                {
                    let mut actor = self.inner.lock_actor();
                    if actor.admission_journal_armed {
                        actor.admission_recovery_required = true;
                    }
                }
                self.engage_fail_closed(LicenseFailClosedReason::StatePersistenceFailed);
                return false;
            }
        };
        if !self.inner.store.save_validated_bytes::<LicenseState>(
            self.inner.store.path(),
            &encoded,
            "license state",
        ) {
            {
                let mut actor = self.inner.lock_actor();
                if actor.admission_journal_armed {
                    actor.admission_recovery_required = true;
                }
            }
            self.engage_fail_closed(LicenseFailClosedReason::StatePersistenceFailed);
            return false;
        }
        true
    }

    fn engage_fail_closed(&self, reason: LicenseFailClosedReason) {
        if !self
            .inner
            .fail_closed_latch
            .engage(reason, self.inner.wall_now())
        {
            log::error!(
                "Failed to persist license fail-closed latch: {}",
                reason.as_str()
            );
        }
        self.arm_license_retry();
    }

    async fn begin_admission_transaction(&self) -> bool {
        let entry = LicenseAdmissionJournalEntry {
            armed_at: self.inner.wall_now(),
        };
        if !self.inner.store.save_admission_journal(&entry) {
            self.handle_admission_journal_failure(
                "License operation blocked because its admission journal could not be persisted",
            )
            .await;
            return false;
        }
        self.inner.lock_actor().admission_journal_armed = true;
        true
    }

    async fn complete_admission_without_transition(&self) -> bool {
        let current_state = self.get_state();
        if !self.save_candidate_state(&current_state) {
            self.handle_persistence_failure().await;
            return false;
        }
        if self.inner.lock_actor().admission_recovery_required {
            return true;
        }
        if !self.inner.store.clear_admission_journal() {
            self.handle_admission_journal_failure(
                "License operation completed without a state transition, but its admission journal could not be cleared",
            )
            .await;
            return false;
        }
        self.inner.lock_actor().admission_journal_armed = false;
        true
    }

    async fn complete_authoritative_persistence(
        &self,
        transition: AuthoritativeTransition<'_>,
        clearing_admission_journal: bool,
        commit_state: Option<LicenseState>,
    ) -> bool {
        if clearing_admission_journal {
            if !self.inner.store.clear_admission_journal() {
                self.handle_admission_journal_failure(
                    "Authoritative license state persisted, but its admission journal could not be cleared",
                )
                .await;
                return false;
            }
        } else {
            match self.inner.store.load_admission_journal() {
                AdmissionJournalLoadResult::Missing => {}
                AdmissionJournalLoadResult::Loaded(_) => {
                    self.handle_admission_journal_failure(
                        "Authoritative license transition cannot clear an incomplete license operation",
                    )
                    .await;
                    return false;
                }
                AdmissionJournalLoadResult::Invalid(reason)
                | AdmissionJournalLoadResult::IoFailure(reason) => {
                    self.handle_admission_journal_failure(&format!(
                        "Authoritative license transition could not verify the admission journal: {reason}"
                    ))
                    .await;
                    return false;
                }
            }
        }

        let cleared = match transition {
            AuthoritativeTransition::Verified(evidence) => {
                if !self.inner.trusted_clock.record(evidence) {
                    self.engage_fail_closed(LicenseFailClosedReason::StatePersistenceFailed);
                    self.set_admission_decision(Some(LicenseAdmissionDecision::DENIED));
                    self.stop_validation_timer();
                    log::error!(
                        "Authoritative license state persisted, but the trusted time high-water mark could not be recorded"
                    );
                    self.notify_status_change(true).await;
                    return false;
                }
                self.inner
                    .fail_closed_latch
                    .clear_for_authoritative_transition(evidence)
            }
            AuthoritativeTransition::RightsReducing => self
                .inner
                .fail_closed_latch
                .clear_for_rights_reducing_transition(),
        };

        if !cleared {
            self.set_admission_decision(Some(LicenseAdmissionDecision::DENIED));
            self.stop_validation_timer();
            log::error!(
                "Authoritative license state persisted, but fail-closed latch could not be cleared"
            );
            self.notify_status_change(true).await;
            self.arm_license_retry();
            return false;
        }

        let trusted_now = self.inner.trusted_now();
        let latch_engaged = self.inner.fail_closed_latch.is_engaged();
        let committed_allowed = {
            let mut actor = self.inner.lock_actor();
            if let Some(new_state) = commit_state {
                actor.state = new_state;
            }
            if clearing_admission_journal {
                actor.admission_journal_armed = false;
                actor.admission_recovery_required = false;
            }
            actor.admission_decision = None;
            let allowed = if latch_engaged {
                false
            } else if let Some(now) = trusted_now {
                fail_closed::allows_service(&actor.state, now)
            } else {
                false
            };
            actor.verified_admission_seq = actor.verified_admission_seq.wrapping_add(1);
            actor.last_verified_allowed = Some(allowed);
            allowed
        };
        let _ = self.publish_admission(committed_allowed);
        true
    }

    async fn handle_admission_journal_failure(&self, message: &str) {
        self.engage_fail_closed(LicenseFailClosedReason::StatePersistenceFailed);
        {
            let mut actor = self.inner.lock_actor();
            actor.admission_recovery_required = true;
            actor.admission_decision = Some(LicenseAdmissionDecision::DENIED);
        }
        self.stop_validation_timer();
        log::error!("{message}");
        self.notify_status_change(true).await;
    }

    async fn handle_persistence_failure(&self) {
        {
            let mut actor = self.inner.lock_actor();
            actor.admission_decision = Some(LicenseAdmissionDecision::DENIED);
        }
        self.stop_validation_timer();
        self.notify_status_change(true).await;
    }

    // MARK: - Status Change Notification

    async fn notify_status_change(&self, force: bool) {
        let (status, is_allowed, has_verified) = {
            let actor = self.inner.lock_actor();
            let allowed = if self.inner.fail_closed_latch.is_engaged() {
                false
            } else if let Some(now) = self.inner.trusted_now() {
                actor
                    .resolve_admission(now)
                    .unwrap_or_else(|| fail_closed::allows_service(&actor.state, now))
            } else {
                false
            };
            (
                actor.state.status,
                allowed,
                actor.last_verified_allowed.is_some(),
            )
        };
        if !is_allowed || has_verified {
            self.publish_admission(is_allowed);
        }

        let callback = {
            let mut notif = self.inner.lock_notification();
            let changed = force
                || notif.last_notified_status != Some(status)
                || notif.last_notified_allowed != Some(is_allowed);
            if !changed {
                None
            } else {
                notif.last_notified_status = Some(status);
                notif.last_notified_allowed = Some(is_allowed);
                notif.callback.clone()
            }
        };

        if let Some(cb) = callback {
            // Run off the Tokio worker thread so callbacks that tear down
            // services or re-enter synchronous FFI commands never panic or
            // stall the async worker pool, while still completing before this
            // operation returns.
            let _ = tokio::task::spawn_blocking(move || cb(status, is_allowed)).await;
        }
    }

    // MARK: - Keygen HTTP + Verification

    async fn send_with_op_deadline(
        &self,
        mut request: KeygenHttpRequest,
    ) -> Result<crate::client::KeygenHttpResponse, String> {
        let op_deadline = *self.inner.lock_op_deadline();
        if let Some(deadline) = op_deadline {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err("License operation deadline exceeded".to_string());
            }
            request.timeout = request.timeout.min(remaining);
        }
        self.consume_request_budget()?;
        if let Some(deadline) = op_deadline {
            match tokio::time::timeout_at(deadline, self.inner.transport.send(request)).await {
                Ok(res) => res,
                Err(_) => Err("License operation deadline exceeded".to_string()),
            }
        } else {
            self.inner.transport.send(request).await
        }
    }

    async fn send_verified(
        &self,
        request: KeygenHttpRequest,
        expected_nonce: Option<i64>,
    ) -> TransportResult {
        let method = request.method.clone();
        let url = request.url.clone();
        let response = match self.send_with_op_deadline(request).await {
            Ok(resp) => resp,
            Err(err) => return TransportResult::Failure(err),
        };
        let input = ResponseVerificationInput {
            method: Some(&method),
            url: Some(&url),
            signature_header: response.header("keygen-signature"),
            digest_header: response.header("digest"),
            date_header: response.header("date"),
            body: &response.body,
            expected_nonce,
            now_epoch_secs: self.inner.trusted_now(),
        };
        match self.inner.verifier.verify_response(&input) {
            Ok(evidence) => {
                if expected_nonce.is_some() {
                    self.inner.trusted_clock.observe(&evidence);
                }
                TransportResult::Verified(VerifiedResponse {
                    status_code: i64::from(response.status_code),
                    body: response.body,
                    evidence,
                })
            }
            Err(failure) => {
                log::error!("Rejected unverified license response: {failure}");
                TransportResult::Failure(failure.to_string())
            }
        }
    }

    fn verified_paid_license_id_from_receipt(
        &self,
        receipt: &LicenseValidationReceipt,
        expected_key: &str,
        fingerprint: &str,
    ) -> Option<String> {
        let validate_url = self.inner.client_config.validate_key_url();
        let evidence = self
            .inner
            .verifier
            .verify_stored_receipt(receipt, "POST", &validate_url)
            .ok()?;
        verified_paid_license_id_from_receipt_body(
            &receipt.body,
            evidence.server_time(),
            expected_key,
            fingerprint,
            &self.inner.client_config.product_id,
        )
    }

    async fn validate_key_with_api(
        &self,
        key: &str,
        target: ValidationTarget<'_>,
    ) -> KeyValidationResult {
        let Some(fingerprint) = self.resolved_fingerprint().await else {
            return KeyValidationResult::NetworkError(
                "Cannot validate: machine identity unavailable".to_string(),
            );
        };
        let nonce = make_nonce();
        let request =
            match self
                .inner
                .client_config
                .build_validate_key_request(key, &fingerprint, nonce)
            {
                Ok(req) => req,
                Err(err) => return KeyValidationResult::NetworkError(err),
            };

        match self.send_verified(request, Some(nonce)).await {
            TransportResult::Failure(message) => KeyValidationResult::NetworkError(message),
            TransportResult::Verified(response) => {
                let verdict = match target {
                    ValidationTarget::CandidateKey => parse_scoped_key_validation_verdict(
                        &response.body,
                        response.status_code,
                        response.evidence.server_time(),
                        Some(key),
                        &fingerprint,
                        &self.inner.client_config.product_id,
                    ),
                    ValidationTarget::InstalledLicense {
                        verified_license_id,
                        stored_receipt,
                    } => {
                        let receipt_license_id =
                            match verified_license_id.filter(|id| !id.is_empty()) {
                                Some(_) => None,
                                None => stored_receipt.and_then(|receipt| {
                                    self.verified_paid_license_id_from_receipt(
                                        receipt,
                                        key,
                                        &fingerprint,
                                    )
                                }),
                            };
                        let expected_license_id = verified_license_id
                            .filter(|id| !id.is_empty())
                            .or(receipt_license_id.as_deref());
                        parse_installed_key_validation_verdict(
                            &response.body,
                            response.status_code,
                            response.evidence.server_time(),
                            key,
                            expected_license_id,
                            &fingerprint,
                            &self.inner.client_config.product_id,
                        )
                    }
                };
                match verdict {
                    KeyValidationVerdict::Valid {
                        license_id,
                        expires_at,
                    } => KeyValidationResult::Valid {
                        license_id,
                        expires_at,
                        evidence: response.evidence,
                    },
                    KeyValidationVerdict::MachineActivationRequired {
                        license_id,
                        expires_at,
                    } => KeyValidationResult::MachineActivationRequired {
                        license_id,
                        expires_at,
                        evidence: response.evidence,
                    },
                    KeyValidationVerdict::Expired => KeyValidationResult::Expired {
                        evidence: response.evidence,
                    },
                    KeyValidationVerdict::Suspended => KeyValidationResult::Suspended {
                        evidence: response.evidence,
                    },
                    KeyValidationVerdict::Invalid => KeyValidationResult::Invalid {
                        evidence: response.evidence,
                    },
                    KeyValidationVerdict::ProtocolFailure(message) => {
                        KeyValidationResult::NetworkError(message)
                    }
                }
            }
        }
    }

    async fn resolved_host_metadata(&self) -> MachineHostMetadata {
        let cfg = &self.inner.client_config;
        let has_override =
            !cfg.machine_name.is_empty() || !cfg.username.is_empty() || !cfg.hostname.is_empty();
        if !has_override {
            if let Some(provider) = self.inner.host_metadata_provider.as_ref().map(Arc::clone) {
                if let Ok(meta) = tokio::task::spawn_blocking(move || (provider)()).await {
                    return meta;
                }
            }
        }
        MachineHostMetadata {
            machine_name: if cfg.machine_name.is_empty() {
                "Mac".to_string()
            } else {
                cfg.machine_name.clone()
            },
            username: cfg.username.clone(),
            hostname: cfg.hostname.clone(),
        }
    }

    async fn activate_machine_with_api(
        &self,
        license_key: &str,
        license_id: &str,
    ) -> MachineActivationResult {
        let Some(fingerprint) = self.resolved_fingerprint().await else {
            return MachineActivationResult::NetworkError(
                "Cannot activate: machine identity unavailable".to_string(),
            );
        };
        let host_meta = self.resolved_host_metadata().await;
        let request = match self
            .inner
            .client_config
            .build_activate_machine_request_with_metadata(
                license_key,
                license_id,
                &fingerprint,
                &host_meta,
            ) {
            Ok(req) => req,
            Err(err) => return MachineActivationResult::NetworkError(err),
        };

        let response = match self.send_verified(request, None).await {
            TransportResult::Failure(message) => {
                return MachineActivationResult::NetworkError(message)
            }
            TransportResult::Verified(verified) => verified,
        };

        match response.status_code {
            201 => {
                if let Ok(Value::Object(json)) = serde_json::from_slice::<Value>(&response.body) {
                    if let Some(data_obj) = json.get("data").and_then(Value::as_object) {
                        let machine_id = data_obj
                            .get("id")
                            .and_then(Value::as_str)
                            .filter(|id| !id.is_empty());
                        let response_fingerprint = data_obj
                            .get("attributes")
                            .and_then(Value::as_object)
                            .and_then(|attrs| attrs.get("fingerprint"))
                            .and_then(Value::as_str);
                        let response_license_id = data_obj
                            .get("relationships")
                            .and_then(Value::as_object)
                            .and_then(|rel| rel.get("license"))
                            .and_then(Value::as_object)
                            .and_then(|lic| lic.get("data"))
                            .and_then(Value::as_object)
                            .and_then(|data| data.get("id"))
                            .and_then(Value::as_str);
                        if let Some(machine_id) = machine_id {
                            if response_fingerprint == Some(fingerprint.as_str())
                                && response_license_id == Some(license_id)
                            {
                                return MachineActivationResult::Success {
                                    machine_id: machine_id.to_string(),
                                    evidence: response.evidence,
                                };
                            }
                            log::error!(
                                "Rejected machine activation response: fingerprint or license mismatch"
                            );
                        }
                    }
                }
                MachineActivationResult::NetworkError("Invalid response format".to_string())
            }
            409 => match self
                .find_existing_machine(license_key, license_id, &fingerprint)
                .await
            {
                ExistingMachineLookupResult::Found {
                    machine_id,
                    evidence,
                } => MachineActivationResult::AlreadyActivated {
                    machine_id,
                    evidence,
                },
                ExistingMachineLookupResult::NetworkError(message) => {
                    MachineActivationResult::NetworkError(message)
                }
                ExistingMachineLookupResult::NotFound => MachineActivationResult::NetworkError(
                    "Machine already activated but couldn't retrieve ID".to_string(),
                ),
            },
            422 => {
                let errors = KeygenApiError::errors_in(&response.body);
                if KeygenApiError::contains_code_pointer(
                    &errors,
                    "FINGERPRINT_TAKEN",
                    "/data/attributes/fingerprint",
                ) {
                    return match self
                        .find_existing_machine(license_key, license_id, &fingerprint)
                        .await
                    {
                        ExistingMachineLookupResult::Found {
                            machine_id,
                            evidence,
                        } => MachineActivationResult::AlreadyActivated {
                            machine_id,
                            evidence,
                        },
                        ExistingMachineLookupResult::NetworkError(message) => {
                            MachineActivationResult::NetworkError(message)
                        }
                        ExistingMachineLookupResult::NotFound => {
                            MachineActivationResult::NetworkError(
                                "Machine already exists but couldn't retrieve ID".to_string(),
                            )
                        }
                    };
                }
                if let Some(limit_error) =
                    KeygenApiError::first_with_code(&errors, "MACHINE_LIMIT_EXCEEDED")
                {
                    log::warn!("Machine activation rejected: machine limit reached");
                    return MachineActivationResult::MachineLimit {
                        limit: limit_error.trailing_limit().unwrap_or(2),
                        evidence: response.evidence,
                    };
                }
                let codes: Vec<&str> = errors
                    .iter()
                    .map(|e| e.code.as_deref().unwrap_or("unknown"))
                    .collect();
                log::warn!("Machine activation rejected: {}", codes.join(","));
                let detail = errors
                    .first()
                    .and_then(|e| e.detail.clone())
                    .unwrap_or_else(|| "Machine activation was rejected".to_string());
                MachineActivationResult::UnrecognizedRejection(detail)
            }
            status => {
                log::error!("Machine activation failed with status {status}");
                MachineActivationResult::NetworkError(format!("API error: {status}"))
            }
        }
    }

    async fn find_existing_machine(
        &self,
        license_key: &str,
        license_id: &str,
        fingerprint: &str,
    ) -> ExistingMachineLookupResult {
        let request = self
            .inner
            .client_config
            .build_find_existing_machine_request(license_key, license_id, fingerprint);
        match self.send_verified(request, None).await {
            TransportResult::Failure(message) => {
                log::error!("Failed to find existing machine: {message}");
                ExistingMachineLookupResult::NetworkError(message)
            }
            TransportResult::Verified(response) => {
                if response.status_code != 200 {
                    return ExistingMachineLookupResult::NetworkError(format!(
                        "API error: {}",
                        response.status_code
                    ));
                }
                let Ok(Value::Object(json)) = serde_json::from_slice::<Value>(&response.body)
                else {
                    return ExistingMachineLookupResult::NetworkError(
                        "Invalid response format".to_string(),
                    );
                };
                let Some(Value::Array(items)) = json.get("data") else {
                    return ExistingMachineLookupResult::NetworkError(
                        "Invalid response format".to_string(),
                    );
                };
                let Some(machine_id) = items
                    .first()
                    .and_then(Value::as_object)
                    .and_then(|obj| obj.get("id"))
                    .and_then(Value::as_str)
                    .filter(|id| !id.is_empty())
                else {
                    return ExistingMachineLookupResult::NotFound;
                };
                ExistingMachineLookupResult::Found {
                    machine_id: machine_id.to_string(),
                    evidence: response.evidence,
                }
            }
        }
    }

    /// Releases the machine seat. Rights-reducing, so response verification is not required.
    async fn deactivate_machine_with_api(&self, license_key: &str, machine_id: &str) -> bool {
        let request = self
            .inner
            .client_config
            .build_deactivate_machine_request(license_key, machine_id);
        match self.send_with_op_deadline(request).await {
            Ok(resp) => matches!(resp.status_code, 200 | 204 | 404),
            Err(err) => {
                log::error!("Failed to deactivate machine: {err}");
                false
            }
        }
    }

    async fn register_trial_with_api(&self, fingerprint: &str) -> TrialRegistrationResult {
        let Some(trial_token) = self.inner.trial_token.as_deref() else {
            return TrialRegistrationResult::Retryable(
                "this build has no Keygen trial token".to_string(),
            );
        };
        let host_meta = self.resolved_host_metadata().await;
        let request = match self
            .inner
            .client_config
            .build_register_trial_request_with_metadata(trial_token, fingerprint, &host_meta)
        {
            Ok(req) => req,
            Err(err) => return TrialRegistrationResult::Retryable(err),
        };

        let response = match self.send_verified(request, None).await {
            TransportResult::Failure(message) => {
                return TrialRegistrationResult::Retryable(message)
            }
            TransportResult::Verified(verified) => verified,
        };

        match response.status_code {
            200 | 201 => {
                let Ok(Value::Object(json)) = serde_json::from_slice::<Value>(&response.body)
                else {
                    return TrialRegistrationResult::Retryable(
                        "Invalid trial response format".to_string(),
                    );
                };
                let Some(data_obj) = json.get("data").and_then(Value::as_object) else {
                    return TrialRegistrationResult::Retryable(
                        "Invalid trial response format".to_string(),
                    );
                };
                let Some(license_id) = data_obj.get("id").and_then(Value::as_str) else {
                    return TrialRegistrationResult::Retryable(
                        "Invalid trial response format".to_string(),
                    );
                };
                let Some(attributes) = data_obj.get("attributes").and_then(Value::as_object) else {
                    return TrialRegistrationResult::Retryable(
                        "Invalid trial response format".to_string(),
                    );
                };
                if !is_trial_data(
                    data_obj,
                    fingerprint,
                    &self.inner.client_config.trial_policy_id,
                ) {
                    return TrialRegistrationResult::Retryable(
                        "Trial response describes another license".to_string(),
                    );
                }
                let Some(expiry_str) = attributes.get("expiry").and_then(Value::as_str) else {
                    let expires_at = response.evidence.server_time() + TRIAL_DURATION_SECS;
                    log::info!("No expiry in response, using calculated: {expires_at}");
                    return TrialRegistrationResult::Success {
                        license_id: license_id.to_string(),
                        expires_at,
                        evidence: response.evidence,
                    };
                };
                let Some(expires_at) = parse_iso8601_date(expiry_str) else {
                    return TrialRegistrationResult::Retryable(format!(
                        "Invalid trial expiry: {expiry_str}"
                    ));
                };
                TrialRegistrationResult::Success {
                    license_id: license_id.to_string(),
                    expires_at,
                    evidence: response.evidence,
                }
            }
            422 => {
                let errors = KeygenApiError::errors_in(&response.body);
                if KeygenApiError::contains_code_pointer(
                    &errors,
                    "KEY_TAKEN",
                    "/data/attributes/key",
                ) {
                    return TrialRegistrationResult::KeyTaken;
                }
                let codes: Vec<&str> = errors
                    .iter()
                    .map(|e| e.code.as_deref().unwrap_or("unknown"))
                    .collect();
                TrialRegistrationResult::Retryable(format!(
                    "Trial registration rejected: {}",
                    codes.join(",")
                ))
            }
            status => TrialRegistrationResult::Retryable(format!("API error: {status}")),
        }
    }

    async fn lookup_trial_with_api(&self) -> TrialLookupResult {
        let Some(fingerprint) = self.resolved_fingerprint().await else {
            return TrialLookupResult::NetworkError("Machine identity unavailable".to_string());
        };
        let nonce = make_nonce();
        let request = match self
            .inner
            .client_config
            .build_lookup_trial_request(&fingerprint, nonce)
        {
            Ok(req) => req,
            Err(err) => return TrialLookupResult::NetworkError(err),
        };

        match self.send_verified(request, Some(nonce)).await {
            TransportResult::Failure(message) => TrialLookupResult::NetworkError(message),
            TransportResult::Verified(response) => match parse_trial_lookup_verdict(
                &response.body,
                response.status_code,
                response.evidence.server_time(),
                &fingerprint,
                &self.inner.client_config.trial_policy_id,
            ) {
                TrialLookupVerdict::NotFound => TrialLookupResult::NotFound,
                TrialLookupVerdict::Active {
                    license_id,
                    expires_at,
                } => TrialLookupResult::Active {
                    license_id,
                    expires_at,
                    evidence: response.evidence,
                },
                TrialLookupVerdict::Expired { license_id }
                | TrialLookupVerdict::Revoked { license_id } => TrialLookupResult::Ended {
                    license_id,
                    evidence: response.evidence,
                },
                TrialLookupVerdict::ProtocolFailure(message) => {
                    TrialLookupResult::NetworkError(message)
                }
            },
        }
    }
}

/// Default wall-clock provider returning current Unix epoch seconds.
pub fn system_wall_clock_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn rest_on(state: &mut LicenseState, evidence: &AuthoritativeEvidence) {
    state.last_validated_at = Some(evidence.server_time());
    state.validation_receipt = evidence.receipt().cloned();
}

fn extract_loaded_raw_timestamps(bytes: &[u8], state: &LicenseState) -> LoadedRawTimestamps {
    let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(bytes) else {
        return LoadedRawTimestamps::default();
    };
    let expires_at = state.expires_at.and_then(|unix| {
        map.get("expiresAt")
            .and_then(Value::as_f64)
            .map(|raw| (unix, raw))
    });
    let last_validated_at = state.last_validated_at.and_then(|unix| {
        map.get("lastValidatedAt")
            .and_then(Value::as_f64)
            .map(|raw| (unix, raw))
    });
    LoadedRawTimestamps {
        expires_at,
        last_validated_at,
    }
}

fn restore_exact_ref_field(
    obj: &mut serde_json::Map<String, Value>,
    key: &str,
    current_unix: Option<f64>,
    loaded: Option<(f64, f64)>,
) {
    if let (Some(curr), Some((loaded_unix, raw_ref))) = (current_unix, loaded) {
        if curr == loaded_unix {
            if let Some(num) = serde_json::Number::from_f64(raw_ref) {
                obj.insert(key.to_string(), Value::Number(num));
            }
        }
    }
}

fn encode_license_state_preserving_timestamps(
    state: &LicenseState,
    raw_timestamps: LoadedRawTimestamps,
) -> Result<Vec<u8>, String> {
    let mut value = serde_json::to_value(state)
        .map_err(|err| format!("Failed to encode LicenseState: {err}"))?;
    if let Some(obj) = value.as_object_mut() {
        restore_exact_ref_field(
            obj,
            "expiresAt",
            state.expires_at,
            raw_timestamps.expires_at,
        );
        restore_exact_ref_field(
            obj,
            "lastValidatedAt",
            state.last_validated_at,
            raw_timestamps.last_validated_at,
        );
    }
    serde_json::to_vec(&value).map_err(|err| format!("Failed to serialize LicenseState: {err}"))
}

fn encode_license_info_b64(
    info: &LicenseInfo,
    raw_timestamps: LoadedRawTimestamps,
) -> Result<String, (&'static str, String)> {
    let mut value = serde_json::to_value(info).map_err(|err| {
        (
            "invalid_argument",
            format!("Failed to encode LicenseInfo: {err}"),
        )
    })?;
    if let Some(obj) = value.as_object_mut() {
        restore_exact_ref_field(obj, "expiresAt", info.expires_at, raw_timestamps.expires_at);
    }
    let bytes = serde_json::to_vec(&value).map_err(|err| {
        (
            "invalid_argument",
            format!("Failed to serialize LicenseInfo: {err}"),
        )
    })?;
    Ok(base64::encode(&bytes))
}

enum StateLoadOutcome {
    Absent,
    Loaded,
    Untrusted,
}

enum AuthoritativeTransition<'a> {
    Verified(&'a AuthoritativeEvidence),
    RightsReducing,
}

enum ValidationResult {
    Success {
        expires_at: Option<f64>,
        machine_id: Option<String>,
        evidence: AuthoritativeEvidence,
    },
    NetworkError,
    PersistenceFailure,
    Blocked(String),
    Expired(AuthoritativeEvidence),
    Invalid(AuthoritativeEvidence),
    Suspended(AuthoritativeEvidence),
    TrialExpired(AuthoritativeEvidence),
    TrialNotFound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyRejection {
    Invalid,
    Expired,
    Suspended,
}

enum ActivatedKeyVerdict {
    Stands {
        evidence: AuthoritativeEvidence,
        expires_at: Option<f64>,
    },
    Rejected(KeyRejection, AuthoritativeEvidence),
}

enum KeyValidationResult {
    Valid {
        license_id: String,
        expires_at: Option<f64>,
        evidence: AuthoritativeEvidence,
    },
    MachineActivationRequired {
        license_id: String,
        expires_at: Option<f64>,
        #[allow(dead_code)]
        evidence: AuthoritativeEvidence,
    },
    Invalid {
        evidence: AuthoritativeEvidence,
    },
    Expired {
        evidence: AuthoritativeEvidence,
    },
    Suspended {
        evidence: AuthoritativeEvidence,
    },
    NetworkError(String),
}

enum MachineActivationResult {
    Success {
        machine_id: String,
        evidence: AuthoritativeEvidence,
    },
    AlreadyActivated {
        machine_id: String,
        evidence: AuthoritativeEvidence,
    },
    MachineLimit {
        limit: i64,
        evidence: AuthoritativeEvidence,
    },
    UnrecognizedRejection(String),
    NetworkError(String),
    #[allow(dead_code)]
    Error {
        message: String,
        evidence: AuthoritativeEvidence,
    },
}

enum ExistingMachineLookupResult {
    Found {
        machine_id: String,
        evidence: AuthoritativeEvidence,
    },
    NotFound,
    NetworkError(String),
}

enum TrialRegistrationResult {
    Success {
        license_id: String,
        expires_at: f64,
        evidence: AuthoritativeEvidence,
    },
    KeyTaken,
    Retryable(String),
}

enum TrialLookupResult {
    NotFound,
    Active {
        #[allow(dead_code)]
        license_id: String,
        expires_at: Option<f64>,
        evidence: AuthoritativeEvidence,
    },
    Ended {
        #[allow(dead_code)]
        license_id: String,
        evidence: AuthoritativeEvidence,
    },
    NetworkError(String),
}

struct VerifiedResponse {
    status_code: i64,
    body: Vec<u8>,
    evidence: AuthoritativeEvidence,
}

enum TransportResult {
    Verified(VerifiedResponse),
    Failure(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{BoxFuture, KeygenHttpResponse};
    use crate::verifier::{compute_digest, SIGNED_HEADERS};
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::collections::HashMap;
    use std::sync::atomic::AtomicU64;
    use tempfile::TempDir;

    const ACCOUNT_ID: &str = "acct-test";
    const TRIAL_POLICY_ID: &str = "trial-policy-test";
    const PRODUCT_ID: &str = "product-test";
    const EXPECTED_HOST: &str = "api.keygen.sh";
    const FINGERPRINT: &str = "mac-fp-1234";
    // Wed, 15 Nov 2023 00:00:00 GMT == 1_700_006_400
    const DATE_HDR: &str = "Wed, 15 Nov 2023 00:00:00 GMT";
    const NOW_UNIX: f64 = 1_700_006_400.0;

    struct TestSigner {
        keypair: Ed25519KeyPair,
        public_key_hex: String,
    }

    impl TestSigner {
        fn new() -> Self {
            let rng = SystemRandom::new();
            let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
            let keypair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
            let hex: String = keypair
                .public_key()
                .as_ref()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            Self {
                keypair,
                public_key_hex: hex,
            }
        }

        fn sign_response(
            &self,
            method: &str,
            url: &str,
            status_code: u16,
            body: Vec<u8>,
            date_header: &str,
        ) -> KeygenHttpResponse {
            let path_start = url[8..].find('/').unwrap() + 8;
            let target = format!("{} {}", method.to_ascii_lowercase(), &url[path_start..]);
            let digest = compute_digest(&body);
            let signing_string = format!(
                "(request-target): {target}\nhost: {EXPECTED_HOST}\ndate: {date_header}\ndigest: {digest}"
            );
            let sig = self.keypair.sign(signing_string.as_bytes());
            let sig_b64 = base64::encode(sig.as_ref());
            let sig_header = format!(
                r#"keyid="{ACCOUNT_ID}", algorithm="ed25519", headers="{SIGNED_HEADERS}", signature="{sig_b64}""#
            );
            let mut headers = HashMap::new();
            headers.insert("keygen-signature".to_string(), sig_header);
            headers.insert("digest".to_string(), digest);
            headers.insert("date".to_string(), date_header.to_string());
            KeygenHttpResponse {
                status_code,
                headers,
                body,
            }
        }
    }

    type MockHandler =
        dyn Fn(KeygenHttpRequest) -> Result<KeygenHttpResponse, String> + Send + Sync;

    struct MockTransport {
        handler: Arc<MockHandler>,
    }

    impl KeygenHttpTransport for MockTransport {
        fn send<'a>(
            &'a self,
            request: KeygenHttpRequest,
        ) -> BoxFuture<'a, Result<KeygenHttpResponse, String>> {
            let handler = Arc::clone(&self.handler);
            Box::pin(async move { (handler)(request) })
        }
    }

    fn make_config(dir: &TempDir, public_key_hex: &str) -> LicenseEngineConfig {
        LicenseEngineConfig {
            license_path: dir.path().join("license.json").display().to_string(),
            account_id: ACCOUNT_ID.to_string(),
            trial_policy_id: TRIAL_POLICY_ID.to_string(),
            product_id: PRODUCT_ID.to_string(),
            public_key_hex: public_key_hex.to_string(),
            expected_host: EXPECTED_HOST.to_string(),
            base_url_override: None,
            request_timeout_secs: 5.0,
            trial_token: Some("trial-tok".to_string()),
            retry_base_delay_secs: 0.01,
            retry_multiplier: 1.0,
            retry_max_delay_secs: 0.01,
            retry_max_attempts: None,
            validation_wait_timeout_secs: 0.5,
            machine_name: "Test Mac".to_string(),
            username: "tester".to_string(),
            hostname: "test.local".to_string(),
        }
    }

    fn request_nonce(req: &KeygenHttpRequest) -> Option<i64> {
        let body = req.body.as_ref()?;
        let val: Value = serde_json::from_slice(body).ok()?;
        val.get("meta")?.get("nonce")?.as_i64()
    }

    #[tokio::test]
    async fn fresh_install_creates_trial_and_runs_offline_within_grace() {
        let dir = TempDir::new().unwrap();
        let signer = Arc::new(TestSigner::new());
        let step = Arc::new(AtomicU64::new(0));
        let now_secs = Arc::new(Mutex::new(NOW_UNIX));

        let signer_c = Arc::clone(&signer);
        let step_c = Arc::clone(&step);
        let transport = Arc::new(MockTransport {
            handler: Arc::new(move |req| {
                let n = step_c.fetch_add(1, Ordering::SeqCst);
                let nonce = request_nonce(&req);
                match n {
                    // 1. Trial lookup -> NOT_FOUND
                    0 => {
                        let body = json!({
                            "meta": { "valid": false, "code": "NOT_FOUND", "nonce": nonce },
                            "data": Value::Null
                        });
                        Ok(signer_c.sign_response(
                            &req.method,
                            &req.url,
                            200,
                            serde_json::to_vec(&body).unwrap(),
                            DATE_HDR,
                        ))
                    }
                    // 2. Trial create -> 201
                    1 => {
                        let body = json!({
                            "data": {
                                "id": "trial-1",
                                "attributes": {
                                    "key": FINGERPRINT,
                                    "expiry": "2030-01-01T00:00:00Z"
                                },
                                "relationships": {
                                    "policy": { "data": { "type": "policies", "id": TRIAL_POLICY_ID } }
                                }
                            }
                        });
                        Ok(signer_c.sign_response(
                            &req.method,
                            &req.url,
                            201,
                            serde_json::to_vec(&body).unwrap(),
                            DATE_HDR,
                        ))
                    }
                    // 3. Post-create lookup for offline receipt
                    2 => {
                        let body = json!({
                            "meta": { "valid": false, "code": "NO_MACHINES", "nonce": nonce },
                            "data": {
                                "id": "trial-1",
                                "attributes": {
                                    "key": FINGERPRINT,
                                    "expiry": "2030-01-01T00:00:00Z"
                                },
                                "relationships": {
                                    "policy": { "data": { "type": "policies", "id": TRIAL_POLICY_ID } }
                                }
                            }
                        });
                        Ok(signer_c.sign_response(
                            &req.method,
                            &req.url,
                            200,
                            serde_json::to_vec(&body).unwrap(),
                            DATE_HDR,
                        ))
                    }
                    // 4+. Offline network error
                    _ => Err("offline".to_string()),
                }
            }),
        });

        let wall_ref = Arc::clone(&now_secs);
        let mono_ref = Arc::clone(&now_secs);
        let notifications = Arc::new(Mutex::new(Vec::<(LicenseStatus, bool)>::new()));
        let notif_c = Arc::clone(&notifications);

        let manager = LicenseManager::new(
            make_config(&dir, &signer.public_key_hex),
            transport,
            Arc::new(move || *wall_ref.lock().unwrap()),
            Arc::new(move || *mono_ref.lock().unwrap() - NOW_UNIX),
            Arc::new(|| Some(FINGERPRINT.to_string())),
            Some(Arc::new(move |status, allowed| {
                notif_c.lock().unwrap().push((status, allowed));
            })),
            None,
        );

        assert!(manager.ensure_valid_license().await);
        assert!(manager.cached_service_allowed());
        let info = manager.get_license_info().await;
        assert_eq!(info.status, LicenseStatus::Trial);
        assert!(info.is_service_allowed);

        // Advance 10 hours -> offline grace still grants.
        *now_secs.lock().unwrap() = NOW_UNIX + 10.0 * 3600.0;
        assert!(manager.ensure_valid_license().await);

        // Advance past 72h grace -> fails closed.
        *now_secs.lock().unwrap() = NOW_UNIX + 73.0 * 3600.0;
        assert!(!manager.ensure_valid_license().await);
        assert!(!manager.cached_service_allowed());

        manager.shutdown();
        assert!(!notifications.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn rejected_candidate_key_leaves_installed_license_untouched() {
        let dir = TempDir::new().unwrap();
        let signer = Arc::new(TestSigner::new());
        let signer_c = Arc::clone(&signer);
        let transport = Arc::new(MockTransport {
            handler: Arc::new(move |req| {
                let body_val: Value = serde_json::from_slice(req.body.as_ref().unwrap()).unwrap();
                let key = body_val["meta"]["key"].as_str().unwrap_or("");
                let nonce = body_val["meta"]["nonce"].as_i64();
                if req.url.ends_with("/validate-key") && key == "GOOD-KEY" {
                    let body = json!({
                        "meta": {
                            "valid": true,
                            "code": "VALID",
                            "nonce": nonce,
                            "scope": { "fingerprint": FINGERPRINT, "product": PRODUCT_ID }
                        },
                        "data": {
                            "id": "lic-good",
                            "attributes": { "key": "GOOD-KEY", "expiry": "2030-01-01T00:00:00Z" }
                        }
                    });
                    return Ok(signer_c.sign_response(
                        &req.method,
                        &req.url,
                        200,
                        serde_json::to_vec(&body).unwrap(),
                        DATE_HDR,
                    ));
                }
                if req.url.ends_with("/machines") {
                    let body = json!({
                        "data": {
                            "id": "mach-1",
                            "attributes": { "fingerprint": FINGERPRINT },
                            "relationships": {
                                "license": { "data": { "type": "licenses", "id": "lic-good" } }
                            }
                        }
                    });
                    return Ok(signer_c.sign_response(
                        &req.method,
                        &req.url,
                        201,
                        serde_json::to_vec(&body).unwrap(),
                        DATE_HDR,
                    ));
                }
                // Suspended candidate key
                let body = json!({
                    "meta": { "valid": false, "code": "SUSPENDED", "nonce": nonce },
                    "data": { "id": "lic-bad", "attributes": { "key": "BAD-KEY" } }
                });
                Ok(signer_c.sign_response(
                    &req.method,
                    &req.url,
                    200,
                    serde_json::to_vec(&body).unwrap(),
                    DATE_HDR,
                ))
            }),
        });

        let manager = LicenseManager::new(
            make_config(&dir, &signer.public_key_hex),
            transport,
            Arc::new(|| NOW_UNIX),
            Arc::new(|| 0.0),
            Arc::new(|| Some(FINGERPRINT.to_string())),
            None,
            None,
        );

        let ok = manager.activate_license("GOOD-KEY").await;
        assert!(ok.is_success());
        assert_eq!(
            manager.get_license_info().await.status,
            LicenseStatus::Valid
        );

        // Entering a suspended candidate key must NOT overwrite GOOD-KEY.
        let bad = manager.activate_license("BAD-KEY").await;
        assert!(!bad.is_success());
        let info = manager.get_license_info().await;
        assert_eq!(info.status, LicenseStatus::Valid);
        assert_eq!(info.license_key.as_deref(), Some("GOOD-KEY"));
        assert!(info.is_service_allowed);

        manager.shutdown();
    }

    #[tokio::test]
    async fn services_running_controls_validation_timer_and_command_json() {
        let dir = TempDir::new().unwrap();
        let signer = TestSigner::new();
        let transport = Arc::new(MockTransport {
            handler: Arc::new(|_| Err("offline".to_string())),
        });
        let manager = LicenseManager::new(
            make_config(&dir, &signer.public_key_hex),
            transport,
            Arc::new(|| NOW_UNIX),
            Arc::new(|| 0.0),
            Arc::new(|| Some(FINGERPRINT.to_string())),
            None,
            None,
        );

        assert!(!manager.is_validation_scheduled());
        manager.set_services_running(true);
        assert!(manager.is_validation_scheduled());
        manager.set_services_running(false);
        assert!(!manager.is_validation_scheduled());

        let reply = manager
            .execute_command_json(br#"{"op":"get_license_info"}"#)
            .await;
        let parsed: Value = serde_json::from_str(&reply).unwrap();
        assert_eq!(parsed["ok"], true);
        let b64 = parsed["data"]["info_json_b64"].as_str().unwrap();
        let decoded_bytes = base64::decode(b64).unwrap();
        let info: LicenseInfo = serde_json::from_slice(&decoded_bytes).unwrap();
        assert_eq!(info.status, LicenseStatus::Unknown);
        assert!(!info.is_service_allowed);

        manager.shutdown();
    }

    #[tokio::test]
    async fn rejected_candidate_key_preserves_exact_apple_ref_timestamps() {
        let dir = TempDir::new().unwrap();
        let signer = Arc::new(TestSigner::new());
        let license_path = dir.path().join("license.json");
        // An odd-LSB Apple Reference Date in 2026 loses 1 ULP under +OFFSET - OFFSET.
        let exact_ref_date: f64 = 817_779_037.0 + f64::from_bits(0x3e80_0000_0000_0000);
        let raw_json = json!({
            "licenseKey": "GOOD-KEY",
            "licenseId": "lic-good",
            "machineId": "mach-1",
            "status": "valid",
            "lastValidatedAt": exact_ref_date,
            "deactivationPending": false,
            "machineReactivationPending": false,
        });
        std::fs::write(&license_path, serde_json::to_vec(&raw_json).unwrap()).unwrap();

        let signer_c = Arc::clone(&signer);
        let transport = Arc::new(MockTransport {
            handler: Arc::new(move |req| {
                let nonce = request_nonce(&req);
                let body = json!({
                    "meta": { "valid": false, "code": "SUSPENDED", "nonce": nonce },
                    "data": { "id": "lic-bad", "attributes": { "key": "BAD-KEY" } }
                });
                Ok(signer_c.sign_response(
                    &req.method,
                    &req.url,
                    200,
                    serde_json::to_vec(&body).unwrap(),
                    DATE_HDR,
                ))
            }),
        });

        let manager = LicenseManager::new(
            make_config(&dir, &signer.public_key_hex),
            transport,
            Arc::new(|| NOW_UNIX),
            Arc::new(|| 0.0),
            Arc::new(|| Some(FINGERPRINT.to_string())),
            None,
            None,
        );
        manager.initialize().await;
        let res = manager.activate_license("BAD-KEY").await;
        assert!(!res.is_success());

        let saved: Value = serde_json::from_slice(&std::fs::read(&license_path).unwrap()).unwrap();
        assert_eq!(saved["lastValidatedAt"].as_f64(), Some(exact_ref_date));
        manager.shutdown();
    }

    #[tokio::test]
    async fn persistence_failure_during_activation_never_publishes_uncommitted_state() {
        let dir = TempDir::new().unwrap();
        let signer = Arc::new(TestSigner::new());
        let license_path = dir.path().join("license.json");
        // Create a directory at license_path so atomic persistence must fail.
        std::fs::create_dir(&license_path).unwrap();

        let signer_c = Arc::clone(&signer);
        let transport = Arc::new(MockTransport {
            handler: Arc::new(move |req| {
                let nonce = request_nonce(&req);
                if req.url.ends_with("/validate-key") {
                    let body = json!({
                        "meta": {
                            "valid": true,
                            "code": "VALID",
                            "nonce": nonce,
                            "scope": { "fingerprint": FINGERPRINT, "product": PRODUCT_ID }
                        },
                        "data": {
                            "id": "lic-good",
                            "attributes": { "key": "GOOD-KEY", "expiry": "2030-01-01T00:00:00Z" }
                        }
                    });
                    return Ok(signer_c.sign_response(
                        &req.method,
                        &req.url,
                        200,
                        serde_json::to_vec(&body).unwrap(),
                        DATE_HDR,
                    ));
                }
                let body = json!({
                    "data": {
                        "id": "mach-1",
                        "attributes": { "fingerprint": FINGERPRINT },
                        "relationships": {
                            "license": { "data": { "type": "licenses", "id": "lic-good" } }
                        }
                    }
                });
                Ok(signer_c.sign_response(
                    &req.method,
                    &req.url,
                    201,
                    serde_json::to_vec(&body).unwrap(),
                    DATE_HDR,
                ))
            }),
        });

        let manager = LicenseManager::new(
            make_config(&dir, &signer.public_key_hex),
            transport,
            Arc::new(|| NOW_UNIX),
            Arc::new(|| 0.0),
            Arc::new(|| Some(FINGERPRINT.to_string())),
            None,
            None,
        );

        let result = manager.activate_license("GOOD-KEY").await;
        assert!(!result.is_success());
        assert!(!manager.cached_service_allowed());
        let info = manager.get_license_info().await;
        assert_eq!(info.status, LicenseStatus::Unknown);
        assert!(!info.is_service_allowed);
        manager.shutdown();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dangling_license_symlink_fails_closed_with_zero_keygen_requests() {
        let dir = TempDir::new().unwrap();
        let signer = TestSigner::new();
        let license_path = dir.path().join("license.json");
        std::os::unix::fs::symlink(dir.path().join("nonexistent-target.json"), &license_path)
            .unwrap();

        let requests = Arc::new(AtomicU64::new(0));
        let requests_c = Arc::clone(&requests);
        let transport = Arc::new(MockTransport {
            handler: Arc::new(move |_| {
                requests_c.fetch_add(1, Ordering::SeqCst);
                Err("should not contact keygen".to_string())
            }),
        });

        let manager = LicenseManager::new(
            make_config(&dir, &signer.public_key_hex),
            transport,
            Arc::new(|| NOW_UNIX),
            Arc::new(|| 0.0),
            Arc::new(|| Some(FINGERPRINT.to_string())),
            None,
            None,
        );

        manager.initialize().await;
        assert!(!manager.ensure_valid_license().await);
        assert!(!manager.cached_service_allowed());
        assert_eq!(
            requests.load(Ordering::SeqCst),
            0,
            "dangling license.json symlink must fail closed without contacting Keygen"
        );
        manager.shutdown();
    }

    #[tokio::test]
    async fn arm_license_retry_never_drops_rearm_during_exit() {
        let dir = TempDir::new().unwrap();
        let signer = TestSigner::new();
        let attempts = Arc::new(AtomicU64::new(0));
        let attempts_c = Arc::clone(&attempts);
        let transport = Arc::new(MockTransport {
            handler: Arc::new(move |_| {
                attempts_c.fetch_add(1, Ordering::SeqCst);
                Err("offline".to_string())
            }),
        });

        let mut cfg = make_config(&dir, &signer.public_key_hex);
        cfg.retry_max_attempts = Some(1);
        cfg.retry_base_delay_secs = 0.005;
        cfg.retry_max_delay_secs = 0.005;

        let manager = LicenseManager::new(
            cfg,
            transport,
            Arc::new(|| NOW_UNIX),
            Arc::new(|| 0.0),
            Arc::new(|| Some(FINGERPRINT.to_string())),
            None,
            None,
        );

        assert!(!manager.ensure_valid_license().await);
        manager.wait_for_pending_retry().await;
        let after_first = attempts.load(Ordering::SeqCst);
        assert!(
            after_first >= 2,
            "expected initial + retry attempt, got {after_first}"
        );

        // Arming again after the previous retry worker exited must run another retry.
        assert!(!manager.ensure_valid_license().await);
        manager.wait_for_pending_retry().await;
        let after_second = attempts.load(Ordering::SeqCst);
        assert!(
            after_second >= after_first + 2,
            "expected second initial + retry attempt, got {after_second} vs {after_first}"
        );
        manager.shutdown();
    }

    #[tokio::test]
    async fn shutdown_aborts_validation_timer_and_prevents_rearming() {
        let dir = TempDir::new().unwrap();
        let signer = TestSigner::new();
        let transport = Arc::new(MockTransport {
            handler: Arc::new(|_| Err("offline".to_string())),
        });
        let manager = LicenseManager::new(
            make_config(&dir, &signer.public_key_hex),
            transport,
            Arc::new(|| NOW_UNIX),
            Arc::new(|| 0.0),
            Arc::new(|| Some(FINGERPRINT.to_string())),
            None,
            None,
        );

        manager.set_services_running(true);
        assert!(manager.is_validation_scheduled());

        manager.shutdown();
        assert!(!manager.is_validation_scheduled());

        // Attempting to rearm after shutdown must stay stopped.
        manager.set_services_running(true);
        assert!(!manager.is_validation_scheduled());
    }

    #[tokio::test]
    async fn operation_request_budget_rejects_fifth_request() {
        let dir = TempDir::new().unwrap();
        let signer = TestSigner::new();
        let transport = Arc::new(MockTransport {
            handler: Arc::new(|_| Err("offline".to_string())),
        });
        let manager = LicenseManager::new(
            make_config(&dir, &signer.public_key_hex),
            transport,
            Arc::new(|| NOW_UNIX),
            Arc::new(|| 0.0),
            Arc::new(|| Some(FINGERPRINT.to_string())),
            None,
            None,
        );

        let _guard = manager.try_begin_validation().expect("validation guard");
        for _ in 0..crate::budget::MAX_REQUESTS_PER_OPERATION {
            assert!(manager.consume_request_budget().is_ok());
        }
        assert!(
            manager.consume_request_budget().is_err(),
            "5th request in one operation must exceed MAX_REQUESTS_PER_OPERATION"
        );
        manager.shutdown();
    }

    #[tokio::test]
    async fn retry_default_policy_keeps_retrying_until_verdict_then_rearms() {
        let dir = TempDir::new().unwrap();
        let signer = Arc::new(TestSigner::new());
        let attempts = Arc::new(AtomicU64::new(0));
        let attempts_c = Arc::clone(&attempts);
        let signer_c = Arc::clone(&signer);
        // Fail offline for the first 49 calls (initial + 48 retries), then
        // return an ended trial on call 50 to terminate the retry loop.
        let transport = Arc::new(MockTransport {
            handler: Arc::new(move |req| {
                let n = attempts_c.fetch_add(1, Ordering::SeqCst) + 1;
                if n < 50 {
                    return Err("offline".to_string());
                }
                let nonce = request_nonce(&req);
                let body = json!({
                    "meta": { "valid": false, "code": "EXPIRED", "nonce": nonce },
                    "data": {
                        "id": "trial-ended",
                        "relationships": {
                            "policy": { "data": { "type": "policies", "id": TRIAL_POLICY_ID } }
                        },
                        "attributes": { "key": FINGERPRINT, "expiry": "2020-01-01T00:00:00Z" }
                    }
                });
                Ok(signer_c.sign_response(
                    &req.method,
                    &req.url,
                    200,
                    serde_json::to_vec(&body).unwrap(),
                    DATE_HDR,
                ))
            }),
        });

        let mut cfg = make_config(&dir, &signer.public_key_hex);
        cfg.retry_max_attempts = None;
        cfg.retry_base_delay_secs = 0.0;
        cfg.retry_max_delay_secs = 0.0;

        let manager = LicenseManager::new(
            cfg,
            transport,
            Arc::new(|| NOW_UNIX),
            Arc::new(|| 0.0),
            Arc::new(|| Some(FINGERPRINT.to_string())),
            None,
            Some(Arc::new(|_| {})),
        );

        assert!(!manager.ensure_valid_license().await);
        manager.wait_for_pending_retry().await;
        assert_eq!(attempts.load(Ordering::SeqCst), 50);

        // Finished loop is disarmed; a new offline check can run again.
        assert!(!manager.ensure_valid_license().await);
        manager.wait_for_pending_retry().await;
        assert_eq!(attempts.load(Ordering::SeqCst), 51);
        manager.shutdown();
    }

    #[tokio::test]
    async fn retry_attempt_budget_bounds_loop_when_set() {
        let dir = TempDir::new().unwrap();
        let signer = TestSigner::new();
        let attempts = Arc::new(AtomicU64::new(0));
        let attempts_c = Arc::clone(&attempts);
        let transport = Arc::new(MockTransport {
            handler: Arc::new(move |_| {
                attempts_c.fetch_add(1, Ordering::SeqCst);
                Err("offline".to_string())
            }),
        });

        let mut cfg = make_config(&dir, &signer.public_key_hex);
        cfg.retry_max_attempts = Some(3);
        cfg.retry_base_delay_secs = 0.0;
        cfg.retry_max_delay_secs = 0.0;

        let manager = LicenseManager::new(
            cfg,
            transport,
            Arc::new(|| NOW_UNIX),
            Arc::new(|| 0.0),
            Arc::new(|| Some(FINGERPRINT.to_string())),
            None,
            Some(Arc::new(|_| {})),
        );

        assert!(!manager.ensure_valid_license().await);
        manager.wait_for_pending_retry().await;
        // 1 initial attempt + 3 bounded retries = 4 total attempts.
        assert_eq!(attempts.load(Ordering::SeqCst), 4);
        manager.shutdown();
    }

    struct AsyncGateTransport {
        entered: Arc<Notify>,
        release: Arc<Notify>,
        call_count: Arc<AtomicU64>,
        handler: Arc<
            dyn Fn(u64, KeygenHttpRequest) -> Result<crate::client::KeygenHttpResponse, String>
                + Send
                + Sync,
        >,
    }

    impl KeygenHttpTransport for AsyncGateTransport {
        fn send<'a>(
            &'a self,
            request: KeygenHttpRequest,
        ) -> crate::client::BoxFuture<'a, Result<crate::client::KeygenHttpResponse, String>>
        {
            let n = self.call_count.fetch_add(1, Ordering::SeqCst) + 1;
            let entered = Arc::clone(&self.entered);
            let release = Arc::clone(&self.release);
            let handler = Arc::clone(&self.handler);
            Box::pin(async move {
                if n == 1 {
                    entered.notify_one();
                    release.notified().await;
                }
                (handler)(n, request)
            })
        }
    }

    #[tokio::test]
    async fn ensure_valid_license_does_not_trust_unverified_disk_state_after_concurrent_activation_fails(
    ) {
        let dir = TempDir::new().unwrap();
        let signer = TestSigner::new();
        let license_path = dir.path().join("license.json");

        // Tampered license.json claiming an active future license with no signed receipt.
        let tampered = LicenseState {
            license_key: Some("TAMPERED-KEY".to_string()),
            license_id: Some("lic-tampered".to_string()),
            machine_id: Some("mach-tampered".to_string()),
            status: LicenseStatus::Valid,
            expires_at: Some(NOW_UNIX + 365.0 * 86_400.0),
            last_validated_at: Some(NOW_UNIX),
            validation_receipt: None,
            deactivation_pending: Some(false),
            machine_reactivation_pending: Some(false),
        };
        let store = LicenseStateFileStore::new(&license_path);
        assert!(store.save(&tampered), "write tampered license.json");

        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let call_count = Arc::new(AtomicU64::new(0));
        let transport = Arc::new(AsyncGateTransport {
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
            call_count: Arc::clone(&call_count),
            handler: Arc::new(|_, _| Err("network unreachable".to_string())),
        });

        let mut cfg = make_config(&dir, &signer.public_key_hex);
        cfg.retry_max_attempts = Some(0);
        cfg.retry_base_delay_secs = 0.0;
        cfg.retry_max_delay_secs = 0.0;
        cfg.validation_wait_timeout_secs = 5.0;

        let manager = LicenseManager::new(
            cfg,
            transport,
            Arc::new(|| NOW_UNIX),
            Arc::new(|| 0.0),
            Arc::new(|| Some(FINGERPRINT.to_string())),
            None,
            Some(Arc::new(|_| {})),
        );

        // Reading get_license_info before any verified decision must never mark
        // cached_service_allowed() true from unverified disk state.
        let _ = manager.get_license_info().await;
        assert!(
            !manager.cached_service_allowed(),
            "unverified license.json must never poison cached_service_allowed"
        );

        let activate_mgr = manager.clone();
        let activate_task =
            tokio::spawn(async move { activate_mgr.activate_license("OTHER-KEY").await });
        entered.notified().await;

        let ensure_mgr = manager.clone();
        let ensure_task = tokio::spawn(async move { ensure_mgr.ensure_valid_license().await });
        tokio::task::yield_now().await;

        release.notify_one();

        let activation = activate_task.await.expect("activation join");
        assert!(matches!(
            activation,
            LicenseActivationResult::NetworkError(_)
        ));

        let allowed = ensure_task.await.expect("ensure join");
        assert!(
            !allowed,
            "ensure_valid_license must run validation and fail closed instead of trusting tampered license.json"
        );
        assert!(!manager.cached_service_allowed());
        assert!(
            call_count.load(Ordering::SeqCst) >= 2,
            "ensure_valid_license must issue its own validation after failed activation"
        );
        manager.shutdown();
    }

    #[tokio::test]
    async fn ensure_valid_license_consumes_verified_verdict_from_concurrent_successful_activation()
    {
        let dir = TempDir::new().unwrap();
        let signer = Arc::new(TestSigner::new());
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let call_count = Arc::new(AtomicU64::new(0));
        let signer_c = Arc::clone(&signer);

        let transport = Arc::new(AsyncGateTransport {
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
            call_count: Arc::clone(&call_count),
            handler: Arc::new(move |_n, req| {
                if req.url.ends_with("/licenses/actions/validate-key") {
                    let nonce = request_nonce(&req);
                    let body = json!({
                        "meta": {
                            "valid": true,
                            "code": "VALID",
                            "nonce": nonce,
                            "scope": { "fingerprint": FINGERPRINT, "product": PRODUCT_ID }
                        },
                        "data": {
                            "id": "lic-good",
                            "attributes": {
                                "key": "GOOD-KEY",
                                "expiry": "2099-01-01T00:00:00Z"
                            }
                        }
                    });
                    Ok(signer_c.sign_response(
                        &req.method,
                        &req.url,
                        200,
                        serde_json::to_vec(&body).unwrap(),
                        DATE_HDR,
                    ))
                } else {
                    let body = json!({
                        "data": {
                            "id": "mach-good",
                            "attributes": { "fingerprint": FINGERPRINT },
                            "relationships": {
                                "license": { "data": { "type": "licenses", "id": "lic-good" } }
                            }
                        }
                    });
                    Ok(signer_c.sign_response(
                        &req.method,
                        &req.url,
                        201,
                        serde_json::to_vec(&body).unwrap(),
                        DATE_HDR,
                    ))
                }
            }),
        });

        let mut cfg = make_config(&dir, &signer.public_key_hex);
        cfg.validation_wait_timeout_secs = 5.0;

        let manager = LicenseManager::new(
            cfg,
            transport,
            Arc::new(|| NOW_UNIX),
            Arc::new(|| 0.0),
            Arc::new(|| Some(FINGERPRINT.to_string())),
            None,
            Some(Arc::new(|_| {})),
        );

        let activate_mgr = manager.clone();
        let activate_task =
            tokio::spawn(async move { activate_mgr.activate_license("GOOD-KEY").await });
        entered.notified().await;

        let ensure_mgr = manager.clone();
        let ensure_task = tokio::spawn(async move { ensure_mgr.ensure_valid_license().await });
        tokio::task::yield_now().await;

        release.notify_one();

        let activation = activate_task.await.expect("activation join");
        assert!(matches!(activation, LicenseActivationResult::Success(_)));

        let allowed = ensure_task.await.expect("ensure join");
        assert!(
            allowed,
            "ensure_valid_license must accept the verified verdict committed by concurrent activation"
        );
        assert!(manager.cached_service_allowed());
        manager.shutdown();
    }

    #[tokio::test]
    async fn online_validation_rejects_signed_response_scoped_for_different_mac() {
        let dir = TempDir::new().unwrap();
        let signer = Arc::new(TestSigner::new());
        let state = LicenseState {
            license_key: Some("PAID-KEY".to_string()),
            license_id: Some("lic-paid".to_string()),
            machine_id: Some("mach-paid".to_string()),
            status: LicenseStatus::Valid,
            expires_at: Some(NOW_UNIX + 86_400.0 * 30.0),
            ..LicenseState::default()
        };
        let store = LicenseStateFileStore::new(dir.path().join("license.json"));
        assert!(store.save(&state));

        let signer_c = Arc::clone(&signer);
        let transport = Arc::new(MockTransport {
            handler: Arc::new(move |req| {
                let nonce = request_nonce(&req);
                let body = json!({
                    "meta": {
                        "valid": true,
                        "code": "VALID",
                        "nonce": nonce,
                        "scope": { "fingerprint": "different-mac-fp", "product": PRODUCT_ID }
                    },
                    "data": {
                        "id": "lic-paid",
                        "attributes": {
                            "key": "PAID-KEY",
                            "expiry": "2099-01-01T00:00:00Z"
                        }
                    }
                });
                Ok(signer_c.sign_response(
                    &req.method,
                    &req.url,
                    200,
                    serde_json::to_vec(&body).unwrap(),
                    DATE_HDR,
                ))
            }),
        });

        let manager = LicenseManager::new(
            make_config(&dir, &signer.public_key_hex),
            transport,
            Arc::new(|| NOW_UNIX),
            Arc::new(|| 0.0),
            Arc::new(|| Some(FINGERPRINT.to_string())),
            None,
            Some(Arc::new(|_| {})),
        );

        let allowed = manager.ensure_valid_license().await;
        assert!(
            !allowed,
            "online validate-key signed for a different machine fingerprint must be rejected"
        );
        assert!(!manager.cached_service_allowed());
        manager.shutdown();
    }

    #[tokio::test]
    async fn concurrent_ensure_valid_license_agrees_on_denial_when_deactivation_fails() {
        let dir = TempDir::new().unwrap();
        let signer = Arc::new(TestSigner::new());
        let state = LicenseState {
            license_key: Some("PAID-KEY".to_string()),
            license_id: Some("lic-paid".to_string()),
            machine_id: Some("mach-paid".to_string()),
            status: LicenseStatus::Valid,
            expires_at: Some(NOW_UNIX + 86_400.0 * 30.0),
            deactivation_pending: Some(true),
            ..LicenseState::default()
        };
        let store = LicenseStateFileStore::new(dir.path().join("license.json"));
        assert!(store.save(&state));

        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let call_count = Arc::new(AtomicU64::new(0));
        let transport = Arc::new(AsyncGateTransport {
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
            call_count: Arc::clone(&call_count),
            handler: Arc::new(|_n, _req| Err("network offline".to_string())),
        });

        let mut cfg = make_config(&dir, &signer.public_key_hex);
        cfg.validation_wait_timeout_secs = 5.0;

        let manager = LicenseManager::new(
            cfg,
            transport,
            Arc::new(|| NOW_UNIX),
            Arc::new(|| 0.0),
            Arc::new(|| Some(FINGERPRINT.to_string())),
            None,
            Some(Arc::new(|_| {})),
        );

        let first_mgr = manager.clone();
        let first_task = tokio::spawn(async move { first_mgr.ensure_valid_license().await });
        entered.notified().await;

        let second_mgr = manager.clone();
        let second_task = tokio::spawn(async move { second_mgr.ensure_valid_license().await });
        tokio::task::yield_now().await;

        release.notify_one();

        let (first_allowed, second_allowed) = tokio::join!(first_task, second_task);
        assert!(!first_allowed.expect("first join"));
        assert!(
            !second_allowed.expect("second join"),
            "concurrent caller must receive the same denied verdict when deactivation is pending"
        );
        assert!(!manager.cached_service_allowed());
        manager.shutdown();
    }

    #[tokio::test]
    async fn ensure_valid_license_enforces_single_absolute_deadline_across_wait_and_followup() {
        let dir = TempDir::new().unwrap();
        let signer = Arc::new(TestSigner::new());
        let state = LicenseState {
            license_key: Some("INSTALLED-KEY".to_string()),
            license_id: Some("lic-installed".to_string()),
            machine_id: Some("mach-installed".to_string()),
            status: LicenseStatus::Valid,
            expires_at: Some(NOW_UNIX + 86_400.0 * 30.0),
            ..LicenseState::default()
        };
        let store = LicenseStateFileStore::new(dir.path().join("license.json"));
        assert!(store.save(&state));

        struct SlowActivationThenHangingValidation {
            first_started: Arc<Notify>,
            calls: Arc<AtomicU64>,
        }

        impl KeygenHttpTransport for SlowActivationThenHangingValidation {
            fn send<'a>(
                &'a self,
                _request: KeygenHttpRequest,
            ) -> crate::client::BoxFuture<'a, Result<crate::client::KeygenHttpResponse, String>>
            {
                let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
                let first_started = Arc::clone(&self.first_started);
                Box::pin(async move {
                    if n == 1 {
                        first_started.notify_one();
                        tokio::time::sleep(Duration::from_millis(80)).await;
                        Err("activation network failure".to_string())
                    } else {
                        // Simulate a slow follow-up validation that would exceed the budget.
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        Err("should be cut off by op deadline".to_string())
                    }
                })
            }
        }

        let first_started = Arc::new(Notify::new());
        let calls = Arc::new(AtomicU64::new(0));
        let transport = Arc::new(SlowActivationThenHangingValidation {
            first_started: Arc::clone(&first_started),
            calls: Arc::clone(&calls),
        });

        let mut cfg = make_config(&dir, &signer.public_key_hex);
        cfg.validation_wait_timeout_secs = 0.6;

        let manager = LicenseManager::new(
            cfg,
            transport,
            Arc::new(|| NOW_UNIX),
            Arc::new(|| 0.0),
            Arc::new(|| Some(FINGERPRINT.to_string())),
            None,
            Some(Arc::new(|_| {})),
        );

        let activate_mgr = manager.clone();
        let activate_task =
            tokio::spawn(async move { activate_mgr.activate_license("OTHER-KEY").await });
        first_started.notified().await;

        let started_at = tokio::time::Instant::now();
        let allowed = manager.ensure_valid_license().await;
        let elapsed = started_at.elapsed();

        let _ = activate_task.await;
        assert!(!allowed);
        assert!(
            elapsed < Duration::from_millis(1500),
            "ensure_valid_license exceeded absolute deadline: {:?}",
            elapsed
        );
        assert!(
            calls.load(Ordering::SeqCst) >= 2,
            "follow-up validation should start and be bounded by remaining deadline"
        );
        // Clean completion must disarm the admission journal instead of leaving it stuck.
        assert!(matches!(
            manager.inner.store.load_admission_journal(),
            AdmissionJournalLoadResult::Missing
        ));
        manager.shutdown();
    }

    #[tokio::test]
    async fn activation_rejects_signed_201_with_mismatched_machine_fingerprint_or_license() {
        for (bad_fp, bad_lic_id) in [
            ("other-mac-fp", "lic-paid"),
            (FINGERPRINT, "other-license-id"),
        ] {
            let dir = TempDir::new().unwrap();
            let signer = Arc::new(TestSigner::new());
            let signer_c = Arc::clone(&signer);
            let bad_fp = bad_fp.to_string();
            let bad_lic_id = bad_lic_id.to_string();

            let transport = Arc::new(MockTransport {
                handler: Arc::new(move |req| {
                    if req.url.ends_with("/licenses/actions/validate-key") {
                        let nonce = request_nonce(&req);
                        let body = json!({
                            "meta": {
                                "valid": false,
                                "code": "NO_MACHINE",
                                "nonce": nonce,
                                "scope": { "fingerprint": FINGERPRINT, "product": PRODUCT_ID }
                            },
                            "data": {
                                "id": "lic-paid",
                                "attributes": {
                                    "key": "PAID-KEY",
                                    "expiry": "2099-01-01T00:00:00Z"
                                }
                            }
                        });
                        return Ok(signer_c.sign_response(
                            &req.method,
                            &req.url,
                            200,
                            serde_json::to_vec(&body).unwrap(),
                            DATE_HDR,
                        ));
                    }
                    let body = json!({
                        "data": {
                            "id": "mach-replayed",
                            "attributes": { "fingerprint": bad_fp },
                            "relationships": {
                                "license": { "data": { "type": "licenses", "id": bad_lic_id } }
                            }
                        }
                    });
                    Ok(signer_c.sign_response(
                        &req.method,
                        &req.url,
                        201,
                        serde_json::to_vec(&body).unwrap(),
                        DATE_HDR,
                    ))
                }),
            });

            let manager = LicenseManager::new(
                make_config(&dir, &signer.public_key_hex),
                transport,
                Arc::new(|| NOW_UNIX),
                Arc::new(|| 0.0),
                Arc::new(|| Some(FINGERPRINT.to_string())),
                None,
                Some(Arc::new(|_| {})),
            );

            let result = manager.activate_license("PAID-KEY").await;
            assert!(
                matches!(result, LicenseActivationResult::NetworkError(_)),
                "signed 201 with mismatched fingerprint/license must be rejected, got {result:?}"
            );
            assert!(!manager.cached_service_allowed());
            manager.shutdown();
        }
    }

    #[tokio::test]
    async fn ensure_valid_license_bounds_pending_deactivation_delete_by_op_deadline() {
        let dir = TempDir::new().unwrap();
        let signer = Arc::new(TestSigner::new());
        let state = LicenseState {
            license_key: Some("PAID-KEY".to_string()),
            license_id: Some("lic-paid".to_string()),
            machine_id: Some("mach-paid".to_string()),
            status: LicenseStatus::Valid,
            expires_at: Some(NOW_UNIX + 86_400.0 * 30.0),
            deactivation_pending: Some(true),
            ..LicenseState::default()
        };
        let store = LicenseStateFileStore::new(dir.path().join("license.json"));
        assert!(store.save(&state));

        struct SlowActivationThenHangingDelete {
            first_started: Arc<Notify>,
            delete_seen: Arc<AtomicBool>,
            calls: Arc<AtomicU64>,
        }

        impl KeygenHttpTransport for SlowActivationThenHangingDelete {
            fn send<'a>(
                &'a self,
                request: KeygenHttpRequest,
            ) -> crate::client::BoxFuture<'a, Result<crate::client::KeygenHttpResponse, String>>
            {
                let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
                let first_started = Arc::clone(&self.first_started);
                let delete_seen = Arc::clone(&self.delete_seen);
                Box::pin(async move {
                    if n == 1 {
                        first_started.notify_one();
                        tokio::time::sleep(Duration::from_millis(80)).await;
                        Err("activation network failure".to_string())
                    } else {
                        assert_eq!(request.method, "DELETE");
                        delete_seen.store(true, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        Err("should be cut off by op deadline".to_string())
                    }
                })
            }
        }

        let first_started = Arc::new(Notify::new());
        let delete_seen = Arc::new(AtomicBool::new(false));
        let calls = Arc::new(AtomicU64::new(0));
        let transport = Arc::new(SlowActivationThenHangingDelete {
            first_started: Arc::clone(&first_started),
            delete_seen: Arc::clone(&delete_seen),
            calls: Arc::clone(&calls),
        });

        let mut cfg = make_config(&dir, &signer.public_key_hex);
        cfg.validation_wait_timeout_secs = 0.6;

        let manager = LicenseManager::new(
            cfg,
            transport,
            Arc::new(|| NOW_UNIX),
            Arc::new(|| 0.0),
            Arc::new(|| Some(FINGERPRINT.to_string())),
            None,
            Some(Arc::new(|_| {})),
        );

        let activate_mgr = manager.clone();
        let activate_task =
            tokio::spawn(async move { activate_mgr.activate_license("OTHER-KEY").await });
        first_started.notified().await;

        let started_at = tokio::time::Instant::now();
        let allowed = manager.ensure_valid_license().await;
        let elapsed = started_at.elapsed();

        let _ = activate_task.await;
        assert!(!allowed);
        assert!(delete_seen.load(Ordering::SeqCst));
        assert!(
            elapsed < Duration::from_millis(1500),
            "pending deactivation DELETE must share the absolute deadline, took {:?}",
            elapsed
        );
        manager.shutdown();
    }

    #[tokio::test]
    async fn activation_rejects_no_machine_verdict_with_wrong_product_scope_before_creating_machine(
    ) {
        let dir = TempDir::new().unwrap();
        let signer = Arc::new(TestSigner::new());
        let signer_c = Arc::clone(&signer);
        let machine_post_calls = Arc::new(AtomicU64::new(0));
        let machine_post_calls_c = Arc::clone(&machine_post_calls);

        let transport = Arc::new(MockTransport {
            handler: Arc::new(move |req| {
                if req.url.ends_with("/machines") {
                    machine_post_calls_c.fetch_add(1, Ordering::SeqCst);
                    return Err("POST /machines must never be called for wrong product".to_string());
                }
                let nonce = request_nonce(&req);
                let body = json!({
                    "meta": {
                        "valid": false,
                        "code": "NO_MACHINE",
                        "nonce": nonce,
                        "scope": { "fingerprint": FINGERPRINT, "product": "other-product-id" }
                    },
                    "data": {
                        "id": "lic-other-product",
                        "attributes": {
                            "key": "OTHER-PROD-KEY",
                            "expiry": "2099-01-01T00:00:00Z"
                        }
                    }
                });
                Ok(signer_c.sign_response(
                    &req.method,
                    &req.url,
                    200,
                    serde_json::to_vec(&body).unwrap(),
                    DATE_HDR,
                ))
            }),
        });

        let manager = LicenseManager::new(
            make_config(&dir, &signer.public_key_hex),
            transport,
            Arc::new(|| NOW_UNIX),
            Arc::new(|| 0.0),
            Arc::new(|| Some(FINGERPRINT.to_string())),
            None,
            Some(Arc::new(|_| {})),
        );

        let result = manager.activate_license("OTHER-PROD-KEY").await;
        assert!(
            matches!(result, LicenseActivationResult::NetworkError(_)),
            "NO_MACHINE for wrong product must be rejected, got {result:?}"
        );
        assert_eq!(machine_post_calls.load(Ordering::SeqCst), 0);
        assert!(!manager.cached_service_allowed());
        manager.shutdown();
    }

    #[tokio::test]
    async fn retry_valid_license_notifies_denial_when_grace_expires_while_services_run() {
        let dir = TempDir::new().unwrap();
        let signer = Arc::new(TestSigner::new());
        let clock_secs = Arc::new(std::sync::Mutex::new(NOW_UNIX));
        let clock_c = Arc::clone(&clock_secs);

        let validate_url =
            format!("https://api.keygen.sh/v1/accounts/{ACCOUNT_ID}/licenses/actions/validate-key");
        let receipt_body = json!({
            "meta": {
                "valid": true,
                "code": "VALID",
                "scope": { "fingerprint": FINGERPRINT, "product": PRODUCT_ID }
            },
            "data": {
                "id": "lic-paid",
                "attributes": {
                    "key": "PAID-KEY",
                    "expiry": "2099-01-01T00:00:00Z"
                }
            }
        });
        let signed_receipt = signer.sign_response(
            "POST",
            &validate_url,
            200,
            serde_json::to_vec(&receipt_body).unwrap(),
            DATE_HDR,
        );
        let receipt_date = signed_receipt
            .header("date")
            .unwrap_or_default()
            .to_string();
        let receipt_signature = signed_receipt
            .header("keygen-signature")
            .unwrap_or_default()
            .to_string();
        let receipt = crate::models::LicenseValidationReceipt {
            body: signed_receipt.body,
            date: receipt_date,
            signature: receipt_signature,
        };
        let state = LicenseState {
            license_key: Some("PAID-KEY".to_string()),
            license_id: Some("lic-paid".to_string()),
            machine_id: Some("mach-paid".to_string()),
            status: LicenseStatus::Valid,
            expires_at: Some(NOW_UNIX + 86_400.0 * 365.0),
            last_validated_at: Some(NOW_UNIX),
            validation_receipt: Some(receipt),
            deactivation_pending: Some(false),
            machine_reactivation_pending: Some(false),
        };
        let store = LicenseStateFileStore::new(dir.path().join("license.json"));
        assert!(store.save(&state));

        let transport = Arc::new(MockTransport {
            handler: Arc::new(|_| Err("network offline".to_string())),
        });

        let notifications = Arc::new(std::sync::Mutex::new(Vec::<(LicenseStatus, bool)>::new()));
        let notifications_c = Arc::clone(&notifications);

        let mut cfg = make_config(&dir, &signer.public_key_hex);
        cfg.retry_max_attempts = Some(1);
        cfg.retry_base_delay_secs = 0.0;
        cfg.retry_max_delay_secs = 0.0;

        let manager = LicenseManager::new(
            cfg,
            transport,
            Arc::new(move || *clock_c.lock().unwrap()),
            Arc::new(|| 0.0),
            Arc::new(|| Some(FINGERPRINT.to_string())),
            Some(Arc::new(move |status, allowed| {
                notifications_c.lock().unwrap().push((status, allowed));
            })),
            Some(Arc::new(|_| {})),
        );

        // Initial check runs within offline grace and allows services to start.
        assert!(manager.ensure_valid_license().await);
        assert!(manager.cached_service_allowed());
        manager.set_services_running(true);
        notifications.lock().unwrap().clear();

        // Advance clock past the 72 h offline grace window, then run retry_valid_license
        // (matching a periodic validation deferred to the retry loop).
        *clock_secs.lock().unwrap() = NOW_UNIX + 73.0 * 3600.0;
        let allowed_after_grace = manager.retry_valid_license().await;
        assert!(!allowed_after_grace);
        assert!(!manager.cached_service_allowed());
        assert!(
            notifications
                .lock()
                .unwrap()
                .iter()
                .any(|&(_, allowed)| !allowed),
            "retry_valid_license must notify the Agent to stop running services once grace expires"
        );
        manager.shutdown();
    }

    #[tokio::test]
    async fn periodic_validation_ignores_cross_product_scope_mismatch_replay_and_keeps_receipt() {
        let dir = TempDir::new().unwrap();
        let signer = Arc::new(TestSigner::new());
        let validate_url =
            format!("https://api.keygen.sh/v1/accounts/{ACCOUNT_ID}/licenses/actions/validate-key");
        let receipt_body = json!({
            "meta": {
                "valid": true,
                "code": "VALID",
                "scope": { "fingerprint": FINGERPRINT, "product": PRODUCT_ID }
            },
            "data": {
                "id": "lic-paid",
                "attributes": {
                    "key": "PAID-KEY",
                    "expiry": "2099-01-01T00:00:00Z"
                }
            }
        });
        let signed_receipt = signer.sign_response(
            "POST",
            &validate_url,
            200,
            serde_json::to_vec(&receipt_body).unwrap(),
            DATE_HDR,
        );
        let receipt_date = signed_receipt
            .header("date")
            .unwrap_or_default()
            .to_string();
        let receipt_signature = signed_receipt
            .header("keygen-signature")
            .unwrap_or_default()
            .to_string();
        let receipt = crate::models::LicenseValidationReceipt {
            body: signed_receipt.body,
            date: receipt_date,
            signature: receipt_signature,
        };
        let state = LicenseState {
            license_key: Some("PAID-KEY".to_string()),
            license_id: Some("lic-paid".to_string()),
            machine_id: Some("mach-paid".to_string()),
            status: LicenseStatus::Valid,
            expires_at: Some(NOW_UNIX + 86_400.0 * 365.0),
            last_validated_at: Some(NOW_UNIX),
            validation_receipt: Some(receipt.clone()),
            deactivation_pending: Some(false),
            machine_reactivation_pending: Some(false),
        };
        let store = LicenseStateFileStore::new(dir.path().join("license.json"));
        assert!(store.save(&state));

        let signer_c = Arc::clone(&signer);
        let transport = Arc::new(MockTransport {
            handler: Arc::new(move |req| {
                let nonce = request_nonce(&req);
                let body = json!({
                    "meta": {
                        "valid": false,
                        "code": "PRODUCT_SCOPE_MISMATCH",
                        "nonce": nonce,
                        "scope": { "fingerprint": FINGERPRINT, "product": "other-product-id" }
                    },
                    "data": {
                        "id": "lic-paid",
                        "attributes": { "key": "PAID-KEY" }
                    }
                });
                Ok(signer_c.sign_response(
                    &req.method,
                    &req.url,
                    200,
                    serde_json::to_vec(&body).unwrap(),
                    DATE_HDR,
                ))
            }),
        });

        let manager = LicenseManager::new(
            make_config(&dir, &signer.public_key_hex),
            transport,
            Arc::new(|| NOW_UNIX + 60.0),
            Arc::new(|| 60.0),
            Arc::new(|| Some(FINGERPRINT.to_string())),
            None,
            Some(Arc::new(|_| {})),
        );

        let allowed = manager.ensure_valid_license().await;
        assert!(
            allowed,
            "cross-product PRODUCT_SCOPE_MISMATCH replay must fall back to offline grace, not invalidate the installed license"
        );
        let persisted = manager.get_state();
        assert_eq!(persisted.status, LicenseStatus::Valid);
        assert_eq!(persisted.validation_receipt, Some(receipt));
        manager.shutdown();
    }

    #[tokio::test]
    async fn reconcile_after_wake_immediately_notifies_denial_when_grace_expired_during_sleep() {
        let dir = TempDir::new().unwrap();
        let signer = Arc::new(TestSigner::new());
        let clock_secs = Arc::new(std::sync::Mutex::new(NOW_UNIX));
        let clock_c = Arc::clone(&clock_secs);

        let validate_url =
            format!("https://api.keygen.sh/v1/accounts/{ACCOUNT_ID}/licenses/actions/validate-key");
        let receipt_body = json!({
            "meta": {
                "valid": true,
                "code": "VALID",
                "scope": { "fingerprint": FINGERPRINT, "product": PRODUCT_ID }
            },
            "data": {
                "id": "lic-paid",
                "attributes": {
                    "key": "PAID-KEY",
                    "expiry": "2099-01-01T00:00:00Z"
                }
            }
        });
        let signed_receipt = signer.sign_response(
            "POST",
            &validate_url,
            200,
            serde_json::to_vec(&receipt_body).unwrap(),
            DATE_HDR,
        );
        let receipt_date = signed_receipt
            .header("date")
            .unwrap_or_default()
            .to_string();
        let receipt_signature = signed_receipt
            .header("keygen-signature")
            .unwrap_or_default()
            .to_string();
        let receipt = crate::models::LicenseValidationReceipt {
            body: signed_receipt.body,
            date: receipt_date,
            signature: receipt_signature,
        };
        let state = LicenseState {
            license_key: Some("PAID-KEY".to_string()),
            license_id: Some("lic-paid".to_string()),
            machine_id: Some("mach-paid".to_string()),
            status: LicenseStatus::Valid,
            expires_at: Some(NOW_UNIX + 86_400.0 * 365.0),
            last_validated_at: Some(NOW_UNIX),
            validation_receipt: Some(receipt),
            deactivation_pending: Some(false),
            machine_reactivation_pending: Some(false),
        };
        let store = LicenseStateFileStore::new(dir.path().join("license.json"));
        assert!(store.save(&state));

        let transport = Arc::new(MockTransport {
            handler: Arc::new(|_| Err("network offline".to_string())),
        });

        let denied_notify = Arc::new(Notify::new());
        let denied_notify_c = Arc::clone(&denied_notify);

        let mut cfg = make_config(&dir, &signer.public_key_hex);
        cfg.retry_max_attempts = Some(0);
        cfg.retry_base_delay_secs = 0.0;
        cfg.retry_max_delay_secs = 0.0;

        let manager = LicenseManager::new(
            cfg,
            transport,
            Arc::new(move || *clock_c.lock().unwrap()),
            Arc::new(|| 0.0),
            Arc::new(|| Some(FINGERPRINT.to_string())),
            Some(Arc::new(move |_status, allowed| {
                if !allowed {
                    denied_notify_c.notify_one();
                }
            })),
            Some(Arc::new(|_| {})),
        );

        // Enter offline grace and start periodic validation (2h Tokio timer).
        assert!(manager.ensure_valid_license().await);
        assert!(manager.cached_service_allowed());
        manager.set_services_running(true);

        // Simulate macOS sleeping past the 72 h grace deadline while Tokio's sleep timer paused.
        *clock_secs.lock().unwrap() = NOW_UNIX + 73.0 * 3600.0;
        manager.reconcile_after_wake();

        assert!(
            !manager.cached_service_allowed(),
            "reconcile_after_wake must immediately clear cached_service_allowed after grace expires"
        );
        tokio::time::timeout(Duration::from_secs(2), denied_notify.notified())
            .await
            .expect("reconcile_after_wake must immediately notify the Agent to stop services");
        manager.shutdown();
    }

    #[tokio::test]
    async fn periodic_validation_preserves_receipt_on_unbound_not_found_null_data() {
        let dir = TempDir::new().unwrap();
        let signer = Arc::new(TestSigner::new());
        let signer_c = Arc::clone(&signer);

        let validate_url =
            format!("https://api.keygen.sh/v1/accounts/{ACCOUNT_ID}/licenses/actions/validate-key");
        let receipt_body = json!({
            "meta": {
                "valid": true,
                "code": "VALID",
                "scope": { "fingerprint": FINGERPRINT, "product": PRODUCT_ID }
            },
            "data": {
                "id": "lic-paid",
                "attributes": {
                    "key": "PAID-KEY",
                    "expiry": "2099-01-01T00:00:00Z"
                }
            }
        });
        let signed_receipt = signer.sign_response(
            "POST",
            &validate_url,
            200,
            serde_json::to_vec(&receipt_body).unwrap(),
            DATE_HDR,
        );
        let receipt_date = signed_receipt
            .header("date")
            .unwrap_or_default()
            .to_string();
        let receipt_signature = signed_receipt
            .header("keygen-signature")
            .unwrap_or_default()
            .to_string();
        let receipt = crate::models::LicenseValidationReceipt {
            body: signed_receipt.body,
            date: receipt_date,
            signature: receipt_signature,
        };
        let state = LicenseState {
            license_key: Some("PAID-KEY".to_string()),
            license_id: Some("lic-paid".to_string()),
            machine_id: Some("mach-paid".to_string()),
            status: LicenseStatus::Valid,
            expires_at: Some(NOW_UNIX + 86_400.0 * 365.0),
            last_validated_at: Some(NOW_UNIX),
            validation_receipt: Some(receipt.clone()),
            deactivation_pending: Some(false),
            machine_reactivation_pending: Some(false),
        };
        let store = LicenseStateFileStore::new(dir.path().join("license.json"));
        assert!(store.save(&state));

        let transport = Arc::new(MockTransport {
            handler: Arc::new(move |req| {
                let req_json: Value =
                    serde_json::from_slice(req.body.as_deref().unwrap_or(&[])).unwrap();
                let nonce = req_json["meta"]["nonce"].as_i64().unwrap();
                let unbound_not_found = json!({
                    "meta": {
                        "valid": false,
                        "code": "NOT_FOUND",
                        "nonce": nonce
                    },
                    "data": null
                });
                Ok(signer_c.sign_response(
                    &req.method,
                    &req.url,
                    200,
                    serde_json::to_vec(&unbound_not_found).unwrap(),
                    DATE_HDR,
                ))
            }),
        });

        let manager = LicenseManager::new(
            make_config(&dir, &signer.public_key_hex),
            transport,
            Arc::new(|| NOW_UNIX + 60.0),
            Arc::new(|| 60.0),
            Arc::new(|| Some(FINGERPRINT.to_string())),
            None,
            Some(Arc::new(|_| {})),
        );

        let info = manager.validate_license().await;
        assert!(
            info.is_service_allowed,
            "unbound NOT_FOUND with data: null must keep installed license running in offline grace"
        );
        assert_eq!(info.status, LicenseStatus::Valid);
        let persisted = manager.get_state();
        assert_eq!(persisted.status, LicenseStatus::Valid);
        assert_eq!(persisted.validation_receipt, Some(receipt));
        assert!(manager.is_service_allowed().await);
        manager.shutdown();
    }

    #[tokio::test]
    async fn reconcile_after_wake_preserves_remaining_periodic_interval_instead_of_doubling() {
        let dir = TempDir::new().unwrap();
        let signer = Arc::new(TestSigner::new());
        let signer_c = Arc::clone(&signer);
        let elapsed_secs = Arc::new(std::sync::Mutex::new(0.0_f64));
        let wall_elapsed = Arc::clone(&elapsed_secs);
        let uptime_elapsed = Arc::clone(&elapsed_secs);
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_c = Arc::clone(&calls);
        let validated_notify = Arc::new(Notify::new());
        let validated_notify_c = Arc::clone(&validated_notify);

        let validate_url =
            format!("https://api.keygen.sh/v1/accounts/{ACCOUNT_ID}/licenses/actions/validate-key");
        let receipt_body = json!({
            "meta": {
                "valid": true,
                "code": "VALID",
                "scope": { "fingerprint": FINGERPRINT, "product": PRODUCT_ID }
            },
            "data": {
                "id": "lic-paid",
                "attributes": {
                    "key": "PAID-KEY",
                    "expiry": "2099-01-01T00:00:00Z"
                }
            }
        });
        let signed_receipt = signer.sign_response(
            "POST",
            &validate_url,
            200,
            serde_json::to_vec(&receipt_body).unwrap(),
            DATE_HDR,
        );
        let receipt_date = signed_receipt
            .header("date")
            .unwrap_or_default()
            .to_string();
        let receipt_signature = signed_receipt
            .header("keygen-signature")
            .unwrap_or_default()
            .to_string();
        let receipt = crate::models::LicenseValidationReceipt {
            body: signed_receipt.body,
            date: receipt_date,
            signature: receipt_signature,
        };
        let state = LicenseState {
            license_key: Some("PAID-KEY".to_string()),
            license_id: Some("lic-paid".to_string()),
            machine_id: Some("mach-paid".to_string()),
            status: LicenseStatus::Valid,
            expires_at: Some(NOW_UNIX + 86_400.0 * 365.0),
            last_validated_at: Some(NOW_UNIX),
            validation_receipt: Some(receipt),
            deactivation_pending: Some(false),
            machine_reactivation_pending: Some(false),
        };
        let store = LicenseStateFileStore::new(dir.path().join("license.json"));
        assert!(store.save(&state));

        let transport = Arc::new(MockTransport {
            handler: Arc::new(move |req| {
                let n = calls_c.fetch_add(1, Ordering::SeqCst) + 1;
                let req_json: Value =
                    serde_json::from_slice(req.body.as_deref().unwrap_or(&[])).unwrap();
                let nonce = req_json["meta"]["nonce"].as_i64().unwrap();
                let body = json!({
                    "meta": {
                        "valid": true,
                        "code": "VALID",
                        "nonce": nonce,
                        "scope": { "fingerprint": FINGERPRINT, "product": PRODUCT_ID }
                    },
                    "data": {
                        "id": "lic-paid",
                        "attributes": {
                            "key": "PAID-KEY",
                            "expiry": "2099-01-01T00:00:00Z"
                        }
                    }
                });
                let resp = signer_c.sign_response(
                    &req.method,
                    &req.url,
                    200,
                    serde_json::to_vec(&body).unwrap(),
                    DATE_HDR,
                );
                if n >= 2 {
                    validated_notify_c.notify_one();
                }
                Ok(resp)
            }),
        });

        let manager = LicenseManager::new(
            make_config(&dir, &signer.public_key_hex),
            transport,
            Arc::new(move || NOW_UNIX + *wall_elapsed.lock().unwrap()),
            Arc::new(move || *uptime_elapsed.lock().unwrap()),
            Arc::new(|| Some(FINGERPRINT.to_string())),
            None,
            Some(Arc::new(|_| {})),
        );

        assert!(manager.ensure_valid_license().await);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        manager.set_services_running(true);

        // Wake 1 h 59 min after validation (macOS CLOCK_MONOTONIC advances
        // during sleep): remaining interval must be 60 s, not a fresh 2 h.
        *elapsed_secs.lock().unwrap() = VALIDATION_INTERVAL_SECS - 60.0;
        manager.reconcile_after_wake();
        let scheduled_due = manager.inner.lock_timer().scheduled_due_unix;
        let now_after_short_sleep = manager.inner.trusted_now().unwrap();
        assert_eq!(
            scheduled_due,
            Some(NOW_UNIX + VALIDATION_INTERVAL_SECS),
            "reconcile_after_wake must keep only the remaining periodic interval"
        );
        assert!(
            (scheduled_due.unwrap() - now_after_short_sleep - 60.0).abs() < 0.001,
            "expected 60s remaining until next check, got {}s",
            scheduled_due.unwrap() - now_after_short_sleep
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Waking past the 2 h periodic due time must trigger validation immediately.
        *elapsed_secs.lock().unwrap() = VALIDATION_INTERVAL_SECS + 5.0;
        manager.reconcile_after_wake();
        tokio::time::timeout(Duration::from_secs(2), validated_notify.notified())
            .await
            .expect(
                "reconcile_after_wake must validate immediately once periodic interval elapsed",
            );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        manager.shutdown();
    }

    #[tokio::test]
    async fn tampered_license_id_on_disk_cannot_suppress_signed_suspension() {
        let dir = TempDir::new().unwrap();
        let signer = Arc::new(TestSigner::new());
        let signer_c = Arc::clone(&signer);

        let validate_url =
            format!("https://api.keygen.sh/v1/accounts/{ACCOUNT_ID}/licenses/actions/validate-key");
        let receipt_body = json!({
            "meta": {
                "valid": true,
                "code": "VALID",
                "scope": { "fingerprint": FINGERPRINT, "product": PRODUCT_ID }
            },
            "data": {
                "id": "lic-real",
                "attributes": {
                    "key": "PAID-KEY",
                    "expiry": "2099-01-01T00:00:00Z"
                }
            }
        });
        let signed_receipt = signer.sign_response(
            "POST",
            &validate_url,
            200,
            serde_json::to_vec(&receipt_body).unwrap(),
            DATE_HDR,
        );
        let receipt = LicenseValidationReceipt {
            date: signed_receipt
                .header("date")
                .unwrap_or_default()
                .to_string(),
            signature: signed_receipt
                .header("keygen-signature")
                .unwrap_or_default()
                .to_string(),
            body: signed_receipt.body,
        };
        // User tampers with the writable licenseId field in license.json.
        let state = LicenseState {
            license_key: Some("PAID-KEY".to_string()),
            license_id: Some("lic-tampered".to_string()),
            machine_id: Some("mach-paid".to_string()),
            status: LicenseStatus::Valid,
            expires_at: Some(NOW_UNIX + 86_400.0 * 365.0),
            last_validated_at: Some(NOW_UNIX),
            validation_receipt: Some(receipt),
            deactivation_pending: Some(false),
            machine_reactivation_pending: Some(false),
        };
        let store = LicenseStateFileStore::new(dir.path().join("license.json"));
        assert!(store.save(&state));

        let transport = Arc::new(MockTransport {
            handler: Arc::new(move |req| {
                let req_json: Value =
                    serde_json::from_slice(req.body.as_deref().unwrap_or(&[])).unwrap();
                let nonce = req_json["meta"]["nonce"].as_i64().unwrap();
                let suspended = json!({
                    "meta": {
                        "valid": false,
                        "code": "SUSPENDED",
                        "nonce": nonce,
                        "scope": { "fingerprint": FINGERPRINT, "product": PRODUCT_ID }
                    },
                    "data": {
                        "id": "lic-real",
                        "attributes": { "key": "PAID-KEY" }
                    }
                });
                Ok(signer_c.sign_response(
                    &req.method,
                    &req.url,
                    200,
                    serde_json::to_vec(&suspended).unwrap(),
                    DATE_HDR,
                ))
            }),
        });

        let manager = LicenseManager::new(
            make_config(&dir, &signer.public_key_hex),
            transport,
            Arc::new(|| NOW_UNIX + 60.0),
            Arc::new(|| 60.0),
            Arc::new(|| Some(FINGERPRINT.to_string())),
            None,
            Some(Arc::new(|_| {})),
        );

        let info = manager.validate_license().await;
        assert_eq!(info.status, LicenseStatus::Invalid);
        assert!(
            !info.is_service_allowed,
            "tampered licenseId on disk must not turn a signed suspension into offline grace"
        );
        manager.shutdown();
    }

    #[tokio::test]
    async fn candidate_key_activation_rejects_unbound_not_found_on_final_check() {
        let dir = TempDir::new().unwrap();
        let signer = Arc::new(TestSigner::new());
        let signer_c = Arc::clone(&signer);
        let validate_calls = Arc::new(AtomicUsize::new(0));
        let validate_calls_c = Arc::clone(&validate_calls);

        let transport = Arc::new(MockTransport {
            handler: Arc::new(move |req| {
                if req.url.ends_with("/licenses/actions/validate-key") {
                    let n = validate_calls_c.fetch_add(1, Ordering::SeqCst);
                    let req_json: Value =
                        serde_json::from_slice(req.body.as_deref().unwrap_or(&[])).unwrap();
                    let nonce = req_json["meta"]["nonce"].as_i64().unwrap();
                    let body = if n == 0 {
                        json!({
                            "meta": {
                                "valid": false,
                                "code": "NO_MACHINE",
                                "nonce": nonce,
                                "scope": { "fingerprint": FINGERPRINT, "product": PRODUCT_ID }
                            },
                            "data": {
                                "id": "lic-new",
                                "attributes": {
                                    "key": "NEW-KEY",
                                    "expiry": "2099-01-01T00:00:00Z"
                                }
                            }
                        })
                    } else {
                        json!({
                            "meta": {
                                "valid": false,
                                "code": "NOT_FOUND",
                                "nonce": nonce
                            },
                            "data": null
                        })
                    };
                    return Ok(signer_c.sign_response(
                        &req.method,
                        &req.url,
                        200,
                        serde_json::to_vec(&body).unwrap(),
                        DATE_HDR,
                    ));
                }
                if req.url.ends_with("/machines") && req.method == "POST" {
                    let body = json!({
                        "data": {
                            "id": "mach-new",
                            "attributes": { "fingerprint": FINGERPRINT },
                            "relationships": {
                                "license": { "data": { "type": "licenses", "id": "lic-new" } }
                            }
                        }
                    });
                    return Ok(signer_c.sign_response(
                        &req.method,
                        &req.url,
                        201,
                        serde_json::to_vec(&body).unwrap(),
                        DATE_HDR,
                    ));
                }
                Err(format!("unexpected request: {} {}", req.method, req.url))
            }),
        });

        let manager = LicenseManager::new(
            make_config(&dir, &signer.public_key_hex),
            transport,
            Arc::new(|| NOW_UNIX),
            Arc::new(|| 0.0),
            Arc::new(|| Some(FINGERPRINT.to_string())),
            None,
            Some(Arc::new(|_| {})),
        );

        let result = manager.activate_license("NEW-KEY").await;
        assert_eq!(
            result,
            LicenseActivationResult::InvalidKey,
            "unbound NOT_FOUND on final check of a candidate key must reject activation"
        );
        assert_eq!(manager.get_state().license_key, None);
        assert!(!manager.is_service_allowed().await);
        manager.shutdown();
    }

    #[tokio::test]
    async fn trial_not_found_preserves_signed_receipt_and_offline_grace_when_reregistration_fails()
    {
        let dir = TempDir::new().unwrap();
        let signer = Arc::new(TestSigner::new());
        let signer_c = Arc::clone(&signer);

        let validate_url =
            format!("https://api.keygen.sh/v1/accounts/{ACCOUNT_ID}/licenses/actions/validate-key");
        let trial_receipt_body = json!({
            "meta": {
                "valid": false,
                "code": "NO_MACHINES"
            },
            "data": {
                "id": "trial-1",
                "attributes": {
                    "key": FINGERPRINT,
                    "expiry": "2099-01-01T00:00:00Z"
                },
                "relationships": {
                    "policy": { "data": { "type": "policies", "id": TRIAL_POLICY_ID } }
                }
            }
        });
        let signed_receipt = signer.sign_response(
            "POST",
            &validate_url,
            200,
            serde_json::to_vec(&trial_receipt_body).unwrap(),
            DATE_HDR,
        );
        let receipt = LicenseValidationReceipt {
            date: signed_receipt
                .header("date")
                .unwrap_or_default()
                .to_string(),
            signature: signed_receipt
                .header("keygen-signature")
                .unwrap_or_default()
                .to_string(),
            body: signed_receipt.body,
        };
        let state = LicenseState {
            license_key: None,
            license_id: Some("trial-1".to_string()),
            machine_id: None,
            status: LicenseStatus::Trial,
            expires_at: Some(NOW_UNIX + 7.0 * 86_400.0),
            last_validated_at: Some(NOW_UNIX),
            validation_receipt: Some(receipt.clone()),
            deactivation_pending: Some(false),
            machine_reactivation_pending: Some(false),
        };
        let store = LicenseStateFileStore::new(dir.path().join("license.json"));
        assert!(store.save(&state));

        let transport = Arc::new(MockTransport {
            handler: Arc::new(move |req| {
                if req.url.ends_with("/licenses/actions/validate-key") {
                    let req_json: Value =
                        serde_json::from_slice(req.body.as_deref().unwrap_or(&[])).unwrap();
                    let nonce = req_json["meta"]["nonce"].as_i64().unwrap();
                    let body = json!({
                        "meta": { "valid": false, "code": "NOT_FOUND", "nonce": nonce },
                        "data": null
                    });
                    return Ok(signer_c.sign_response(
                        &req.method,
                        &req.url,
                        200,
                        serde_json::to_vec(&body).unwrap(),
                        DATE_HDR,
                    ));
                }
                if req.url.ends_with("/licenses") && req.method == "POST" {
                    return Err("network unavailable during re-registration".to_string());
                }
                Err(format!("unexpected request: {} {}", req.method, req.url))
            }),
        });

        let manager = LicenseManager::new(
            make_config(&dir, &signer.public_key_hex),
            transport,
            Arc::new(|| NOW_UNIX + 60.0),
            Arc::new(|| 60.0),
            Arc::new(|| Some(FINGERPRINT.to_string())),
            None,
            Some(Arc::new(|_| {})),
        );

        let info = manager.validate_license().await;
        assert!(
            info.is_service_allowed,
            "failed trial re-registration after unbound NOT_FOUND must keep valid trial in offline grace"
        );
        let persisted = manager.get_state();
        assert_eq!(persisted.status, LicenseStatus::Trial);
        assert_eq!(persisted.license_id.as_deref(), Some("trial-1"));
        assert_eq!(persisted.validation_receipt, Some(receipt));
        manager.shutdown();
    }

    #[tokio::test]
    async fn periodic_validation_ignores_policy_scope_mismatch_for_installed_paid_license() {
        let dir = TempDir::new().unwrap();
        let signer = Arc::new(TestSigner::new());
        let signer_c = Arc::clone(&signer);

        let validate_url =
            format!("https://api.keygen.sh/v1/accounts/{ACCOUNT_ID}/licenses/actions/validate-key");
        let receipt_body = json!({
            "meta": {
                "valid": true,
                "code": "VALID",
                "scope": { "fingerprint": FINGERPRINT, "product": PRODUCT_ID }
            },
            "data": {
                "id": "lic-paid",
                "attributes": {
                    "key": "PAID-KEY",
                    "expiry": "2099-01-01T00:00:00Z"
                }
            }
        });
        let signed_receipt = signer.sign_response(
            "POST",
            &validate_url,
            200,
            serde_json::to_vec(&receipt_body).unwrap(),
            DATE_HDR,
        );
        let receipt = LicenseValidationReceipt {
            date: signed_receipt
                .header("date")
                .unwrap_or_default()
                .to_string(),
            signature: signed_receipt
                .header("keygen-signature")
                .unwrap_or_default()
                .to_string(),
            body: signed_receipt.body,
        };
        let state = LicenseState {
            license_key: Some("PAID-KEY".to_string()),
            license_id: Some("lic-paid".to_string()),
            machine_id: Some("mach-paid".to_string()),
            status: LicenseStatus::Valid,
            expires_at: Some(NOW_UNIX + 86_400.0 * 365.0),
            last_validated_at: Some(NOW_UNIX),
            validation_receipt: Some(receipt.clone()),
            deactivation_pending: Some(false),
            machine_reactivation_pending: Some(false),
        };
        let store = LicenseStateFileStore::new(dir.path().join("license.json"));
        assert!(store.save(&state));

        let transport = Arc::new(MockTransport {
            handler: Arc::new(move |req| {
                let req_json: Value =
                    serde_json::from_slice(req.body.as_deref().unwrap_or(&[])).unwrap();
                let nonce = req_json["meta"]["nonce"].as_i64().unwrap();
                let body = json!({
                    "meta": {
                        "valid": false,
                        "code": "POLICY_SCOPE_MISMATCH",
                        "nonce": nonce,
                        "scope": { "fingerprint": FINGERPRINT, "product": PRODUCT_ID }
                    },
                    "data": {
                        "id": "lic-paid",
                        "attributes": { "key": "PAID-KEY" }
                    }
                });
                Ok(signer_c.sign_response(
                    &req.method,
                    &req.url,
                    200,
                    serde_json::to_vec(&body).unwrap(),
                    DATE_HDR,
                ))
            }),
        });

        let manager = LicenseManager::new(
            make_config(&dir, &signer.public_key_hex),
            transport,
            Arc::new(|| NOW_UNIX + 60.0),
            Arc::new(|| 60.0),
            Arc::new(|| Some(FINGERPRINT.to_string())),
            None,
            Some(Arc::new(|_| {})),
        );

        let info = manager.validate_license().await;
        assert!(info.is_service_allowed);
        let persisted = manager.get_state();
        assert_eq!(persisted.status, LicenseStatus::Valid);
        assert_eq!(persisted.validation_receipt, Some(receipt));
        manager.shutdown();
    }

    #[tokio::test]
    async fn legacy_machine_activation_required_for_other_license_id_does_not_overwrite_installed_license(
    ) {
        let dir = TempDir::new().unwrap();
        let signer = Arc::new(TestSigner::new());
        let signer_c = Arc::clone(&signer);
        let machine_post_calls = Arc::new(AtomicUsize::new(0));
        let machine_post_calls_c = Arc::clone(&machine_post_calls);

        let validate_url =
            format!("https://api.keygen.sh/v1/accounts/{ACCOUNT_ID}/licenses/actions/validate-key");
        // Legacy encrypted receipt omitting attributes.key, bound to lic-legacy.
        let receipt_body = json!({
            "meta": {
                "valid": true,
                "code": "VALID",
                "scope": { "fingerprint": FINGERPRINT, "product": PRODUCT_ID }
            },
            "data": {
                "id": "lic-legacy",
                "attributes": {
                    "expiry": "2099-01-01T00:00:00Z"
                }
            }
        });
        let signed_receipt = signer.sign_response(
            "POST",
            &validate_url,
            200,
            serde_json::to_vec(&receipt_body).unwrap(),
            DATE_HDR,
        );
        let receipt = LicenseValidationReceipt {
            date: signed_receipt
                .header("date")
                .unwrap_or_default()
                .to_string(),
            signature: signed_receipt
                .header("keygen-signature")
                .unwrap_or_default()
                .to_string(),
            body: signed_receipt.body,
        };
        let state = LicenseState {
            license_key: Some("LEGACY-KEY".to_string()),
            license_id: Some("lic-legacy".to_string()),
            machine_id: Some("mach-legacy".to_string()),
            status: LicenseStatus::Valid,
            expires_at: Some(NOW_UNIX + 86_400.0 * 365.0),
            last_validated_at: Some(NOW_UNIX),
            validation_receipt: Some(receipt.clone()),
            deactivation_pending: Some(false),
            machine_reactivation_pending: Some(false),
        };
        let store = LicenseStateFileStore::new(dir.path().join("license.json"));
        assert!(store.save(&state));

        let transport = Arc::new(MockTransport {
            handler: Arc::new(move |req| {
                if req.url.ends_with("/machines") {
                    machine_post_calls_c.fetch_add(1, Ordering::SeqCst);
                    return Err("must not reactivate another license".to_string());
                }
                let req_json: Value =
                    serde_json::from_slice(req.body.as_deref().unwrap_or(&[])).unwrap();
                let nonce = req_json["meta"]["nonce"].as_i64().unwrap();
                let other_legacy_activation = json!({
                    "meta": {
                        "valid": false,
                        "code": "NO_MACHINE",
                        "nonce": nonce,
                        "scope": { "fingerprint": FINGERPRINT, "product": PRODUCT_ID }
                    },
                    "data": {
                        "id": "lic-other",
                        "attributes": { "expiry": "2099-01-01T00:00:00Z" }
                    }
                });
                Ok(signer_c.sign_response(
                    &req.method,
                    &req.url,
                    200,
                    serde_json::to_vec(&other_legacy_activation).unwrap(),
                    DATE_HDR,
                ))
            }),
        });

        let manager = LicenseManager::new(
            make_config(&dir, &signer.public_key_hex),
            transport,
            Arc::new(|| NOW_UNIX + 60.0),
            Arc::new(|| 60.0),
            Arc::new(|| Some(FINGERPRINT.to_string())),
            None,
            Some(Arc::new(|_| {})),
        );

        let info = manager.validate_license().await;
        assert!(info.is_service_allowed);
        assert_eq!(machine_post_calls.load(Ordering::SeqCst), 0);
        let persisted = manager.get_state();
        assert_eq!(persisted.license_id.as_deref(), Some("lic-legacy"));
        assert_eq!(persisted.machine_reactivation_pending, Some(false));
        assert_eq!(persisted.validation_receipt, Some(receipt));
        manager.shutdown();
    }
}
